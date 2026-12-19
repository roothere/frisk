use std::io::{self, BufRead, Read};
use std::process::{Child, ChildStdout, Command, ExitStatus, Output, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

pub(crate) struct TimedChild {
    pub(crate) child: Child,
    started: Instant,
    timeout: Duration,
}

impl TimedChild {
    pub(crate) fn spawn(cmd: &mut Command, timeout: Duration) -> io::Result<Self> {
        Ok(Self {
            child: cmd.spawn()?,
            started: Instant::now(),
            timeout,
        })
    }

    fn remaining(&self) -> Duration {
        self.timeout.saturating_sub(self.started.elapsed())
    }

    pub(crate) fn finish(&mut self) -> io::Result<ExitStatus> {
        let remaining = self.remaining();
        wait_child_with_timeout(&mut self.child, remaining)?.ok_or_else(timed_out)
    }

    pub(crate) fn stdout(&mut self) -> io::Result<PipeReader> {
        let pipe = self.child.stdout.take().ok_or_else(missing_pipe)?;
        PipeReader::new(pipe, self.started, self.timeout)
    }
}

impl Drop for TimedChild {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            return;
        }
        let _ = self.child.kill();
        let _ = wait_child_with_timeout(&mut self.child, Duration::from_secs(1));
    }
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "subprocess deadline exceeded")
}

fn missing_pipe() -> io::Error {
    io::Error::other("missing subprocess pipe")
}

fn receive<T>(rx: &Receiver<T>, remaining: Duration) -> io::Result<T> {
    match rx.recv_timeout(remaining) {
        Ok(value) => Ok(value),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(timed_out()),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err(io::Error::other("subprocess I/O worker stopped"))
        }
    }
}

// Pipe reads cannot be timed out through std::process. Bound the queue and wait for
// I/O against the same deadline as process exit, even if a descendant holds a pipe open.
pub(crate) struct PipeReader {
    rx: Receiver<io::Result<Vec<u8>>>,
    started: Instant,
    timeout: Duration,
    buffer: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl PipeReader {
    fn new(mut pipe: ChildStdout, started: Instant, timeout: Duration) -> io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel(2);
        std::thread::Builder::new().spawn(move || {
            let mut chunk = [0; 64 * 1024];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(n) if n != 0 => {
                        if tx.send(Ok(chunk[..n].to_vec())).is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    result => {
                        let _ = tx.send(result.map(|_| Vec::new()));
                        break;
                    }
                }
            }
        })?;
        Ok(Self {
            rx,
            started,
            timeout,
            buffer: Vec::new(),
            pos: 0,
            eof: false,
        })
    }
}

impl BufRead for PipeReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        let remaining = self.timeout.saturating_sub(self.started.elapsed());
        if remaining.is_zero() {
            return Err(timed_out());
        }
        if self.pos == self.buffer.len() && !self.eof {
            self.buffer = receive(&self.rx, remaining)??;
            self.pos = 0;
            self.eof = self.buffer.is_empty();
        }
        Ok(&self.buffer[self.pos..])
    }

    fn consume(&mut self, amount: usize) {
        self.pos += amount.min(self.buffer.len() - self.pos);
    }
}

impl Read for PipeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.fill_buf()?.read(buf)?;
        self.consume(n);
        Ok(n)
    }
}

pub(crate) fn read_limited(reader: impl Read, max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("output exceeds {max_bytes} bytes"),
        ));
    }
    Ok(bytes)
}

pub(crate) fn capture(
    cmd: &mut Command,
    timeout: Duration,
    stdout_limit: usize,
    stderr_limit: Option<usize>,
) -> io::Result<Output> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(if stderr_limit.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let mut process = TimedChild::spawn(cmd, timeout)?;
    let stdout = process.child.stdout.take().ok_or_else(missing_pipe)?;
    let (tx, rx) = mpsc::channel();
    if let Some(limit) = stderr_limit {
        let stderr = process.child.stderr.take().ok_or_else(missing_pipe)?;
        let tx = tx.clone();
        std::thread::Builder::new().spawn(move || {
            let _ = tx.send((true, read_limited(stderr, limit)));
        })?;
    }
    std::thread::Builder::new().spawn(move || {
        let _ = tx.send((false, read_limited(stdout, stdout_limit)));
    })?;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    for _ in 0..=usize::from(stderr_limit.is_some()) {
        let (is_stderr, bytes) = receive(&rx, process.remaining())?;
        if is_stderr {
            stderr = bytes?;
        } else {
            stdout = bytes?;
        }
    }
    let status = process.finish()?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

#[cfg(windows)]
fn wait_child_with_timeout(child: &mut Child, timeout: Duration) -> io::Result<Option<ExitStatus>> {
    use std::os::windows::io::AsRawHandle;

    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_TIMEOUT: u32 = 0x102;
    const WAIT_FAILED: u32 = u32::MAX;
    #[link(name = "kernel32")]
    extern "system" {
        fn WaitForSingleObject(handle: *mut std::ffi::c_void, milliseconds: u32) -> u32;
    }
    let ms = timeout
        .as_nanos()
        .div_ceil(1_000_000)
        .min(u128::from(u32::MAX - 1)) as u32;
    // The borrowed process handle stays open throughout the synchronous call.
    match unsafe { WaitForSingleObject(child.as_raw_handle(), ms) } {
        WAIT_OBJECT_0 => child.wait().map(Some),
        WAIT_TIMEOUT => Ok(None),
        WAIT_FAILED => Err(io::Error::last_os_error()),
        result => Err(io::Error::other(format!(
            "unexpected process wait result {result:#x}"
        ))),
    }
}

#[cfg(not(windows))]
fn wait_child_with_timeout(child: &mut Child, timeout: Duration) -> io::Result<Option<ExitStatus>> {
    let started = Instant::now();
    let mut sleep_ms = 1;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Ok(None);
        }
        std::thread::sleep(remaining.min(Duration::from_millis(sleep_ms)));
        sleep_ms = (sleep_ms * 2).min(15);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn fixture(mode: &str) -> Command {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "process::tests::pipe_fixture", "--nocapture"])
            .env("FRISK_TEST_PROCESS_MODE", mode);
        cmd
    }

    #[test]
    #[allow(clippy::zombie_processes)]
    fn pipe_fixture() {
        match std::env::var("FRISK_TEST_PROCESS_MODE").as_deref() {
            Ok("stdout") => {
                let _ = io::stdout().write_all(&vec![b'x'; 512 * 1024]);
            }
            Ok("stderr") => {
                let _ = io::stderr().write_all(&vec![b'x'; 512 * 1024]);
            }
            Ok("sleep") => std::thread::sleep(Duration::from_secs(3)),
            Ok("inherited") => {
                // The descendant keeps the test pipe open after this process exits.
                let child = fixture("sleep").spawn().unwrap();
                drop(child);
            }
            _ => {}
        }
    }

    #[test]
    fn capture_limits_both_pipes_and_times_out_with_inherited_handles() {
        for mode in ["stdout", "stderr"] {
            let err =
                capture(&mut fixture(mode), Duration::from_secs(5), 8192, Some(8192)).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
        let start = Instant::now();
        let err = capture(
            &mut fixture("inherited"),
            Duration::from_millis(300),
            8192,
            Some(8192),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn streaming_stdout_has_a_deadline_during_reads() {
        let mut cmd = fixture("sleep");
        cmd.stdout(Stdio::piped()).stderr(Stdio::null());
        let mut child = TimedChild::spawn(&mut cmd, Duration::from_millis(250)).unwrap();
        let err = child
            .stdout()
            .unwrap()
            .read_to_end(&mut Vec::new())
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        drop(child);
    }
}
