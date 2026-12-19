use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

const LOCK_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) fn open_locked(path: &Path, write: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(write).create(write);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // The exclusive share mode lasts until this handle closes, even after a crash.
        options.share_mode(0);
    }
    let start = Instant::now();
    loop {
        match try_open_locked(&options, path) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && start.elapsed() < LOCK_TIMEOUT => {
                std::thread::sleep(Duration::from_millis(5));
            }
            result => return result,
        }
    }
}

#[cfg(windows)]
fn try_open_locked(options: &OpenOptions, path: &Path) -> io::Result<File> {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    options.open(path).map_err(|e| {
        if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) {
            io::Error::new(io::ErrorKind::WouldBlock, "file is in use")
        } else {
            e
        }
    })
}

#[cfg(unix)]
fn try_open_locked(options: &OpenOptions, path: &Path) -> io::Result<File> {
    use std::os::fd::AsRawFd;
    extern "C" {
        fn flock(fd: std::ffi::c_int, operation: std::ffi::c_int) -> std::ffi::c_int;
    }
    const LOCK_EX: std::ffi::c_int = 2;
    const LOCK_NB: std::ffi::c_int = 4;
    let file = options.open(path)?;
    loop {
        // flock does not retain any pointers. Closing the File releases the lock.
        if unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) } == 0 {
            return Ok(file);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}
