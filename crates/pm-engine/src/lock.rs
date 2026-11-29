//! Cross-process exclusive advisory file lock (`fs2`) preventing CLI/MCP/UI race corruption.

use std::fs::{self, File, OpenOptions};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use fs2::FileExt;

use crate::PmError;

/// Guard holding an exclusive advisory lock on `<project_root>/.wpmmcc-dev/write.lock`.
pub struct ProjectWriteLock {
    file: File,
}

impl ProjectWriteLock {
    /// Acquire an exclusive advisory lock with up to 3 seconds backoff.
    pub fn acquire(project_root: &Path) -> Result<Self, PmError> {
        let lock_dir = project_root.join(".wpmmcc-dev");
        fs::create_dir_all(&lock_dir)?;
        let lock_path = lock_dir.join("write.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;

        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match file.try_lock_exclusive() {
                Ok(()) => return Ok(Self { file }),
                Err(err) => {
                    if Instant::now() >= deadline {
                        return Err(PmError::LockBusy(format!(
                            "无法获取项目写锁 {}: {err}",
                            lock_path.display()
                        )));
                    }
                    thread::sleep(Duration::from_millis(25));
                }
            }
        }
    }
}

impl Drop for ProjectWriteLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}
