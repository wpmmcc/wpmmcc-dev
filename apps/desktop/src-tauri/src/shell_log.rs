//! Size-bounded, secret-redacted rolling desktop shell logger (`<logs_dir>/desktop-shell.log`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};

use chrono::Utc;
use wpmmcc_env_providers::redact_secrets;

pub const SHELL_LOG_FILENAME: &str = "desktop-shell.log";
pub const SHELL_LOG_MAX_BYTES: u64 = 2 * 1024 * 1024; // 2 MiB
pub const SHELL_LOG_MAX_FILES: usize = 3; // desktop-shell.log, .1, .2

static ACTIVE_PANIC_LOGGER: OnceLock<StdMutex<Option<DesktopShellLogger>>> = OnceLock::new();
static PANIC_HOOK_ONCE: OnceLock<()> = OnceLock::new();

/// Thread-safe, rotating, secret-redacted shell diagnostics logger.
#[derive(Clone)]
pub struct DesktopShellLogger {
    logs_dir: PathBuf,
    max_bytes: u64,
    max_files: usize,
    lock: Arc<StdMutex<()>>,
}

impl DesktopShellLogger {
    pub fn new(logs_dir: PathBuf) -> Self {
        Self::with_limits(logs_dir, SHELL_LOG_MAX_BYTES, SHELL_LOG_MAX_FILES)
    }

    pub fn with_limits(logs_dir: PathBuf, max_bytes: u64, max_files: usize) -> Self {
        Self {
            logs_dir,
            max_bytes: max_bytes.max(1024),
            max_files: max_files.max(1),
            lock: Arc::new(StdMutex::new(())),
        }
    }

    pub fn active_log_path(&self) -> PathBuf {
        self.logs_dir.join(SHELL_LOG_FILENAME)
    }

    pub fn log_line(&self, level: &str, category: &str, message: &str) {
        let single_line = message.replace('\r', " ").replace('\n', "\\n");
        let raw_line = format!(
            "[{}] [{}] [{}] {}\n",
            Utc::now().to_rfc3339(),
            level.trim(),
            category.trim(),
            single_line
        );
        let clean = redact_secrets(&raw_line);
        let bytes = clean.as_bytes();

        let Ok(_guard) = self.lock.lock() else {
            return;
        };
        if fs::create_dir_all(&self.logs_dir).is_err() {
            return;
        }
        let active_path = self.active_log_path();
        let current_len = fs::metadata(&active_path).map(|m| m.len()).unwrap_or(0);
        if current_len > 0 && current_len.saturating_add(bytes.len() as u64) > self.max_bytes {
            self.rotate_locked();
        }

        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        if let Ok(mut file) = opts.open(&active_path) {
            let _ = file.write_all(bytes);
            let _ = file.flush();
        }
    }

    fn rotate_locked(&self) {
        if self.max_files <= 1 {
            let _ = fs::remove_file(self.active_log_path());
            return;
        }
        for idx in (1..self.max_files).rev() {
            let dst = self.logs_dir.join(format!("{SHELL_LOG_FILENAME}.{idx}"));
            let src = if idx == 1 {
                self.active_log_path()
            } else {
                self.logs_dir
                    .join(format!("{SHELL_LOG_FILENAME}.{}", idx - 1))
            };
            if idx == self.max_files - 1 && dst.exists() {
                let _ = fs::remove_file(&dst);
            }
            if src.exists() {
                let _ = fs::rename(&src, &dst);
            }
        }
    }

    pub fn install_panic_hook(&self) {
        let cell = ACTIVE_PANIC_LOGGER.get_or_init(|| StdMutex::new(None));
        if let Ok(mut guard) = cell.lock() {
            *guard = Some(self.clone());
        }
        PANIC_HOOK_ONCE.get_or_init(|| {
            let prev = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
                    (*s).to_string()
                } else if let Some(s) = info.payload().downcast_ref::<String>() {
                    s.clone()
                } else {
                    "non-string panic payload".to_string()
                };
                let location = info
                    .location()
                    .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
                    .unwrap_or_else(|| "<unknown>".to_string());
                if let Some(cell) = ACTIVE_PANIC_LOGGER.get()
                    && let Ok(guard) = cell.lock()
                    && let Some(ref logger) = *guard
                {
                    logger.log_line(
                        "PANIC",
                        "desktop-shell",
                        &format!("panic at {location}: {payload}"),
                    );
                }
                prev(info);
            }));
        });
    }
}
