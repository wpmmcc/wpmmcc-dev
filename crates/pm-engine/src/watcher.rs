//! Echo-suppressed cross-platform project watcher (`notify`) for live UI refresh.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use notify::{Config, Event, RecommendedWatcher, RecursiveMode, Watcher};

use crate::{PmError, is_workspace_excluded};

/// Tracks recent internal writes to avoid infinite self-trigger watch loops.
#[derive(Clone, Default)]
pub struct EchoSuppressor {
    recent: Arc<Mutex<HashMap<PathBuf, Instant>>>,
}

impl EchoSuppressor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an internal write on `path` so watch notifications within the echo window are skipped.
    pub fn mark_self_write(&self, path: &Path) {
        let Ok(mut guard) = self.recent.lock() else {
            return;
        };
        let now = Instant::now();
        guard.retain(|_, ts| now.duration_since(*ts) <= Duration::from_secs(3));
        guard.insert(path.to_path_buf(), now);
        if let Ok(canon) = fs::canonicalize(path) {
            guard.insert(canon, now);
        }
    }

    /// Return `true` if `path` was modified by this process within `window`.
    pub fn is_suppressed(&self, path: &Path, window: Duration) -> bool {
        let Ok(guard) = self.recent.lock() else {
            return false;
        };
        let now = Instant::now();
        if let Some(ts) = guard.get(path)
            && now.duration_since(*ts) <= window
        {
            return true;
        }
        if let Ok(canon) = fs::canonicalize(path)
            && let Some(ts) = guard.get(&canon)
            && now.duration_since(*ts) <= window
        {
            return true;
        }
        false
    }
}

/// Active recursive filesystem watcher scoped to governance & manifest files of one project.
pub struct ProjectWatcher {
    _watcher: RecommendedWatcher,
}

impl ProjectWatcher {
    /// Start watching `project_root` for external governance/spec/board changes.
    pub fn start<F>(
        project_root: &Path,
        suppressor: EchoSuppressor,
        on_change: F,
    ) -> Result<Self, PmError>
    where
        F: Fn(String) + Send + Sync + 'static,
    {
        let root = fs::canonicalize(project_root)?;
        let root_for_cb = root.clone();

        let mut watcher = RecommendedWatcher::new(
            move |res: Result<Event, notify::Error>| {
                let Ok(event) = res else {
                    return;
                };
                if event.kind.is_access() {
                    return;
                }
                for path in &event.paths {
                    if suppressor.is_suppressed(path, Duration::from_millis(500))
                        || suppressor.is_suppressed(&root_for_cb, Duration::from_millis(500))
                    {
                        continue;
                    }
                    let Ok(rel) = path.strip_prefix(&root_for_cb) else {
                        continue;
                    };
                    let rel_posix = rel.to_string_lossy().replace('\\', "/");
                    if is_workspace_excluded(&rel_posix) || !is_governance_asset(&rel_posix) {
                        continue;
                    }
                    on_change(rel_posix);
                    break;
                }
            },
            Config::default(),
        )
        .map_err(|e| PmError::Io(std::io::Error::other(e.to_string())))?;

        watcher
            .watch(&root, RecursiveMode::Recursive)
            .map_err(|e| PmError::Io(std::io::Error::other(e.to_string())))?;

        Ok(Self { _watcher: watcher })
    }
}

fn is_governance_asset(rel_posix: &str) -> bool {
    matches!(
        rel_posix,
        "wpmmcc.json" | "workspace.toml" | "run.json" | "AGENTS.md" | ".template-lock.json"
    ) || rel_posix.starts_with("specs/")
        || rel_posix.starts_with("board/")
        || rel_posix.starts_with("issues/")
        || rel_posix.starts_with("decisions/")
        || rel_posix.starts_with("changes/")
        || rel_posix.starts_with("knowledge/")
        || rel_posix.starts_with("docs/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::thread;
    use uuid::Uuid;

    struct TempGuard(PathBuf);

    impl TempGuard {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("wpmmcc-watcher-{label}-{}", Uuid::new_v4().simple()));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn watcher_notifies_external_governance_write_suppresses_self_write_and_ignores_excluded_paths()
    {
        let guard = TempGuard::new("echo");
        let root = fs::canonicalize(&guard.0).unwrap();

        fs::create_dir_all(root.join("board")).unwrap();
        fs::create_dir_all(root.join("specs")).unwrap();
        fs::create_dir_all(root.join(".wpmmcc-dev")).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        let baseline_path = root.join("specs/baseline.json");
        fs::write(&baseline_path, r#"{"title":"initial"}"#).unwrap();

        // Allow filesystem setup events to settle before starting the watcher stream.
        thread::sleep(Duration::from_millis(200));

        let suppressor = EchoSuppressor::new();
        let (tx, rx) = mpsc::channel::<String>();
        let _watcher = ProjectWatcher::start(&root, suppressor.clone(), move |rel| {
            let _ = tx.send(rel);
        })
        .unwrap();

        // Allow OS watcher stream (e.g. macOS FSEvents) to initialize and drain any initial noise.
        thread::sleep(Duration::from_millis(150));
        while rx.try_recv().is_ok() {}

        // 1. Writes to excluded / non-governance paths must NOT trigger on_change.
        fs::write(root.join(".env"), "SECRET_KEY=do_not_watch\n").unwrap();
        fs::write(root.join(".wpmmcc-dev/internal.json"), r#"{"state":"ok"}"#).unwrap();
        fs::write(root.join("src/app.rs"), "pub fn main() {}\n").unwrap();

        // 2. Internal self-write preceded by mark_self_write must NOT trigger on_change.
        suppressor.mark_self_write(&baseline_path);
        assert!(suppressor.is_suppressed(&baseline_path, Duration::from_millis(500)));
        fs::write(&baseline_path, r#"{"title":"self-updated"}"#).unwrap();

        // Give OS watcher time to deliver events for steps 1 & 2 and confirm all were filtered/suppressed.
        let mut observed_before_external = Vec::new();
        let quiet_deadline = Instant::now() + Duration::from_millis(450);
        while Instant::now() < quiet_deadline {
            if let Ok(rel) = rx.recv_timeout(Duration::from_millis(50)) {
                observed_before_external.push(rel);
            }
        }
        assert!(
            observed_before_external.is_empty(),
            "expected no callbacks for self-write or excluded paths, got: {observed_before_external:?}"
        );

        // 3. External write to board/TASK-watch.json MUST trigger on_change with "board/TASK-watch.json".
        let task_path = root.join("board/TASK-watch.json");
        fs::write(&task_path, r#"{"card_id":"TASK-watch","column":"doing"}"#).unwrap();

        let mut all_events = Vec::new();
        let mut saw_board_task = false;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(rel) => {
                    if rel == "board/TASK-watch.json" {
                        saw_board_task = true;
                        all_events.push(rel);
                        break;
                    }
                    all_events.push(rel);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }

        // Drain any remaining queued events to verify forbidden paths never leaked later.
        while let Ok(rel) = rx.try_recv() {
            all_events.push(rel);
        }

        assert!(
            saw_board_task,
            "expected external write callback for board/TASK-watch.json within 3s, observed: {all_events:?}"
        );
        for forbidden in [
            "specs/baseline.json",
            ".env",
            ".wpmmcc-dev/internal.json",
            "src/app.rs",
        ] {
            assert!(
                !all_events.iter().any(|e| e == forbidden),
                "unexpected watcher callback for `{forbidden}` in {all_events:?}"
            );
        }
    }
}
