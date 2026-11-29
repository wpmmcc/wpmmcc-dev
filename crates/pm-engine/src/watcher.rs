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
