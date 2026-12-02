//! Echo-suppressed cross-platform project watcher (`notify`) for live UI refresh.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use notify::{Config, Event, RecommendedWatcher, RecursiveMode, Watcher};

use crate::{PmError, is_workspace_excluded};

/// Default settle tail applied after the last active `SelfWriteGuard` drops (`K22`).
pub const DEFAULT_SELF_WRITE_SETTLE_TAIL: Duration = Duration::from_millis(1500);

#[derive(Default)]
struct EchoSuppressorState {
    /// Legacy/point-in-time self-write timestamps keyed by path.
    recent: HashMap<PathBuf, Instant>,
    /// Active refcounted mutating operations keyed by canonical root path (`K22`).
    active_counts: HashMap<PathBuf, usize>,
    /// Post-drop settle deadlines keyed by canonical root path (`K22`).
    settle_deadlines: HashMap<PathBuf, Instant>,
}

/// Tracks active and recent internal writes to avoid infinite self-trigger watch loops (`K22`).
#[derive(Clone, Default)]
pub struct EchoSuppressor {
    state: Arc<Mutex<EchoSuppressorState>>,
}

/// RAII refcounted guard keeping watch events for a project root suppressed while an internal
/// mutating operation is in flight, followed by a settle tail upon drop (`K22`).
pub struct SelfWriteGuard {
    state: Arc<Mutex<EchoSuppressorState>>,
    keys: Vec<PathBuf>,
    settle_tail: Duration,
}

impl Drop for SelfWriteGuard {
    fn drop(&mut self) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        let now = Instant::now();
        let deadline = now + self.settle_tail;
        for key in &self.keys {
            if let Some(cnt) = guard.active_counts.get_mut(key) {
                if *cnt <= 1 {
                    guard.active_counts.remove(key);
                } else {
                    *cnt -= 1;
                }
            }
            guard.recent.insert(key.clone(), now);
            let entry = guard.settle_deadlines.entry(key.clone()).or_insert(deadline);
            if *entry < deadline {
                *entry = deadline;
            }
        }
    }
}

impl EchoSuppressor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Begin a refcounted internal write scope for `root` with the default 1500ms settle tail (`K22`).
    /// Events under `root` stay suppressed for the entire lifetime of the returned `SelfWriteGuard`
    /// plus `DEFAULT_SELF_WRITE_SETTLE_TAIL` after the last overlapping guard drops.
    pub fn begin_self_write(&self, root: &Path) -> SelfWriteGuard {
        self.begin_self_write_with_settle(root, DEFAULT_SELF_WRITE_SETTLE_TAIL)
    }

    /// Begin a refcounted internal write scope for `root` with a custom post-drop settle tail (`K22`).
    pub fn begin_self_write_with_settle(
        &self,
        root: &Path,
        settle_tail: Duration,
    ) -> SelfWriteGuard {
        let mut keys = vec![root.to_path_buf()];
        if let Ok(canon) = fs::canonicalize(root)
            && canon != root
        {
            keys.push(canon);
        }
        if let Ok(mut guard) = self.state.lock() {
            for key in &keys {
                *guard.active_counts.entry(key.clone()).or_insert(0) += 1;
            }
        }
        SelfWriteGuard {
            state: Arc::clone(&self.state),
            keys,
            settle_tail,
        }
    }

    /// Record an internal write on `path` so watch notifications within the echo window are skipped.
    pub fn mark_self_write(&self, path: &Path) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        let now = Instant::now();
        guard
            .recent
            .retain(|_, ts| now.duration_since(*ts) <= Duration::from_secs(5));
        guard
            .settle_deadlines
            .retain(|_, deadline| *deadline > now);
        guard.recent.insert(path.to_path_buf(), now);
        if let Ok(canon) = fs::canonicalize(path) {
            guard.recent.insert(canon, now);
        }
    }

    /// Return `true` if `path` (or any enclosing project root) has an active `SelfWriteGuard`,
    /// an active post-drop settle tail, or was marked via `mark_self_write` within `window`.
    pub fn is_suppressed(&self, path: &Path, window: Duration) -> bool {
        let Ok(guard) = self.state.lock() else {
            return false;
        };
        let now = Instant::now();
        let canon = fs::canonicalize(path).ok();

        // 1. Active refcounted in-flight writes cover exact root AND any descendant path.
        for (root_key, cnt) in &guard.active_counts {
            if *cnt == 0 {
                continue;
            }
            if path.starts_with(root_key)
                || canon.as_deref().is_some_and(|c| c.starts_with(root_key))
            {
                return true;
            }
        }

        // 2. Post-drop settle tail covers exact root AND any descendant path.
        for (root_key, deadline) in &guard.settle_deadlines {
            if now <= *deadline
                && (path.starts_with(root_key)
                    || canon.as_deref().is_some_and(|c| c.starts_with(root_key)))
            {
                return true;
            }
        }

        // 3. Point-in-time `mark_self_write` window check (backward compatible).
        if let Some(ts) = guard.recent.get(path)
            && now.duration_since(*ts) <= window
        {
            return true;
        }
        if let Some(c) = canon.as_deref()
            && let Some(ts) = guard.recent.get(c)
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
                    if suppressor.is_suppressed(path, DEFAULT_SELF_WRITE_SETTLE_TAIL)
                        || suppressor.is_suppressed(&root_for_cb, DEFAULT_SELF_WRITE_SETTLE_TAIL)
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
    fn k22_refcounted_self_write_guard_suppresses_indefinitely_and_settles_on_last_drop() {
        let guard = TempGuard::new("k22-refcount");
        let root_a = fs::canonicalize(&guard.0).unwrap().join("proj_a");
        let root_b = fs::canonicalize(&guard.0).unwrap().join("proj_b");
        fs::create_dir_all(root_a.join("board")).unwrap();
        fs::create_dir_all(root_b.join("board")).unwrap();

        let suppressor = EchoSuppressor::new();
        let file_a = root_a.join("board/TASK-1.json");
        let file_b = root_b.join("board/TASK-1.json");

        // Two overlapping in-flight guards on root_a with a short 120ms settle tail
        let g1 = suppressor.begin_self_write_with_settle(&root_a, Duration::from_millis(120));
        let g2 = suppressor.begin_self_write_with_settle(&root_a, Duration::from_millis(120));

        assert!(suppressor.is_suppressed(&root_a, Duration::ZERO));
        assert!(suppressor.is_suppressed(&file_a, Duration::ZERO));
        assert!(!suppressor.is_suppressed(&file_b, Duration::from_secs(5)));

        // Drop first guard; second guard still keeps suppression active even past settle_tail!
        drop(g1);
        thread::sleep(Duration::from_millis(160));
        assert!(
            suppressor.is_suppressed(&file_a, Duration::ZERO),
            "second active SelfWriteGuard must keep events suppressed regardless of elapsed time"
        );

        // Drop last guard; settle tail keeps suppression active briefly, then expires cleanly!
        drop(g2);
        assert!(suppressor.is_suppressed(&file_a, Duration::ZERO));
        thread::sleep(Duration::from_millis(180));
        assert!(
            !suppressor.is_suppressed(&file_a, Duration::ZERO),
            "suppression must expire after settle tail completes"
        );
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
