//! Unified atomic file writer, RAII temp-file guard, symlink policies, and streaming SHA-256 (`A2`).

use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};

use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::PmError;

/// Maximum symlink indirection depth when following links.
const MAX_SYMLINK_HOPS: usize = 16;

/// Policy governing how atomic writes handle symlinks at the target path (or within a sandbox).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SymlinkPolicy {
    /// Reject writing if the target path itself is a symlink (default safe local write).
    RejectSymlink,
    /// Follow symlinks (including dangling symlinks) and atomically update the resolved target file,
    /// leaving the symlink intact (used for user-managed global dotfile configs such as `~/.cursor`).
    FollowSymlink,
    /// Follow symlinks ONLY if the resolved target stays strictly inside the given canonical sandbox root;
    /// reject any symlink escaping the sandbox (`K05`).
    SandboxNoEscape(PathBuf),
}

/// Options controlling permissions, symlink handling, and durability for atomic writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtomicWriteOptions {
    /// Explicit POSIX permission bits (`mode & 0o777`; setuid/setgid/sticky bits are always stripped).
    pub mode: Option<u32>,
    /// When `mode` is `None`, preserve the existing target file's POSIX mode (`& 0o777`) if it exists.
    pub inherit_existing_mode: bool,
    /// Symlink handling strategy for the destination path.
    pub symlink_policy: SymlinkPolicy,
    /// Whether to call `File::sync_all()` before renaming the temporary file into place.
    pub sync_all: bool,
}

impl Default for AtomicWriteOptions {
    fn default() -> Self {
        Self {
            mode: None,
            inherit_existing_mode: true,
            symlink_policy: SymlinkPolicy::RejectSymlink,
            sync_all: true,
        }
    }
}

/// RAII guard that deletes a temporary file on drop unless `defuse()` / `persist()` is called.
#[derive(Debug)]
pub struct TempFileGuard {
    path: PathBuf,
    active: bool,
}

impl TempFileGuard {
    /// Create a new armed RAII guard for `path`.
    pub fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    /// Borrow the guarded temporary file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Disarm the guard (for example, after `fs::rename` succeeded) so `Drop` will not delete it.
    pub fn defuse(&mut self) {
        self.active = false;
    }

    /// Consume and disarm the guard, returning the owned path.
    pub fn persist(mut self) -> PathBuf {
        self.active = false;
        self.path.clone()
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Read the Unix POSIX permission bits (`& 0o777`) of `path` without following symlinks.
pub fn read_file_mode(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::symlink_metadata(path)
            .ok()
            .filter(|m| m.is_file())
            .map(|m| m.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Compute lowercase hex SHA-256 digest of a file using bounded 64 KiB streaming reads (zero full-file RAM buffering).
pub fn sha256_file_streaming(path: &Path) -> Result<String, PmError> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format_sha256_hex(&hasher.finalize()))
}

/// Compute lowercase hex SHA-256 digest of a file and return `(byte_len, hex_digest)` via streaming reads.
pub fn sha256_and_len_streaming(path: &Path) -> Result<(u64, String), PmError> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, format_sha256_hex(&hasher.finalize())))
}

fn format_sha256_hex(digest: &[u8]) -> String {
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Normalize lexical `.` and `..` components without touching the filesystem.
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Follow a symlink chain (supporting dangling leaf symlinks) up to `MAX_SYMLINK_HOPS`.
fn resolve_symlink_chain(path: &Path) -> Result<PathBuf, PmError> {
    let mut current = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    for _ in 0..MAX_SYMLINK_HOPS {
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let target = fs::read_link(&current)?;
                if target.is_absolute() {
                    current = target;
                } else {
                    let parent = current.parent().unwrap_or_else(|| Path::new("."));
                    current = lexical_normalize(&parent.join(target));
                }
            }
            Ok(meta) if meta.is_dir() => {
                return Err(PmError::SecurityBlocked(format!(
                    "目标路径是目录而非文件: {}",
                    current.display()
                )));
            }
            Ok(_) => {
                // Existing regular file; canonicalize so parent directory is resolved cleanly.
                return Ok(fs::canonicalize(&current).unwrap_or(current));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Dangling symlink or brand-new file; return resolved non-existent path.
                return Ok(current);
            }
            Err(e) => return Err(PmError::Io(e)),
        }
    }
    Err(PmError::SecurityBlocked(format!(
        "符号链接跳转层级超过上限 ({MAX_SYMLINK_HOPS}): {}",
        path.display()
    )))
}

/// Resolve the effective destination path according to `policy` before writing.
fn resolve_target_path(path: &Path, policy: &SymlinkPolicy) -> Result<PathBuf, PmError> {
    match policy {
        SymlinkPolicy::RejectSymlink => {
            if let Ok(meta) = fs::symlink_metadata(path) {
                if meta.file_type().is_symlink() {
                    return Err(PmError::SecurityBlocked(format!(
                        "拒绝向符号链接目标写入文件: {}",
                        path.display()
                    )));
                }
                if meta.is_dir() {
                    return Err(PmError::SecurityBlocked(format!(
                        "目标路径已存在且为目录，无法作为文件写入: {}",
                        path.display()
                    )));
                }
            }
            Ok(path.to_path_buf())
        }
        SymlinkPolicy::FollowSymlink => resolve_symlink_chain(path),
        SymlinkPolicy::SandboxNoEscape(sandbox_root) => {
            let canonical_root = fs::canonicalize(sandbox_root)?;
            if !canonical_root.is_dir() {
                return Err(PmError::InvalidParam(format!(
                    "沙箱根目录不存在或不是目录: {}",
                    sandbox_root.display()
                )));
            }

            // Resolve symlink chain on the leaf and verify every ancestor + resolved target stays in sandbox.
            let candidate = resolve_symlink_chain(path)?;
            let candidate_abs = if candidate.is_absolute() {
                candidate
            } else {
                canonical_root.join(&candidate)
            };

            // Walk upward until we find the deepest existing ancestor, canonicalize it, and append tail.
            let mut tail_parts = Vec::new();
            let mut probe = candidate_abs.as_path();
            let deepest_canonical = loop {
                if probe.exists() {
                    break fs::canonicalize(probe)?;
                }
                let Some(name) = probe.file_name() else {
                    return Err(PmError::SecurityBlocked(format!(
                        "无法解析沙箱目标路径: {}",
                        path.display()
                    )));
                };
                tail_parts.push(name.to_os_string());
                match probe.parent() {
                    Some(p) if p != probe => probe = p,
                    _ => {
                        return Err(PmError::SecurityBlocked(format!(
                            "目标路径逃逸出沙箱根目录: {}",
                            path.display()
                        )));
                    }
                }
            };

            if !deepest_canonical.starts_with(&canonical_root) {
                return Err(PmError::SecurityBlocked(format!(
                    "检测到符号链接或路径逃逸出沙箱根目录: {}",
                    path.display()
                )));
            }

            let mut resolved = deepest_canonical;
            for part in tail_parts.into_iter().rev() {
                if part == ".." || part == "." {
                    return Err(PmError::SecurityBlocked(format!(
                        "拒绝包含非法路径片段的沙箱写入目标: {}",
                        path.display()
                    )));
                }
                resolved.push(part);
            }
            if !resolved.starts_with(&canonical_root) {
                return Err(PmError::SecurityBlocked(format!(
                    "目标路径逃逸出沙箱根目录: {}",
                    path.display()
                )));
            }
            if let Ok(meta) = fs::symlink_metadata(&resolved)
                && meta.is_dir()
            {
                return Err(PmError::SecurityBlocked(format!(
                    "目标路径已存在且为目录，无法作为文件写入: {}",
                    resolved.display()
                )));
            }
            Ok(resolved)
        }
    }
}

/// Create a unique sibling temporary file with pre-write POSIX mode (stripping `0o7000` special bits).
fn create_temp_file(tmp_path: &Path, effective_mode: Option<u32>) -> Result<File, PmError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if let Some(raw_mode) = effective_mode {
            let safe_mode = raw_mode & 0o777;
            // Create directly with the target permission bits (stripped of setuid/setgid/sticky)
            // so secrets (0o600) are NEVER transiently group/world readable on disk.
            opts.mode(safe_mode);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = effective_mode;
    }

    Ok(opts.open(tmp_path)?)
}

/// Apply exact POSIX permissions (`mode & 0o777`) on an open file descriptor before rename
/// so restrictive umasks do not strip requested bits (e.g. `0o755`) and read-only modes (`0o444`)
/// are applied cleanly before the file becomes visible at the target path.
fn finalize_temp_permissions(file: &File, effective_mode: Option<u32>) -> Result<(), PmError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Some(raw_mode) = effective_mode {
            let safe_mode = raw_mode & 0o777;
            file.set_permissions(fs::Permissions::from_mode(safe_mode))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (file, effective_mode);
    }
    Ok(())
}

/// Rename `tmp_path` over `target`, retrying transient sharing/permission errors on Windows.
fn rename_with_retry(tmp_path: &Path, target: &Path) -> Result<(), PmError> {
    #[cfg(windows)]
    {
        use std::thread;
        use std::time::Duration;

        let mut last_err = None;
        for attempt in 0..8u32 {
            match fs::rename(tmp_path, target) {
                Ok(()) => return Ok(()),
                Err(err) => {
                    let transient = matches!(
                        err.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AlreadyExists
                    ) || matches!(err.raw_os_error(), Some(5 | 32 | 183));
                    if !transient {
                        return Err(PmError::Io(err));
                    }
                    // On Windows, renaming over an existing read-only file can raise ACCESS_DENIED.
                    if attempt == 2
                        && let Ok(meta) = fs::metadata(target)
                    {
                        let mut perms = meta.permissions();
                        if perms.readonly() {
                            perms.set_readonly(false);
                            let _ = fs::set_permissions(target, perms);
                        }
                    }
                    last_err = Some(err);
                    thread::sleep(Duration::from_millis(10u64 << attempt.min(4)));
                }
            }
        }
        Err(PmError::Io(last_err.unwrap_or_else(|| {
            std::io::Error::other("Windows 原子重命名失败")
        })))
    }
    #[cfg(not(windows))]
    {
        fs::rename(tmp_path, target)?;
        Ok(())
    }
}

/// Atomically write raw bytes to `path` honoring `AtomicWriteOptions` with RAII temporary cleanup.
pub fn atomic_write_bytes_with_options(
    path: &Path,
    bytes: &[u8],
    opts: &AtomicWriteOptions,
) -> Result<(), PmError> {
    let mut cursor = std::io::Cursor::new(bytes);
    atomic_write_from_reader(path, &mut cursor, opts)?;
    Ok(())
}

/// Atomically stream bytes from `reader` into `path` honoring `AtomicWriteOptions`,
/// returning total bytes written and cleaning up the temp file on any error.
pub fn atomic_write_from_reader<R: Read>(
    path: &Path,
    reader: &mut R,
    opts: &AtomicWriteOptions,
) -> Result<u64, PmError> {
    let resolved_target = resolve_target_path(path, &opts.symlink_policy)?;

    // Determine effective POSIX mode BEFORE creating the temporary file.
    let effective_mode = match opts.mode {
        Some(m) => Some(m & 0o777),
        None if opts.inherit_existing_mode => read_file_mode(&resolved_target),
        None => None,
    };

    if let Some(parent) = resolved_target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let parent = resolved_target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let file_name = resolved_target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("wpmmcc");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", Uuid::new_v4()));
    let mut guard = TempFileGuard::new(tmp_path);

    let mut total_written: u64 = 0;
    {
        let mut file = create_temp_file(guard.path(), effective_mode)?;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            file.write_all(&buf[..n])?;
            total_written = total_written.saturating_add(n as u64);
        }
        finalize_temp_permissions(&file, effective_mode)?;
        if opts.sync_all {
            file.sync_all()?;
        }
    }

    // Re-check RejectSymlink immediately prior to rename to tighten TOCTOU window.
    if matches!(opts.symlink_policy, SymlinkPolicy::RejectSymlink)
        && let Ok(meta) = fs::symlink_metadata(&resolved_target)
        && meta.file_type().is_symlink()
    {
        return Err(PmError::SecurityBlocked(format!(
            "重命名前检测到目标变为符号链接: {}",
            resolved_target.display()
        )));
    }

    rename_with_retry(guard.path(), &resolved_target)?;
    guard.defuse();
    Ok(total_written)
}

/// Atomically serialize pretty JSON with trailing newline honoring `AtomicWriteOptions`.
pub fn atomic_write_json_with_options<T: Serialize>(
    path: &Path,
    value: &T,
    opts: &AtomicWriteOptions,
) -> Result<(), PmError> {
    let mut json = serde_json::to_string_pretty(value)?;
    json.push('\n');
    atomic_write_bytes_with_options(path, json.as_bytes(), opts)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DirGuard(PathBuf);
    impl DirGuard {
        fn new(label: &str) -> Self {
            let p = std::env::temp_dir()
                .join(format!("wpmmcc-fs-atomic-{label}-{}", Uuid::new_v4().simple()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for DirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn temp_file_guard_cleans_up_on_drop_and_preserves_when_defused() {
        let dir = DirGuard::new("guard");
        let p_drop = dir.0.join("will-drop.tmp");
        let p_keep = dir.0.join("will-keep.tmp");
        fs::write(&p_drop, b"temp").unwrap();
        fs::write(&p_keep, b"keep").unwrap();

        {
            let _g1 = TempFileGuard::new(p_drop.clone());
            let mut g2 = TempFileGuard::new(p_keep.clone());
            g2.defuse();
        }

        assert!(!p_drop.exists());
        assert!(p_keep.is_file());
    }

    #[test]
    fn streaming_sha256_matches_in_memory_digest_across_multiple_chunks() {
        let dir = DirGuard::new("sha256");
        let path = dir.0.join("large.bin");
        let data: Vec<u8> = (0..(200 * 1024)).map(|i| ((i * 31) % 251) as u8).collect();
        fs::write(&path, &data).unwrap();

        let got = sha256_file_streaming(&path).unwrap();
        let expected = crate::sha256_hex(&data);
        assert_eq!(got, expected);

        let (len, got2) = sha256_and_len_streaming(&path).unwrap();
        assert_eq!(len, data.len() as u64);
        assert_eq!(got2, expected);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_preserves_and_sets_modes_strips_special_bits_and_handles_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = DirGuard::new("unix-modes");
        let sandbox = dir.0.join("sandbox");
        let outside = dir.0.join("outside");
        fs::create_dir_all(&sandbox).unwrap();
        fs::create_dir_all(&outside).unwrap();

        // 1. Explicit 0o600 and stripping setuid/setgid/sticky bits (0o6755 -> 0o755)
        let secret_file = sandbox.join("secret.json");
        atomic_write_bytes_with_options(
            &secret_file,
            b"{\"k\":\"v\"}\n",
            &AtomicWriteOptions {
                mode: Some(0o600),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            fs::symlink_metadata(&secret_file).unwrap().permissions().mode() & 0o7777,
            0o600
        );

        let script_file = sandbox.join("run.sh");
        atomic_write_bytes_with_options(
            &script_file,
            b"#!/bin/sh\necho ok\n",
            &AtomicWriteOptions {
                mode: Some(0o6755),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            fs::symlink_metadata(&script_file).unwrap().permissions().mode() & 0o7777,
            0o755
        );

        // 2. Read-only mode 0o444 succeeds cleanly without leaving temp files behind
        let ro_file = sandbox.join("readonly.txt");
        atomic_write_bytes_with_options(
            &ro_file,
            b"immutable\n",
            &AtomicWriteOptions {
                mode: Some(0o444),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            fs::symlink_metadata(&ro_file).unwrap().permissions().mode() & 0o7777,
            0o444
        );
        // Overwriting a 0o444 file via atomic rename succeeds on Unix and inherits 0o444
        atomic_write_bytes_with_options(
            &ro_file,
            b"immutable-v2\n",
            &AtomicWriteOptions::default(),
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&ro_file).unwrap(), "immutable-v2\n");
        assert_eq!(
            fs::symlink_metadata(&ro_file).unwrap().permissions().mode() & 0o7777,
            0o444
        );

        // 3. Inherit existing 0o755 mode when mode=None and inherit_existing_mode=true
        atomic_write_bytes_with_options(
            &script_file,
            b"#!/bin/sh\necho v2\n",
            &AtomicWriteOptions::default(),
        )
        .unwrap();
        assert_eq!(
            fs::symlink_metadata(&script_file).unwrap().permissions().mode() & 0o7777,
            0o755
        );

        // 4. Symlink policies: FollowSymlink keeps symlink intact; RejectSymlink blocks; SandboxNoEscape allows intra-sandbox & blocks escape
        let dotfile_real = outside.join("real-config.json");
        fs::write(&dotfile_real, b"old").unwrap();
        let dotfile_link = sandbox.join("global-link.json");
        symlink(&dotfile_real, &dotfile_link).unwrap();

        assert!(matches!(
            atomic_write_bytes_with_options(
                &dotfile_link,
                b"nope",
                &AtomicWriteOptions {
                    symlink_policy: SymlinkPolicy::RejectSymlink,
                    ..Default::default()
                },
            ),
            Err(PmError::SecurityBlocked(_))
        ));

        assert!(matches!(
            atomic_write_bytes_with_options(
                &dotfile_link,
                b"escape-nope",
                &AtomicWriteOptions {
                    symlink_policy: SymlinkPolicy::SandboxNoEscape(sandbox.clone()),
                    ..Default::default()
                },
            ),
            Err(PmError::SecurityBlocked(_))
        ));
        assert_eq!(fs::read_to_string(&dotfile_real).unwrap(), "old");

        atomic_write_bytes_with_options(
            &dotfile_link,
            b"followed-ok",
            &AtomicWriteOptions {
                mode: Some(0o600),
                symlink_policy: SymlinkPolicy::FollowSymlink,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(fs::symlink_metadata(&dotfile_link).unwrap().file_type().is_symlink());
        assert_eq!(fs::read_to_string(&dotfile_real).unwrap(), "followed-ok");

        // Intra-sandbox symlink allowed by SandboxNoEscape
        let intra_real = sandbox.join("inside-real.json");
        fs::write(&intra_real, b"v1").unwrap();
        let intra_link = sandbox.join("inside-link.json");
        symlink(&intra_real, &intra_link).unwrap();
        atomic_write_bytes_with_options(
            &intra_link,
            b"v2-intra",
            &AtomicWriteOptions {
                symlink_policy: SymlinkPolicy::SandboxNoEscape(sandbox.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(fs::symlink_metadata(&intra_link).unwrap().file_type().is_symlink());
        assert_eq!(fs::read_to_string(&intra_real).unwrap(), "v2-intra");
    }

    #[test]
    fn failed_reader_leaves_zero_tmp_files_behind() {
        struct FailingReader;
        impl Read for FailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("simulated disk read failure"))
            }
        }

        let dir = DirGuard::new("fail-cleanup");
        let target = dir.0.join("out.txt");
        let err = atomic_write_from_reader(&target, &mut FailingReader, &AtomicWriteOptions::default());
        assert!(err.is_err());
        assert!(!target.exists());
        let remaining: Vec<_> = fs::read_dir(&dir.0).unwrap().collect();
        assert!(remaining.is_empty(), "expected zero leftover .tmp files, found {remaining:?}");
    }
}
