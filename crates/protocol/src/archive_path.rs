//! H04: shared archive relative-path normalize + collision key (pure).
//!
//! Used by `pm-engine` import and `cloud-api` template scan so scan == install.

use std::path::{Component, Path};

/// Normalized POSIX-relative archive path (forward slashes, no `.` segments).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormPath {
    pub posix: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchivePathError {
    Empty,
    Absolute,
    ParentOrRoot,
    Nul,
    Backslash,
    Colon,
    ControlChar,
    TrailingDotOrSpace,
    WindowsReserved(String),
}

impl std::fmt::Display for ArchivePathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => write!(f, "相对路径不能为空"),
            Self::Absolute => write!(f, "拒绝绝对路径"),
            Self::ParentOrRoot => write!(f, "拒绝路径越界片段"),
            Self::Nul => write!(f, "路径包含非法空字节"),
            Self::Backslash => write!(f, "路径包含反斜杠"),
            Self::Colon => write!(f, "路径包含冒号"),
            Self::ControlChar => write!(f, "路径包含控制字符"),
            Self::TrailingDotOrSpace => write!(f, "路径段不能以点或空格结尾"),
            Self::WindowsReserved(name) => write!(f, "拒绝 Windows 保留名: {name}"),
        }
    }
}

impl std::error::Error for ArchivePathError {}

const WINDOWS_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Normalize a raw archive member path into a stable relative POSIX path.
pub fn normalize(raw: &str) -> Result<NormPath, ArchivePathError> {
    if raw.contains('\\') {
        return Err(ArchivePathError::Backslash);
    }
    if raw.contains('\0') {
        return Err(ArchivePathError::Nul);
    }
    if raw.chars().any(|c| c.is_control()) {
        return Err(ArchivePathError::ControlChar);
    }
    // Reject drive letters / ADS (`C:` or `file:stream`) anywhere.
    if raw.contains(':') {
        return Err(ArchivePathError::Colon);
    }

    let path = Path::new(raw);
    if path.is_absolute() {
        return Err(ArchivePathError::Absolute);
    }

    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.is_empty() {
                    continue;
                }
                if s.ends_with('.') || s.ends_with(' ') {
                    return Err(ArchivePathError::TrailingDotOrSpace);
                }
                let stem = s.split('.').next().unwrap_or(s.as_ref());
                if WINDOWS_RESERVED
                    .iter()
                    .any(|r| stem.eq_ignore_ascii_case(r))
                {
                    return Err(ArchivePathError::WindowsReserved(s.into_owned()));
                }
                parts.push(s.into_owned());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ArchivePathError::ParentOrRoot);
            }
        }
    }
    if parts.is_empty() {
        return Err(ArchivePathError::Empty);
    }
    Ok(NormPath {
        posix: parts.join("/"),
    })
}

/// Collision key: ASCII case-fold + strip trailing `.` / space on each segment.
///
/// Full Unicode NFC is deferred until a workspace `unicode-normalization` pin exists;
/// ASCII fold already closes the `.GIT` / `.git` APFS/NTFS hole (IMP-04).
pub fn collision_key(path: &NormPath) -> String {
    path.posix
        .split('/')
        .map(|seg| {
            let trimmed = seg.trim_end_matches(['.', ' ']);
            trimmed.to_ascii_lowercase()
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Convenience: normalize then collision-key in one step.
pub fn collision_key_of(raw: &str) -> Result<String, ArchivePathError> {
    Ok(collision_key(&normalize(raw)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_dot_segments() {
        let n = normalize("./scaffold/./app/main.ts").unwrap();
        assert_eq!(n.posix, "scaffold/app/main.ts");
    }

    #[test]
    fn rejects_parent_and_absolute() {
        assert!(normalize("../x").is_err());
        assert!(normalize("/etc/passwd").is_err());
        assert!(normalize("a\\b").is_err());
        assert!(normalize("C:/x").is_err());
    }

    #[test]
    fn collision_folds_case_and_dot_variants() {
        let a = collision_key_of("scaffold/.GIT/config").unwrap();
        let b = collision_key_of("scaffold/.git/config").unwrap();
        assert_eq!(a, b);
        let c = collision_key_of("./template.json").unwrap();
        let d = collision_key_of("template.json").unwrap();
        assert_eq!(c, d);
    }

    #[test]
    fn rejects_windows_reserved() {
        assert!(matches!(
            normalize("scaffold/CON.txt"),
            Err(ArchivePathError::WindowsReserved(_))
        ));
        assert!(matches!(
            normalize("src/aux.rs"),
            Err(ArchivePathError::WindowsReserved(_))
        ));
        assert!(matches!(
            normalize("AUX"),
            Err(ArchivePathError::WindowsReserved(_))
        ));
    }
}
