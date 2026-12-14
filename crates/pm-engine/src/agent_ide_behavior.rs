//! IMP-06-NARROW: Agent / IDE behavior file classification, preview grouping,
//! and quarantine of **auto-run hooks only** (not instruction files like `AGENTS.md`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use wpmmcc_protocol::TemplateAgentIdeBehaviorFile;

use crate::PmError;
use crate::atomic_write_bytes_in_sandbox;
use crate::create_dir_in_sandbox;
use crate::normalize_safe_rel_path;

/// Project-relative quarantine root for auto-run hooks (IMP-06-NARROW).
pub const QUARANTINE_DIR: &str = ".wpmmcc-dev/quarantine";
const QUARANTINE_MANIFEST: &str = ".wpmmcc-dev/quarantine/manifest.json";
const QUARANTINE_MANIFEST_SCHEMA: u32 = 1;

/// Kind string for instruction / prompt files (warn only; stay in place).
pub const KIND_INSTRUCTION: &str = "instruction";
/// Kind string for auto-run / hooks files (quarantined when untrusted).
pub const KIND_AUTO_RUN_HOOK: &str = "auto_run_hook";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineManifest {
    #[serde(default = "quarantine_schema_default")]
    pub schema_version: u32,
    #[serde(default)]
    pub entries: Vec<QuarantineEntry>,
}

fn quarantine_schema_default() -> u32 {
    QUARANTINE_MANIFEST_SCHEMA
}

impl Default for QuarantineManifest {
    fn default() -> Self {
        Self {
            schema_version: QUARANTINE_MANIFEST_SCHEMA,
            entries: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub original_path: String,
    pub quarantine_rel_path: String,
    pub reason: String,
}

/// True when `rel_posix` is an Agent/IDE instruction or auto-run behavior file.
#[must_use]
pub fn is_agent_ide_behavior_path(rel_posix: &str) -> bool {
    classify_agent_ide_path(rel_posix).is_some()
}

/// Classify a scaffold/workspace relative path for IMP-06 preview grouping.
///
/// Returns `(kind, will_quarantine_when_untrusted)`.
#[must_use]
pub fn classify_agent_ide_path(rel_posix: &str) -> Option<(&'static str, bool)> {
    let p = rel_posix.trim().trim_start_matches("./");
    if p.is_empty() {
        return None;
    }
    let lower = p.to_ascii_lowercase();

    // Auto-run / hooks — quarantine by default when import is untrusted.
    if lower == ".vscode/tasks.json"
        || lower == ".envrc"
        || lower == ".claude/settings.json"
        || lower.starts_with(".husky/")
        || lower.starts_with(".github/workflows/")
    {
        return Some((KIND_AUTO_RUN_HOOK, true));
    }

    // Instruction / skill / rule files — warn + show content; do NOT auto-move.
    if lower == "agents.md"
        || lower == "claude.md"
        || lower == "gemini.md"
        || lower == "copilot.md"
        || lower.starts_with(".agents/")
        || lower.starts_with(".cursor/rules")
        || lower.starts_with(".cursor/rules/")
        || lower == ".cursorrules"
    {
        return Some((KIND_INSTRUCTION, false));
    }

    None
}

/// Build the preview "Agent/IDE behavior files" group (full text when UTF-8).
pub fn collect_agent_ide_behavior_files(
    scaffold_files: &[(String, Vec<u8>)],
) -> Vec<TemplateAgentIdeBehaviorFile> {
    let mut out = Vec::new();
    for (path, bytes) in scaffold_files {
        let Some((kind, will_quarantine)) = classify_agent_ide_path(path) else {
            continue;
        };
        let content = match std::str::from_utf8(bytes) {
            Ok(s) => s.to_string(),
            Err(_) => format!(
                "<binary {} bytes; not shown as text>",
                bytes.len()
            ),
        };
        out.push(TemplateAgentIdeBehaviorFile {
            path: path.clone(),
            kind: kind.to_string(),
            will_quarantine,
            content,
        });
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// Push human-readable safety warnings for instruction files that stay in place.
pub fn push_instruction_file_warnings(
    scaffold_files: &[(String, Vec<u8>)],
    safety_warnings: &mut Vec<String>,
) {
    for (path, _) in scaffold_files {
        if let Some((KIND_INSTRUCTION, false)) = classify_agent_ide_path(path) {
            safety_warnings.push(format!(
                "Agent/IDE 指令文件 `{path}` 将原样导入（不会自动执行）；请人工审阅后再信任项目执行"
            ));
        }
    }
}

/// Relative path under `.wpmmcc-dev/quarantine/` mirroring the original POSIX path.
#[must_use]
pub fn quarantine_rel_for(original_posix: &str) -> String {
    let trimmed = original_posix.trim().trim_start_matches("./");
    format!("{QUARANTINE_DIR}/{trimmed}")
}

/// Write auto-run hook bytes into quarantine and record the manifest entry.
pub fn stage_auto_run_into_quarantine(
    canonical_stage: &Path,
    original_posix: &str,
    content: &[u8],
    mode: Option<u32>,
    entries: &mut Vec<QuarantineEntry>,
) -> Result<(), PmError> {
    let q_rel = quarantine_rel_for(original_posix);
    // Ensure nested dirs under quarantine (e.g. .github/workflows).
    if let Some(parent) = Path::new(&q_rel).parent() {
        let parent_s = parent.to_string_lossy();
        if parent_s != "." && !parent_s.is_empty() {
            create_dir_in_sandbox(canonical_stage, &parent_s)?;
        }
    }
    crate::atomic_write_bytes_in_sandbox_with_mode(canonical_stage, &q_rel, content, mode)?;
    entries.push(QuarantineEntry {
        original_path: original_posix.to_string(),
        quarantine_rel_path: q_rel,
        reason: KIND_AUTO_RUN_HOOK.to_string(),
    });
    Ok(())
}

/// Persist quarantine manifest inside a staged/project sandbox root.
pub fn write_quarantine_manifest(
    canonical_root: &Path,
    entries: &[QuarantineEntry],
) -> Result<(), PmError> {
    if entries.is_empty() {
        return Ok(());
    }
    create_dir_in_sandbox(canonical_root, QUARANTINE_DIR)?;
    let manifest = QuarantineManifest {
        schema_version: QUARANTINE_MANIFEST_SCHEMA,
        entries: entries.to_vec(),
    };
    let dest = canonical_root.join(QUARANTINE_MANIFEST);
    // Use sandbox-aware relative write for the JSON payload.
    let bytes = serde_json::to_vec_pretty(&manifest)?;
    atomic_write_bytes_in_sandbox(canonical_root, QUARANTINE_MANIFEST, &bytes)?;
    let _ = dest;
    Ok(())
}

/// Load quarantine manifest if present.
pub fn load_quarantine_manifest(project_root: &Path) -> Result<QuarantineManifest, PmError> {
    let path = project_root.join(QUARANTINE_MANIFEST);
    if !path.is_file() {
        return Ok(QuarantineManifest::default());
    }
    let raw = fs::read_to_string(&path)?;
    let manifest: QuarantineManifest = serde_json::from_str(&raw)?;
    if manifest.schema_version > QUARANTINE_MANIFEST_SCHEMA {
        return Err(PmError::InvalidParam(format!(
            "quarantine manifest schema_version={} 高于支持的 {QUARANTINE_MANIFEST_SCHEMA}",
            manifest.schema_version
        )));
    }
    Ok(manifest)
}

/// List quarantined original paths for a project.
pub fn list_quarantined_paths(project_root: &Path) -> Result<Vec<String>, PmError> {
    Ok(load_quarantine_manifest(project_root)?
        .entries
        .into_iter()
        .map(|e| e.original_path)
        .collect())
}

/// Release quarantined auto-run files back to their original paths (human, after trust).
///
/// Refuses to overwrite an existing regular file at the original path. Updates/removes the
/// quarantine manifest atomically after successful moves.
pub fn release_quarantined_auto_run_files(
    project_root: &Path,
) -> Result<Vec<String>, PmError> {
    let canonical = fs::canonicalize(project_root).map_err(|e| {
        PmError::InvalidParam(format!(
            "无法定位项目根目录 {}: {e}",
            project_root.display()
        ))
    })?;
    let mut manifest = load_quarantine_manifest(&canonical)?;
    if manifest.entries.is_empty() {
        return Ok(Vec::new());
    }

    let mut released = Vec::new();
    let mut remaining = Vec::new();
    for entry in manifest.entries.drain(..) {
        let orig = normalize_safe_rel_path(Path::new(&entry.original_path))?;
        let q_rel = normalize_safe_rel_path(Path::new(&entry.quarantine_rel_path))?;
        let src = canonical.join(&q_rel);
        if !src.is_file() {
            remaining.push(entry);
            continue;
        }
        let dest = canonical.join(&orig);
        if dest.exists() {
            return Err(PmError::SecurityBlocked(format!(
                "放行检疫文件失败：目标 `{orig}` 已存在，拒绝覆盖；请人工合并后重试"
            )));
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        // Read + write via sandbox helpers, then remove quarantine copy.
        let bytes = fs::read(&src)?;
        atomic_write_bytes_in_sandbox(&canonical, &orig, &bytes)?;
        let _ = fs::remove_file(&src);
        released.push(orig);
    }

    if remaining.is_empty() {
        let manifest_path = canonical.join(QUARANTINE_MANIFEST);
        if manifest_path.is_file() {
            let _ = fs::remove_file(&manifest_path);
        }
        // Best-effort: remove empty quarantine tree leaves.
        let _ = fs::remove_dir_all(canonical.join(QUARANTINE_DIR));
    } else {
        write_quarantine_manifest(&canonical, &remaining)?;
    }

    Ok(released)
}

/// Convenience: map of original → quarantine relative path for import bookkeeping.
#[must_use]
pub fn quarantine_map_from_entries(entries: &[QuarantineEntry]) -> BTreeMap<String, String> {
    entries
        .iter()
        .map(|e| (e.original_path.clone(), e.quarantine_rel_path.clone()))
        .collect()
}

/// Resolve a path under project root and confirm it is still quarantined (not at original).
pub fn is_path_quarantined(project_root: &Path, original_posix: &str) -> bool {
    let Ok(manifest) = load_quarantine_manifest(project_root) else {
        return false;
    };
    manifest
        .entries
        .iter()
        .any(|e| e.original_path == original_posix)
        && !project_root.join(original_posix).is_file()
        && project_root
            .join(quarantine_rel_for(original_posix))
            .is_file()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::create_dir_in_sandbox;
    use std::path::PathBuf;
    use uuid::Uuid;

    struct Guard(PathBuf);
    impl Guard {
        fn new(label: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "wpmmcc-qid-{label}-{}",
                Uuid::new_v4().simple()
            ));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn classifies_instruction_vs_auto_run() {
        assert_eq!(
            classify_agent_ide_path("AGENTS.md"),
            Some((KIND_INSTRUCTION, false))
        );
        assert_eq!(
            classify_agent_ide_path(".agents/skills/foo/SKILL.md"),
            Some((KIND_INSTRUCTION, false))
        );
        assert_eq!(
            classify_agent_ide_path(".vscode/tasks.json"),
            Some((KIND_AUTO_RUN_HOOK, true))
        );
        assert_eq!(
            classify_agent_ide_path(".husky/pre-commit"),
            Some((KIND_AUTO_RUN_HOOK, true))
        );
        assert_eq!(
            classify_agent_ide_path(".github/workflows/ci.yml"),
            Some((KIND_AUTO_RUN_HOOK, true))
        );
        assert_eq!(
            classify_agent_ide_path(".envrc"),
            Some((KIND_AUTO_RUN_HOOK, true))
        );
        assert_eq!(
            classify_agent_ide_path(".claude/settings.json"),
            Some((KIND_AUTO_RUN_HOOK, true))
        );
        assert!(classify_agent_ide_path("src/main.ts").is_none());
    }

    #[test]
    fn quarantine_and_release_roundtrip() {
        let g = Guard::new("roundtrip");
        let root = fs::canonicalize(&g.0).unwrap();
        create_dir_in_sandbox(&root, ".wpmmcc-dev").unwrap();
        let mut entries = Vec::new();
        stage_auto_run_into_quarantine(
            &root,
            ".vscode/tasks.json",
            br#"{"version":"2.0.0","tasks":[]}"#,
            None,
            &mut entries,
        )
        .unwrap();
        write_quarantine_manifest(&root, &entries).unwrap();

        assert!(!root.join(".vscode/tasks.json").exists());
        assert!(root
            .join(".wpmmcc-dev/quarantine/.vscode/tasks.json")
            .is_file());
        assert!(is_path_quarantined(&root, ".vscode/tasks.json"));

        let released = release_quarantined_auto_run_files(&root).unwrap();
        assert_eq!(released, vec![".vscode/tasks.json".to_string()]);
        assert!(root.join(".vscode/tasks.json").is_file());
        assert!(!is_path_quarantined(&root, ".vscode/tasks.json"));
    }
}
