//! T14 · side-by-side environment contrast (Owner/CLI `env.contrast.build`; UI+CLI).
//!
//! Product intent (see `docs/modular-workspace-evolution/05-competitive-positioning.md` §3
//! and `11-active-execution-plan.md` T14 stub): compare two local env snapshots for the
//! same task without sharing secrets, credentials, or absolute home paths.
//!
//! This module is a pure struct/API surface:
//! - Owner/CLI command `env.contrast.build` is read-only (no dual-run orchestration)
//! - does **not** read `.env` / keyring / vault
//! - redacts any caller-supplied log excerpts before they enter the report

use std::collections::BTreeMap;

use wpmmcc_env_providers::redact_secrets;

use crate::PmError;

/// One sanitized side of a dual-run contrast.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvContrastSide {
    pub env_id: String,
    pub label: String,
    /// Opaque status token (`ready` / `blocked` / `failed` / `unknown`) — never raw logs.
    pub status: String,
    /// Published loopback URL if any (already non-secret); empty otherwise.
    pub preview_url: Option<String>,
    /// Image refs already digest-pinned or tag-only (tags are not secrets).
    pub image_refs: Vec<String>,
    /// Optional short operator notes; scrubbed on ingest.
    pub notes_excerpt: Option<String>,
}

/// Request to build a side-by-side contrast report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvContrastRequest {
    pub left: EnvContrastSide,
    pub right: EnvContrastSide,
    /// Optional shared task label for the observation session (not a secret).
    pub task_label: Option<String>,
}

/// Field-level difference between left and right.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvContrastFieldDiff {
    pub field: String,
    pub left: String,
    pub right: String,
}

/// Side-by-side report with secrets scrubbed; safe to persist as R0/R4 observation notes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvContrastReport {
    pub task_label: Option<String>,
    pub left_env_id: String,
    pub right_env_id: String,
    pub left_status: String,
    pub right_status: String,
    pub diffs: Vec<EnvContrastFieldDiff>,
    /// True when statuses differ or any non-empty field diff exists.
    pub has_material_diff: bool,
}

fn scrub_side(mut side: EnvContrastSide) -> EnvContrastSide {
    side.env_id = redact_secrets(&side.env_id);
    side.label = redact_secrets(&side.label);
    side.status = redact_secrets(&side.status);
    if let Some(url) = side.preview_url.take() {
        let clean = redact_secrets(&url);
        side.preview_url = if clean.trim().is_empty() {
            None
        } else {
            Some(clean)
        };
    }
    side.image_refs = side
        .image_refs
        .into_iter()
        .map(|img| redact_secrets(&img))
        .collect();
    if let Some(notes) = side.notes_excerpt.take() {
        let clean = redact_secrets(&notes);
        side.notes_excerpt = if clean.trim().is_empty() {
            None
        } else {
            Some(clean)
        };
    }
    side
}

fn join_images(images: &[String]) -> String {
    let mut sorted = images.to_vec();
    sorted.sort();
    sorted.join(",")
}

/// Build a secret-safe contrast report from two caller-supplied sanitized sides.
///
/// Callers must not pass vault/keyring values; any accidental secret-shaped text in
/// notes/URLs/status is still scrubbed via `redact_secrets`.
pub fn build_env_contrast(req: EnvContrastRequest) -> Result<EnvContrastReport, PmError> {
    let left = scrub_side(req.left);
    let right = scrub_side(req.right);
    if left.env_id.trim().is_empty() || right.env_id.trim().is_empty() {
        return Err(PmError::InvalidParam(
            "T14 对照两侧 env_id 不能为空".into(),
        ));
    }
    if left.env_id == right.env_id {
        return Err(PmError::InvalidParam(
            "T14 对照两侧 env_id 必须不同（禁止同实例自比）".into(),
        ));
    }

    let mut diffs = Vec::new();
    let push_diff = |diffs: &mut Vec<EnvContrastFieldDiff>, field: &str, l: &str, r: &str| {
        if l != r {
            diffs.push(EnvContrastFieldDiff {
                field: field.to_string(),
                left: l.to_string(),
                right: r.to_string(),
            });
        }
    };

    push_diff(&mut diffs, "status", &left.status, &right.status);
    push_diff(
        &mut diffs,
        "preview_url",
        left.preview_url.as_deref().unwrap_or(""),
        right.preview_url.as_deref().unwrap_or(""),
    );
    push_diff(
        &mut diffs,
        "image_refs",
        &join_images(&left.image_refs),
        &join_images(&right.image_refs),
    );
    push_diff(&mut diffs, "label", &left.label, &right.label);

    let has_material_diff = !diffs.is_empty();
    let task_label = req.task_label.map(|t| redact_secrets(&t));

    Ok(EnvContrastReport {
        task_label,
        left_env_id: left.env_id,
        right_env_id: right.env_id,
        left_status: left.status,
        right_status: right.status,
        diffs,
        has_material_diff,
    })
}

/// Summarize a report as a compact BTreeMap for evidence / UI scaffolding (no secrets).
pub fn contrast_summary_map(report: &EnvContrastReport) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    out.insert("left_env_id".into(), report.left_env_id.clone());
    out.insert("right_env_id".into(), report.right_env_id.clone());
    out.insert("left_status".into(), report.left_status.clone());
    out.insert("right_status".into(), report.right_status.clone());
    out.insert(
        "has_material_diff".into(),
        if report.has_material_diff {
            "true".into()
        } else {
            "false".into()
        },
    );
    out.insert("diff_count".into(), report.diffs.len().to_string());
    if let Some(label) = &report.task_label {
        out.insert("task_label".into(), label.clone());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn side(id: &str, status: &str) -> EnvContrastSide {
        EnvContrastSide {
            env_id: id.into(),
            label: id.into(),
            status: status.into(),
            preview_url: Some("http://127.0.0.1:8080/".into()),
            image_refs: vec!["nginx@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()],
            notes_excerpt: None,
        }
    }

    #[test]
    fn contrast_detects_status_and_image_diffs() {
        let mut right = side("env_b", "blocked");
        right.image_refs = vec!["nginx:1.27-alpine".into()];
        right.preview_url = None;
        let report = build_env_contrast(EnvContrastRequest {
            left: side("env_a", "ready"),
            right,
            task_label: Some("first business UI".into()),
        })
        .unwrap();
        assert!(report.has_material_diff);
        assert!(report.diffs.iter().any(|d| d.field == "status"));
        assert!(report.diffs.iter().any(|d| d.field == "image_refs"));
        assert!(report.diffs.iter().any(|d| d.field == "preview_url"));
        let summary = contrast_summary_map(&report);
        assert_eq!(summary.get("has_material_diff").map(String::as_str), Some("true"));
    }

    #[test]
    fn contrast_scrubs_secret_shaped_notes() {
        let mut left = side("env_a", "ready");
        left.label = "same".into();
        left.notes_excerpt = Some("boot token=sk-secretvalue1234567890".into());
        let mut right = side("env_b", "ready");
        right.label = "same".into();
        right.notes_excerpt = Some("boot ok".into());
        let report = build_env_contrast(EnvContrastRequest {
            left,
            right,
            task_label: Some("token=sk-shouldredact1234567890".into()),
        })
        .unwrap();
        assert!(!report
            .task_label
            .as_deref()
            .unwrap_or("")
            .contains("sk-shouldredact"));
        assert!(report.task_label.as_deref().unwrap_or("").contains("***REDACTED***"));
        // Notes are scrubbed on ingest and not compared as fields; status/images/label match.
        assert!(!report.has_material_diff);
        let summary = contrast_summary_map(&report);
        let blob = format!("{summary:?}");
        assert!(!blob.contains("sk-secretvalue"));
        assert!(!blob.contains("sk-shouldredact"));
    }

    #[test]
    fn contrast_rejects_same_env_id() {
        let err = build_env_contrast(EnvContrastRequest {
            left: side("env_a", "ready"),
            right: side("env_a", "failed"),
            task_label: None,
        })
        .unwrap_err();
        assert!(matches!(err, PmError::InvalidParam(_)));
    }
}
