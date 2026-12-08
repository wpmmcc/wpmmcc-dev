//! T13 / H01–H04: third-party (community) template **one-click run** gate.
//!
//! Product rule ([10](../../../docs/modular-workspace-evolution/10-template-market-container-agent-security.md),
//! [08](../../../docs/modular-workspace-evolution/08-execution-backlog.md)):
//! until H01–H04 P0 trust gates are closed **and** deliberately enabled here,
//! public one-click run after importing untrusted / third-party / community
//! templates must fail closed. Official demo one-click stays on the
//! [`crate::demo_packages`] whitelist only ([`crate::demo_run`]).
//!
//! This module is the single place that answers "may we offer third-party
//! one-click?" so UI/CLI/docs and unit tests share one fail-closed answer.

use crate::PmError;

/// Evidence suite ids that must exist (and pass at least R0) before flipping
/// [`THIRD_PARTY_ONE_CLICK_PUBLIC_ENABLED`]. Names match
/// `docs/modular-workspace-evolution/evidence/*.json` (sans `.json`).
pub const REQUIRED_H0X_EVIDENCE_SUITES: &[&str] = &[
    "h01-cli-trust-gate",
    "h02-trust-root-binding",
    "h03-compose-security",
    "h04-archive-path-normalize",
];

/// Hard product switch. Keep `false` until H01–H04 P0 evidence is accepted
/// **and** a human deliberately opens third-party one-click (still subject to
/// B3 `exec_trusted_by_human` + compose policy). Never flip silently in CI.
pub const THIRD_PARTY_ONE_CLICK_PUBLIC_ENABLED: bool = false;

/// Project `origin` values that count as external / third-party for one-click.
pub const THIRD_PARTY_ORIGINS: &[&str] = &[
    "template_import",
    "p2p_sync",
    "opened_existing",
];

/// Whether public third-party one-click is currently allowed.
#[must_use]
pub fn third_party_one_click_allowed() -> bool {
    THIRD_PARTY_ONE_CLICK_PUBLIC_ENABLED
}

/// True when `origin` is an external/third-party ingress path (not created /
/// official_template).
#[must_use]
pub fn is_third_party_origin(origin: &str) -> bool {
    let o = origin.trim();
    THIRD_PARTY_ORIGINS.contains(&o)
}

/// True for template ids that are not the curated official demo whitelist.
/// Community / marketplace / unsigned imports use non-`official-*` or any id
/// outside [`crate::demo_packages::is_demo_eligible_official_template`].
#[must_use]
pub fn is_third_party_or_non_demo_template(template_id: &str) -> bool {
    let tid = template_id.trim();
    if tid.is_empty() {
        return true;
    }
    !crate::demo_packages::is_demo_eligible_official_template(tid)
}

/// Refuse third-party / community one-click when the public switch is off.
///
/// Call this before any path that would prepare/up or otherwise "one-click run"
/// a third-party template without a separate human trust + compose review step.
pub fn refuse_third_party_one_click(context: &str) -> Result<(), PmError> {
    if third_party_one_click_allowed() {
        return Ok(());
    }
    Err(PmError::SecurityBlocked(format!(
        "第三方/社区模板一键运行已拒绝（{context}）：H01–H04 P0 信任闸门未对外开放一键跑 \
         （需要证据套件 {}；当前 THIRD_PARTY_ONE_CLICK_PUBLIC_ENABLED=false）。\
         请使用官方演示白名单，或人工审阅 compose 后单独授信运行。",
        REQUIRED_H0X_EVIDENCE_SUITES.join(", ")
    )))
}

/// Gate used by demo / one-click entrypoints: official demo whitelist OR
/// (future) third-party one-click when enabled.
pub fn assert_one_click_template_allowed(template_id: &str) -> Result<(), PmError> {
    let tid = template_id.trim();
    if tid.is_empty() {
        return Err(PmError::InvalidParam("template_id 不能为空".into()));
    }
    if crate::demo_packages::is_demo_eligible_official_template(tid) {
        return Ok(());
    }
    // Non-demo / community / third-party: only if the public switch is on.
    refuse_third_party_one_click(&format!("template_id=`{tid}`"))
}

/// Gate used when a project origin is known (post-import one-click).
pub fn assert_one_click_origin_allowed(origin: &str) -> Result<(), PmError> {
    if !is_third_party_origin(origin) {
        return Ok(());
    }
    refuse_third_party_one_click(&format!("origin=`{}`", origin.trim()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t13_third_party_one_click_disabled_by_default() {
        assert!(!third_party_one_click_allowed());
        // Compile-time public switch must stay off until H01–H04 evidence is accepted.
        const _: () = assert!(!THIRD_PARTY_ONE_CLICK_PUBLIC_ENABLED);
        assert_eq!(REQUIRED_H0X_EVIDENCE_SUITES.len(), 4);
        assert!(REQUIRED_H0X_EVIDENCE_SUITES.contains(&"h01-cli-trust-gate"));
        assert!(REQUIRED_H0X_EVIDENCE_SUITES.contains(&"h04-archive-path-normalize"));
    }

    #[test]
    fn t13_refuse_community_template_one_click() {
        let err = assert_one_click_template_allowed("community-coolify-stack").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("H01") && msg.contains("一键"),
            "unexpected: {msg}"
        );
        assert!(matches!(err, PmError::SecurityBlocked(_)));

        // Official but not demo-eligible is still blocked for one-click.
        let err = assert_one_click_template_allowed("official-web-astro-docs").unwrap_err();
        assert!(matches!(err, PmError::SecurityBlocked(_)));
    }

    #[test]
    fn t13_official_demo_whitelist_still_allowed() {
        assert_one_click_template_allowed("official-web-vite-api").unwrap();
        assert_one_click_template_allowed("official-web-wordpress-cms").unwrap();
        assert!(!is_third_party_or_non_demo_template("official-web-vite-api"));
        assert!(is_third_party_or_non_demo_template("community-foo"));
    }

    #[test]
    fn t13_third_party_origins_blocked_for_one_click() {
        for origin in THIRD_PARTY_ORIGINS {
            let err = assert_one_click_origin_allowed(origin).unwrap_err();
            assert!(matches!(err, PmError::SecurityBlocked(_)));
            assert!(is_third_party_origin(origin));
        }
        assert_one_click_origin_allowed("official_template").unwrap();
        assert_one_click_origin_allowed("created").unwrap();
        assert!(!is_third_party_origin("official_template"));
    }
}
