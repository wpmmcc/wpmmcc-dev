//! T05: first-batch official demo packages (lightweight web + app+DB).
//!
//! These are curated overlays on existing official templates — not a parallel catalog.
//! T06 "运行演示" must only use IDs from this list. Third-party / community one-click
//! remains fail-closed via [`crate::third_party_one_click`] until H01–H04 evidence is
//! accepted and `THIRD_PARTY_ONE_CLICK_PUBLIC_ENABLED` is deliberately flipped (T13).

use wpmmcc_protocol::ProjectProfile;

/// Demo package kind for operator timing / acceptance (A02).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DemoPackageKind {
    /// Single-process or edge-only stack; no required DB container.
    LightweightWeb,
    /// Application plus database (Compose).
    AppPlusDb,
}

/// Frozen metadata for a first-batch demo-eligible official template.
#[derive(Debug, Clone, Copy)]
pub struct DemoPackageSpec {
    pub template_id: &'static str,
    pub kind: DemoPackageKind,
    pub version_pin: &'static str,
    pub license: &'static str,
    pub platforms: &'static [&'static str],
    pub requires_docker: bool,
    pub interactive_ready_path: &'static str,
    pub synthetic_data_note: &'static str,
    pub revalidation_note: &'static str,
}

/// First batch: one lightweight web + one app+DB (T00 reserved types).
pub const DEMO_PACKAGES: &[DemoPackageSpec] = &[
    DemoPackageSpec {
        template_id: "official-web-vite-api",
        kind: DemoPackageKind::LightweightWeb,
        version_pin: "1.0.0",
        license: "Apache-2.0 (wpmmcc-dev scaffold); runtime deps per template NOTICE",
        platforms: &["macos-x64", "macos-arm64", "linux-x64", "linux-arm64", "windows-x64"],
        requires_docker: false,
        interactive_ready_path: "/",
        synthetic_data_note: "内置静态页 + /health JSON；无外部账号/支付依赖",
        revalidation_note: "run.json target api_check + browser button /health",
    },
    DemoPackageSpec {
        template_id: "official-web-wordpress-cms",
        kind: DemoPackageKind::AppPlusDb,
        version_pin: "1.0.0",
        license: "Apache-2.0 (scaffold); WordPress/GPL + MariaDB upstream licenses apply at runtime",
        platforms: &["macos-x64", "macos-arm64", "linux-x64", "linux-arm64"],
        requires_docker: true,
        interactive_ready_path: "/",
        synthetic_data_note: "首次启动使用合成管理员占位与示例站点内容；禁止连接真实生产库",
        revalidation_note: "L-C health + WP login/admin interactive smoke (not connectivity-only)",
    },
];

pub fn demo_package(template_id: &str) -> Option<&'static DemoPackageSpec> {
    DEMO_PACKAGES
        .iter()
        .find(|p| p.template_id == template_id.trim())
}

pub fn is_demo_eligible_official_template(template_id: &str) -> bool {
    demo_package(template_id).is_some()
}

pub fn list_demo_packages() -> Vec<&'static DemoPackageSpec> {
    DEMO_PACKAGES.iter().collect()
}

/// First-batch demos are Web-profile templates; keep the hook for future kinds.
pub fn demo_packages_for_profile(profile: ProjectProfile) -> Vec<&'static DemoPackageSpec> {
    match profile {
        ProjectProfile::Web => list_demo_packages(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::official_templates::{instantiate_official_template, list_official_templates};

    #[test]
    fn t05_demo_batch_has_lightweight_and_app_db() {
        assert_eq!(DEMO_PACKAGES.len(), 2);
        assert!(DEMO_PACKAGES
            .iter()
            .any(|p| p.kind == DemoPackageKind::LightweightWeb && !p.requires_docker));
        assert!(DEMO_PACKAGES
            .iter()
            .any(|p| p.kind == DemoPackageKind::AppPlusDb && p.requires_docker));
    }

    #[test]
    fn t05_demo_ids_exist_in_official_catalog_and_instantiate() {
        let catalog = list_official_templates();
        for pkg in DEMO_PACKAGES {
            assert!(
                catalog.iter().any(|t| t.template_id == pkg.template_id),
                "missing {}",
                pkg.template_id
            );
            assert_eq!(
                catalog
                    .iter()
                    .find(|t| t.template_id == pkg.template_id)
                    .map(|t| t.version.as_str()),
                Some(pkg.version_pin)
            );
            let dest = std::env::temp_dir().join(format!(
                "wpmmcc-t05-{}-{}",
                pkg.template_id,
                uuid::Uuid::new_v4().simple()
            ));
            let _ = std::fs::remove_dir_all(&dest);
            let report =
                instantiate_official_template(pkg.template_id, &dest, "T05 Demo").expect("instantiate");
            assert!(dest.join("wpmmcc.json").is_file());
            assert!(dest.join(".template-lock.json").is_file());
            assert!(!report.project.project_id.is_empty());
            let _ = std::fs::remove_dir_all(&dest);
        }
    }

    #[test]
    fn t05_unknown_template_not_demo_eligible() {
        assert!(!is_demo_eligible_official_template("official-does-not-exist"));
        assert!(demo_package("official-web-vite-api").is_some());
    }
}
