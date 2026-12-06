use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use wpmmcc_pm_engine::template::{
    import_template_with_wizard, pack_template_with_options, preview_template,
    read_template_lock_summary, upgrade_template_with_options, TemplateImportOptions,
    TemplatePackOptions, TemplateUpgradeOptions,
};
use wpmmcc_protocol::{ProjectMode, ProjectProfile, TemplateWizardField, WpmmccProject};

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "wpmmcc-pm-lineage-{label}-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn seed_minimal_project(root: &Path, name: &str) {
    fs::create_dir_all(root.join("standards")).unwrap();
    let proj = WpmmccProject {
        schema_version: "1.0".to_string(),
        project_id: format!("proj_{}", uuid::Uuid::new_v4().simple()),
        name: name.to_string(),
        slug: "seed-proj".to_string(),
        profile: ProjectProfile::Web,
        mode: ProjectMode::DevLocal,
        governance_level: "soft_advisory".to_string(),
        created_at: "2026-12-06T00:00:00Z".to_string(),
        spec_frozen: false,
        code_baseline: None,
    };
    fs::write(
        root.join("wpmmcc.json"),
        serde_json::to_vec_pretty(&proj).unwrap(),
    )
    .unwrap();
    fs::write(
        root.join("workspace.toml"),
        "schema_version = \"1.0\"\nprofile = \"web\"\nservices = []\n",
    )
    .unwrap();
    fs::write(root.join("AGENTS.md"), "# Seed AGENTS {{PROJECT_NAME}}\n").unwrap();
    fs::write(
        root.join("standards/constitution.md"),
        "# Seed Constitution\n",
    )
    .unwrap();
    fs::write(
        root.join("run.json"),
        "{\"schema_version\":\"1.0\",\"targets\":[]}\n",
    )
    .unwrap();
}

#[test]
fn pack_custom_wizard_fields_categories_lineage_and_signer_continuity() {
    let root = make_temp_dir("signer-lineage");
    let src = root.join("author");
    let dest = root.join("consumer");
    let pkg_v1 = root.join("v1.tplpkg");
    let pkg_v2 = root.join("v2.tplpkg");
    seed_minimal_project(&src, "AuthorApp");

    let rng = SystemRandom::new();
    let pkcs8_a = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp_a = Ed25519KeyPair::from_pkcs8(pkcs8_a.as_ref()).unwrap();
    let pub_a_b64 = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(kp_a.public_key().as_ref())
    };
    let pkcs8_b = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();

    let pack_opts_v1 = TemplatePackOptions {
        clean_skeleton: true,
        primary_category: Some("ai-agents".into()),
        category: Some("mcp-agent".into()),
        custom_wizard_fields: vec![TemplateWizardField {
            key: "model_provider".into(),
            title: "Model Provider".into(),
            field_type: "string".into(),
            default_value: Some("openai".into()),
            options: vec!["openai".into(), "anthropic".into()],
            required: true,
            pattern: None,
            min_length: None,
            max_length: None,
            minimum: None,
            maximum: None,
            visible_when: None,
        }],
        ..Default::default()
    };
    let man_v1 = pack_template_with_options(
        &src,
        &pkg_v1,
        "agent-kit",
        "Agent Kit",
        "1.0.0",
        "AI MCP starter",
        Some(pkcs8_a.as_ref()),
        &pack_opts_v1,
    )
    .unwrap();
    assert_eq!(man_v1.primary_category.as_deref(), Some("ai-agents"));
    assert_eq!(man_v1.category.as_deref(), Some("mcp-agent"));

    let prev = preview_template(&pkg_v1).unwrap();
    assert_eq!(prev.manifest.primary_category.as_deref(), Some("ai-agents"));
    assert_eq!(prev.manifest.category.as_deref(), Some("mcp-agent"));
    assert!(
        prev.wizard_fields
            .iter()
            .any(|f| f.key == "model_provider" && f.required && f.options.len() == 2),
        "custom_wizard_fields must materialize into preview wizard_fields: {:?}",
        prev.wizard_fields
    );

    let mut answers = BTreeMap::new();
    answers.insert("model_provider".into(), "anthropic".into());
    import_template_with_wizard(
        &pkg_v1,
        &dest,
        "ConsumerApp",
        &[],
        &TemplateImportOptions {
            overwrite: false,
            require_signature: false,
            wizard_answers: answers,
            origin_kind: Some("cloud_market".into()),
            logical_source: Some("cloud://tpl_agent_kit@1.0.0".into()),
            ..Default::default()
        },
    )
    .unwrap();

    let summary = read_template_lock_summary(&dest).expect("lock summary must exist");
    assert_eq!(summary.template_id, "agent-kit");
    assert_eq!(summary.template_version, "1.0.0");
    assert_eq!(summary.origin_kind.as_deref(), Some("cloud_market"));
    assert_eq!(
        summary.logical_source.as_deref(),
        Some("cloud://tpl_agent_kit@1.0.0")
    );
    assert_eq!(
        summary.signer_public_key_b64.as_deref(),
        Some(pub_a_b64.as_str())
    );

    // Pack v2 with DIFFERENT signer B
    let pack_opts_v2 = TemplatePackOptions {
        clean_skeleton: true,
        primary_category: Some("ai-agents".into()),
        category: Some("mcp-agent".into()),
        ..Default::default()
    };
    pack_template_with_options(
        &src,
        &pkg_v2,
        "agent-kit",
        "Agent Kit",
        "2.0.0",
        "AI MCP starter v2",
        Some(pkcs8_b.as_ref()),
        &pack_opts_v2,
    )
    .unwrap();

    // enforce_same_signer=true MUST fail closed when allow_signer_change=false
    let blocked = upgrade_template_with_options(
        &dest,
        &pkg_v2,
        &TemplateUpgradeOptions {
            enforce_same_signer: true,
            allow_signer_change: false,
            ..Default::default()
        },
    );
    assert!(
        blocked.is_err(),
        "signer rotation without allow_signer_change must be blocked"
    );

    // Opting into allow_signer_change=true MUST allow upgrade and record new signer
    let allowed = upgrade_template_with_options(
        &dest,
        &pkg_v2,
        &TemplateUpgradeOptions {
            enforce_same_signer: true,
            allow_signer_change: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(allowed.fully_applied);
    let updated_lock = read_template_lock_summary(&dest).unwrap();
    assert_eq!(updated_lock.template_version, "2.0.0");
    assert_ne!(
        updated_lock.signer_public_key_b64.as_deref(),
        Some(pub_a_b64.as_str())
    );

    let _ = fs::remove_dir_all(root);
}
