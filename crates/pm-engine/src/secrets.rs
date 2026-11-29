//! OS Keyring & profile-isolated secret vault (zero raw secret values ever written inside a project).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use wpmmcc_protocol::SecretKeyStatus;

use crate::{PmError, atomic_write_bytes, atomic_write_json, validate_safe_id};

const ENV_SCHEMA_REL_PATH: &str = ".wpmmcc-dev/env-schema.json";

/// Storage backend for sensitive environment variables.
#[derive(Debug, Clone)]
pub enum SecretBackend {
    /// Host OS Keychain / Credential Manager / Keyutils, falling back ONLY on unavailable headless storage.
    OsKeyring {
        service_prefix: String,
        fallback_vault: PathBuf,
    },
    /// Isolated JSON key vault outside project directories (`~/.wpmmcc-dev-<profile>/secrets-vault.json`).
    ProfileFileVault { vault_path: PathBuf },
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ProjectEnvSchema {
    pub schema_version: String,
    pub profiles: BTreeMap<String, Vec<SecretKeyMeta>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SecretKeyMeta {
    pub key: String,
    pub env_profile: String,
    pub revision: u32,
    pub updated_at: String,
}

impl SecretBackend {
    /// Select OS Keyring for default production profiles and isolated profile vault for test/dev profiles.
    pub fn for_profile(profile_name: &str, data_dir: &Path) -> Self {
        if std::env::var("WPMMCC_SECRET_BACKEND").ok().as_deref() == Some("file")
            || profile_name != "default"
        {
            return Self::ProfileFileVault {
                vault_path: data_dir.join("secrets-vault.json"),
            };
        }
        Self::OsKeyring {
            service_prefix: "dev.wpmmcc.app".to_string(),
            fallback_vault: data_dir.join("secrets-fallback.json"),
        }
    }

    /// Store an account-level secret (e.g. optional Cloud Bearer Token) outside project dirs.
    pub fn set_account_secret(&self, account_key: &str, value: &str) -> Result<(), PmError> {
        self.set("__cloud_account__", "cloud", account_key, value)
    }

    /// Read an account-level secret, returning `None` if unset or cleared.
    pub fn get_account_secret(&self, account_key: &str) -> Result<Option<String>, PmError> {
        Ok(self
            .get("__cloud_account__", "cloud", account_key)?
            .filter(|v| !v.trim().is_empty()))
    }

    fn set(&self, project_id: &str, env_profile: &str, key: &str, value: &str) -> Result<(), PmError> {
        let compound = compound_key(project_id, env_profile, key);
        match self {
            Self::ProfileFileVault { vault_path } => write_vault_entry(vault_path, &compound, value),
            Self::OsKeyring {
                service_prefix,
                fallback_vault,
            } => {
                let service = format!("{service_prefix}.{project_id}");
                let account = format!("{env_profile}:{key}");
                match keyring::Entry::new(&service, &account).and_then(|e| e.set_password(value)) {
                    Ok(()) => Ok(()),
                    Err(keyring::Error::NoStorageAccess(_) | keyring::Error::PlatformFailure(_)) => {
                        write_vault_entry(fallback_vault, &compound, value)
                    }
                    Err(err) => Err(PmError::Io(std::io::Error::other(err.to_string()))),
                }
            }
        }
    }

    fn get(&self, project_id: &str, env_profile: &str, key: &str) -> Result<Option<String>, PmError> {
        let compound = compound_key(project_id, env_profile, key);
        match self {
            Self::ProfileFileVault { vault_path } => Ok(read_vault_map(vault_path).remove(&compound)),
            Self::OsKeyring {
                service_prefix,
                fallback_vault,
            } => {
                let service = format!("{service_prefix}.{project_id}");
                let account = format!("{env_profile}:{key}");
                match keyring::Entry::new(&service, &account).and_then(|e| e.get_password()) {
                    Ok(pw) => Ok(Some(pw)),
                    Err(keyring::Error::NoEntry) => Ok(None),
                    Err(keyring::Error::NoStorageAccess(_) | keyring::Error::PlatformFailure(_)) => {
                        Ok(read_vault_map(fallback_vault).remove(&compound))
                    }
                    Err(err) => Err(PmError::Io(std::io::Error::other(err.to_string()))),
                }
            }
        }
    }
}

/// Set an encrypted/keyring secret value (L3 verified upstream) and record ONLY its key metadata in project.
pub fn set_secret(
    backend: &SecretBackend,
    project_root: &Path,
    project_id: &str,
    env_profile: &str,
    key: &str,
    value: &str,
) -> Result<SecretKeyStatus, PmError> {
    let clean_profile = validate_safe_id(env_profile, "env_profile")?;
    let clean_key = validate_env_key(key)?;
    if value.is_empty() {
        return Err(PmError::InvalidParam("密钥值不能为空".to_string()));
    }

    backend.set(project_id, &clean_profile, &clean_key, value)?;

    let schema_path = project_root.join(ENV_SCHEMA_REL_PATH);
    let mut schema = read_env_schema(&schema_path);
    schema.schema_version = "1.0".to_string();

    let entries = schema.profiles.entry(clean_profile.clone()).or_default();
    let now = Utc::now().to_rfc3339();
    let revision = if let Some(existing) = entries.iter_mut().find(|e| e.key == clean_key) {
        existing.revision = existing.revision.saturating_add(1);
        existing.updated_at = now.clone();
        existing.revision
    } else {
        entries.push(SecretKeyMeta {
            key: clean_key.clone(),
            env_profile: clean_profile.clone(),
            revision: 1,
            updated_at: now.clone(),
        });
        1
    };

    atomic_write_json(&schema_path, &schema)?;

    Ok(SecretKeyStatus {
        key: clean_key,
        env_profile: clean_profile,
        configured: true,
        revision,
        updated_at: now,
    })
}

/// Return ONLY configured key names and revisions for L0 inspection (zero raw secret values ever returned).
pub fn list_secret_keys(
    backend: &SecretBackend,
    project_root: &Path,
    project_id: &str,
    env_profile: Option<&str>,
) -> Result<Vec<SecretKeyStatus>, PmError> {
    let schema = read_env_schema(&project_root.join(ENV_SCHEMA_REL_PATH));
    let mut out = Vec::new();
    for (prof, items) in schema.profiles {
        if let Some(filter) = env_profile
            && !filter.trim().is_empty()
            && prof != filter.trim()
        {
            continue;
        }
        for item in items {
            let configured = backend
                .get(project_id, &prof, &item.key)
                .ok()
                .flatten()
                .is_some();
            out.push(SecretKeyStatus {
                key: item.key,
                env_profile: prof.clone(),
                configured,
                revision: item.revision,
                updated_at: item.updated_at,
            });
        }
    }
    Ok(out)
}

/// Resolve decrypted env vars strictly in memory for child service process injection (never serialized).
pub fn resolve_runtime_secrets(
    backend: &SecretBackend,
    project_root: &Path,
    project_id: &str,
    env_profile: &str,
) -> BTreeMap<String, String> {
    let schema = read_env_schema(&project_root.join(ENV_SCHEMA_REL_PATH));
    let mut env = BTreeMap::new();
    if let Some(items) = schema.profiles.get(env_profile) {
        for item in items {
            if let Ok(Some(val)) = backend.get(project_id, env_profile, &item.key) {
                env.insert(item.key.clone(), val);
            }
        }
    }
    env
}

fn validate_env_key(raw: &str) -> Result<String, PmError> {
    let key = raw.trim();
    let mut chars = key.chars();
    let valid_first = chars.next().is_some_and(|c| c.is_ascii_uppercase());
    let valid_rest = chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
    if !valid_first || !valid_rest || key.len() > 64 {
        return Err(PmError::InvalidParam(format!(
            "环境变量名 `{raw}` 须符合大写下划线格式（例如 OPENAI_API_KEY）"
        )));
    }
    Ok(key.to_string())
}

fn compound_key(project_id: &str, env_profile: &str, key: &str) -> String {
    format!("{project_id}:{env_profile}:{key}")
}

fn read_env_schema(path: &Path) -> ProjectEnvSchema {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn read_vault_map(path: &Path) -> BTreeMap<String, String> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn write_vault_entry(vault_path: &Path, key: &str, value: &str) -> Result<(), PmError> {
    let mut map = read_vault_map(vault_path);
    map.insert(key.to_string(), value.to_string());
    let mut bytes = serde_json::to_vec_pretty(&map)?;
    bytes.push(b'\n');
    atomic_write_bytes(vault_path, &bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(vault_path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}
