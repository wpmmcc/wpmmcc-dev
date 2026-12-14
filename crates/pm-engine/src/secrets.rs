//! OS Keyring & profile-isolated secret vault (zero raw secret values ever written inside a project).

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use chrono::Utc;
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use wpmmcc_protocol::SecretKeyStatus;

use crate::fs_atomic::{AtomicWriteOptions, SymlinkPolicy, atomic_write_bytes_with_options};
use crate::{PmError, atomic_write_json, validate_safe_id};

const ENV_SCHEMA_REL_PATH: &str = ".wpmmcc-dev/env-schema.json";

fn sanitize_membership_scope(raw: &str) -> String {
    let filtered: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed: String = filtered.chars().take(80).collect();
    if trimmed.is_empty() {
        "local".to_string()
    } else {
        trimmed
    }
}

/// Standardized fail-closed error message when OS Keyring is locked or unavailable (`K18`).
pub const KEYRING_UNAVAILABLE_MSG: &str = "系统钥匙串当前不可用或已锁定。请先解锁钥匙串；若处于无桌面环境且明确接受本地文件存储，请显式设置 WPMMCC_SECRET_BACKEND=file。";

/// Storage backend for sensitive environment variables.
#[derive(Debug, Clone)]
pub enum SecretBackend {
    /// Host OS Keychain / Credential Manager / Keyutils (`K18` fail-closed when unavailable).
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

/// Combined in-process mutex + cross-process `fs2` exclusive file lock guard for a vault file (`K16`).
struct VaultLockGuard {
    _file_lock: File,
    _in_proc: std::sync::MutexGuard<'static, ()>,
}

impl Drop for VaultLockGuard {
    fn drop(&mut self) {
        let _ = self._file_lock.unlock();
    }
}

fn vault_mutex_registry() -> &'static Mutex<HashMap<PathBuf, &'static Mutex<()>>> {
    static REGISTRY: OnceLock<Mutex<HashMap<PathBuf, &'static Mutex<()>>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn normalized_lock_key(vault_path: &Path) -> PathBuf {
    let parent = vault_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canon_parent = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    match vault_path.file_name() {
        Some(name) => canon_parent.join(name),
        None => canon_parent,
    }
}

fn vault_lock_file_path(vault_path: &Path) -> PathBuf {
    let mut os = vault_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn acquire_vault_lock(vault_path: &Path) -> Result<VaultLockGuard, PmError> {
    if let Some(parent) = vault_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let key = normalized_lock_key(vault_path);
    let mutex_ref: &'static Mutex<()> = {
        let mut reg = vault_mutex_registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        reg.entry(key)
            .or_insert_with(|| Box::leak(Box::new(Mutex::new(()))))
    };
    let in_proc = mutex_ref
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let lock_path = vault_lock_file_path(vault_path);
    let mut open_opts = OpenOptions::new();
    open_opts.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let file = open_opts.open(&lock_path)?;
    file.lock_exclusive()
        .map_err(|e| PmError::LockBusy(format!("无法获取密钥保险箱排他锁: {e}")))?;

    Ok(VaultLockGuard {
        _file_lock: file,
        _in_proc: in_proc,
    })
}

trait KeyringDriver {
    fn set_password(&self, service: &str, account: &str, value: &str) -> Result<(), keyring::Error>;
    fn get_password(&self, service: &str, account: &str) -> Result<String, keyring::Error>;
    fn delete_credential(&self, service: &str, account: &str) -> Result<(), keyring::Error>;
}

struct OsKeyringDriver;

impl KeyringDriver for OsKeyringDriver {
    fn set_password(&self, service: &str, account: &str, value: &str) -> Result<(), keyring::Error> {
        keyring::Entry::new(service, account)?.set_password(value)
    }

    fn get_password(&self, service: &str, account: &str) -> Result<String, keyring::Error> {
        keyring::Entry::new(service, account)?.get_password()
    }

    fn delete_credential(&self, service: &str, account: &str) -> Result<(), keyring::Error> {
        keyring::Entry::new(service, account)?.delete_credential()
    }
}

fn map_keyring_error(err: keyring::Error) -> PmError {
    match err {
        keyring::Error::NoStorageAccess(_) | keyring::Error::PlatformFailure(_) => {
            PmError::KeyringUnavailable(KEYRING_UNAVAILABLE_MSG.to_string())
        }
        other => PmError::Io(std::io::Error::other(other.to_string())),
    }
}

/// Migrate any legacy `secrets-fallback.json` entries into the OS Keyring and remove the fallback file (`K18`).
fn migrate_legacy_fallback_with_driver<D: KeyringDriver>(
    driver: &D,
    service_prefix: &str,
    fallback_vault: &Path,
) -> Result<usize, PmError> {
    if !fallback_vault.exists() {
        return Ok(0);
    }
    let _guard = acquire_vault_lock(fallback_vault)?;
    if !fallback_vault.exists() {
        return Ok(0);
    }
    let legacy_map = read_vault_map_unlocked(fallback_vault)?;
    let mut migrated = 0usize;
    for (compound, value) in &legacy_map {
        let mut parts = compound.splitn(3, ':');
        let (Some(project_id), Some(env_profile), Some(key)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return Err(PmError::Storage(format!(
                "历史密钥回退文件 {} 包含无效键格式 `{compound}`，已停止自动迁移以防止数据丢失",
                fallback_vault.display()
            )));
        };
        let service = format!("{service_prefix}.{project_id}");
        let account = format!("{env_profile}:{key}");
        driver
            .set_password(&service, &account, value)
            .map_err(map_keyring_error)?;
        migrated += 1;
    }
    fs::remove_file(fallback_vault).map_err(|e| {
        PmError::Storage(format!(
            "已将 {migrated} 项密钥迁移至系统钥匙串，但清理旧回退文件 {} 失败: {e}",
            fallback_vault.display()
        ))
    })?;
    Ok(migrated)
}

fn keyring_set_with_driver<D: KeyringDriver>(
    driver: &D,
    service_prefix: &str,
    fallback_vault: &Path,
    project_id: &str,
    env_profile: &str,
    key: &str,
    value: &str,
) -> Result<(), PmError> {
    migrate_legacy_fallback_with_driver(driver, service_prefix, fallback_vault)?;
    let service = format!("{service_prefix}.{project_id}");
    let account = format!("{env_profile}:{key}");
    driver
        .set_password(&service, &account, value)
        .map_err(map_keyring_error)
}

fn keyring_get_with_driver<D: KeyringDriver>(
    driver: &D,
    service_prefix: &str,
    fallback_vault: &Path,
    project_id: &str,
    env_profile: &str,
    key: &str,
) -> Result<Option<String>, PmError> {
    migrate_legacy_fallback_with_driver(driver, service_prefix, fallback_vault)?;
    let service = format!("{service_prefix}.{project_id}");
    let account = format!("{env_profile}:{key}");
    match driver.get_password(&service, &account) {
        Ok(pw) => Ok(Some(pw)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(err) => Err(map_keyring_error(err)),
    }
}

fn keyring_delete_with_driver<D: KeyringDriver>(
    driver: &D,
    service_prefix: &str,
    fallback_vault: &Path,
    project_id: &str,
    env_profile: &str,
    key: &str,
) -> Result<(), PmError> {
    migrate_legacy_fallback_with_driver(driver, service_prefix, fallback_vault)?;
    let service = format!("{service_prefix}.{project_id}");
    let account = format!("{env_profile}:{key}");
    match driver.delete_credential(&service, &account) {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(err) => Err(map_keyring_error(err)),
    }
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

    /// Return machine-readable storage backend identifier (`os_keyring` or `profile_file_vault`).
    pub fn backend_kind(&self) -> &'static str {
        match self {
            Self::OsKeyring { .. } => "os_keyring",
            Self::ProfileFileVault { .. } => "profile_file_vault",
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

    /// Truly delete an account-level secret from OS Keyring or profile file vault (`K16`/`K28`).
    pub fn delete_account_secret(&self, account_key: &str) -> Result<(), PmError> {
        self.delete("__cloud_account__", "cloud", account_key)
    }

    /// Store a secret scoped to a membership/account home (`memberships/<id>`).
    pub fn set_membership_secret(
        &self,
        membership_key: &str,
        secret_key: &str,
        value: &str,
    ) -> Result<(), PmError> {
        let scope = sanitize_membership_scope(membership_key);
        self.set("__cloud_account__", &scope, secret_key, value)
    }

    /// Read a membership-scoped secret.
    pub fn get_membership_secret(
        &self,
        membership_key: &str,
        secret_key: &str,
    ) -> Result<Option<String>, PmError> {
        let scope = sanitize_membership_scope(membership_key);
        Ok(self
            .get("__cloud_account__", &scope, secret_key)?
            .filter(|v| !v.trim().is_empty()))
    }

    /// Delete a membership-scoped secret.
    pub fn delete_membership_secret(
        &self,
        membership_key: &str,
        secret_key: &str,
    ) -> Result<(), PmError> {
        let scope = sanitize_membership_scope(membership_key);
        self.delete("__cloud_account__", &scope, secret_key)
    }

    /// Store a remote deployment target secret (SSH private key / passphrase / panel API token)
    /// strictly inside OS Keyring or isolated profile vault (`ARCH-18` · Q27).
    pub fn set_remote_target_secret(
        &self,
        target_id: &str,
        secret_key: &str,
        value: &str,
    ) -> Result<(), PmError> {
        let safe_target = validate_safe_id(target_id, "target_id")?;
        let safe_key = validate_safe_id(secret_key, "secret_key")?;
        self.set("__remote_target__", &safe_target, &safe_key, value)
    }

    /// Read a remote deployment target secret; returns `None` when unset or whitespace.
    pub fn get_remote_target_secret(
        &self,
        target_id: &str,
        secret_key: &str,
    ) -> Result<Option<String>, PmError> {
        let safe_target = validate_safe_id(target_id, "target_id")?;
        let safe_key = validate_safe_id(secret_key, "secret_key")?;
        Ok(self
            .get("__remote_target__", &safe_target, &safe_key)?
            .filter(|v| !v.trim().is_empty()))
    }

    /// Remove a remote deployment target secret from OS Keyring or profile file vault.
    pub fn delete_remote_target_secret(
        &self,
        target_id: &str,
        secret_key: &str,
    ) -> Result<(), PmError> {
        let safe_target = validate_safe_id(target_id, "target_id")?;
        let safe_key = validate_safe_id(secret_key, "secret_key")?;
        self.delete("__remote_target__", &safe_target, &safe_key)
    }

    /// Truly delete a project/profile secret entry from OS Keyring or profile file vault (`K16`/`K28`).
    pub fn delete(&self, project_id: &str, env_profile: &str, key: &str) -> Result<(), PmError> {
        let compound = compound_key(project_id, env_profile, key);
        match self {
            Self::ProfileFileVault { vault_path } => delete_vault_entry(vault_path, &compound),
            Self::OsKeyring {
                service_prefix,
                fallback_vault,
            } => keyring_delete_with_driver(
                &OsKeyringDriver,
                service_prefix,
                fallback_vault,
                project_id,
                env_profile,
                key,
            ),
        }
    }

    fn set(&self, project_id: &str, env_profile: &str, key: &str, value: &str) -> Result<(), PmError> {
        let compound = compound_key(project_id, env_profile, key);
        match self {
            Self::ProfileFileVault { vault_path } => write_vault_entry(vault_path, &compound, value),
            Self::OsKeyring {
                service_prefix,
                fallback_vault,
            } => keyring_set_with_driver(
                &OsKeyringDriver,
                service_prefix,
                fallback_vault,
                project_id,
                env_profile,
                key,
                value,
            ),
        }
    }

    fn get(&self, project_id: &str, env_profile: &str, key: &str) -> Result<Option<String>, PmError> {
        let compound = compound_key(project_id, env_profile, key);
        match self {
            Self::ProfileFileVault { vault_path } => {
                let mut map = read_vault_map(vault_path)?;
                Ok(map.remove(&compound))
            }
            Self::OsKeyring {
                service_prefix,
                fallback_vault,
            } => keyring_get_with_driver(
                &OsKeyringDriver,
                service_prefix,
                fallback_vault,
                project_id,
                env_profile,
                key,
            ),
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
    let _schema_guard = acquire_vault_lock(&schema_path)?;
    let mut schema = read_env_schema_strict(&schema_path)?;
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
        storage_backend: backend.backend_kind().to_string(),
    })
}

/// Return ONLY configured key names and revisions for L0 inspection (zero raw secret values ever returned).
pub fn list_secret_keys(
    backend: &SecretBackend,
    project_root: &Path,
    project_id: &str,
    env_profile: Option<&str>,
) -> Result<Vec<SecretKeyStatus>, PmError> {
    let schema = read_env_schema_strict(&project_root.join(ENV_SCHEMA_REL_PATH))?;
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
                storage_backend: backend.backend_kind().to_string(),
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
    let schema = read_env_schema_strict(&project_root.join(ENV_SCHEMA_REL_PATH)).unwrap_or_default();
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

fn read_env_schema_strict(path: &Path) -> Result<ProjectEnvSchema, PmError> {
    match fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str(&raw).map_err(|e| {
            PmError::Storage(format!(
                "项目密钥元数据文件 {} 解析失败，拒绝覆盖: {e}",
                path.display()
            ))
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(ProjectEnvSchema::default()),
        Err(e) => Err(PmError::Storage(format!(
            "读取项目密钥元数据文件 {} 失败: {e}",
            path.display()
        ))),
    }
}

fn read_vault_map_unlocked(path: &Path) -> Result<BTreeMap<String, String>, PmError> {
    match fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str::<BTreeMap<String, String>>(&raw).map_err(|e| {
            PmError::Storage(format!(
                "密钥保险箱文件 {} 已损坏或格式非法，拒绝覆盖以防密钥丢失: {e}",
                path.display()
            ))
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(PmError::Storage(format!(
            "读取密钥保险箱文件 {} 失败: {e}",
            path.display()
        ))),
    }
}

fn read_vault_map(path: &Path) -> Result<BTreeMap<String, String>, PmError> {
    let _guard = acquire_vault_lock(path)?;
    read_vault_map_unlocked(path)
}

fn write_vault_map_unlocked(
    vault_path: &Path,
    map: &BTreeMap<String, String>,
) -> Result<(), PmError> {
    let mut bytes = serde_json::to_vec_pretty(map)?;
    bytes.push(b'\n');
    let opts = AtomicWriteOptions {
        mode: Some(0o600),
        inherit_existing_mode: false,
        symlink_policy: SymlinkPolicy::RejectSymlink,
        sync_all: true,
    };
    atomic_write_bytes_with_options(vault_path, &bytes, &opts)
}

fn write_vault_entry(vault_path: &Path, key: &str, value: &str) -> Result<(), PmError> {
    let _guard = acquire_vault_lock(vault_path)?;
    let mut map = read_vault_map_unlocked(vault_path)?;
    map.insert(key.to_string(), value.to_string());
    write_vault_map_unlocked(vault_path, &map)
}

fn delete_vault_entry(vault_path: &Path, key: &str) -> Result<(), PmError> {
    let _guard = acquire_vault_lock(vault_path)?;
    if !vault_path.exists() {
        return Ok(());
    }
    let mut map = read_vault_map_unlocked(vault_path)?;
    if map.remove(key).is_some() {
        write_vault_map_unlocked(vault_path, &map)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;
    use uuid::Uuid;

    struct DirGuard(PathBuf);
    impl DirGuard {
        fn new(label: &str) -> Self {
            let p = std::env::temp_dir()
                .join(format!("wpmmcc-secrets-{label}-{}", Uuid::new_v4().simple()));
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
    fn k16_concurrent_10_thread_cross_project_set_secret_loses_zero_keys() {
        let dir = DirGuard::new("k16-concurrent");
        let vault_path = dir.0.join("secrets-vault.json");
        let backend = Arc::new(SecretBackend::ProfileFileVault {
            vault_path: vault_path.clone(),
        });

        let mut handles = Vec::new();
        for t in 0..10usize {
            let b = Arc::clone(&backend);
            let proj_root = dir.0.join(format!("proj_{t}"));
            fs::create_dir_all(&proj_root).unwrap();
            handles.push(thread::spawn(move || {
                for k in 0..5usize {
                    let key_name = format!("SECRET_T{t}_K{k}");
                    let val = format!("val_{t}_{k}");
                    set_secret(&b, &proj_root, &format!("proj_{t}"), "dev", &key_name, &val)
                        .unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        // Verify ALL 50 secrets across all 10 projects survived without any lost update.
        for t in 0..10usize {
            let proj_root = dir.0.join(format!("proj_{t}"));
            let resolved = resolve_runtime_secrets(&backend, &proj_root, &format!("proj_{t}"), "dev");
            assert_eq!(resolved.len(), 5, "project {t} lost keys: {resolved:?}");
            for k in 0..5usize {
                assert_eq!(
                    resolved.get(&format!("SECRET_T{t}_K{k}")).map(String::as_str),
                    Some(format!("val_{t}_{k}").as_str())
                );
            }
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&vault_path).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode, 0o600, "vault file must have 0600 permissions");
        }
    }

    #[test]
    fn k16_corrupt_vault_refuses_overwrite_and_delete_account_secret_removes_entry() {
        let dir = DirGuard::new("k16-corrupt-del");
        let vault_path = dir.0.join("secrets-vault.json");
        let backend = SecretBackend::ProfileFileVault {
            vault_path: vault_path.clone(),
        };

        // 1. Account secret roundtrip & real deletion
        backend.set_account_secret("cloud_token", "tok_live_123").unwrap();
        assert_eq!(
            backend.get_account_secret("cloud_token").unwrap().as_deref(),
            Some("tok_live_123")
        );
        backend.delete_account_secret("cloud_token").unwrap();
        assert_eq!(backend.get_account_secret("cloud_token").unwrap(), None);
        // Deleting again is idempotent
        backend.delete_account_secret("cloud_token").unwrap();

        // 2. Corrupt vault JSON MUST refuse overwrite and return PmError::Storage
        let corrupt_payload = b"{ \"proj:dev:KEY\": \"val\", CORRUPTED";
        fs::write(&vault_path, corrupt_payload).unwrap();

        let err_set = backend.set_account_secret("other", "new_val").unwrap_err();
        assert!(matches!(err_set, PmError::Storage(_)), "got {err_set:?}");

        let err_get = backend.get_account_secret("other").unwrap_err();
        assert!(matches!(err_get, PmError::Storage(_)), "got {err_get:?}");

        let err_del = backend.delete_account_secret("other").unwrap_err();
        assert!(matches!(err_del, PmError::Storage(_)), "got {err_del:?}");

        // Exact corrupt bytes remain untouched on disk (never silently wiped!)
        assert_eq!(fs::read(&vault_path).unwrap(), corrupt_payload);
    }

    struct MockKeyring {
        unavailable: bool,
        store: Mutex<BTreeMap<(String, String), String>>,
    }

    impl KeyringDriver for MockKeyring {
        fn set_password(&self, service: &str, account: &str, value: &str) -> Result<(), keyring::Error> {
            if self.unavailable {
                return Err(keyring::Error::NoStorageAccess(Box::new(std::io::Error::other(
                    "locked keychain",
                ))));
            }
            self.store
                .lock()
                .unwrap()
                .insert((service.to_string(), account.to_string()), value.to_string());
            Ok(())
        }

        fn get_password(&self, service: &str, account: &str) -> Result<String, keyring::Error> {
            if self.unavailable {
                return Err(keyring::Error::PlatformFailure(Box::new(std::io::Error::other(
                    "dbus unavailable",
                ))));
            }
            self.store
                .lock()
                .unwrap()
                .get(&(service.to_string(), account.to_string()))
                .cloned()
                .ok_or(keyring::Error::NoEntry)
        }

        fn delete_credential(&self, service: &str, account: &str) -> Result<(), keyring::Error> {
            if self.unavailable {
                return Err(keyring::Error::NoStorageAccess(Box::new(std::io::Error::other(
                    "locked keychain",
                ))));
            }
            self.store
                .lock()
                .unwrap()
                .remove(&(service.to_string(), account.to_string()))
                .map(|_| ())
                .ok_or(keyring::Error::NoEntry)
        }
    }

    #[test]
    fn k18_keyring_unavailable_fails_closed_and_migrates_legacy_fallback_when_available() {
        let dir = DirGuard::new("k18-keyring");
        let fallback_vault = dir.0.join("secrets-fallback.json");

        // 1. Unavailable keyring MUST fail closed with KeyringUnavailable and NEVER create fallback file
        let locked = MockKeyring {
            unavailable: true,
            store: Mutex::new(BTreeMap::new()),
        };
        let err = keyring_set_with_driver(
            &locked,
            "dev.wpmmcc.app",
            &fallback_vault,
            "proj_1",
            "dev",
            "API_KEY",
            "secret-val",
        )
        .unwrap_err();
        assert!(
            matches!(&err, PmError::KeyringUnavailable(msg) if msg.contains("WPMMCC_SECRET_BACKEND=file")),
            "expected KeyringUnavailable, got {err:?}"
        );
        assert!(
            !fallback_vault.exists(),
            "fail-closed keyring must never write plaintext secrets-fallback.json"
        );

        let err_get = keyring_get_with_driver(
            &locked,
            "dev.wpmmcc.app",
            &fallback_vault,
            "proj_1",
            "dev",
            "API_KEY",
        )
        .unwrap_err();
        assert!(matches!(err_get, PmError::KeyringUnavailable(_)));

        // 2. When legacy secrets-fallback.json exists and keyring becomes available, migrate & delete it!
        let mut legacy = BTreeMap::new();
        legacy.insert("proj_1:dev:LEGACY_KEY".to_string(), "legacy_secret_99".to_string());
        legacy.insert(
            "__cloud_account__:cloud:cloud_token".to_string(),
            "legacy_tok".to_string(),
        );
        write_vault_map_unlocked(&fallback_vault, &legacy).unwrap();
        assert!(fallback_vault.is_file());

        let unlocked = MockKeyring {
            unavailable: false,
            store: Mutex::new(BTreeMap::new()),
        };
        let migrated_val = keyring_get_with_driver(
            &unlocked,
            "dev.wpmmcc.app",
            &fallback_vault,
            "proj_1",
            "dev",
            "LEGACY_KEY",
        )
        .unwrap();
        assert_eq!(migrated_val.as_deref(), Some("legacy_secret_99"));
        assert!(
            !fallback_vault.exists(),
            "legacy secrets-fallback.json must be removed after migrating into OS keyring"
        );

        // Second migrated entry is also present in keyring and can be deleted cleanly
        let tok = keyring_get_with_driver(
            &unlocked,
            "dev.wpmmcc.app",
            &fallback_vault,
            "__cloud_account__",
            "cloud",
            "cloud_token",
        )
        .unwrap();
        assert_eq!(tok.as_deref(), Some("legacy_tok"));

        keyring_delete_with_driver(
            &unlocked,
            "dev.wpmmcc.app",
            &fallback_vault,
            "__cloud_account__",
            "cloud",
            "cloud_token",
        )
        .unwrap();
        assert_eq!(
            keyring_get_with_driver(
                &unlocked,
                "dev.wpmmcc.app",
                &fallback_vault,
                "__cloud_account__",
                "cloud",
                "cloud_token",
            )
            .unwrap(),
            None
        );
    }

    /// Dedicated Nightly/Q04 service prefix — never reuse production `dev.wpmmcc.app`.
    const Q04_TEST_SERVICE_PREFIX: &str = "dev.wpmmcc.app.q04-smoke";

    fn q04_require_real_keyring() -> bool {
        matches!(
            std::env::var("WPMMCC_Q04_REQUIRE_KEYRING").ok().as_deref(),
            Some("1") | Some("true") | Some("TRUE")
        )
    }

    /// Q04 · real OS keyring write/read/delete on a dedicated test service name.
    ///
    /// - Does **not** touch production `dev.wpmmcc.app.*` user entries.
    /// - Asserts unavailable/fail-closed paths never create plaintext `secrets-fallback.json`
    ///   (mock path always; real path also checks the temp fallback file stays absent).
    /// - Soft-skips when the host keyring is unavailable unless `WPMMCC_Q04_REQUIRE_KEYRING=1`
    ///   (Nightly should set that on runners with keyring deps).
    #[test]
    fn q04_os_keyring_smoke_write_read_delete_no_plaintext_fallback() {
        let dir = DirGuard::new("q04-os-keyring");
        let fallback_vault = dir.0.join("secrets-fallback.json");
        let run_id = Uuid::new_v4().simple().to_string();
        let value = format!("q04-smoke-{run_id}");

        // Always re-assert mock fail-closed: unavailable backend must not write plaintext fallback.
        let locked = MockKeyring {
            unavailable: true,
            store: Mutex::new(BTreeMap::new()),
        };
        let err = keyring_set_with_driver(
            &locked,
            Q04_TEST_SERVICE_PREFIX,
            &fallback_vault,
            "q04_fixture",
            "q04",
            "SMOKE_TOKEN",
            &value,
        )
        .unwrap_err();
        assert!(
            matches!(&err, PmError::KeyringUnavailable(msg) if msg.contains("WPMMCC_SECRET_BACKEND=file")),
            "expected KeyringUnavailable mentioning WPMMCC_SECRET_BACKEND=file, got {err:?}"
        );
        assert!(
            !fallback_vault.exists(),
            "unavailable keyring must never create plaintext secrets-fallback.json"
        );

        let backend = SecretBackend::OsKeyring {
            service_prefix: Q04_TEST_SERVICE_PREFIX.to_string(),
            fallback_vault: fallback_vault.clone(),
        };
        assert_eq!(backend.backend_kind(), "os_keyring");

        // Public account-secret API → service `{prefix}.__cloud_account__`, account `cloud:{key}`.
        let account_key = format!("q04_smoke_{run_id}");
        let _ = backend.delete_account_secret(&account_key);

        match backend.set_account_secret(&account_key, &value) {
            Ok(()) => {}
            Err(PmError::KeyringUnavailable(_)) if !q04_require_real_keyring() => {
                eprintln!(
                    "q04 soft-skip: OS keyring unavailable (set WPMMCC_Q04_REQUIRE_KEYRING=1 to fail)"
                );
                return;
            }
            Err(err) => panic!("q04 real keyring set failed: {err:?}"),
        }

        assert!(
            !fallback_vault.exists(),
            "successful OS keyring write must not create plaintext secrets-fallback.json"
        );

        let got = backend
            .get_account_secret(&account_key)
            .expect("q04 get after set");
        assert_eq!(got.as_deref(), Some(value.as_str()));

        backend
            .delete_account_secret(&account_key)
            .expect("q04 delete");
        assert_eq!(
            backend
                .get_account_secret(&account_key)
                .expect("q04 get after delete"),
            None
        );
        assert!(
            !fallback_vault.exists(),
            "delete path must not create plaintext secrets-fallback.json"
        );

        // Idempotent delete on the dedicated test service.
        backend
            .delete_account_secret(&account_key)
            .expect("q04 idempotent delete");
    }
}
