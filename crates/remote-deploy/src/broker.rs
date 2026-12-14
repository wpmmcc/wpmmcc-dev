//! Secret-Brokered OS Keyring Vault reader & redaction boundary (`ARCH-18` · Q27).
//! Plaintext SSH private keys and panel API tokens live only in short-lived memory inside `ResolvedTargetAuth`
//! and are wiped cleanly on `Drop`.

use wpmmcc_env_providers::redact_secrets;
use wpmmcc_pm_engine::secrets::SecretBackend;

use crate::error::RemoteDeployError;

pub const REMOTE_CRED_SSH_PRIVKEY: &str = "ssh_privkey";
pub const REMOTE_CRED_SSH_PASSPHRASE: &str = "ssh_passphrase";
pub const REMOTE_CRED_SSH_PASSWORD: &str = "ssh_password";
pub const REMOTE_CRED_PANEL_TOKEN: &str = "panel_token";

/// Ephemeral decrypted credential bundle constructed solely for an authorized Rust driver execution.
#[derive(Default)]
pub struct ResolvedTargetAuth {
    pub ssh_privkey: Option<String>,
    pub ssh_passphrase: Option<String>,
    pub ssh_password: Option<String>,
    pub panel_api_token: Option<String>,
}

impl std::fmt::Debug for ResolvedTargetAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedTargetAuth")
            .field("has_ssh_privkey", &self.ssh_privkey.is_some())
            .field("has_ssh_passphrase", &self.ssh_passphrase.is_some())
            .field("has_ssh_password", &self.ssh_password.is_some())
            .field("has_panel_api_token", &self.panel_api_token.is_some())
            .finish()
    }
}

impl Drop for ResolvedTargetAuth {
    fn drop(&mut self) {
        wipe_opt_string(&mut self.ssh_privkey);
        wipe_opt_string(&mut self.ssh_passphrase);
        wipe_opt_string(&mut self.ssh_password);
        wipe_opt_string(&mut self.panel_api_token);
    }
}

fn wipe_opt_string(opt: &mut Option<String>) {
    if let Some(ref mut s) = *opt {
        // SAFETY: safe zeroing over UTF-8 byte buffer using safe slice iteration (`unsafe_code = "forbid"`).
        let bytes = s.len();
        s.clear();
        s.push_str(&"\0".repeat(bytes));
        s.clear();
    }
    *opt = None;
}

/// Check credential presence in Keyring / isolated Vault without retaining its value.
pub fn has_remote_secret(
    secrets: &SecretBackend,
    target_id: &str,
    secret_key: &str,
) -> Result<bool, RemoteDeployError> {
    Ok(secrets
        .get_remote_target_secret(target_id, secret_key)?
        .is_some())
}

/// Persist optional non-empty credentials supplied in `RemoteTargetUpsert` directly into Vault.
pub fn store_target_secrets(
    secrets: &SecretBackend,
    target_id: &str,
    ssh_privkey: Option<&str>,
    ssh_passphrase: Option<&str>,
    ssh_password: Option<&str>,
    panel_token: Option<&str>,
) -> Result<(), RemoteDeployError> {
    for (key, val_opt) in [
        (REMOTE_CRED_SSH_PRIVKEY, ssh_privkey),
        (REMOTE_CRED_SSH_PASSPHRASE, ssh_passphrase),
        (REMOTE_CRED_SSH_PASSWORD, ssh_password),
        (REMOTE_CRED_PANEL_TOKEN, panel_token),
    ] {
        if let Some(raw) = val_opt {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                secrets.delete_remote_target_secret(target_id, key)?;
            } else {
                secrets.set_remote_target_secret(target_id, key, trimmed)?;
            }
        }
    }
    Ok(())
}

/// Load short-lived target credentials into Rust memory right before SSH/Panel dispatch.
pub fn load_target_auth(
    secrets: &SecretBackend,
    target_id: &str,
) -> Result<ResolvedTargetAuth, RemoteDeployError> {
    Ok(ResolvedTargetAuth {
        ssh_privkey: secrets.get_remote_target_secret(target_id, REMOTE_CRED_SSH_PRIVKEY)?,
        ssh_passphrase: secrets.get_remote_target_secret(target_id, REMOTE_CRED_SSH_PASSPHRASE)?,
        ssh_password: secrets.get_remote_target_secret(target_id, REMOTE_CRED_SSH_PASSWORD)?,
        panel_api_token: secrets.get_remote_target_secret(target_id, REMOTE_CRED_PANEL_TOKEN)?,
    })
}

/// Purge all stored Vault secrets associated with a removed target node.
pub fn purge_target_secrets(
    secrets: &SecretBackend,
    target_id: &str,
) -> Result<(), RemoteDeployError> {
    for key in [
        REMOTE_CRED_SSH_PRIVKEY,
        REMOTE_CRED_SSH_PASSPHRASE,
        REMOTE_CRED_SSH_PASSWORD,
        REMOTE_CRED_PANEL_TOKEN,
    ] {
        secrets.delete_remote_target_secret(target_id, key)?;
    }
    Ok(())
}

/// Scrub both global secret patterns AND exact active target auth secrets before logs leave kernel.
pub fn scrub_remote_output(raw: &str, auth: Option<&ResolvedTargetAuth>) -> String {
    let mut cleaned = redact_secrets(raw);
    if let Some(a) = auth {
        for secret_opt in [
            a.ssh_privkey.as_deref(),
            a.ssh_passphrase.as_deref(),
            a.ssh_password.as_deref(),
            a.panel_api_token.as_deref(),
        ] {
            if let Some(sec) = secret_opt
                && sec.len() >= 4
                && cleaned.contains(sec)
            {
                cleaned = cleaned.replace(sec, "***REDACTED***");
            }
        }
    }
    cleaned
}
