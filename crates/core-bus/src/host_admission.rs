use std::{
    fs::{self, File, OpenOptions, TryLockError},
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
};

use serde::Deserialize;
use wpmmcc_protocol::{CommandError, ErrorCode};

use super::AdvisoryWarning;

const MIB: u64 = 1024 * 1024;
const SOFT_FLOOR_MIB: u64 = 2048;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HostAdmission {
    schema_version: String,
    min_available_memory_mib: u32,
}

impl HostAdmission {
    pub(crate) fn load(data_dir: &Path) -> Result<Option<Self>, CommandError> {
        Self::load_policy(
            &data_dir.join("host-admission.json"),
            "Profile 的 host-admission.json",
        )
    }

    pub(crate) fn load_shared(data_dir: &Path) -> Result<Option<(Self, PathBuf)>, CommandError> {
        let name = "~/.wpmmcc-host/admission.json";
        let host_dir = data_dir
            .parent()
            .ok_or_else(|| Self::invalid_policy(name))?
            .join(".wpmmcc-host");
        match fs::symlink_metadata(&host_dir) {
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Ok(meta) if meta.file_type().is_dir() => {}
            _ => return Err(Self::invalid_policy(name)),
        }
        Ok(Self::load_policy(&host_dir.join("admission.json"), name)?
            .map(|policy| (policy, host_dir.join("heavy-start.lock"))))
    }

    fn load_policy(path: &Path, name: &str) -> Result<Option<Self>, CommandError> {
        let invalid = || Self::invalid_policy(name);
        match fs::symlink_metadata(path) {
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Ok(meta) if meta.file_type().is_file() && meta.len() <= 4096 => {}
            _ => return Err(invalid()),
        }
        let mut raw = String::new();
        File::open(path)
            .and_then(|file| file.take(4097).read_to_string(&mut raw))
            .map_err(|_| invalid())?;
        if raw.len() > 4096 {
            return Err(invalid());
        }
        let policy: Self = serde_json::from_str(&raw).map_err(|_| invalid())?;
        if policy.schema_version != "1.0" || policy.min_available_memory_mib == 0 {
            return Err(invalid());
        }
        Ok(Some(policy))
    }

    fn invalid_policy(name: &str) -> CommandError {
        CommandError {
            code: ErrorCode::ValidationFailed,
            message: format!("无法读取或验证 {name}"),
            hint:
                "请检查路径、文件权限和 schema_version，并使用大于 0 的 min_available_memory_mib。"
                    .into(),
            retryable: false,
        }
    }

    pub(crate) fn acquire_shared_slot(path: &Path) -> Result<File, CommandError> {
        let invalid = || CommandError {
            code: ErrorCode::ValidationFailed,
            message: "无法使用 ~/.wpmmcc-host/heavy-start.lock".into(),
            hint: "请检查锁文件和目录权限。锁文件必须为普通文件，运行期间不要删除或替换它。".into(),
            retryable: false,
        };
        match fs::symlink_metadata(path) {
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Ok(meta) if meta.file_type().is_file() => {}
            _ => return Err(invalid()),
        }
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(path).map_err(|_| invalid())?;
        let fd = file.metadata().map_err(|_| invalid())?;
        let entry = fs::symlink_metadata(path).map_err(|_| invalid())?;
        if !fd.is_file() || !entry.file_type().is_file() {
            return Err(invalid());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if fd.nlink() != 1 || fd.dev() != entry.dev() || fd.ino() != entry.ino() {
                return Err(invalid());
            }
        }
        // Closing the handle releases the slot, including on Owner exit. Never unlink it.
        match file.try_lock() {
            Ok(()) => Ok(file),
            Err(TryLockError::WouldBlock) => Err(Self::busy("当前用户已有重型服务正在启动".into())),
            Err(TryLockError::Error(_)) => Err(invalid()),
        }
    }

    pub(crate) fn check_live(
        policies: impl IntoIterator<Item = Self>,
    ) -> Result<Option<AdvisoryWarning>, CommandError> {
        let policy = policies
            .into_iter()
            .max_by_key(|p| p.min_available_memory_mib);
        let available = sysinfo::System::new().ok().and_then(|mut sys| {
            sys.refresh_memory();
            (sys.total_memory() > 0).then(|| sys.available_memory() / MIB)
        });
        Self::check(policy.as_ref(), available)
    }

    fn check(
        policy: Option<&Self>,
        available: Option<u64>,
    ) -> Result<Option<AdvisoryWarning>, CommandError> {
        let floor = policy.map_or(SOFT_FLOOR_MIB, |p| u64::from(p.min_available_memory_mib));
        let detail = match available {
            Some(mib) if mib >= floor => return Ok(None),
            Some(mib) => format!("宿主机可用内存 {mib} MiB，低于启动阈值 {floor} MiB"),
            None => "无法读取宿主机可用内存".into(),
        };
        if policy.is_some() {
            return Err(Self::busy(detail));
        }
        Ok(Some(AdvisoryWarning {
            code: "HOST_MEMORY_HEADROOM_LOW".into(),
            message: detail,
        }))
    }

    pub(crate) fn busy(message: String) -> CommandError {
        CommandError {
            code: ErrorCode::ResourceBusy,
            message,
            hint: "请等待当前启动结束或手动释放内存后重试；不会自动停止其他项目。".into(),
            retryable: true,
        }
    }

    /// Effective start budget: max(profile, shared) `min_available_memory_mib`, else soft floor.
    pub(crate) fn effective_min_available_memory_mib(data_dir: &Path) -> u64 {
        let profile = Self::load(data_dir).ok().flatten();
        let shared = Self::load_shared(data_dir)
            .ok()
            .flatten()
            .map(|(policy, _)| policy);
        profile
            .into_iter()
            .chain(shared)
            .map(|p| u64::from(p.min_available_memory_mib))
            .max()
            .unwrap_or(SOFT_FLOOR_MIB)
    }

    pub(crate) fn soft_floor_mib() -> u64 {
        SOFT_FLOOR_MIB
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_prevents_under_budget_and_unknown_starts_only_in_strict_mode() {
        let strict = HostAdmission {
            schema_version: "1.0".into(),
            min_available_memory_mib: 4096,
        };
        assert!(
            HostAdmission::check(Some(&strict), Some(4096))
                .unwrap()
                .is_none()
        );
        for available in [Some(4095), None] {
            assert_eq!(
                HostAdmission::check(Some(&strict), available)
                    .unwrap_err()
                    .code,
                ErrorCode::ResourceBusy
            );
        }
        assert_eq!(
            HostAdmission::check(None, Some(2047))
                .unwrap()
                .unwrap()
                .code,
            "HOST_MEMORY_HEADROOM_LOW"
        );
        assert!(HostAdmission::check(None, Some(2048)).unwrap().is_none());
    }

    #[test]
    fn effective_budget_uses_max_of_policies_else_soft_floor() {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-admission-floor-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::create_dir_all(&dir);
        assert_eq!(
            HostAdmission::effective_min_available_memory_mib(&dir),
            SOFT_FLOOR_MIB
        );
        assert_eq!(HostAdmission::soft_floor_mib(), SOFT_FLOOR_MIB);
        let _ = fs::remove_dir_all(&dir);
    }
}
