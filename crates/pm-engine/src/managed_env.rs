//! T15 · independent managed environment binding + unbind stop/retain policy.
//!
//! `control.sqlite` already stores `environment_instances`. This module exposes an
//! explicit bind/unbind API that **only** updates that association table:
//! - does **not** transfer project ownership or rewrite `wpmmcc.json`
//! - does **not** migrate, rename, or delete Compose volumes / data dirs
//! - does **not** trigger destructive cleanup (`env.down`, orphan volume wipe)
//!
//! When the managed runtime is still running, unbind requires an explicit choice:
//! `require_stopped` (refuse until caller stops via `env.down`) or `retain_running`
//! (keep containers; association-only). `delete_volumes` remains refused.

use crate::index::{EnvironmentInstanceRecord, LocalIndex};
use crate::PmError;

/// Bind (or re-bind) a managed environment row to a project/worktree identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedEnvBindRequest {
    pub env_project_id: String,
    pub project_id: String,
    pub worktree_id: Option<String>,
    pub canonical_root_path: String,
    pub compose_project_name: String,
    pub lease_namespace: String,
    pub updated_at_ms: i64,
}

/// Result of a bind that only touches association metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedEnvBindResult {
    pub record: EnvironmentInstanceRecord,
    /// Always false in this slice — ownership/volumes stay put.
    pub ownership_transferred: bool,
    /// Always false in this slice — volumes are never migrated online.
    pub volumes_migrated: bool,
}

/// Options for unbinding; cleanup stays opt-in and off by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ManagedEnvUnbindOptions {
    /// When runtime is running: refuse unbind (caller must `env.down` then retry).
    /// When runtime is stopped: no-op (already satisfied).
    pub require_stopped: bool,
    /// When runtime is running: allow association-only unbind while keeping containers.
    pub retain_running: bool,
    /// Must stay false — never auto-delete volumes on unbind.
    pub delete_volumes: bool,
}

/// Outcome of unbind: association removed; volumes never deleted here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedEnvUnbindResult {
    pub env_project_id: String,
    pub removed: bool,
    pub ownership_transferred: bool,
    pub volumes_deleted: bool,
    pub runtime_retained: bool,
    pub previous: Option<EnvironmentInstanceRecord>,
}

/// Upsert an environment↔project binding without ownership or volume transfer.
pub fn bind_managed_environment(
    index: &LocalIndex,
    req: ManagedEnvBindRequest,
) -> Result<ManagedEnvBindResult, PmError> {
    if req.env_project_id.trim().is_empty() || req.project_id.trim().is_empty() {
        return Err(PmError::InvalidParam(
            "env_project_id 与 project_id 不能为空".into(),
        ));
    }
    if req.canonical_root_path.trim().is_empty() {
        return Err(PmError::InvalidParam(
            "canonical_root_path 不能为空".into(),
        ));
    }
    let record = EnvironmentInstanceRecord {
        env_project_id: req.env_project_id,
        project_id: req.project_id,
        worktree_id: req.worktree_id,
        canonical_root_path: req.canonical_root_path,
        compose_project_name: req.compose_project_name,
        lease_namespace: req.lease_namespace,
        updated_at_ms: req.updated_at_ms,
    };
    index.upsert_environment_instance(&record)?;
    Ok(ManagedEnvBindResult {
        record,
        ownership_transferred: false,
        volumes_migrated: false,
    })
}

/// Evaluate stop/retain policy for a running (or stopped) managed runtime.
///
/// Returns whether the unbind will retain a still-running runtime.
pub fn evaluate_unbind_runtime_policy(
    opts: &ManagedEnvUnbindOptions,
    runtime_is_running: bool,
) -> Result<bool, PmError> {
    if opts.delete_volumes {
        return Err(PmError::InvalidParam(
            "T15 禁止在解绑时删除数据卷；请使用显式 L3 清理入口".into(),
        ));
    }
    if opts.require_stopped && opts.retain_running {
        return Err(PmError::InvalidParam(
            "require_stopped 与 retain_running 互斥；请二选一".into(),
        ));
    }
    if !runtime_is_running {
        return Ok(false);
    }
    if opts.retain_running {
        return Ok(true);
    }
    if opts.require_stopped {
        return Err(PmError::InvalidParam(
            "受管环境仍在运行；请先 env.down 停机后再解绑，或改传 retain_running 保留运行中实例"
                .into(),
        ));
    }
    Err(PmError::InvalidParam(
        "受管环境仍在运行：须显式 require_stopped（先停机）或 retain_running（保留运行）"
            .into(),
    ))
}

/// Remove only the association row. Never transfers ownership or deletes volumes.
///
/// `runtime_is_running` is probed by Owner/core-bus before calling.
pub fn unbind_managed_environment(
    index: &LocalIndex,
    env_project_id: &str,
    opts: ManagedEnvUnbindOptions,
    runtime_is_running: bool,
) -> Result<ManagedEnvUnbindResult, PmError> {
    if env_project_id.trim().is_empty() {
        return Err(PmError::InvalidParam("env_project_id 不能为空".into()));
    }
    let runtime_retained = evaluate_unbind_runtime_policy(&opts, runtime_is_running)?;

    let previous = index.get_environment_instance(env_project_id)?;
    let changed = index.remove_environment_instance(env_project_id)?;
    Ok(ManagedEnvUnbindResult {
        env_project_id: env_project_id.to_string(),
        removed: changed > 0,
        ownership_transferred: false,
        volumes_deleted: false,
        runtime_retained,
        previous,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_unbind_updates_association_only() {
        let index = LocalIndex::open_in_memory().unwrap();
        let bind = bind_managed_environment(
            &index,
            ManagedEnvBindRequest {
                env_project_id: "env_standalone_1".into(),
                project_id: "proj_a".into(),
                worktree_id: None,
                canonical_root_path: "/tmp/wpmmcc-fixture/env_standalone_1".into(),
                compose_project_name: "wpmmcc-env-standalone-1".into(),
                lease_namespace: "env_standalone_1".into(),
                updated_at_ms: 1000,
            },
        )
        .unwrap();
        assert!(!bind.ownership_transferred);
        assert!(!bind.volumes_migrated);
        assert_eq!(
            index
                .get_environment_instance("env_standalone_1")
                .unwrap()
                .unwrap()
                .project_id,
            "proj_a"
        );

        let rebind = bind_managed_environment(
            &index,
            ManagedEnvBindRequest {
                env_project_id: "env_standalone_1".into(),
                project_id: "proj_b".into(),
                worktree_id: None,
                canonical_root_path: "/tmp/wpmmcc-fixture/env_standalone_1".into(),
                compose_project_name: "wpmmcc-env-standalone-1".into(),
                lease_namespace: "env_standalone_1".into(),
                updated_at_ms: 2000,
            },
        )
        .unwrap();
        assert_eq!(rebind.record.project_id, "proj_b");
        assert!(!rebind.ownership_transferred);
        assert!(!rebind.volumes_migrated);

        let unbind = unbind_managed_environment(
            &index,
            "env_standalone_1",
            ManagedEnvUnbindOptions::default(),
            false,
        )
        .unwrap();
        assert!(unbind.removed);
        assert!(!unbind.ownership_transferred);
        assert!(!unbind.volumes_deleted);
        assert!(!unbind.runtime_retained);
        assert_eq!(unbind.previous.unwrap().project_id, "proj_b");
        assert!(index.get_environment_instance("env_standalone_1").unwrap().is_none());
    }

    #[test]
    fn unbind_rejects_volume_delete_flag() {
        let index = LocalIndex::open_in_memory().unwrap();
        let err = unbind_managed_environment(
            &index,
            "env_x",
            ManagedEnvUnbindOptions {
                require_stopped: false,
                retain_running: false,
                delete_volumes: true,
            },
            false,
        )
        .unwrap_err();
        assert!(
            matches!(err, PmError::InvalidParam(ref m) if m.contains("禁止在解绑时删除")),
            "{err:?}"
        );
    }

    #[test]
    fn unbind_running_requires_explicit_stop_or_retain() {
        let index = LocalIndex::open_in_memory().unwrap();
        let _ = bind_managed_environment(
            &index,
            ManagedEnvBindRequest {
                env_project_id: "env_run".into(),
                project_id: "proj".into(),
                worktree_id: None,
                canonical_root_path: "/tmp/wpmmcc-fixture/env_run".into(),
                compose_project_name: "wpmmcc-env-run".into(),
                lease_namespace: "env_run".into(),
                updated_at_ms: 1,
            },
        )
        .unwrap();

        let missing = unbind_managed_environment(
            &index,
            "env_run",
            ManagedEnvUnbindOptions::default(),
            true,
        )
        .unwrap_err();
        assert!(
            matches!(missing, PmError::InvalidParam(ref m) if m.contains("须显式")),
            "{missing:?}"
        );

        let require_only = unbind_managed_environment(
            &index,
            "env_run",
            ManagedEnvUnbindOptions {
                require_stopped: true,
                retain_running: false,
                delete_volumes: false,
            },
            true,
        )
        .unwrap_err();
        assert!(
            matches!(require_only, PmError::InvalidParam(ref m) if m.contains("仍在运行")),
            "{require_only:?}"
        );

        let both = evaluate_unbind_runtime_policy(
            &ManagedEnvUnbindOptions {
                require_stopped: true,
                retain_running: true,
                delete_volumes: false,
            },
            true,
        )
        .unwrap_err();
        assert!(
            matches!(both, PmError::InvalidParam(ref m) if m.contains("互斥")),
            "{both:?}"
        );

        let retained = unbind_managed_environment(
            &index,
            "env_run",
            ManagedEnvUnbindOptions {
                require_stopped: false,
                retain_running: true,
                delete_volumes: false,
            },
            true,
        )
        .unwrap();
        assert!(retained.removed);
        assert!(retained.runtime_retained);
        assert!(!retained.volumes_deleted);
    }

    #[test]
    fn unbind_stopped_with_require_stopped_ok() {
        assert!(
            !evaluate_unbind_runtime_policy(
                &ManagedEnvUnbindOptions {
                    require_stopped: true,
                    retain_running: false,
                    delete_volumes: false,
                },
                false,
            )
            .unwrap()
        );
    }
}
