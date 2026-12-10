//! Host Fit / capacity policy: detect defaults, user overrides, evaluate allow|degrade|deny.
//!
//! Product rules (R0–R8): Recommended from probe; Effective = Override ?? Recommended;
//! strict mode defaults on but user can relax or force with confirm.

use std::{
    fs::{self, File},
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use wpmmcc_protocol::{
    CommandError, ErrorCode, FitDecisionDto, FitIntent, FitPolicyEffectiveDto,
    FitPolicyOverridesDto, FitPolicyRecommendedDto, FitRequirementDto, HardwareReport,
    HostProfileReportDto,
};

const POLICY_SCHEMA: &str = "1.0";
const POLICY_FILE: &str = "fit-policy.json";
const MIN_RESERVE_MIB: u32 = 512;
const SOFT_STACK_MIB: u32 = 1536;

fn normalize_os_token(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "macos" | "darwin" | "osx" => "macos".into(),
        "windows" | "win32" | "win" => "windows".into(),
        "linux" => "linux".into(),
        other => other.to_string(),
    }
}

fn os_compatible(required: &str, actual: &str) -> bool {
    required.eq_ignore_ascii_case(actual)
        || normalize_os_token(required) == normalize_os_token(actual)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
struct FitPolicyFile {
    schema_version: String,
    max_concurrent_stacks: Option<u32>,
    heavy_start_parallel: Option<u32>,
    memory_reserve_mib: Option<u32>,
    strict_mode: Option<bool>,
    auto_hibernate_idle: Option<bool>,
}

impl FitPolicyFile {
    fn load(path: &Path) -> Result<Self, CommandError> {
        match fs::symlink_metadata(path) {
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Ok(Self {
                    schema_version: POLICY_SCHEMA.into(),
                    ..Self::default()
                });
            }
            Ok(meta) if meta.file_type().is_file() && meta.len() <= 16_384 => {}
            _ => {
                return Err(CommandError {
                    code: ErrorCode::ValidationFailed,
                    message: format!("无法读取 Fit 策略文件: {}", path.display()),
                    hint: "请检查 fit-policy.json 权限与 schema_version。".into(),
                    retryable: false,
                });
            }
        }
        let mut raw = String::new();
        File::open(path)
            .and_then(|f| f.take(16_385).read_to_string(&mut raw))
            .map_err(|e| CommandError {
                code: ErrorCode::ValidationFailed,
                message: format!("读取 fit-policy.json 失败: {e}"),
                hint: "请检查文件是否损坏。".into(),
                retryable: false,
            })?;
        if raw.trim().is_empty() {
            return Ok(Self {
                schema_version: POLICY_SCHEMA.into(),
                ..Self::default()
            });
        }
        let parsed: Self = serde_json::from_str(&raw).map_err(|e| CommandError {
            code: ErrorCode::ValidationFailed,
            message: format!("fit-policy.json 解析失败: {e}"),
            hint: "请修复 JSON 或删除后由本机页恢复建议值。".into(),
            retryable: false,
        })?;
        if parsed.schema_version != POLICY_SCHEMA {
            return Err(CommandError {
                code: ErrorCode::ValidationFailed,
                message: format!(
                    "不支持的 fit-policy schema_version: {}",
                    parsed.schema_version
                ),
                hint: format!("当前仅支持 {POLICY_SCHEMA}。").into(),
                retryable: false,
            });
        }
        Ok(parsed)
    }

    fn save(&self, path: &Path) -> Result<(), CommandError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| CommandError {
                code: ErrorCode::InternalError,
                message: format!("无法创建策略目录: {e}"),
                hint: "请检查 Profile 数据目录写权限。".into(),
                retryable: true,
            })?;
        }
        let body = serde_json::to_vec_pretty(self).map_err(|e| CommandError {
            code: ErrorCode::InternalError,
            message: format!("序列化 fit-policy 失败: {e}"),
            hint: "请重试。".into(),
            retryable: true,
        })?;
        let tmp = path.with_extension("json.tmp");
        {
            let mut f = File::create(&tmp).map_err(|e| CommandError {
                code: ErrorCode::InternalError,
                message: format!("写入临时策略文件失败: {e}"),
                hint: "请检查磁盘空间与权限。".into(),
                retryable: true,
            })?;
            f.write_all(&body).map_err(|e| CommandError {
                code: ErrorCode::InternalError,
                message: format!("写入策略失败: {e}"),
                hint: "请重试。".into(),
                retryable: true,
            })?;
            f.sync_all().ok();
        }
        fs::rename(&tmp, path).map_err(|e| CommandError {
            code: ErrorCode::InternalError,
            message: format!("提交策略文件失败: {e}"),
            hint: "请重试。".into(),
            retryable: true,
        })?;
        Ok(())
    }
}

pub fn policy_path(data_dir: &Path) -> PathBuf {
    data_dir.join(POLICY_FILE)
}

pub fn recommend_from_hardware(hw: &HardwareReport) -> FitPolicyRecommendedDto {
    let total = hw.ram_total_mb.max(1);
    let available = hw.ram_available_mb.min(total);
    let reserve = ((total as f64) * 0.15).ceil() as u32;
    let memory_reserve_mib = reserve.max(2048).min(total.saturating_mul(50) / 100);
    let budget = available.saturating_sub(memory_reserve_mib.min(available));
    let stacks = (budget / SOFT_STACK_MIB).clamp(1, 8);
    let heavy = if total < 16_384 { 1 } else { 2 };
    FitPolicyRecommendedDto {
        max_concurrent_stacks: stacks,
        heavy_start_parallel: heavy,
        memory_reserve_mib,
        strict_mode: true,
        auto_hibernate_idle: false,
        workload_budget_mib: budget,
        median_stack_mib: SOFT_STACK_MIB,
    }
}

pub fn load_effective(
    data_dir: &Path,
    hw: &HardwareReport,
) -> Result<FitPolicyEffectiveDto, CommandError> {
    let file = FitPolicyFile::load(&policy_path(data_dir))?;
    let recommended = recommend_from_hardware(hw);
    let overrides = FitPolicyOverridesDto {
        max_concurrent_stacks: file.max_concurrent_stacks,
        heavy_start_parallel: file.heavy_start_parallel,
        memory_reserve_mib: file.memory_reserve_mib,
        strict_mode: file.strict_mode,
        auto_hibernate_idle: file.auto_hibernate_idle,
    };
    Ok(merge_effective(recommended, overrides))
}

fn merge_effective(
    recommended: FitPolicyRecommendedDto,
    overrides: FitPolicyOverridesDto,
) -> FitPolicyEffectiveDto {
    let memory_reserve_mib = overrides
        .memory_reserve_mib
        .unwrap_or(recommended.memory_reserve_mib)
        .max(MIN_RESERVE_MIB);
    let max_concurrent_stacks = overrides
        .max_concurrent_stacks
        .unwrap_or(recommended.max_concurrent_stacks)
        .clamp(1, 64);
    let heavy_start_parallel = overrides
        .heavy_start_parallel
        .unwrap_or(recommended.heavy_start_parallel)
        .clamp(1, 4);
    FitPolicyEffectiveDto {
        schema_version: POLICY_SCHEMA.into(),
        max_concurrent_stacks,
        heavy_start_parallel,
        memory_reserve_mib,
        strict_mode: overrides.strict_mode.unwrap_or(recommended.strict_mode),
        auto_hibernate_idle: overrides
            .auto_hibernate_idle
            .unwrap_or(recommended.auto_hibernate_idle),
        overrides,
        recommended,
    }
}

pub fn save_overrides(
    data_dir: &Path,
    hw: &HardwareReport,
    patch: FitPolicyOverridesDto,
    reset_to_recommended: bool,
) -> Result<FitPolicyEffectiveDto, CommandError> {
    let path = policy_path(data_dir);
    if reset_to_recommended {
        let empty = FitPolicyFile {
            schema_version: POLICY_SCHEMA.into(),
            ..FitPolicyFile::default()
        };
        empty.save(&path)?;
        return load_effective(data_dir, hw);
    }
    let mut file = FitPolicyFile::load(&path)?;
    file.schema_version = POLICY_SCHEMA.into();
    if patch.max_concurrent_stacks.is_some() {
        file.max_concurrent_stacks = patch.max_concurrent_stacks;
    }
    if patch.heavy_start_parallel.is_some() {
        file.heavy_start_parallel = patch.heavy_start_parallel;
    }
    if patch.memory_reserve_mib.is_some() {
        file.memory_reserve_mib = patch.memory_reserve_mib;
    }
    if patch.strict_mode.is_some() {
        file.strict_mode = patch.strict_mode;
    }
    if patch.auto_hibernate_idle.is_some() {
        file.auto_hibernate_idle = patch.auto_hibernate_idle;
    }
    // Validate clamps before save (warn-level extremes still allowed after clamp).
    if let Some(v) = file.max_concurrent_stacks {
        file.max_concurrent_stacks = Some(v.clamp(1, 64));
    }
    if let Some(v) = file.heavy_start_parallel {
        file.heavy_start_parallel = Some(v.clamp(1, 4));
    }
    if let Some(v) = file.memory_reserve_mib {
        file.memory_reserve_mib = Some(v.max(MIN_RESERVE_MIB));
    }
    file.save(&path)?;
    load_effective(data_dir, hw)
}

pub fn build_host_profile(
    hw: HardwareReport,
    running_stack_count: u32,
    policy: FitPolicyEffectiveDto,
) -> HostProfileReportDto {
    let remaining = policy
        .max_concurrent_stacks
        .saturating_sub(running_stack_count);
    let capacity_summary = format!(
        "建议最多同时 {} 个环境；当前已运行 {}；剩余预算约 {}；严格模式={}",
        policy.max_concurrent_stacks,
        running_stack_count,
        remaining,
        if policy.strict_mode { "开" } else { "关" }
    );
    HostProfileReportDto {
        os: hw.os.clone(),
        arch: hw.arch.clone(),
        ram_total_mb: hw.ram_total_mb,
        ram_available_mb: hw.ram_available_mb,
        docker_state: hw
            .docker_status
            .as_ref()
            .map(|d| d.state.clone())
            .unwrap_or_else(|| "unknown".into()),
        running_stack_count,
        policy,
        capacity_summary,
        hardware: hw,
    }
}

pub fn evaluate(
    hw: &HardwareReport,
    policy: &FitPolicyEffectiveDto,
    running_stack_count: u32,
    intent: FitIntent,
    req: &FitRequirementDto,
    force: bool,
) -> FitDecisionDto {
    let mut reasons = Vec::new();
    let mut suggested = Vec::new();
    let mut uncertain = hw.ram_total_mb == 0 || hw.ram_available_mb == 0;
    let mut deny = false;
    let mut degrade = false;

    if let Some(os) = req.os.as_deref() {
        if !os.is_empty() && !os_compatible(os, &hw.os) {
            deny = true;
            reasons.push(format!("需要操作系统 {os}，当前为 {}", hw.os));
            suggested.push("请更换匹配的官方包，或在支持该系统的机器上使用。".into());
        }
    }
    if let Some(arch) = req.arch.as_deref() {
        if !arch.is_empty() && !arch.eq_ignore_ascii_case(&hw.arch) {
            deny = true;
            reasons.push(format!("需要架构 {arch}，当前为 {}", hw.arch));
        }
    }
    if req.requires_docker {
        match hw.docker_status.as_ref() {
            Some(d) if d.daemon_reachable => {}
            Some(d) if d.cli_available => {
                deny = true;
                reasons.push(format!("需要 Docker 守护进程，当前状态: {}", d.state));
                suggested.push("请到本机环境启动或安装 Docker。".into());
            }
            _ => {
                deny = true;
                reasons.push("需要 Docker，但本机未检测到可用引擎。".into());
                suggested.push("请到本机环境按引导安装/唤醒 Docker。".into());
                uncertain = uncertain || hw.docker_status.is_none();
            }
        }
    }

    let need_ram = req.min_ram_mb.unwrap_or(0);
    if need_ram > 0 && hw.ram_available_mb < need_ram {
        reasons.push(format!(
            "可用内存 {} MiB 低于需求 {} MiB",
            hw.ram_available_mb, need_ram
        ));
        if hw.ram_available_mb + 512 < need_ram {
            deny = true;
        } else {
            degrade = true;
            suggested.push("可尝试降配运行，或先释放其它环境内存。".into());
        }
        suggested.push("可在本机环境调高限额或关闭严格模式后强制继续。".into());
    }

    let starts_stack = matches!(
        intent,
        FitIntent::EnvUp | FitIntent::DemoRun | FitIntent::TemplateInstantiate
    );
    if starts_stack && running_stack_count >= policy.max_concurrent_stacks {
        deny = true;
        reasons.push(format!(
            "已运行环境数 {} 达到生效上限 {}",
            running_stack_count, policy.max_concurrent_stacks
        ));
        suggested.push("停止闲置环境，或在本机环境提高「最大同时环境数」。".into());
    }

    if hw.ram_available_mb < policy.memory_reserve_mib {
        reasons.push(format!(
            "可用内存 {} MiB 低于生效安全余量 {} MiB",
            hw.ram_available_mb, policy.memory_reserve_mib
        ));
        if starts_stack {
            if policy.strict_mode {
                deny = true;
            } else {
                degrade = true;
            }
            suggested.push("释放内存，或降低安全余量 / 关闭严格模式。".into());
        }
    }

    let outcome = if deny {
        "deny"
    } else if degrade {
        "degrade"
    } else {
        "allow"
    };

    let force_required = outcome == "deny";
    let (outcome, force_applied) = if force_required && force {
        suggested.push("已按用户强制确认继续（可能卡顿或启动失败）。".into());
        ("allow", true)
    } else {
        (outcome, false)
    };

    if reasons.is_empty() {
        reasons.push("本机条件满足当前动作。".into());
    }

    FitDecisionDto {
        outcome: outcome.into(),
        uncertain,
        reasons,
        suggested_actions: suggested,
        force_required: force_required && !force_applied,
        force_applied,
        intent: intent.as_str().into(),
        strict_mode: policy.strict_mode,
        running_stack_count,
        max_concurrent_stacks: policy.max_concurrent_stacks,
    }
}

pub fn decision_to_error(decision: &FitDecisionDto) -> Option<CommandError> {
    if decision.outcome != "deny" {
        return None;
    }
    Some(CommandError {
        code: ErrorCode::ResourceBusy,
        message: decision.reasons.join("；"),
        hint: if decision.force_required {
            format!(
                "{} 也可在本机环境调整限额，或使用 force 确认后重试。",
                decision.suggested_actions.join(" ")
            )
        } else {
            decision.suggested_actions.join(" ")
        },
        retryable: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use wpmmcc_protocol::{DiskSummary, ProxySummary};

    fn sample_hw(ram_total: u32, ram_avail: u32, docker_ok: bool) -> HardwareReport {
        HardwareReport {
            os: "macos".into(),
            arch: "arm64".into(),
            os_version: "14".into(),
            hostname: "test".into(),
            cpu_brand: "test".into(),
            cpu_physical_cores: 8,
            cpu_logical_cores: 8,
            ram_total_mb: ram_total,
            ram_available_mb: ram_avail,
            disks: vec![DiskSummary {
                name: "disk0".into(),
                mount_point: "/".into(),
                total_gb: 500.0,
                available_gb: 200.0,
                low_space_warning: false,
            }],
            tools: vec![],
            proxy: ProxySummary {
                http_proxy: None,
                https_proxy: None,
                no_proxy: None,
            },
            gpus: vec![],
            wsl2_status: None,
            docker_status: Some(wpmmcc_protocol::DockerEngineStatus {
                state: if docker_ok { "ready".into() } else { "missing_daemon".into() },
                cli_available: docker_ok,
                cli_path: None,
                compose_available: docker_ok,
                compose_path: None,
                compose_version: None,
                daemon_reachable: docker_ok,
                active_context: None,
                endpoint: None,
                server_version: None,
                detected_providers: vec![],
                recommended_oss_plan: "none".into(),
                recommended_vm_memory_mb: 4096,
                recommended_vm_cpus: 2,
                cn_registry_mirrors: vec![],
                native_os_boundaries: vec![],
                summary: "test".into(),
            }),
            recommendations: vec![],
        }
    }

    #[test]
    fn recommend_scales_with_ram_and_user_override_wins() {
        let hw = sample_hw(32_768, 20_000, true);
        let rec = recommend_from_hardware(&hw);
        assert!(rec.max_concurrent_stacks >= 2);
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-fit-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::create_dir_all(&dir);
        let eff = save_overrides(
            &dir,
            &hw,
            FitPolicyOverridesDto {
                max_concurrent_stacks: Some(12),
                heavy_start_parallel: None,
                memory_reserve_mib: None,
                strict_mode: Some(false),
                auto_hibernate_idle: None,
            },
            false,
        )
        .unwrap();
        assert_eq!(eff.max_concurrent_stacks, 12);
        assert!(!eff.strict_mode);
        let reset = save_overrides(&dir, &hw, FitPolicyOverridesDto::default(), true).unwrap();
        assert_eq!(reset.max_concurrent_stacks, rec.max_concurrent_stacks);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn evaluate_denies_over_capacity_but_force_allows() {
        let hw = sample_hw(8192, 6000, true);
        let policy = merge_effective(
            recommend_from_hardware(&hw),
            FitPolicyOverridesDto {
                max_concurrent_stacks: Some(1),
                ..FitPolicyOverridesDto::default()
            },
        );
        let d = evaluate(
            &hw,
            &policy,
            1,
            FitIntent::EnvUp,
            &FitRequirementDto {
                requires_docker: true,
                min_ram_mb: Some(1024),
                os: None,
                arch: None,
                requires_agents: vec![],
            },
            false,
        );
        assert_eq!(d.outcome, "deny");
        assert!(d.force_required);
        let forced = evaluate(
            &hw,
            &policy,
            1,
            FitIntent::EnvUp,
            &FitRequirementDto {
                requires_docker: true,
                min_ram_mb: Some(1024),
                os: None,
                arch: None,
                requires_agents: vec![],
            },
            true,
        );
        assert_eq!(forced.outcome, "allow");
        assert!(forced.force_applied);
    }

    #[test]
    fn evaluate_blocks_wrong_os_for_skill() {
        let hw = sample_hw(8192, 6000, true);
        let policy = merge_effective(recommend_from_hardware(&hw), FitPolicyOverridesDto::default());
        let d = evaluate(
            &hw,
            &policy,
            0,
            FitIntent::SkillImport,
            &FitRequirementDto {
                requires_docker: false,
                min_ram_mb: None,
                os: Some("windows".into()),
                arch: None,
                requires_agents: vec![],
            },
            false,
        );
        assert_eq!(d.outcome, "deny");
    }
}
