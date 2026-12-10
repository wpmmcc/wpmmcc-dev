//! Shared failure-stage + recovery CTA mapping for UI and CLI (P0 failure recovery).

use serde::{Deserialize, Serialize};

/// Coarse stage labels used in demo / env.up failure surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureStage {
    Engine,
    Image,
    Port,
    Health,
    Fit,
    Mirror,
    Unknown,
}

impl FailureStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Engine => "engine",
            Self::Image => "image",
            Self::Port => "port",
            Self::Health => "health",
            Self::Fit => "fit",
            Self::Mirror => "mirror",
            Self::Unknown => "unknown",
        }
    }
}

/// One actionable next step (stable id for UI buttons / CLI hints).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryAction {
    OpenDocker,
    SwitchMirror,
    FreePort,
    RetrySameId,
    ReduceLoad,
    CheckHealth,
    None,
}

impl RecoveryAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenDocker => "open_docker",
            Self::SwitchMirror => "switch_mirror",
            Self::FreePort => "free_port",
            Self::RetrySameId => "retry_same_id",
            Self::ReduceLoad => "reduce_load",
            Self::CheckHealth => "check_health",
            Self::None => "none",
        }
    }

    pub fn hint_zh(self) -> &'static str {
        match self {
            Self::OpenDocker => "请先启动 Docker Desktop / Engine，再重试同一演示。",
            Self::SwitchMirror => "镜像拉取失败：到「本机 → 镜像」切换地区预设或探测镜像后重试。",
            Self::FreePort => "端口冲突：停止占用端口的演示/项目，或换端口后重试。",
            Self::RetrySameId => "可对同一运行 ID 重试，避免留下重复栈。",
            Self::ReduceLoad => "本机容量不足：停止其他演示，或在容量页放宽/等待后再试。",
            Self::CheckHealth => "服务已启动但业务入口未就绪：查看日志并等待健康检查通过。",
            Self::None => "请根据详情排查后重试。",
        }
    }

    pub fn hint_en(self) -> &'static str {
        match self {
            Self::OpenDocker => "Start Docker Desktop / Engine, then retry the same demo.",
            Self::SwitchMirror => "Image pull failed: switch mirror preset under Machine → mirrors, then retry.",
            Self::FreePort => "Port conflict: stop the conflicting demo/project or free the port, then retry.",
            Self::RetrySameId => "Retry the same run id to avoid duplicate stacks.",
            Self::ReduceLoad => "Host capacity low: stop other demos, relax Fit limits, or wait and retry.",
            Self::CheckHealth => "Process is up but the business entry is not ready: check logs and wait for health.",
            Self::None => "Inspect the detail, then retry.",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryCta {
    pub stage: String,
    pub action: String,
    pub hint: String,
}

/// Classify a free-text status_detail / error message into stage + recovery CTA.
pub fn classify_failure_detail(detail: &str) -> RecoveryCta {
    let lower = detail.to_ascii_lowercase();
    let (stage, action) = if lower.contains("docker")
        || lower.contains("engine")
        || lower.contains("不可用")
        || lower.contains("unavailable")
        || lower.contains("daemon")
    {
        (FailureStage::Engine, RecoveryAction::OpenDocker)
    } else if lower.contains("mirror")
        || lower.contains("镜像源")
        || lower.contains("registry")
        || lower.contains("pull") && (lower.contains("fail") || lower.contains("timeout") || lower.contains("denied"))
    {
        (FailureStage::Mirror, RecoveryAction::SwitchMirror)
    } else if lower.contains("image")
        || lower.contains("镜像")
        || lower.contains("manifest")
        || lower.contains("digest")
    {
        (FailureStage::Image, RecoveryAction::SwitchMirror)
    } else if lower.contains("port")
        || lower.contains("端口")
        || lower.contains("address already in use")
        || lower.contains("bind")
    {
        (FailureStage::Port, RecoveryAction::FreePort)
    } else if lower.contains("fit")
        || lower.contains("capacity")
        || lower.contains("容量")
        || lower.contains("concurrent")
        || lower.contains("memory") && lower.contains("deny")
    {
        (FailureStage::Fit, RecoveryAction::ReduceLoad)
    } else if lower.contains("health")
        || lower.contains("健康")
        || lower.contains("preview")
        || lower.contains("timeout")
    {
        (FailureStage::Health, RecoveryAction::CheckHealth)
    } else {
        (FailureStage::Unknown, RecoveryAction::RetrySameId)
    };

    RecoveryCta {
        stage: stage.as_str().to_string(),
        action: action.as_str().to_string(),
        hint: action.hint_zh().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_docker_blocked() {
        let c = classify_failure_detail("演示需要 Docker Engine，当前不可用（blocked）");
        assert_eq!(c.stage, "engine");
        assert_eq!(c.action, "open_docker");
    }

    #[test]
    fn classifies_port_conflict() {
        let c = classify_failure_detail("port 8080 address already in use");
        assert_eq!(c.stage, "port");
        assert_eq!(c.action, "free_port");
    }

    #[test]
    fn classifies_mirror_pull_timeout() {
        let c = classify_failure_detail("registry mirror pull failed: timeout");
        assert_eq!(c.stage, "mirror");
        assert_eq!(c.action, "switch_mirror");
    }

    #[test]
    fn classifies_fit_capacity_deny() {
        let c = classify_failure_detail("Fit capacity deny: concurrent stacks exceeded");
        assert_eq!(c.stage, "fit");
        assert_eq!(c.action, "reduce_load");
    }

    #[test]
    fn classifies_health_preview_timeout() {
        let c = classify_failure_detail("preview health check timeout");
        assert_eq!(c.stage, "health");
        assert_eq!(c.action, "check_health");
    }
}
