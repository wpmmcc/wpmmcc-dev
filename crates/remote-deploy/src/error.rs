//! Structured error types & machine-readable semantic error codes for remote deployment (`ARCH-18`).

use thiserror::Error;
use wpmmcc_pm_engine::PmError;
use wpmmcc_protocol::ErrorCode;

#[derive(Debug, Error)]
pub enum RemoteDeployError {
    #[error("参数无效: {0}")]
    InvalidParam(String),
    #[error("未找到目标或配置: {0}")]
    NotFound(String),
    #[error("版本冲突: {0}")]
    VersionConflict(String),
    #[error("系统钥匙串不可用或已锁定: {0}")]
    KeyringUnavailable(String),
    #[error("远端主机 SSH 指纹不匹配（已阻断防中间人攻击）: {0}")]
    HostKeyMismatch(String),
    /// Observed host key during KEX but refused authentication because no pin is stored (T11 / TA-04).
    #[error(
        "远端主机尚未钉扎 SSH 指纹（已阻断认证；观测到 `{observed_sha256}`，请人工核对后写入目标记录）"
    )]
    HostKeyNotPinned { observed_sha256: String },
    #[error("远端认证失败（SSH 密钥或面板凭据被拒绝）: {0}")]
    AuthFailed(String),
    #[error("远端服务器未安装或未启动 Docker 引擎: {0}")]
    DockerMissing(String),
    #[error("第三方服务器面板拦截了当前出口 IP（请检查面板 API IP 白名单）: {0}")]
    PanelIpWhitelistBlocked(String),
    #[error("多机服务依赖拓扑存在循环依赖: {0}")]
    TopologyCycle(String),
    #[error("安全规则拦截: {0}")]
    SecurityBlocked(String),
    #[error("远端部署或连接失败: {0}")]
    ExecutionFailed(String),
    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON 序列化/解析失败: {0}")]
    Json(#[from] serde_json::Error),
    #[error("HTTP 客户端错误: {0}")]
    Http(#[from] reqwest::Error),
}

impl From<PmError> for RemoteDeployError {
    fn from(err: PmError) -> Self {
        match err {
            PmError::KeyringUnavailable(msg) => Self::KeyringUnavailable(msg),
            PmError::SecurityBlocked(msg) | PmError::SecretDetected(msg) => {
                Self::SecurityBlocked(msg)
            }
            PmError::InvalidParam(msg) => Self::InvalidParam(msg),
            PmError::NotFound(msg) => Self::NotFound(msg),
            other => Self::ExecutionFailed(other.to_string()),
        }
    }
}

impl RemoteDeployError {
    /// Map into canonical protocol `ErrorCode` for desktop UI i18n and Agent self-healing.
    pub fn protocol_error_code(&self) -> ErrorCode {
        match self {
            Self::InvalidParam(_) => ErrorCode::InvalidParams,
            Self::NotFound(_) => ErrorCode::InvalidParams,
            Self::VersionConflict(_) => ErrorCode::VersionConflict,
            Self::KeyringUnavailable(_) => ErrorCode::KeyringUnavailable,
            Self::HostKeyMismatch(_) => ErrorCode::RemoteHostKeyMismatch,
            // First-trust gate: human must confirm fingerprint before any auth (T11).
            Self::HostKeyNotPinned { .. } => ErrorCode::ValidationFailed,
            Self::AuthFailed(_) => ErrorCode::RemoteAuthFailed,
            Self::DockerMissing(_) => ErrorCode::RemoteDockerMissing,
            Self::PanelIpWhitelistBlocked(_) => ErrorCode::PanelIpWhitelistBlocked,
            Self::TopologyCycle(_) => ErrorCode::TopologyCycleDetected,
            Self::SecurityBlocked(_) => ErrorCode::GuardrailPathOutOfSandbox,
            Self::ExecutionFailed(_) | Self::Io(_) | Self::Json(_) | Self::Http(_) => {
                ErrorCode::EnvUnavailable
            }
        }
    }

    /// Actionable human / AI Agent remediation hint in plain Chinese.
    pub fn remediation_hint(&self) -> &'static str {
        match self {
            Self::KeyringUnavailable(_) => {
                "请先解锁宿主机 OS 钥匙串；或在受限环境显式设置 WPMMCC_SECRET_BACKEND=file。"
            }
            Self::HostKeyMismatch(_) => {
                "若服务器重装过系统导致 SSH 公钥变更，请由人类用户在桌面端重新核对 SHA256 指纹后更新目标主机记录。"
            }
            Self::HostKeyNotPinned { .. } => {
                "请由人类用户在桌面端核对观测到的 SHA256 指纹，确认无误后写入目标主机记录，再重新探测或部署。"
            }
            Self::AuthFailed(_) => {
                "请由人类用户在桌面端检查目标服务器的 SSH 私钥/密码或面板 API Token 是否过期。"
            }
            Self::DockerMissing(_) => {
                "可在目标机安装 Docker Compose v2，或改用轻量原生非容器方案（direct_ssh_native）。"
            }
            Self::PanelIpWhitelistBlocked(_) => {
                "请登录宝塔/aaPanel 后台「面板设置 -> API 接口」，将本机公网出口 IP 加入白名单后重试。"
            }
            Self::TopologyCycle(_) => {
                "请调整服务间的 depends_on 关系，消除环形依赖后重新提交方案。"
            }
            Self::VersionConflict(_) => {
                "远端部署方案已被并发修改，请先运行 `wpmmcc-dev remote plan show` 获取最新 revision。"
            }
            Self::InvalidParam(_) | Self::NotFound(_) | Self::SecurityBlocked(_) => {
                "请检查目标 ID、配置字段及安全沙箱路径约束。"
            }
            Self::ExecutionFailed(_) | Self::Io(_) | Self::Json(_) | Self::Http(_) => {
                "可使用 `wpmmcc-dev remote logs` 与 `wpmmcc-dev remote probe` 查看脱敏日志与连通性诊断。"
            }
        }
    }
}
