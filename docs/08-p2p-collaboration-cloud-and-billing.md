# 文档 08：P2P 共享协同、轻云端控制面与计量中转架构

| 文档属性 | 内容 |
|---|---|
| **文档编号** | `DOC-08`（对应文件名 `08-p2p-collaboration-cloud-and-billing.md`） |
| **版本状态** | `v1.0.0` · 正式立项基线 |
| **上游依赖文档** | [01-business-architecture-and-commercialization.md](./01-business-architecture-and-commercialization.md), [02-technical-architecture-and-oss-compliance.md](./02-technical-architecture-and-oss-compliance.md), [04-template-standard-and-acl-ecosystem.md](./04-template-standard-and-acl-ecosystem.md), [05-unified-control-plane-cli-mcp-protocol.md](./05-unified-control-plane-cli-mcp-protocol.md), [07-ui-ux-and-domain-adaptive-interaction.md](./07-ui-ux-and-domain-adaptive-interaction.md) |
| **下游关联文档** | [10-qa-sre-dogfooding-and-roadmap.md](./10-qa-sre-dogfooding-and-roadmap.md) |
| **对应工程模块** | `crates/p2p-sync`, `apps/cloud-api`, `apps/relay-server`, `apps/web-portal` |

---

## 一、双维项目管理与网络协同总览

`wpmmcc-dev` 将项目管理明确分为两个维度：
* **维度一（本地单机管理 · 免费免登录）**：完全本地运行，覆盖项目初始化、规范、看板、测试预览、Issue 与打包导出。
* **维度二（共享项目 P2P 协同 · $15/年付费会员）**：单个付费会员合计可创建或加入最多 **100 个**共享项目，每个共享项目最多 **5 名成员**（成员均须为有效付费会员）。

```mermaid
flowchart LR
    Owner["项目 Owner (小白 · 付费会员)"]
    Collab["协作者 (高手 · 付费会员)"]
    Cloud["cloud-api 轻云端控制面\n(配额/身份/信令目录 · 零代码存储)"]
    Relay["app-relay 计量中转集群\n(基于 iroh-relay · 票据鉴权 · 10Mbps · 1TB)"]

    Owner <==>|"1. 优先直连 (免费不限速)：\nmDNS 局域网 -> IPv6 直连 -> QUIC UDP 打洞"| Collab
    Owner -.->|"2. 对称 NAT 兜底：E2EE 加密流量"| Relay
    Relay -.->|"最高 10 Mbps · 扣除流量包"| Collab
    Owner ---|"交换在线 NodeId 与中转票据"| Cloud
    Collab ---|"交换在线 NodeId 与中转票据"| Cloud
```

---

## 二、`iroh` 用户态 QUIC P2P 协同引擎（`crates/p2p-sync`）

选用纯 Rust 开源协议栈 **`iroh`（MIT/Apache-2.0）** 而非基于虚拟网卡（TUN）的组网方案，核心优势在于：
1. **零管理员权限 & 不冲突代理软件**：纯用户态 QUIC 协议跑在普通应用进程内，绝不安装系统虚拟网卡，彻底避免与小白电脑上的 Clash、v2rayN、公司 VPN 冲突。
2. **默认全程端到端加密（E2EE）**：每个客户端设备拥有独立的 Ed25519 身份私钥（映射为 `NodeId`），基于 TLS 1.3 QUIC 双向认证与端侧加密；**即便数据包经过官方中转服务器，官网也完全解密不了项目代码与消息内容**。
3. **智能路径择优切换**：建链时并发探测 `局域网 mDNS → IPv6 直连 → NAT UDP 打洞 → 官方中转兜底`；一旦直连通道打通即无感切换，立刻停止消耗官方中转流量。

---

## 三、两种核心共享协同模式（业务与安全协议）

### 模式 A：远程协助配置（Live Assist）
* **典型场景**：小白本机环境跑不起来、端口冲突或不会配置，邀请付费协作者连入帮忙诊断、修改 `workspace.toml`、`constitution.md` 或 `run.json`、查看脱敏日志。
* **交互与安全铁律**：
  * 协作者权限分三级：`只读诊断`（看硬件报告、环境健康灯与脱敏日志）、`配置协助`（提议修改 `workspace.toml` / `run.json` / 规范）、`受控协助`（可请求协助执行环境排查命令）。
  * **L3 人类现场授权红线**：任何涉及在小白本机执行环境命令（`env.exec`）或修改本地设置的操作，**小白桌面端必须弹出确认框并点击「允许本次」**，超时或拒绝立刻拦截；远程通道**物理屏蔽读取真实 `.env` 明文密钥**，防止演变为远程控制木马。

### 模式 B：拉取到本地处理再同步回传（Pull → Local → Sync Back）
* **典型场景**：高手把小白的项目拉回自己电脑，调用本地最强 Agent 工具与算力快速开发/修完 Bug，再把修改同步回给小白验收。
* **技术传输链路**：
  1. 增量传输采用 **`iroh-blobs`（BLAKE3 校验断点续传）+ `gitoxide (gix)` 差异包 + `zstd` 压缩**。
  2. 强制经过 **`.syncignore` 与跨端规范化引擎**：自动过滤 `node_modules/`、`.venv/`、`target/`、数据库卷和大模型权重；同步过程自动统一 POSIX 路径与 LF 换行符（解决 Windows 与 macOS 成员协同时的换行符污染）。
  3. 协作者本机自动按 `workspace.toml` 还原同款隔离环境，本地调通自测后点「回传变更」。
  4. **绝不暴力覆盖小白本地工作区**：回传数据包到达小白电脑时，先自动触发 `gix` **影子时光机快照**，再在桌面端弹出可视化变更预览（「xxx 回传了 5 个文件改动与修复说明」），小白点击「应用并预览」后直接在本地测试，不满意一键瞬时回滚。同步默认排除 `.env` 文件（若确需同步测试密钥，须 Owner 显式勾选走单独 E2EE 临时信道）。

---

## 四、官方商业计量中转集群（`apps/relay-server`）

由于原生 `iroh-relay` 只做基础无状态转发，我们基于 MIT/Apache-2.0 的 `iroh-relay` 源码封装独立服务 `app-relay`，落盘以下 3 项商业化计费与限速机制：

1. **短时效签名票据准入（防白嫖代理）**：
   * 客户端仅在直连失败需要走中转时，向 `cloud-api` 申请有效期 **10 分钟** 的 `RelayTicket`（含 `user_id`、`shared_project_id`、`node_id`、`max_bps = 10_000_000`、`remaining_bytes` 与服务端 Ed25519 签名）。
   * `app-relay` 离线验签通过后才建立转发流，彻底防止外部扫描器或非共享成员蹭流量。
2. **单流/单户 10 Mbps 令牌桶限速**：
   * 在中转数据包转发循环内挂载令牌桶整形器（Token Bucket），将单用户中转通道峰值带宽严格控制在 **10 Mbps（1.25 MB/s）**。
3. **30 秒批量字节计量与精准扣账**：
   * `app-relay` 在内存中实时累计每个 `user_id` 的实际转发字节数，每 30 秒及会话结束时通过幂等事件 ID 上报至 `cloud-api`（Redis 原子扣减 + PostgreSQL 账本异步对账）。
   * 每个付费会员默认赠送 **1 TB** 中转额度（随会员年周期重置），耗尽时在桌面端清晰提醒，引导购买 **$3 / 1 TB** 流量包（购买的流量包可保留跨期有效）；额度为 0 时仅关闭中转隧道，**P2P 直连协同依然永久免费畅通**。

---

## 五、轻云端商业控制面（`apps/cloud-api` & `apps/web-portal`）

云端服务端保持极轻、无代码留存设计，显著降低运维与合规压力：

* **技术栈**：`Rust Axum` + `PostgreSQL` + `Redis` + 对象存储 CDN（海外 Cloudflare R2 + 国内低成本对象存储）。
* **核心职责**：
  1. **官网统一登录与 DeepLink 桌面授权**：免费用户本地免登录；点击使用付费模板或开启 P2P 共享时唤起浏览器官网登录（邮箱 / 微信 / GitHub / Google OAuth），支付对接海外 **Stripe / Paddle** 与国内 **支付宝 / 微信支付**，回调 DeepLink 将签名令牌安全存入客户端 OS `keyring`。
  2. **配额仲裁器**：硬性执行会员期限检查、`published_templates ≤ 100`、`shared_projects ≤ 100`、`project_members ≤ 5`、设备并发限额（限制单账号同时活跃 **3–5 台**设备防拼号共享）及中转流量校验。
  3. **极轻 P2P 信令目录（Rendezvous）**：仅帮同一共享项目内已认证的最多 5 名在线成员交换当前 `NodeId` 地址向量，**永不持久化用户业务源码**。
  4. **双轨资产与中转节点调度**：提供 `mirrors.json`、`agent-adapters.json` 与桌面端更新清单分发；依据区域网络策略优先调度低成本高性价比亚太/欧美中转边缘节点，结合 IPv6 高直连率严格守住单位经济模型健康度。
