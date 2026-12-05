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
* **技术传输链路与三向同步安全**：
  1. 增量传输采用 **`iroh-blobs`（BLAKE3 校验断点续传）+ 统一三向同步规划器 + `zstd` 压缩**；`diff` 与 `apply` 共享同一规划器，接收端强校验 **`base_manifest_blake3` 因果血缘**（不同源或无基线全量包遇内容差异保留冲突副本而不静默覆盖，`I01`），并支持本地删除保护（`F-02`）、大小写重命名中转（`H01`）、文件↔目录互转（`H02`/`G02`）与全量兜底有限 **tombstone 日志**（`F-03`）。
  2. 强制经过 **团队共享 `.syncignore` 与跨端规范化引擎**：自动过滤 `node_modules/`、`.venv/`、`target/`、数据库卷和大模型权重；新增忽略规则走 `untracked.json` 停跟元数据而绝不进入 `deleted.json`，且接收端受本地 `.syncignore` 保护（`G01`/`H03`）；同步过程自动统一 POSIX 路径与 LF 换行符。
  3. 协作者本机自动按 `workspace.toml` 还原同款隔离环境，本地调通自测后点「回传变更」（桌面端支持显式切换增量/全量打包）。
  4. **绝不暴力覆盖小白本地工作区**：回传数据包到达小白电脑时，先自动触发增量 **Delta 安全快照**（`scope: "delta"`，记录 `paths_to_delete_on_restore`），再在桌面端弹出可视化变更预览，小白点击「应用并预览」后直接在本地测试，不满意一键瞬时回滚；若本地同步基线或收件箱持久化失败，**严禁上报云端摘要**，必须返回结构化错误与 `safety_checkpoint_id`（`F-04`/`K21`）。同步默认排除 `.env` 文件（若确需同步测试密钥，须 Owner 显式勾选走单独 E2EE 临时信道）。

---

## 四、官方商业计量中转集群（`apps/relay-server`）

由于原生 `iroh-relay` 只做基础无状态转发，我们基于 MIT/Apache-2.0 的 `iroh-relay` 源码封装独立服务 `app-relay`，落盘以下商业化计费、限速与容错机制：

1. **短时效签名票据与按大小预留（防白嫖与防超额）**：
   * 客户端仅在直连失败需要走中转时，按实际传输体量向 `cloud-api` 申请有效期 **10 分钟** 的 `RelayTicket`（含 `user_id`、`shared_project_id`、`node_id`、`max_bps = 10_000_000`、`remaining_bytes` 与服务端 Ed25519 签名），服务端强制单次预留硬上限（`F-05`）；若因并发预留触发 `402`，客户端自动释放旧预留并续票。
   * `app-relay` 离线验签通过后才建立转发流，彻底防止外部扫描器或非共享成员蹭流量；运维端点 `/v1/relay/flush` 与 `/v1/relay/stats` 强制内部鉴权。
2. **单流/单户 10 Mbps 令牌桶限速**：
   * 在中转数据包转发循环内挂载令牌桶整形器（Token Bucket），将单用户中转通道峰值带宽严格控制在 **10 Mbps（1.25 MB/s）**。
3. **持久化围栏账本、30 秒批量计量与串行年费周期 1 TB 额度（`N-02` / `K01`）**：
   * **持久化账本与重启对账（`N-02`）**：`app-relay` 持久化稳定 `ledger_id`，每次启动递增单调 `fencing_epoch` 并加 `flock` 独占锁，重启启动期优先完成 `relay_usage_outbox` 对账后再对外放流；正常运行时每 30 秒及会话结束时通过幂等事件 ID 上报至 `cloud-api`。
   * **串行年费周期窗口 `[start_i, end_i)` 1 TB 赠送额度（`K01`）**：每个付费会员的赠送 **1 TB** 中转额度严格按串行年费授予周期窗口 `[start_i, end_i)` 独立计算与重置——
     * 赠送额度**不跨年累积**，周期到期后自动失效；
     * 用户提前续费时，新周期顺延衔接 `[end_i, end_{i+1})`，完整保护当前周期剩余赠送额度；
     * 若后续退订/退款某笔续费订单，仅精准撤销对应周期窗口，不误伤当期仍有效的赠送额度；
     * 另行购买的 **$3 / 1 TB** 增值流量包（`quota_topup_batches`）独立于年费赠送窗口并保持跨期有效；额度耗尽时仅关闭中转隧道，**P2P 直连协同依然永久免费畅通**。

---

## 五、轻云端商业控制面（`apps/cloud-api` & `apps/web-portal`）

云端服务端保持极轻、无代码留存设计，显著降低运维与合规压力：

* **技术栈**：`Rust Axum` + `PostgreSQL 16`（兼容开发/测试 SQLite 双存储）+ 对象存储 CDN（海外 Cloudflare R2 + 国内低成本对象存储）。
* **核心职责与安全契约**：
  1. **桌面回环 HTTP + PKCE + 60s 一次性换取码登录与安全登出（`B5` / `K30` / `K28`）**：
     * 免费用户本地免登录；点击使用付费模板或开启 P2P 共享时，桌面端启动 **`127.0.0.1` 随机端口单次 HTTP 回调监听 + PKCE（`S256`）**，浏览器官网登录后仅向桌面回传 **60 秒有效的一次性换取码**（并保留**换取码手动粘贴兜底**），桌面端向 `cloud-api` 核销换取**独立桌面设备会话**（与网页端会话互相隔离）。
     * 收紧旧版 `wpmmcc://` 回调，禁止无确认自动登录与 URL 明文 Token；桌面端写入会话前必须经 `ConfirmL3Modal` 明确展示目标 `api_url` 并先验证 `GET /v1/me` 成功再落盘。
     * **安全登出（`POST /v1/auth/logout` · SQLite + PG 双实现）**：仅吊销当前桌面设备会话而不踢出网页端；`cloud.logout` 先吊销服务端会话再调用 `delete_account_secret` 真实删除本地钥匙串/凭证并**严格传播本地清理错误**（绝不用 `let _ =` 吞错，`K28`）；离线登出时先清本地凭证并返回结构化告警。`optional_cloud_token` 严格校验 `cloud-session.json` 存在且 `api_base_url` 匹配；`web-portal` 将 Token 绑定至签发 `apiBase`，修改 `apiBase` 须显式确认并先清空旧 Token。
     * **官方 API 白名单与内置模板仓 Ed25519 根公钥（`B5`）**：默认仅放行官方 HTTPS API（`api.wpmmcc.dev`），使用自定义 HTTPS API 须在设置中显式开启开关并通过确认弹窗；客户端内置官方模板仓 Ed25519 根公钥，对非官方仓**禁用静默 TOFU**（信任缓存 `trusted-template-registries.json` 损坏时返回 `ErrorCode::CorruptTrustStore` 阻断安装）。
  2. **共享项目严格邀请同意制与防枚举（`K29`）**：
     * **废除直加成员**：旧端点 `POST /v1/shared-projects/{id}/members` 返回 **`410 Gone`**，任何协作者必须经本人显式同意邀请方可加入共享项目。
     * **完整邀请收件箱闭环**：提供 `POST /v1/shared-projects/{id}/invitations`（发起邀请）、`GET /v1/shared-projects/invitations`（Web Portal 与桌面端“我的邀请”收件箱）、`POST /v1/shared-projects/invitations/accept`（接受）及 **`POST /v1/shared-projects/invitations/{id}/decline`**（显式拒绝）。
     * **严格防枚举与频控**：对未注册、未付费或已禁用账号发起邀请时统一返回相同的**脱敏受理提示**，绝不泄露目标邮箱注册状态或会员身份；叠加每用户每小时邀请频控及单项目/单用户待处理邀请数量上限。
  3. **配额仲裁器与模板授权安全（`K02` / `K03`）**：
     * 硬性执行会员期限检查、`published_templates ≤ 100`、`shared_projects ≤ 100`、`project_members ≤ 5`、设备并发限额（单账号同时活跃 **3–5 台**设备防拼号共享）及中转流量校验；支付对接海外 **Stripe** 与国内 **支付宝 RSA2 / 微信支付 v3**。
     * **模板邀请码幂等兑换（`K02`）**：同事务内先检调用方是否已持有该模板有效授权，重复兑换幂等返回 `200`（`already_granted: true`）而不重复扣减邀请码次数。
     * **模板授权 Webhook 独立密钥与防重放（`K03`）**：`POST /v1/templates/{id}/grants/webhook` 强制使用独立环境变量 **`WPMMCC_GRANT_WEBHOOK_HMAC_SECRET`**（与计费/内部 HMAC 密钥物理隔离），签名规范严格绑定 **`(template_id, timestamp, nonce, body)`**，校验时间戳窗口并在 SQLite + PostgreSQL 持久 replay 表拦截重放与跨模板签名复用。
  4. **极轻 P2P 信令目录（Rendezvous）与双轨资产调度**：
     * 仅帮同一共享项目内已认证的最多 5 名在线成员交换当前 `NodeId` 地址向量，**永不持久化用户业务源码**。
     * 提供 Ed25519 签名的 `mirrors.json`、`agent-adapters.json` 与桌面端更新清单分发；依据区域网络策略优先调度低成本高性价比亚太/欧美中转边缘节点，结合 IPv6 高直连率严格守住单位经济模型健康度。

---

## 六、现行协议实现口径说明与独立合作体验演进（2026-12-05）

> **现行网络实现诚实校准**：截至当前工程基线，`crates/p2p-sync` 与 `apps/relay-server` 实际采用**自研纯 Rust Ed25519 身份签名 + ChaCha20-Poly1305 E2EE + TCP/UDP 直连与自建分片中继协议**（非上文早先立项阶段表述的第三方 `iroh` 栈），核心 E2EE 与 10Mbps / 1TB 计量边界保持一致，详见 [DOC-10](./10-qa-sre-dogfooding-and-roadmap.md) 与 [DOC-11](./11-public-beta-readiness-and-iteration-plan.md)。

* **面向小白独立合作用户的 W8 协同增强规划（详见 [架构 17](./architecture/17-installer-layout-collab-analysis-and-iteration-plan.md)）**：针对“甲方小白 + 乙方外部协作者/导师（各自独立机器、付费共享）”的常见卡点，规划新增 `p2p.env_check`（对比本地缺失 Keyring 密钥键名与 Docker 镜像就绪度，零明文传递）、「业务代码 / 容器配方 / 规范单据」分组同步变更阅览室，以及任务看板指派指纹复制，打通“拉下来就能跑、改完推回去敢点应用、不满意一键还原”的独立合作闭环。
