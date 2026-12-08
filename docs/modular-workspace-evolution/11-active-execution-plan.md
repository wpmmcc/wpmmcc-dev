# 11 · 主动执行计划（连续推进）

[总览](README.md) · [任务单](08-execution-backlog.md) · [测试架构](09-test-architecture-and-environments.md) · [安全修复](10-template-market-container-agent-security.md)

**状态：** 2026-12-08 起按本表连续实施。基线提交 `02da5fa`；工作区另有未提交的 `pm-engine` 签名降级拦截与 batch2 脚本偏好 release。  
**原则：** 先 D1 本地可用 → D2 Agent 受控 → D3 可选真实交付；H01–H04 P0 未关前，第三方模板不得对外一键跑；实验室结果在 Q05 加固前不计入 T12。

## 1. 交付批次与依赖

| 批 | 任务 | 目标评审点 | 过关门槛（摘要） |
|---|---|---|---|
| **B0** | **T00 + Q01** | M0 锁基线 | 冻结候选/Profile/模板类型；统一证据 JSON + 脱敏检查；区分历史审计 / 最新源码 / 当前复验 |
| **B1a** | **H01 + H03 + H04(P0 规范化)** | 安全闸门（并行） | CLI 不可伪造授信；Compose 特权键拒绝；路径规范化+碰撞+大小写排除一致 |
| **B1b** | **T01 / T03 / T04 + Q02 / Q06** | M0→M2 地基 | 宿主租约对账；镜像缓存/摘要；工作台读模型；故障替身；并发挂起复现与定位 |
| **B2** | **T02 / T05 + Q07 + H02** | M2 容量与演示包 | 操作恢复/幂等；两款官方演示包；macOS 操作者矩阵；信任根路径绑定 |
| **B3** | **T06** | M2 首个可感增量 | 运行演示 → 回环预览 → 转正式项目；清理演示不动项目 |
| **B4** | **T07 + T08** | D1 收口 | 无 Agent 主线+设置；CLI/UI 同一语义 |
| **B5** | **T09 / T11 + Q03 / Q04** | D2 准备 / M3 登记 | 共编复验；服务器登记检查；本地 sshd 靶机；真实钥匙串冒烟 |
| **B6** | **T10 + T13** | D2 封版合票 | 四域 MCP 11/0；平台/发行证据与标签一致 |
| **B7** | **Q05 + T12** | D3 | 实验室加固后，单测机 Direct SSH 部署+回滚计入证据 |
| **B8** | **T14 / T15 + Q08 + H05–H08** | P1 扩大 | 用户对照、独立环境、摘要自动化、云端/注册表/镜像供应链 |

## 2. 本机执行约束

- 同一台 Mac **禁止**并行 `batch2` 与 `beginner`（会卡 `__owner`，见 Q06）。
- Prefer `release/` 二进制做操作者证据；开发构建仅用于契约回归。
- 实验室口令只在 Keychain；仓内证据只用主机代号，禁止公网 IP/凭据/用户家目录路径。
- 每条关闭证据必须带：候选 SHA、R0–R4 级别、环境代号、结果、限制、复验命令（见 Q01）。

## 3. B0 冻结内容（T00）

| 项 | 值 |
|---|---|
| 候选源码 SHA | `02da5fae51cf666284c8adef53ca4ae936200a8f` |
| 分支 | `test/compose-inventory-runner` |
| 演示模板类型 | 轻量 Web；应用+DB（正式包在 T05 钉版本） |
| 安全测试 Profile | 隔离 HOME 夹具（`WPMMCC_SECRET_BACKEND=file`）+ 本机操作者 Profile（Keychain） |
| 宿主 | macOS 14.8.9 / x86_64 / Docker Engine 29.5.2（Colima） |
| 历史实验室 | R0 记录见仓外或脱敏摘要；**不**顶替 R3/T12 |
| 已知债务（基线时） | docker.sock 666、明文 HTTP、口令 SSH → **Q05 已过**；并发挂起 → **Q06 已过**；余项见 §5 |

## 4. 进度板

| 批 | 状态 | 证据入口 |
|---|---|---|
| B0 | **完成** | `evidence/t00-baseline.json` · `evidence/schema.json` · `scripts/evidence_manifest.py` · sample-* |
| B1a | **完成（P0 + IMP-05）** | `evidence/h01` · `h02` · `h03` · `h04` · **`h04-imp05-managed-paths`**（H03 人审例外 / H04 IMP-06+ 仍待） |
| B1b | **完成（首片+CLI+概览 UI）** | T01 · T03 · T04 · Q02 · Q06；T04 读模型+Desktop 概览 `AssociatedResourcesPanel`（同 CLI 投影字段）+`project.resources.list` CLI（`projects resources` / `associated list`，CLI-only，MCP 11/0）；**UI 概览面板已有 / 独立工作台导航与服务器页仍延后** |
| B2 | **完成（首片）** | T02 · T05 · Q07 矩阵桩 |
| B3 | **完成（二片）** | T06 demo.run/stop/promote + live env/preview（`t06-demo-live.json`）；Q07 本地 prepare 计时片见 `q07-a02-*-timing` / 更新后的 q07 证据 |
| B4 | **完成（首片+T08 错误码加固；T07 复验无新片）** | T07 无 Agent 主线（`t07-no-agent-mainline.json`；2026-12-08 缺口扫描：设置默认目录 / 离线导出 / 无 Agent 人工反馈均已有单测或 CLI 烟测，仅刷新证据） · T08 demo CLI/UI 错误码对照（共享 `PROJECT_NOT_FOUND`；证据 `t08-cli-ui-error-parity.json`） |
| B5 | **完成（三片+Owner UI 薄片）** | T09 `t09-collab-human-reverify`（人签通过 / 同步号不串卡 / 复验钉 revision）· Q03 · Q04 · **T11 登记校验** `t11-register-validation-slice` + **T11 Owner UI** `t11-owner-registration-ui-slice`（Delivery 登记表单须 host-key；关联到本项目草稿绑定；**独立关联映射页仍延后**） |
| B6 | **完成（首片 + T10 R0 会话 stub）** | T10 11/0 + 跨项目负例；**T10 适配器会话 stub** `t10-adapter-session*`（checklist deferred · JSON `blocked`，≠ R4）；T13 签核脚手架 `t13-platform-signoff*` + matrix（六平台 cold/upgrade/uninstall 均 deferred，`result=blocked`；unsigned runner ≠ 签核）；第三方一键跑仍关 |
| B7 | **完成（Q05+T12 首片+Staging 租约 Owner UI 薄片）** | Q05 `q05-lab-hardening*` **pass**；T12 `t12-lab-direct-ssh-compose*` **pass**（R3 lab-c Broker 部署+回滚+卷保留）；**Staging 租约 Owner UI** `t12-staging-lease-owner-ui`（propose/view/revoke via 既有 `remote.lease.*`；MCP 仍 11/0）；完整 A04 人机签核/生产写仍待 |
| B8 | **完成（四片/自动化首波 + T14/T15 Owner 薄片）** | Q08 · H05–H08 首片 · T14 **CLI+协议 + Desktop `EnvContrastPanel` 只读对照表** · T15 **CLI+协议 + Desktop `ManagedEnvPanel` 审阅解绑** · Q07 本地 prepare 计时 · H05 SemVer + 限流桩 + 作者撤销/下架/**复架** + 签名信封 v2 + **v2.1 上线（acquire/CDN + wire claims + core-bus）** + **读体前拒（已知 CL）** + **CDN uid+nonce 绑定（PUB-09 薄片）**；**仍待：** 真人 R4 对照会话 · 六平台签名签核 · H05 余项（邀请码显式停用 API/**改可见性已评估延后**（见下行）/密钥拆分/chunked 早拒/webhook nonce 同事务）（T11 Owner 登记薄片见 B5） |

### T08 CLI/UI 错误码对照（加固薄片）

- **已有：** `template.demo.*` 描述符 UI+CLI；协议/`app-cli`/desktop bridge 对同一 `ErrorCode` 线格式（含 `PROJECT_NOT_FOUND`）。证据 `t08-cli-ui-error-parity.json`。
- **非目标（本片）：** 新 MCP 工具、改 MCP 11/0、真人 demo 负路径。

### H04 IMP-05（本片）

- 已有：导入 `managed_set` 仅保留 `is_safe_template_manageable_path`；预览对越权 `managed_paths` 给非致命警告；升级再过滤 `lock_managed` 并清理毒锁业务路径（不删磁盘文件）。证据 `h04-imp05-managed-paths.json`。
- 下一步：IMP-07+（sandbox 写、签名字段覆盖等）；见下条 IMP-06 延后说明。
- 非目标（本片）：第三方一键跑开放。

### H04 IMP-06（延后 · 本回合不落代码）

- **判定（2026-12-08）：** 对照 [10 §3.1 IMP-06](10-template-market-container-agent-security.md) 后 **defer**，不在本片落地。
- **原因（超出 ~150 LOC 薄片）：** 验收同时要求 (1) 预览新增「会影响 Agent/IDE 行为」分组并**展示全文** → 需改 `TemplatePreviewReport` / 协议契约 / bindings 同步；(2) hooks/自动运行类路径默认写入 `.wpmmcc-dev/quarantine/`（验收：未受信时 `.vscode/tasks.json` 不在原位）→ 导入路径改写、托管哈希/锁一致；(3) **项目受信后再由人放行** → 缺独立放行命令/UI，只检疫不放行会留下半残导入。与默认托管的 `AGENTS.md` / `.agents/skills/**` 边界也需产品取舍，不宜半片硬切。
- **仍待前置拆分后再开片：** 预览分组字段契约 → 仅 auto-run 路径检疫（不含 instruction 全文）→ trust 后放行 API；或明确「仅警告不检疫」的更窄验收。
- **非目标（延后期间）：** 第三方一键跑开放；伪造 quarantine 证据。

### T04 关联资源读模型（二片 · CLI + 概览 UI）

- **已有：** Desktop 项目概览 `AssociatedResourcesPanel`（`ProjectViews` overview）+ TS/Rust 投影器字段对齐（`project` / `template` / `runtime_service` / `port_lease` / `remote_target` / `agent`；`present`/`missing`/`unknown`/`unauthorized` 显式）；CLI `project.resources.list`（`wpmmcc-dev projects resources` / `associated list`，`SURFACES_CLI_ONLY`）。证据 `t04-associated-resources-slice.json`。
- **判定（2026-12-08）：** UI 概览面板已落地且与 CLI 投影同字段；无剩余百行内薄片可做（「查看关联资源」再叠一层入口属冗余）。**独立工作台导航 / 服务器页抬升仍延后**。
- **延后：** 独立工作台导航、服务器页抬升、关联投影 MCP。
- **非目标（本片）：** 新 MCP 工具、改 MCP 11/0、发明资源 ID、全量工作台导航重设计。

### T14 用户对照 / 双跑对比（三片 · CLI + Owner 薄片）

- **已有：** `pm-engine::env_contrast` + Owner/CLI 只读命令 `env.contrast.build`（`SURFACES_UI_CLI`；Desktop Environment `EnvContrastPanel` 两侧 env 快照 + 状态/预览/镜像 diff 表；引擎脱敏；MCP 仍 11/0）。证据 `t14-env-contrast-slice.json` · `t14-env-contrast-cli.json` · `t14-env-contrast-owner-ui.json`。
- **下一步：** 对照会话证据模板；按 [05 §3](05-competitive-positioning.md) 跑 3–5 人有观察无引导试玩（R4）。
- **延后：** 自动 dual-preview 拉起、环境实例列表自动填侧边字段。
- **非目标（本阶段）：** 自动代跑竞品、共享密钥、把小样本外推为通过率、MCP 扩工具。

### T15 独立受管环境（二片 · CLI + Owner 薄片）

- **已有：** `environment_instances` + `managed_env` API + CLI `env.managed.bind` / `env.managed.unbind`（仅改关联；`--delete-volumes` 仍拒）+ Desktop Environment `ManagedEnvPanel`（Owner bridge；解绑 `ConfirmL3Modal` 审阅；`SURFACES_UI_CLI`；MCP 仍 11/0）。证据 `t15-managed-env-bind-slice.json` · `t15-managed-env-cli.json` · `t15-managed-env-owner-ui.json`。
- **已有（停机/保留）：** 运行中解绑须显式 `require_stopped`（先 `env.down`）或 `retain_running`（保留容器）；Owner UI 固定 `retain_running=true`；二者互斥；仍永不因解绑删卷。
- **延后：** 环境实例列表 API；绑定时高级字段编辑；解绑内嵌自动 stop（本片仅策略门闸，不在 unbind 内执行 down）。
- **非目标（本阶段）：** 在线卷迁移、跨项目所有权转移、MCP 扩工具、解绑时删卷。

### H05 云端发布治理（余项薄片）

- **已有（配额首片）：** 社区首发 `enforce_community_publish_quota` → `scan_for_publication`；证据 `h05-publish-quota-before-scan.json`。
- **已有（SemVer 降级守卫）：** `ensure_semver_not_downgrade` 在 `ensure_version_not_duplicate` 内 fail-closed（`2.0.0` 后再发 `0.1.0` → `CONFLICT`，不改写 `latest_version`）；build-metadata bump（`1.0.0+1`→`1.0.0+2`）仍允许以兼容 ISS16。证据 `h05-semver-downgrade-guard.json`。
- **已有（上传/发布限流桩）：** 内存 per-user 滑动窗口 `PublishUploadRateLimiter`，经社区 pre-body middleware 与付费/配额同路 fail-closed → 稳定码 `RATE_LIMITED`（不二次计入 handler）；成功发布 JSON 不变。证据 `h05-publish-upload-rate-limit.json`。
- **已有（作者撤销/下架）：** `POST /v1/templates/{id}/delist` 复用 `status=suspended`；`POST /v1/templates/{id}/grants/revoke` 写既有 `revoked_at`；list 隐藏、acquire/CDN 拒并以稳定码 `QUOTA_EXCEEDED`。证据 `h05-author-revoke-delist.json`。
- **已有（作者复架）：** `POST /v1/templates/{id}/relist` 复用既有 `status` 字段恢复为可发布的 `active`（`review_status=approved`）；所有权校验 fail-closed（非所有者 `UNAUTHORIZED`）；管理员 reject/未解封 suspend 拒作者自复架（`FORBIDDEN`）；同片兑换码可见性守卫：`status!=active` 时 redeem → `QUOTA_EXCEEDED`（无新列/无显式停用 API）。证据 `h05-author-relist.json`。
- **已有（签名信封 v2 / PUB-05 薄片）：** 云端 `sign_template_package` 保留 `wpmmcc-cloud-tpl-v2` canonical（覆盖 `is_official`）供兼容/夹具；core-bus 在无 v2.1 声明时可回落验 v2；legacy v1 仍可安装但**永不**授官方信任；篡改 `is_official` 未重签 → 验签失败。证据 `h05-signature-envelope-v2.json`。
- **已有（签名信封 v2.1 上线 / PUB-05）：** acquire/CDN 发 `wpmmcc-cloud-tpl-v2.1`（覆盖 `is_official` + `owner_id` + `visibility`）；acquire JSON 与 CDN 头 wire `owner_id`/`visibility`；core-bus 优先验 v2.1，回落 v2（仅 `is_official`），再回落 v1（永不官方）；篡改 `owner_id`/`visibility`/`is_official` 未重签 → 验签失败；已签 v2 包在声明存在时仍可安装。证据同 `h05-signature-envelope-v2.json`。
- **已有（读体前拒 / PUB-02）：** 社区 `POST /v1/templates`、`/upload`、`/{id}/versions` 外层 middleware 在 `Bytes`/`Json` 缓冲前做 auth + 付费/配额 + 发布限流（版本路径另加 **ownership**）；admin 上传同等 pre-body 鉴权+大小（社区配额显式豁免）；`Expect: 100-continue` + 已知 `Content-Length` 时未付费 → `403 QUOTA_EXCEEDED`、超限 → `429 RATE_LIMITED`、均不发 100。扫描已 `spawn_blocking` + 全局≈CPU/2 / 单用户 1 信号量 + `window_log_max` + 去掉整包 lossy 文本扫描。证据 `h05-publish-pre-body-quota.json` / `h05-publish-upload-rate-limit.json` + `h05_admin_unauth_*` / `h05_non_owner_*`。诚实限制：无 `Content-Length`（chunked）时对端仍可能在链路上推流，但拒时不调用 `next`，应用侧不整包缓冲。
- **已有（CDN uid+nonce 绑定 / PUB-09 薄片）：** acquire 签发本地 CDN URL 时 HMAC 覆盖 `{id}|{version}|{exp}|{uid}|{n}`（TTL 120s）；`GET /v1/cdn/...` 缺/空 nonce、uid 重绑未重签、过期、旧式无 uid+n 一律 `401` fail-closed；付费 acquire→CDN 仍无 Bearer（对齐 core-bus）。证据 `h05-cdn-user-nonce-binding.json`。仍开放同号：webhook nonce 与授权同事务、已签发 URL 在授权撤销后 TTL 内失效（需服务端 nonce/撤销查表）。
- **延后（作者改可见性 · 非薄片）：** 当前 Cloud 枚举仅为 `free_public` | `designated_paid`（DB CHECK / OpenAPI / publish 校验一致）；**不存在** private / unlisted / public 三态。二者 ACL 语义不对等：`free_public` 匿名 list+acquire；`designated_paid` 需付费会员 + grant、更严扫描、邀请码/授权路径。作者互切会牵动：既有 grants/邀请码、list 投影、acquire/CDN 门禁、以及信封 `wpmmcc-cloud-tpl-v2.1` 已覆盖的 `visibility`（改元数据须重签或声明旧签失效）。桌面历史上曾出现 `private` 幽灵枚举（F05），与 Cloud 不对齐。**本批不新增** `PATCH/POST …/visibility` 路由、迁移或证据；下架/复架继续用 `status`（delist/relist）。真要做时先拍板：是否引入 private/unlisted，或仅允许 `free_public`↔`designated_paid` 并定义授权与重签策略。
- **仍开放：** CDN 下载专用限流与 IP 桶、邀请码显式停用 API（本片仅 status 守卫）、独立官方密钥与灰度、build metadata 同版本冲突、chunked 无 CL 的传输层早拒、并发上传常驻内存 R1 基线门槛、PUB-09 webhook nonce 同事务 / 撤销后 CDN TTL 内失效、上条「作者改可见性」。

### H06–H08 安全首片（本批命名口径）

- **H06（镜像供应链钉扎 · B8 任务号）：** `DigestPinPolicy::DenyUnpinned` + lock `policy: deny_unpinned|require_digest`；T03 路径 `apply_trusted_image_digests_with_policy`（证据 `h06-digest-pin-deny-unpinned.json`）。**交叉对照：** 文档 `10` / backlog 同号 **H06 = 注册表元数据**、镜像钉扎在 `10` 标 **H07/MIR** — B8 表以本行镜像钉扎为准；注册表信封见下行 H06b。
- **H06b（注册表信封元数据 · 对齐 docs/10 H06 / backlog H06）：** `SignedRegistryEnvelope` 强制 `key_id` + `expires_at`（签名覆盖）；过期/缺字段/key_id 不匹配 fail-closed；bundle 同步 **先 prepare 全部资产再写入**；损坏 `registry-state.json` 不再静默回落默认。证据 `h06b-registry-metadata.json`。仍开放：304 附签名时间戳、官方/自定义分目录、`fs_atomic` 全量替换、单调序号、envelope schema 版本字段。
- **H07（日志脱敏）：** `redact_secrets` 增补 `github_pat_` / `gho_` / `glpat-` / `npm_` / Slack `xox*`；`compress_build_log` 已先脱敏再截断（证据 `h07-log-redaction.json`）。
- **H08（最小权限，扩展 H03）：** 文档要求 `no-new-privileges:true` + `cap_drop: [ALL]`；`x-wpmmcc.enforce_least_privilege: true` 时 compose 校验强制（证据 `h08-least-privilege.json`）。文档 `10` 的 H08 性能项另列，不在本片。

### T10 适配器剩余工作（本片不扩工具数）

- **已有（R0 会话证据 stub）：** 清单 `evidence/t10-adapter-session-checklist.md`（AGENTS.md 单源 · 两客户端 · 授权撤销/版本 · 跨项目拒绝；状态均为 **deferred**）+ JSON `evidence/t10-adapter-session.json`（`level=R0` · `result=blocked`）；**不**伪造 R4 通过。MCP 四域首片仍见 `t10-mcp-four-domain.json`（11/0）。
- **仍待（挡 D2 R4）：** Claude Code / Codex 真实工作区会话填写清单并签核；两客户端同读 `AGENTS.md` 单源、授权撤销/版本、关联投影与改错提示的真人证据。
- 模板/容器/服务器四域窄投影（超越 brief 字段）仍待；保持 MCP **11 / 0 L3**；本片不新增 MCP 工具。
- Windows 跨项目负例矩阵（TA-08）仍为「仅指导配置」。

### T09 共编与人工复验（二片 · Owner/unit）

- **已有：** Agent/MCP 不可 `BoardChecklistToggle` / `BoardComplete` / `IssueVerify`（`AuthHumanApprovalRequired`）；`issue.resolve` 只清 `(source_card_id, source_step)` 且 bump 该卡 `revision`；同步号他卡不串；复勾须带清勾后 revision，旧 `expected_revision` → `VersionConflict`。证据 `t09-collab-human-reverify.json`。
- **延后（挡 D2 R4）：** 作者+验收者双角色跨入口/Agent 完整复验；Desktop A07 走通；文档基线冲突与 Agent 编辑器旁路仍属既有带。
- **非目标（本片）：** 新 MCP 工具、全局步骤 UUID、伪造 R4 通过。

### T11 服务器登记校验（三片 · Owner UI 薄片）

- **已有（CLI/register）：** Q03 未钉扎拒认证；`remote.target.upsert`：SSH 口令/私钥入库前必须有合法 `SHA256:` host-key；`remote-plan.json` / `remote-targets.json` / plan-deltas 写入前扫描并拒绝明文 `password`/`ssh_password`/… 字段（仅允许 `*_ref`）。证据 `t11-register-validation-slice.json`。
- **已有（Owner UI）：** Delivery `RemoteDeployPanel` 登记表单客户端门禁与后端一致（有 SSH 凭据须钉扎 host-key）；目标卡显示钉扎/关联状态；「关联到本项目」写入当前方案草稿绑定；概览 `AssociatedResourcesPanel` 继续投影 `remote_target` presence。证据 `t11-owner-registration-ui-slice.json`。
- **延后：** 独立关联映射页 / 工作台服务器路由、CLI `server` association list/show、关联投影 MCP、私有项目映射页。
- **非目标（本片）：** 新 MCP 工具、改 MCP 11/0、生产写开放。

### T12 Direct SSH 部署+回滚（首片 + Staging 租约 Owner UI 薄片）

- **已有（lab Broker）：** Q05 通过后，`scripts/verify-t12-lab-direct-ssh-compose.py` 在 `lab-c` 走 Secret-Broker（密钥认证 + L3 `--ui-ticket`）两次发布 nginx Compose、`remote.rollback`、named volume 保留；证据 `t12-lab-direct-ssh-compose.json` / checklist（该片用 per-op `--ui-ticket`，未走 Staging 租约）。
- **诚实缺口：** 优选产品路径为 Staging 租约 → 免票 deploy；脚本头/`limits` 已写明本 harness 仍走 per-op ticket，**不算** A04 租约免票 e2e 完成。
- **已有（Owner UI 薄片）：** Delivery `RemoteDeployPanel` → `StagingLeaseBar` 可 propose/view/revoke Staging 限时租约（`remote.lease.grant` UI-only · `remote.lease.revoke` UI+CLI；他方案租约状态明示；生产档锁死）；证据 `t12-staging-lease-owner-ui.json`。
- **下一步 / 仍开（完整 A04）：** T11 独立关联映射页（可选）、端到端人机 Staging 租约→免票 deploy/rollback 演示、生产写签核；生产写仍关闭。
- **非目标（本片）：** 新 MCP 工具、改 MCP 11/0、生产签核、多面板/多机、停 AdsOS etcd/Patroni。

### T13 平台/发行证据（首片）

- 已有：`third_party_one_click` 闸门（H01–H04 未对外开放前拒绝社区/第三方一键跑；官方 demo 白名单仍可）；机器可读矩阵 `t13/t13-platform-signoff-matrix.json`（+ schema；每平台 `cold_install`/`upgrade`/`uninstall` ∈ deferred|pass|fail）；checklist + `t13-platform-signoff.json`（六平台均 **deferred**，`result=blocked`）；Portal `/releases/manifest.json` 在包未落地前强制 `available: false`（`verify-t13-platform-signoff.py` + `apps/web-portal/tests/desktop-download.test.mjs`）。
- **界限：** `scripts/verify-6platform-runner.py` 是无 updater 签名的 PLAT-01..07 兼容冒烟，**≠ T13 / ARCH-20 R4 签核**；Nightly/Fast 绿亦不顶替。
- 下一步：同候选签名六包 + ARCH-20 冷装/升级/卸载真机证据写入矩阵 `evidence_paths`；密钥/公证到位前 Portal 保持 `available: false`。
- 非目标（本片）：伪造 R4 通过、把 `verify-6platform-runner` 无签名路径当签核、在无包时把 manifest `available` 设为 true。

更新本表时只改「状态 / 证据入口」；任务定义以 `08` 为准，不在此复制验收细则。

## 5. Remaining debt（挡 M2 / M3 / D2 签核）

只列仍挡住对应签核的开放项；**不含** B8 扩大面（H05 余项 / H04 IMP-06+ / T14 真人对照等 P1/P2 自动化已首波收口，真人会话仍在下表）。

| 挡 | 开放项 |
|---|---|
| **M2** | A07 / D1：至少一位非开发用户独立走通记录（模板：`evidence/a07-human-walkthrough-checklist.md` · stub `a07-human-walkthrough.json` 仍为 `blocked`，未伪造真人通过）；A02 完整真人演示链路（prepare 计时片不顶替） |
| **M3** | T11 Owner 登记/关联**薄片已过**（`t11-register-validation-slice` + `t11-owner-registration-ui-slice`）；**独立关联映射页 / 工作台服务器路由仍开**；T12 Staging 租约 Owner UI **薄片已过**（`t12-staging-lease-owner-ui`）；**完整 A04 人机路径仍开**（端到端租约→免票 deploy/rollback 演示；生产写仍关，不挡本地体验宣布） |
| **D2** | T09 Owner/unit 片已过（人签/不串卡/revision 钉）；**仍待** 跨入口/Agent 完整复验（作者+验收者两角色 · R4）；T10 MCP 11/0 首片已过；**R0 会话 stub** `t10-adapter-session*`（checklist deferred · JSON `blocked`）**≠** R4；**仍待** Claude Code/Codex 真实工作区 R4；T13 六平台签名/冷装证据（当前六平台 deferred / `blocked`）；T14 Owner 只读对照表 **已过**（`t14-env-contrast-owner-ui`）；**仍待** 真人 R4 对照会话（3–5 人有观察无引导）；T15 Owner 审阅解绑薄片 **已过** |
