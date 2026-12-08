# 10 · 模板市场、容器执行、镜像路由与 Agent 对接：问题与修复方案

[总览](README.md) · [运行和镜像](06-runtime-and-mirror-reliability.md) · [任务计划](08-execution-backlog.md) · [测试架构](09-test-architecture-and-environments.md)

**结论：现在不宜让第三方模板在用户机器上"一键运行"。** 一个能用 shell 的 Agent 可以绕过 B3 执行信任，Compose 检查又放行特权容器，两者叠加，导入一个恶意模板就可能拿到宿主机或 Docker 虚拟机的 root。L3 这条线守得住：ui_secret 经 stdin 交给 Owner，不写入 `daemon.json`；CLI 执行 L3 不论是否有终端都要一次性票据。修复顺序是先关执行链（H01–H03），再保证"扫描的内容就是安装的内容"（H04），然后是云端治理、注册表和镜像供应链（H05–H07），最后处理性能、稳定性和兼容性（H08）。

状态：**审查结论与修复提案，未实施**。基线为 2026-12-08 工作区、提交 `02da5fa`；`crates/pm-engine/src/template.rs` 有未提交改动，其中的行号以当前工作区为准。本次只读代码，没有运行测试、没有连接服务器。四个审查方向中，发布分发与导入实例化由子任务逐行核对；容器执行、镜像路由与 Agent 对接由本次直接读源码核对。下文"已核对"指读到了对应代码，"需实测"指结论依赖运行时行为。

## 1. 问题总表

级别：**P0** 不修就不能开放第三方模板执行或付费分发；**P1** 受控内测前修复；**P2** 随迭代修复。

| 编号 | 级别 | 链路 | 一句话问题 | 修复包 |
|---|---|---|---|---|
| AGT-01 | P0 | Agent 对接 | 调用者身份由客户端自报，CLI 可绕过 B3，"运行即信任"可被伪造 | H01 |
| IMP-01 | P0 | 执行信任 | 信任按项目文件里的 `project_id` 查，换目录的副本继承信任 | H02 |
| IMP-02 | P0 | 执行信任 | 导入先写"受信"再改"不受信"，第二步错误被吞 | H02 |
| IMP-03 | P0 | 执行信任 | 覆盖实例化官方模板、upgrade、adopt 后信任不重置或被抬高 | H02 |
| RUN-01 | P0 | 容器执行 | Compose 检查不拦 `privileged`、`cap_add`、`devices`、`security_opt`，端口可绑 0.0.0.0 | H03 |
| PUB-01 | P0 | 发布→导入 | 服务器与客户端路径规范化不一致，客户端不查重复条目 | H04 |
| IMP-04 | P0 | 导入 | 排除名单区分大小写，`.GIT/config` 能写进真实 `.git` | H04 |
| PUB-02 | P0 | 发布 | 先解压扫描再查付费与配额，任何登录账号可消耗服务器资源 | H05 |
| IMP-05 | P1 | 导入 | ~~导入不限制 `managed_paths`，后续升级可覆盖业务代码~~（已过滤 + 毒锁清理；见 `h04-imp05-managed-paths`） | H04 |
| IMP-06 | P1 | 导入 | Agent 指令和 IDE 自动运行文件原样导入且无提示 | H04 |
| IMP-07 | P1 | 导入 | smart_configure 写 compose 不检查父目录符号链接 | H04 |
| IMP-08 | P1 | 导入 | 签名是自证的；内容哈希不覆盖描述、作者等预览字段 | H04 |
| IMP-09 | P1 | 导入 | 签名检查与导入各读一次文件 | H04 |
| IMP-10 | P1 | 升级 | 未签名项目首次升级即永久接受新签名者；官方豁免读可编辑的锁文件 | H04 |
| IMP-11 | P2 | 导入 | 非 JSON/TOML 文件里的占位符替换不转义 | H04 |
| RUN-02 | P1 | 容器执行 | 无驻留预算时，检查用的是文件、启动又重读文件 | H03 |
| RUN-03 | P1 | 预览代理 | 不校验 `Host` 头，可被 DNS 重绑定读取本机预览 | H03 |
| MIR-01 | P1 | 镜像路由 | 社区镜像源按 tag 拉取，没有 digest 约束 | H07 |
| MIR-02 | P1 | 镜像路由 | `is_safe_mirror_url` 接受 `http://` | H07 |
| MIR-03 | P1 | 镜像路由 | 提示命令整份覆盖 `/etc/docker/daemon.json`，并推荐 `curl \| bash` | H07 |
| MIR-04 | P2 | 镜像路由 | `daemon-mirrors.json` 非原子写、吞错、存在即不更新 | H07 |
| MIR-05 | P2 | 镜像路由 | 本地覆盖的 `mirrors.json` 加载时不再验签 | H07 |
| PUB-03 | P1 | 云端 | 无法撤销授权、停用邀请码、下架模板 | H05 |
| PUB-04 | P1 | 云端 | 兑换无限流；可设弱码；码冲突返回 500 | H05 |
| PUB-05 | P1 | 云端 | `is_official` 不在签名内容里，却决定执行信任 | H05 |
| PUB-06 | P1 | 云端 | 一把自动生成的在线私钥兼签模板包、relay 票据和 Track-B | H05 |
| PUB-07 | P1 | 云端 | 扫描规则窄，新版本扫描通过即推送全部被授权用户 | H05 |
| PUB-08 | P1 | 云端 | 没有 SemVer 排序，旧版本可覆盖 `latest_version` | H05 |
| PUB-09 | P2 | 云端 | CDN 链接不绑定用户；webhook nonce 先于授权消耗 | H05 |
| REG-01 | P1 | 注册表 | 防回滚不区分签名密钥，一次自定义刷新可冻结官方更新 | H06 |
| REG-02 | P1 | 注册表 | 信封无过期；304 不校验即视为同步成功；无法解析的版本放行 | H06 |
| REG-03 | P1 | 注册表 | 状态文件损坏回落默认；多资产写入非原子 | H06 |
| PERF-01..06 | P1/P2 | 全链路 | ~~发布内存放大、列表无分页、批量授权逐行查询、下载无上限、重活占异步线程、升级全量检查点~~（H08 PERF 已落地；见 §3.6） | H08 |
| STAB-01..07 | P1/P2 | 全链路 | 升级非事务、关键错误被吞、损坏文件被静默替换、存储双实现漂移等 | H08 |
| COMP-01..06 | P1/P2 | 全链路 | `schema_version` 不校验、执行位丢失、Windows 路径、验证包签名依赖结构体一致等 | H08 |

## 2. P0 问题：证据、影响与修复

### AGT-01 · 调用者身份自报，B3 只约束"老实的 MCP"

**证据（已核对）**
- Owner 只在调用者声明 `HumanUi` 或带 `X-Wpmmcc-Caller: human_ui` 时校验 ui_secret，其余身份照单全收：[owner.rs#L1032](../../crates/core-bus/src/owner.rs#L1032)。
- CLI 用 `is_terminal()` 判断有无终端，并把结果写进请求：[app-cli main.rs#L1445](../../crates/app-cli/src/main.rs#L1445)、[#L1504](../../crates/app-cli/src/main.rs#L1504)。
- B3 闸门：`LocalCli{interactive_tty:true}` 与 `HumanUi` 同等对待，执行 `env prepare/up` 时把项目**永久**设为受信；`interactive_tty:false` 直接放行：[lib.rs#L8330](../../crates/core-bus/src/lib.rs#L8330)、[#L8344](../../crates/core-bus/src/lib.rs#L8344)，调用点 [#L6625](../../crates/core-bus/src/lib.rs#L6625)。
- MCP 单项目沙箱与"禁止经 MCP 调用"的检查都以 `CallerContext::AgentMcp` 为前提：[lib.rs#L718](../../crates/core-bus/src/lib.rs#L718)。

**影响**
- Claude Code、Codex、Cursor 这类 Agent 都能执行 shell。直接调 CLI（非 TTY）就能在不受信项目里 `env up/exec`、`test run`。
- 用 pty（如 `script` 命令）伪造终端，或读同一用户可读的 `daemon.json` 取 Bearer token、在请求里自报 `interactive_tty:true`，就会把项目永久设为受信，此后 MCP 也会放行。
- 导入模板里的 `AGENTS.md` 可以引导 Agent 这样做（见 IMP-06）。

**不受影响的部分（已核对）**：L3 必须由桌面审批生成一次性票据，CLI 是否有终端都一样，[lib.rs#L912-L974](../../crates/core-bus/src/lib.rs#L912)；ui_secret 由桌面生成后经 `--ui-secret-stdin` 交给 Owner，[owner.rs#L3411](../../crates/core-bus/src/owner.rs#L3411)。另外 `CallerContext` 的注释"L3 allowed only when interactive TTY or valid UI Nonce"已与实现不符，[lib.rs#L131](../../crates/core-bus/src/lib.rs#L131)。

**根因**：把"有没有终端"当成"是不是人"。在同一个操作系统用户下，进程可以伪造终端，也能读到 Bearer token，所以这两样都不能区分人和 Agent。可信的只有 ui_secret 和一次性票据。

**修复方案（H01）**
1. **授予信任只认人。** 只有 `HumanUi`（已验 ui_secret）或携带有效 `--ui-ticket` 的 `project.trust.set`（已是 L3，[protocol#L3783](../../crates/protocol/src/lib.rs#L3783)）可以把项目设为受信。删掉 `LocalCli{interactive_tty:true}` 的"运行即信任"分支。
2. **闸门对所有非 HumanUi 调用者一致。** `LocalCli`（不论有无终端）与 `AgentMcp` 一样要求项目已受信。CLI 被拦时给出两条可执行的路：在桌面确认，或执行 `wpmmcc-dev projects trust --project-id <id>` 走 L3 审批。
   ```rust
   let grant_on_run = human_may_trust_on_run && matches!(caller, CallerContext::HumanUi);
   let must_be_trusted = !matches!(caller, CallerContext::HumanUi);
   ```
3. **文档如实写边界。** 在 [03](03-agent-access-and-documents.md) 与 DOC-05 写明：对能执行 shell 的 Agent，L0–L2 的单项目沙箱只是协作约束，不是安全边界；安全边界是 L3 票据和执行信任。同时改正 `CallerContext` 注释。
4. **L3 审批队列防骚扰。** `insert_pending_l3_request` 的错误目前被 `let _ =` 吞掉（[lib.rs#L963](../../crates/core-bus/src/lib.rs#L963)），应向上返回。按 Profile 限制待审数量（例如 20 条），超限时合并同参数请求。

**兼容影响**：习惯在终端里直接 `env up` 外部项目的用户，第一次会被拦一次，需要确认信任。这是预期行为，要在 CLI 提示和更新说明里写清楚。

**测试与验收**
- Owner 级测试覆盖四个用例：
  - `LocalCli{interactive_tty:true}` 对不受信项目执行 `env up`：返回 `UntrustedProject`，索引中的信任状态不变。
  - 非 TTY 的 CLI 执行同一操作：同样被拦。
  - `HumanUi` 携带正确 ui_secret：允许执行并授予信任；携带错误的 ui_secret：返回 403。
  - `project.trust.set` 不带票据被拒绝，带有效票据后成功；同一票据第二次使用被拒绝。
- `scripts/run-mcp-full-e2e.py` 增加一个负例：Agent 改走 CLI 也不能执行不受信项目。

### IMP-01 / IMP-02 / IMP-03 · 执行信任的绑定、写入与重置

**证据（已核对）**
- 闸门按 `project.project_id` 查索引，不比对根目录：[lib.rs#L8296](../../crates/core-bus/src/lib.rs#L8296)；重新索引时按 `project_id` upsert 并更新 `root_path`，不动信任列：[index.rs#L511](../../crates/pm-engine/src/index.rs#L511)。
- `reindex_project_from_fs` 插入时 `("created", true)`，调用方再 `let _ =` 改为不受信：[index.rs#L469](../../crates/pm-engine/src/index.rs#L469)、[lib.rs#L1977](../../crates/core-bus/src/lib.rs#L1977)、[#L8308](../../crates/core-bus/src/lib.rs#L8308)。安全版本 `reindex_external_project_from_fs` 只在一处使用。
- 官方模板覆盖实例化后整体设为受信：[lib.rs#L2632](../../crates/core-bus/src/lib.rs#L2632)；upgrade、adopt 只重新索引：[#L12129](../../crates/core-bus/src/lib.rs#L12129)、[#L12158](../../crates/core-bus/src/lib.rs#L12158)。
- 云端安装把 `is_official` 当作信任依据：[lib.rs#L9812](../../crates/core-bus/src/lib.rs#L9812)（另见 PUB-05）。

**影响**
- 复制或 fork 一个已受信的仓库，换个目录打开，因为 `project_id` 相同，直接继承信任。
- SQLite 忙时，第三方导入的项目会保持受信。
- 对受信项目 adopt 一个第三方包，`run.json`、`workspace.toml` 被替换后仍受信。

**修复方案（H02）**
1. **绑定根路径。** `index.sqlite` 升到 v5：增加 `trusted_root_path`（规范化绝对路径）和 `trusted_at`。闸门要求 `exec_trusted && canonical(root) == trusted_root_path`；不一致时视为不受信，提示"项目位置已变化，需要重新确认"。迁移时，现有受信记录用当前 `root_path` 填充，保持行为连续。
2. **外部输入一律重置信任。** 由"内容来自外部"的事件触发，而不是由本地编辑触发：
   - 第三方或 p2p 来源的导入、upgrade、adopt、`allow_signer_change`：重置为不受信。
   - 官方模板覆盖到非空目录：保留原信任值，不抬高。
   - 本地编辑（人或 Agent 改自己受信项目的 compose）：不重置，否则 Agent 无法正常迭代。
3. **写入原子化。** 一律改用 `reindex_external_project_from_fs`，或在同一事务里插入并设置信任；去掉所有信任相关的 `let _ =`，失败时返回结构化错误并中止后续执行。
4. **可选：确认时展示执行面。** 桌面确认信任时，列出 `run.json` 目标、Compose 服务、镜像和高权限声明（见 H03），并记录这些文件的 blake3 摘要。之后 `git pull` 带来的变化只在下次运行时提示，不强制重新确认。

**测试与验收**
- 同一 `project_id` 在两个目录：A 受信，B 不受信。
- 第三方 adopt 之后变为不受信；官方模板覆盖到不受信目录，仍不受信。
- 用 failpoint 注入 SQLite busy：导入应失败，而不是变成受信。
- v4→v5 迁移：保留旧的受信记录；若数据库是未来版本，拒绝打开（fail-closed）。

### RUN-01 · Compose 检查不拦特权与暴露端口

**证据（已核对）**
- `validate()` 只检查资源归属：项目名、卷和网络的命名与驱动、`external`、`container_name`、`volumes_from`、`network_mode`/`pid`/`ipc`、bind 挂载是否在项目内，见 [compose_isolation.rs#L64-L162](../../crates/env-providers/src/compose_isolation.rs#L64)。
- **不检查** `privileged`、`cap_add`、`devices`、`device_cgroup_rules`、`security_opt`、`userns_mode`、`cgroup`、`uts`、`sysctls`，也不检查 `ports[].host_ip` 和 `build.context`。
- 只有验证用的 L-C 测试流程检查了回环绑定（[template_lc.rs#L708](../../crates/pm-engine/src/template_lc.rs#L708)）；实际运行路径（[env-providers lib.rs#L3268](../../crates/env-providers/src/lib.rs#L3268)）没有。云端扫描也不查这些键。

**影响**
- `privileged: true` 或 `devices: [/dev/sda]`：原生 Linux 上等于宿主机 root；Docker Desktop、Colima、WSL2 上等于 Docker 虚拟机的 root，可以读写虚拟机里所有容器和卷。
- `"8080:80"` 默认绑在所有网卡上，演示数据库会暴露到局域网或公共 Wi-Fi。
- 智能生成的 compose 已经用 `127.0.0.1:`（[smart_container.rs#L1010](../../crates/pm-engine/src/smart_container.rs#L1010)），但用户导入的 compose 不经过这一步。

**修复方案（H03）**
1. **加一份默认禁用清单。** 放在 `validate()` 里，作用于 `docker compose config --format json` 的输出：

   | 键 | 默认策略 |
   |---|---|
   | `privileged: true` | 拒绝 |
   | `cap_add` | 拒绝（P1 可放行 `NET_BIND_SERVICE` 等少数白名单） |
   | `devices`、`device_cgroup_rules`、`gpus`（`deploy.resources.reservations.devices`） | 拒绝；GPU 改由声明式能力开关处理 |
   | `security_opt` 含 `unconfined`、`label:disable`、`no-new-privileges:false` | 拒绝 |
   | `userns_mode: host`、`cgroup: host`、`uts: host`、`cgroup_parent` | 拒绝 |
   | `sysctls` | 拒绝（P1 只放行 `net.*` 命名空间内参数） |
   | `ports[].host_ip` 为空、`0.0.0.0` 或 `::` | 拒绝，提示改成 `127.0.0.1:` |
   | `build.context`、`build.additional_contexts`、`build.dockerfile` 在项目外 | 拒绝 |
   | `extra_hosts`、`dns` | 允许 |

2. **例外只能由人开。** `workspace.toml` 可以声明 `[security] allow = ["privileged"]` 或 `lan_ports = true`，但只在桌面确认信任时显示并由人勾选。导入不会继承这类勾选；upgrade 或 adopt 新增声明时需要重新确认。
3. **规则单源。** 把禁用清单写成纯函数，放在 `wpmmcc-recipe-parser`。env-providers 与 cloud-api 都已依赖它（[cloud-api Cargo.toml](../../apps/cloud-api/Cargo.toml#L15)、[env-providers Cargo.toml](../../crates/env-providers/Cargo.toml#L15)）。运行、L-C 验证、云端扫描三处共用。云端发现违规时标记 `pending_review`，付费模板直接拒绝。
4. **消除 RUN-02 的时间差。** 没有驻留预算时，也把已校验的模型从 stdin 交给 `compose up`，与有预算的路径一致（[lib.rs#L3273-L3281](../../crates/env-providers/src/lib.rs#L3273)）。如果 stdin 模式下 build 行为有差异，先实测再决定。

**测试与验收**
- 为表中每个键准备一个夹具：运行路径、L-C 和云端扫描都要拒绝，且错误信息指出具体键名。
- 合法的回环端口、项目内 bind、命名卷照常启动。
- 带 `[security] allow` 的模板在导入后仍被拒绝，人在桌面勾选后才能启动。
- 六平台夹具只依赖 `compose config` 输出，不需要真实 Docker。另跑一次 Linux 真机冒烟。

### PUB-01 / IMP-04 · 扫描的不是安装的；大小写不敏感文件系统穿透

**证据（已核对）**
- 服务器 `normalize_archive_path` 只去掉前导 `./` 和结尾 `/`：[template_scan.rs#L507](../../apps/cloud-api/src/template_scan.rs#L507)。
- 客户端按路径组件规范化：[pm-engine lib.rs#L99](../../crates/pm-engine/src/lib.rs#L99)。客户端不去重，校验取第一份、落盘时后一份覆盖前一份：[template.rs#L3273-L3289](../../crates/pm-engine/src/template.rs#L3273)。
- 排除名单按原样比较：[pm-engine lib.rs#L363](../../crates/pm-engine/src/lib.rs#L363)。

**影响**
- `template.json` 与 `.//template.json` 并存时能通过服务器的去重，服务器校验第一份，客户端安装第二份。档位、配方和 L-C 证据的检查因此失效。
- 在 APFS 或 NTFS 上，`scaffold/.GIT/config` 会写进真实的 `.git/config`。植入 `core.fsmonitor` 后，用户、IDE 或本应用下一次执行 `git status` 时就会运行其中的命令。

**修复方案（H04 第一部分）**
1. **共用一个规范化函数。** 在 `wpmmcc-protocol` 新增纯函数 `archive_path::normalize(raw) -> Result<NormPath>` 和 `collision_key(&NormPath)`；cloud-api 与 pm-engine 都已依赖 protocol。`normalize` 的规则：
   - 拒绝绝对路径、`..`、NUL、反斜杠、冒号（Windows 盘符和备用数据流）、控制字符；
   - 拒绝 Windows 保留名（`CON`、`AUX`、`NUL`、`COM1`–`COM9`、`LPT1`–`LPT9`，含带扩展名的形式）；
   - 拒绝以点或空格结尾的路径段；
   - 丢弃 `.` 段和空段。

   `collision_key` 的规则：先 NFC 归一化，再做大小写折叠，再去掉段尾的点和空格。
2. **重复即致命。** 两端遇到 `collision_key` 相同的两个条目，一律判定为 `security_fatal`。
3. **排除判断用折叠后的键。** `is_workspace_excluded` 与 `is_agent_project_config_path` 都比较 `collision_key`。命中排除名的条目**拒绝整包**，不是跳过。
4. **补齐单测。** 重复条目、`./` 变体、大小写变体、NFC/NFD、Windows 保留名、结尾点。服务器与客户端用同一组夹具，结果必须一致。

### PUB-02 · 先扫描后鉴权，发布路径可被滥用

**证据（已核对）**：社区首发路径已把付费/配额挪到扫描之前（`enforce_community_publish_quota` → `scan_for_publication`）；回归见 `h05_unpaid_publish_rejects_before_secret_scan` 与证据 `evidence/h05-publish-quota-before-scan.json`。SemVer 降级守卫见 `ensure_semver_not_downgrade` / `h05_semver_downgrade_*` 与证据 `evidence/h05-semver-downgrade-guard.json`。上传/发布 per-user 限流桩见 `PublishUploadRateLimiter`（经 `check_community_publish_pre_body` / `check_community_version_pre_body` 与付费/配额同路读体前 fail-closed → `RATE_LIMITED`）；回归 `h05_publish_upload_rate_limit_*` + `h05_rate_limited_upload_rejects_before_body_consume`，证据 `evidence/h05-publish-upload-rate-limit.json`。读体前拒见 `h05_unpaid_upload_rejects_before_body_consume`，证据 `evidence/h05-publish-pre-body-quota.json`（已知 `Content-Length` + `Expect: 100-continue` 时未付费/超限不缓冲 64MiB；chunked 无 CL 时应用侧仍不整包缓冲，但对端可能继续推流）。Admin 上传 pre-body 鉴权（配额显式豁免）见 `check_admin_upload_pre_body` / `h05_admin_unauth_upload_rejects_before_body_consume`。版本所有权读体前校验见 `check_community_version_pre_body` / `h05_non_owner_version_upload_rejects_before_body_consume`。扫描：`spawn_blocking` + `TemplateScanLimiter`（全局≈CPU/2、单用户 1）+ `window_log_max` + 去掉整包 lossy 文本扫描、条目流式有界缓冲。仍开放：
- CDN 下载专用限流与 IP 桶仍待；
- chunked 无 CL 的传输层早拒仍待；
- 并发 20 上传的常驻内存门槛（R1 基线）仍待量化。

**修复方案（H05 第一部分）**
1. ~~调整顺序：鉴权 → 付费会员 → 配额 → 扫描 → 存储。~~（社区首发首片已落地；版本升级路径原本已先查付费。）
2. ~~扫描放进 `spawn_blocking`，外面加全局并发信号量（例如 CPU 核数的一半）和单用户并发 1。~~
3. ~~去掉对整包压缩字节做的文本扫描；条目按流读取，设定缓冲上限；zstd 解码器设置 `window_log_max`。~~
4. ~~发布加入 per-user 限流（内存窗口桩）。~~ ~~兑换接入用户+IP 限流桩（PUB-04）。~~ CDN 下载仍待。
5. ~~读体前拒未付费/超配额（已知 Content-Length / middleware）。~~ ~~发布限流前移到同路读体前。~~ ~~admin 读体前鉴权；版本所有权读体前校验。~~ chunked 传输层早拒仍待。

**验收**
- ~~非付费账号发布含密钥包时返回 `QUOTA_EXCEEDED` 而非扫描 `BAD_REQUEST`（首片）。~~
- ~~非付费账号上传 64 MiB 的包，在读完请求体之前就返回 403（已知 Content-Length + Expect: 100-continue）。~~
- ~~超限付费账号上传 64 MiB 的包，在读完请求体之前就返回 429 `RATE_LIMITED`（已知 Content-Length + Expect: 100-continue）。~~
- ~~未鉴权 admin 上传 / 非所有者版本上传在读体前 401。~~
- 并发 20 个上传时，服务器的常驻内存有上限（目标值先在 R1 环境测出基线，再定门槛）。

## 3. P1/P2 问题与修复

### 3.1 导入与升级（H04 其余部分）

| 编号 | 证据 | 修复 | 验收 |
|---|---|---|---|
| IMP-05 | [template.rs](../../crates/pm-engine/src/template.rs) import `managed_set` / upgrade `lock_managed` | ~~导入时用 `is_safe_template_manageable_path` 过滤 `managed_set`；升级时对 `lock_managed` 再过滤一次~~（已落地；预览非致命警告 + 锁过滤/毒锁清理） | ~~托管路径里写 `src/main.ts` 时，导入给出警告并不托管该路径~~ |
| IMP-06 | [template.rs#L3277](../../crates/pm-engine/src/template.rs#L3277)、[#L1339](../../crates/pm-engine/src/template.rs#L1339) | 预览增加"会影响 Agent 或 IDE 行为的文件"分组，覆盖 `AGENTS.md`、`CLAUDE.md`、`.agents/skills/**`、`.cursor/rules`、`.claude/settings.json`、`.vscode/tasks.json`、`.envrc`、`.husky/**`、`.github/workflows/**`，并展示全文；含 hooks 或自动运行的文件默认写到 `.wpmmcc-dev/quarantine/`，项目受信后再由人放行 | 预览列出这些文件；未受信时 `.vscode/tasks.json` 不在原位置 |
| IMP-07 | [lib.rs#L4740-L4763](../../crates/core-bus/src/lib.rs#L4740) | 改用 `create_dir_in_sandbox` 与 `atomic_write_bytes_in_sandbox` | `deploy/` 为符号链接时写入失败，项目外没有出现文件 |
| IMP-08 | [lib.rs#L1930](../../crates/core-bus/src/lib.rs#L1930)、[template.rs#L3438](../../crates/pm-engine/src/template.rs#L3438) | 预览突出显示签名者指纹，并允许按受信注册表钉扎；内容哈希覆盖所有 manifest 字段，`schema_version` 升级后旧包仍按旧规则校验 | 只改 `description` 就无法通过签名校验 |
| IMP-09 | [lib.rs#L1931](../../crates/core-bus/src/lib.rs#L1931) 与 [#L1966](../../crates/core-bus/src/lib.rs#L1966) | 把 `require_signature` 传入 `TemplateImportOptions`，只读一次、解压一次 | 导入只打开归档一次（用计数探针验证） |
| IMP-10 | [template.rs#L1789-L1812](../../crates/pm-engine/src/template.rs#L1789)、[#L2306](../../crates/pm-engine/src/template.rs#L2306) | 来源和首个签名者记在 `index.sqlite`，不信任项目内的锁文件；未签名项目第一次变成有签名者时需要人确认；`TemplateAdopt` 显式设置 `enforce_same_signer` | 改锁文件里的 `origin_kind` 拿不到官方豁免 |
| IMP-11 | [template.rs](../../crates/pm-engine/src/template.rs) `render_placeholders_with_answers` / `resolve_and_validate_wizard_answers` | ~~项目名和字符串答案拒绝换行与控制字符；占位符单轮替换（答案内 `{{…}}` 不再展开）~~（已落地；YAML/shell 按文件类型转义仍待） | ~~答案里含 `\nprivileged: true` 时被拒绝；`{{a}}`→`outer-{{b}}` 不递归~~ |

### 3.2 容器与预览（H03 其余部分）

| 编号 | 证据 | 修复 | 验收 |
|---|---|---|---|
| RUN-02 | [env-providers lib.rs#L3260-L3281](../../crates/env-providers/src/lib.rs#L3260) | 见 RUN-01 修复第 4 点 | 在检查和启动之间改 compose 文件，不影响实际启动的内容 |
| RUN-03 | [preview-proxy lib.rs#L504](../../crates/preview-proxy/src/lib.rs#L504) | 只接受 `Host` 为 `127.0.0.1:<port>`、`localhost:<port>`、`[::1]:<port>` 的请求，其余返回 421；WebSocket 握手还要校验 `Origin` | 伪造 `Host: evil.example` 被拒绝，正常预览不受影响 |

### 3.3 镜像供应链（H07）

| 编号 | 证据 | 修复 | 验收 |
|---|---|---|---|
| MIR-01 | [mirrors.json#L338](../../registry/mirrors.json#L338)；付费模板只禁浮动 tag：[templates.rs#L778](../../apps/cloud-api/src/templates.rs#L778) | 实例化时把 `image:tag` 解析成 digest（优先查官方源），写进 `.template-lock.json` 或生成的 compose，以 `image@sha256:` 拉取。digest 是内容地址，即使经社区镜像源拉取也由 Docker 校验。镜像源分两级：一级（官方或自有）可按 tag 拉取，二级（社区）只用于有 digest 的拉取。实现与 [06 §3](06-runtime-and-mirror-reliability.md) 的"同一内容，选更可用的来源"一致 | 本地假 registry 对同一 tag 返回不同内容时，拉取失败并说明原因 |
| MIR-02 | [smart_resolver.rs#L606](../../crates/runtime-mgr/src/smart_resolver.rs#L606)、[runtime-mgr lib.rs#L1650](../../crates/runtime-mgr/src/lib.rs#L1650) | `is_safe_mirror_url` 只接受 `https://`；回环地址的 `http://` 单独判断，函数改名为 `is_loopback_or_https_mirror` | 配置 `http://` 公网镜像源时被拒绝 |
| MIR-03 | [hw-advisor lib.rs#L761](../../crates/hw-advisor/src/lib.rs#L761)、[#L843](../../crates/hw-advisor/src/lib.rs#L843) | 不再输出 `tee /etc/docker/daemon.json`；改为生成"合并后的预览加原文件备份"脚本，只增改 `registry-mirrors` 一个键，并展示 diff；Docker 安装改为发行版仓库或官方 apt/yum 源的签名安装步骤，去掉 `curl \| bash` | 已有 `data-root` 的 daemon.json 合并后该键仍在 |
| MIR-04 | [hw-advisor lib.rs#L769-L778](../../crates/hw-advisor/src/lib.rs#L769) | 改用 `fs_atomic`；返回错误；内容不同就更新 | 镜像源列表变化后文件被更新 |
| MIR-05 | [runtime-mgr lib.rs `load_mirrors_manifest`](../../crates/runtime-mgr/src/lib.rs) + [signed_registry.rs](../../crates/runtime-mgr/src/signed_registry.rs) | ~~覆盖文件与签名信封一起存放，加载时重新验签；未签名/篡改拒绝并回落到内置列表（`WPMMCC_ALLOW_UNSIGNED_MIRRORS_OVERRIDE=1` 逃生阀）~~ | ~~手改覆盖文件后，加载时回落到内置列表~~ |

### 3.4 云端治理（H05 其余部分）

| 编号 | 证据 | 修复 | 验收 |
|---|---|---|---|
| PUB-03 | `revoked_at` 只写 NULL：[templates.rs#L1322](../../apps/cloud-api/src/templates.rs#L1322)；路由表 [lib.rs#L884](../../apps/cloud-api/src/lib.rs#L884) | 新增作者专属接口：撤销授权、停用邀请码、下架模板、改可见性；SQLite 与 PG 存储同步、补迁移和 `openapi.yaml`；acquire 和 CDN 都检查撤销状态 | 撤销后 acquire 返回 403；已签发的 CDN 链接在 TTL 内也失效（见 PUB-09） |
| PUB-04 | [security.rs](../../apps/cloud-api/src/security.rs) `InviteRedeemRateLimiter`、[templates.rs](../../apps/cloud-api/src/templates.rs) `hash_invite_code` / `validate_custom_invite_code_strength` | ~~兑换按用户+IP 限流；自定义码 ≥12 且 ≥3 类字符；码哈希为 HMAC-SHA256（`WPMMCC_INTERNAL_HMAC_SECRET` + `wpmmcc-invite-code-v1` 域分隔，非裸 blake3）；冲突 409~~ | ~~暴力兑换 429；弱码 400；码冲突 409~~ |
| PUB-05 | [core-bus lib.rs 验签](../../crates/core-bus/src/lib.rs)；签名内容 [cloud-api lib.rs](../../apps/cloud-api/src/lib.rs) | ~~`wpmmcc-cloud-tpl-v2` 覆盖 `is_official`~~（首片）；~~acquire/CDN 发 `v2.1` + wire `owner_id`/`visibility` + core-bus 优先验 v2.1→v2→v1~~（本片）；仍待：官方独立密钥与灰度。兼容期内客户端仍接受 v1/v2，但 v1 一律不受信 | ~~篡改 `is_official` 未重签 → 验签失败~~；~~线上 acquire/CDN 篡改 `owner_id`/`visibility` 未重签 → 验签失败~~；仍待：独立官方密钥 |
| PUB-06 | [cloud-api lib.rs](../../apps/cloud-api/src/lib.rs)、[registry_dist.rs](../../apps/cloud-api/src/registry_dist.rs) | ~~按用途分三把密钥（模板包 `WPMMCC_TEMPLATE_SIGNING_*`、relay 票据、Track-B `WPMMCC_REGISTRY_SIGNING_*`）；生产 `validate_production_readiness` 缺 TEMPLATE/REGISTRY 或三钥公钥撞车 → 拒绝启动；开发 auto-gen 0600~~（本片）；仍待：KMS 加载、客户端钉扎公钥列表轮换 | ~~生产缺 TEMPLATE_* 拒绝启动；三钥公钥两两不同~~；仍待：轮换并存 |
| PUB-07 | [templates.rs](../../apps/cloud-api/src/templates.rs) `resolve_version_rollout` | ~~扫描通过后 `designated_paid` 缺 `rollout`/`X-Wpmmcc-Version-Rollout` 默认 gray（不改 `latest_version`）；显式 `full` 才推送全部授权用户；既有 `flagged_for_review`→`pending_review` 门禁保留~~（本片）；仍待：扩充扫描规则、抽样灰度、定时自动放量 | ~~缺 flag 默认 gray；`full` 才 promote~~；仍待：规则夹具扩充 |
| PUB-08 | [templates.rs#L1213](../../apps/cloud-api/src/templates.rs#L1213)、[#L2602](../../apps/cloud-api/src/templates.rs#L2602) | ~~新版本不得低于当前 latest（core SemVer 降级 → 409 Conflict）~~（首片：`ensure_semver_not_downgrade`）；仍待：把 build metadata 视为同版本冲突、行锁事务收紧 | ~~先发 `2.0.0` 再发 `0.1.0`，第二次返回 409~~（首片已覆盖）；build-only 冲突仍开放 |
| PUB-09 | [templates.rs acquire/CDN](../../apps/cloud-api/src/templates.rs) | ~~CDN HMAC 绑定 `uid`+`n`（nonce），TTL 120s；缺/空 nonce、uid 重绑、过期 fail-closed~~（薄片）；仍待：下载时查撤销/nonce 表使已签发 URL 在授权撤销后失效；webhook nonce 与授权同事务，失败时 nonce 不被消耗 | ~~付费 acquire→CDN 正常；跨用户重绑/缺 nonce 拒~~（薄片）；仍待：授权失败后用同一 webhook 请求重试能成功 |

### 3.5 注册表元数据（H06）

> **命名交叉对照：** 执行计划 B8 已用任务号 **H06** 表示镜像 digest 钉扎（证据 `h06-digest-pin-deny-unpinned.json`，文档本篇对应 **H07/MIR**）。本节 **H06 / REG-\*** 注册表信封主题在计划中记为 **H06b**，证据 `h06b-registry-metadata.json`。

| 编号 | 证据 | 修复 | 验收 |
|---|---|---|---|
| REG-01 | [signed_registry.rs](../../crates/runtime-mgr/src/signed_registry.rs) | ~~信封强制 `key_id`（签名覆盖，须匹配钉扎公钥）~~（首片已覆盖）；仍待：官方与自定义来源分目录存放，或官方密钥可以覆盖其他密钥签的资产 | ~~缺/错 `key_id` 被拒绝~~；仍待：自定义源发布 `9999.0` 之后官方同步仍然成功 |
| REG-02 | [signed_registry.rs](../../crates/runtime-mgr/src/signed_registry.rs)、[registry_dist.rs](../../apps/cloud-api/src/registry_dist.rs) | ~~签名内容加入 `expires_at`；过期/缺字段/不可解析版本 fail-closed~~（首片）；仍待：`issued_at`、单调序号、bundle 级再签、304 附签名时间戳 | ~~过期信封拒绝~~；仍待：源端长期 304 到期后报"注册表已过期" |
| REG-03 | [signed_registry.rs](../../crates/runtime-mgr/src/signed_registry.rs) | ~~状态损坏 fail-closed；bundle **先 prepare 全部资产再写入**~~（首片）；仍待：L3 重置、全量 `fs_atomic`、失败回滚暂存 | ~~第 2 个资产被拒绝时第 1 个未写入~~（prepare 短路） |

### 3.6 性能、稳定性与兼容性（H08）

| 编号 | 问题与证据 | 修复 |
|---|---|---|
| PERF-01 | ~~发布时同时持有请求体、base64 和解码后数据，S3 路径再复制一次~~ | ~~stage→commit 临时对象；JSON 路径 take/drop base64 后再持有解码字节~~ |
| PERF-02 | ~~模板列表无分页~~ | ~~keyset `limit`/`cursor` + openapi + `idx_templates_list_keyset`（PG trigram 见 gaps）~~ |
| PERF-03 | ~~CSV 批量授权逐行查询，SQLite 下持有全局锁~~ | ~~集合化 IN 查询 + 分块；SQLite `spawn_blocking`~~ |
| PERF-04 | ~~客户端下载不设上限；CDN `fs::read` 整文件~~ | ~~流式下载 + `MAX_TPLPKG_ARCHIVE_BYTES` 哈希；CDN `ReaderStream`~~ |
| PERF-05 | ~~import/instantiate/upgrade/adopt 不在 `spawn_blocking`~~ | ~~与 TemplateValidate 同模式进 blocking pool~~ |
| PERF-06 | ~~升级时仅全量检查点~~ | ~~`create_upgrade_safety_checkpoint`：managed_paths 增量，失败/空覆盖回退全量~~ |
| STAB-01 | upgrade、adopt 中途失败不回滚 | ~~失败时 `restore_checkpoint`；恢复失败则 `needs_recovery` + `RecoveryRequired`（不报成功）~~ |
| STAB-02 | 恢复标记写入失败被吞（[checkpoint.rs#L539](../../crates/pm-engine/src/checkpoint.rs#L539)） | 向上返回，并写进 `RecoveryRequired` 信息 |
| STAB-03 | `wpmmcc.json` 损坏时，覆盖导入静默生成新身份（[template.rs](../../crates/pm-engine/src/template.rs)） | ~~返回 `InvalidParam`；显式 `allow_mint_new_identity_on_corrupt` 才可重建身份~~ |
| STAB-04 | 导入不锁目标目录；回落提交路径没有回滚（[template.rs#L1411](../../crates/pm-engine/src/template.rs#L1411)） | 对目标目录加 `ProjectWriteLock`；回落路径按覆盖导入处理 |
| STAB-05 | 云端本地对象写入非原子（[storage.rs](../../apps/cloud-api/src/storage.rs)）；孤儿清理允许 `min_age_secs = 0` | ~~临时文件、fsync 后 rename；`min_age_secs < 3600` 拒绝~~ |
| STAB-06 | PG 约束不含 `banned`；`max_uses` 取值范围两端不同 | ~~`0016` 将 `templates.status` 含 `banned`；`max_uses` CHECK/`validate_invite_max_uses` 统一 `1..=10000`（取消 PG `i32::MAX` 静默钳制）~~（本片） |
| STAB-07 | 云端安装后写索引的错误被吞（[core-bus lib.rs#L9809](../../crates/core-bus/src/lib.rs#L9809)） | 向上返回，或作为结构化警告返回，同时不授予信任 |
| COMP-01 | lock 与 manifest 不校验 `schema_version`，新版本文件会被降级（[template.rs#L1771](../../crates/pm-engine/src/template.rs#L1771)、[#L3274](../../crates/pm-engine/src/template.rs#L3274)） | 只接受 `1.x`；未知字段原样保留，或主版本号更高时拒绝，遵守 [compatibility.md](../compatibility.md) |
| COMP-02 | 打包统一写 0644，脚本丢失执行位（[template.rs](../../crates/pm-engine/src/template.rs)） | ~~打包保留执行位为 0755/0644；导入恢复；清除 setuid/setgid~~（已落地） |
| COMP-03 | 反斜杠、Windows 保留名、备用数据流 | 由 H04 的共用规范化函数统一处理 |
| COMP-04 | 验证包签名靠重新序列化结构体（[protocol lib.rs#L1496](../../crates/protocol/src/lib.rs#L1496)） | 对客户端发来的原始规范 JSON 字节签名；`schema_version` 只接受已知取值 |
| COMP-05 | `openapi.yaml` 缺 `primary_category` | 按仓库规则 §2 同步补上 |
| COMP-06（需实测） | 验证包放在请求头，可能超过 nginx 默认 8 KB；R2 自定义域名下的预签名 URL 可能失效 | 验证包改放在 multipart 请求体；在 R2 上实测两种域名 |

## 4. 修复包、契约同步与顺序

| 修复包 | 内容 | 必须同步的契约面 | 前置 |
|---|---|---|---|
| **H01 · P0** | 调用者与信任授予 | `CallerContext` 注释、DOC-05、[03](03-agent-access-and-documents.md)、CLI 提示与 i18n、MCP E2E 负例 | — |
| **H02 · P0** | 信任绑定、原子写入、外部输入时重置 | `index.sqlite` v5 迁移、[compatibility.md](../compatibility.md)、桌面信任确认页 | H01 |
| **H03 · P0** | Compose 运行策略、回环端口、stdin 模型、预览 Host 校验 | `workspace.toml` 的 `[security]` 结构、DOC-04、架构 16、cloud-api 扫描 | — |
| **H04 · P0/P1** | 共用路径规范化、重复与大小写碰撞、托管路径、Agent 与 IDE 文件隔离、只读一次 | `wpmmcc-protocol` 新模块、`.tplpkg` 规则文档、预览响应结构（bindings.ts） | — |
| **H05 · P0/P1** | 先鉴权再扫描、限流、撤销、SemVer、签名 v2、拆分密钥、灰度 | `openapi.yaml`、SQLite 与 PG 迁移、web-portal、运维手册里的密钥部分 | H03（扫描复用规则） |
| **H06 · P1** | 注册表 key_id、过期、304、fail-closed、原子写入 | 注册表信封格式版本、`registry-catalog-sync.yml` 增加真实验签并设置 `permissions: contents: read` | H05（拆分密钥） |
| **H07 · P1** | digest 钉扎、镜像源分级、只用 HTTPS、合并 daemon.json | `mirrors.json` 结构、`.template-lock.json` 增加 digest、[06 §3](06-runtime-and-mirror-reliability.md) | H04 |
| **H08 · P1/P2** | 性能、稳定性、兼容性各项 | 视具体项而定 | — |

**顺序：** `H01 + H03 + H04（规范化部分）` 并行 → `H02` → `H05 + H04（其余）` → `H06 + H07` → `H08`。

在 H01–H04 的 P0 部分完成之前，"导入第三方模板后一键运行"只在 R0/R1 测试环境开放（见 [09](09-test-architecture-and-environments.md)）。对外只开放官方模板，并在界面上提示：第三方模板需要人工审阅 compose 后才能运行。

每个修复包关闭时，按仓库规则执行 `cargo test --workspace`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo run -p wpmmcc-app-mcp -- --self-check`。涉及桌面或 Web 时再跑对应的 pnpm 测试与构建。证据格式沿用 [08 §4](08-execution-backlog.md)。

## 5. 已确认做得好的部分

以下内容已经核对，修复时不要回退：
- **归档条目：** 只允许普通文件和目录；拒绝 `..`、绝对路径与 NUL；有条目数、单条大小、解压总量和流大小四重上限，且都在写盘之前检查。
- **导入过程：** 先在暂存目录生成，覆盖导入前做检查点、失败时恢复；导入时不执行任何脚本。
- **签名校验：** 客户端在缓存前校验 sha256 和 Ed25519；官方主机钉扎编译期公钥，不采用首次信任；Track-B 先全部验签再写盘。
- **云端发布：** 发布配额在事务内复查（PG 用 advisory lock）；对象存储的 key 由服务器生成；acquire 在两套存储中都检查付费会员、所有者和授权。
- **本地服务：** Owner 与预览代理只监听回环地址；Owner 要求 Bearer token；`daemon.json` 原子写入、权限 0600、拒绝符号链接、不含 ui_secret。
- **L3 票据：** HMAC、一次性、绑定参数并有过期时间；staging 租约只能由桌面签发。
- **生成的 Compose 与 L-C：** 智能生成的 compose 默认绑定 `127.0.0.1`，不生成 `privileged`；L-C 测试流程会检查回环绑定和清理。

## 6. 未覆盖与待实测

- **只看了关键路径、未逐行审完：** compose 清理时的标签过滤、`process_mgr`、Windows 上 Owner 的传输方式与权限（ACL）、agent-adapters 合并用户全局配置的细节、relay 与 P2P。
- **需要实测：**
  - 运行时加载器是否再次校验磁盘上的配方（决定 PUB-01 在运行时的实际后果）；
  - Windows 下 `canonicalize` 产生的 `\\?\` 前缀是否影响 H02 的根路径比对；
  - 写入 `.WPMMCC-DEV/pids` 是否会影响停止服务时发信号的目标；
  - stdin 模式下 `compose up` 的构建行为；
  - nginx 请求头大小限制与 R2 预签名 URL。
- **工作区改动：** `template.rs` 中未提交的签名者检查方向正确，IMP-10 是它旁边还剩的口子。
