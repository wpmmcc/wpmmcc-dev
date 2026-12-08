# 模板市场 / 容器 / 镜像 / Agent 安全修复核验报告（2026-12-08）

> 核验对象：`docs/modular-workspace-evolution/10-template-market-container-agent-security.md` 列出的 51 个问题（AGT/IMP/RUN/PUB/MIR/REG/PERF/STAB/COMP），以及 `11-active-execution-plan.md` 与 `evidence/h0x-*.json` 声称已完成的修复。
>
> 核验基线：分支 `test/compose-inventory-runner`，HEAD `02da5fa`。**所有修复都是工作区未提交改动**（约 54 个文件，+9448/-730）。下文行号均指当前工作区文件，提交后可能偏移。
>
> 核验方式：逐项读代码与 `git diff 02da5fa`，关键结论人工复核；本机运行 `cargo test --workspace --no-fail-fast`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo run -p wpmmcc-app-mcp -- --self-check`。本次未修改任何代码。

---

## 1. 结论

**没有"都解决了"。** 51 项中：

| 判定 | 数量 | 条目 |
|---|---|---|
| 已修复 | 1 | IMP-05 |
| 部分修复 | 17 | AGT-01、IMP-01、IMP-04、PUB-01、RUN-01、PUB-02、PUB-03、PUB-05、PUB-08、PUB-09、MIR-01、MIR-02、REG-02、REG-03、IMP-10、COMP-03、COMP-05 |
| 未修复 | 32 | IMP-02、IMP-03、RUN-02、RUN-03、IMP-06、IMP-07、IMP-08、IMP-09、IMP-11、MIR-03、MIR-04、MIR-05、PUB-04、PUB-06、PUB-07、REG-01、PERF-01..06、STAB-01..07、COMP-01、COMP-02、COMP-04 |
| 无法在本机判定 | 1 | COMP-06（需 nginx + R2 实测） |

要点：

1. **8 个 P0 没有一个完全修好。** IMP-02、IMP-03 完全未动；AGT-01 有"首写即受信"旁路；IMP-01 有信任重绑 bug；RUN-01 云端不用同一套规则，且有多个漏网键；PUB-01/IMP-04 服务器与客户端仍不一致；PUB-02 只覆盖社区发布路由。
2. **修复引入了回归。** 最严重的是检查点：`normalize_safe_rel_path` 换成严格归档规范化后，工作区里只要有一个 `Icon\r`、`src/aux.rs`、`a:b.txt` 之类的普通文件，检查点创建、升级、覆盖导入、恢复、P2P 同步就会整体失败（§4.1）。
3. **云端新增 delist/relist 可绕过审核**：作者可把 `pending_review` 模板下架再上架成 `active/approved`（§4.3）。
4. **本机门禁未通过**：`cargo test` 有 3 个失败，`cargo clippy -D warnings` 有 3 个错误（§2）。
5. **证据文件夸大**：`evidence/h0x-*.json` 全部标 `candidate_sha=02da5fa`，但代码未提交；`h03` 称"已接入运行路径"但 7 个测试全是纯函数测试；`h04` 称"服务器与客户端共用"但服务器没有排除名检查（§5）。
6. 未完成项里，**没有一项是因为缺签名证书或人工条件而做不了的**。真正受环境限制的只有 COMP-06（nginx/R2）和 Linux 真机 compose 冒烟（§6）。IMP-06 在 11 号文档里是"延后"，属于计划选择，不是条件不具备。

---

## 2. 本机检查结果

| 检查 | 结果 | 说明 |
|---|---|---|
| `cargo test --workspace --no-fail-fast` | **失败**（661 通过 / 3 失败） | 全部失败在 `wpmmcc-cloud-api --lib`，见下 |
| `cargo clippy --workspace --all-targets -- -D warnings` | **失败**（3 个错误） | 违反仓库"零警告"门禁 |
| `cargo run -p wpmmcc-app-mcp -- --self-check` | 通过 | `tool_count=11`、`l3_exposed=false`、`mcp_contract_version=2.1` |
| 前端、Portal、`public-beta-go-nogo.py` 等 | 未运行 | 本次范围是 Rust 安全修复 |

失败的测试：

| 测试 | 现象 | 判断 |
|---|---|---|
| `openapi_matches_router_routes_and_error_codes`（`apps/cloud-api/src/lib.rs:15777`） | 期望 76 个路由路径，实际 79 | 新增 revoke/delist/relist 三条路由后，路由契约测试没有同步更新。断言停在第一处，openapi 其余一致性未被检验 |
| `template_upload_limits_reject_oversized_declared_bodies`（`lib.rs:3479`） | 未带令牌的超大请求期望 413，实际 401 | pre-body 门先查鉴权再查大小。拒绝本身合理，但测试没更新；循环停在第一个路由，**4 个 admin 路由的超大请求拒绝没有被验证** |
| `template_upload_limits_accept_binary_boundary_and_reject_larger_stream`（`lib.rs:3514`） | chunked 上传时 `BrokenPipe` | 无令牌请求被提前断开，"chunked 超限返回 413"这条行为已没有测试覆盖 |

clippy 错误：

- `crates/runtime-mgr/src/signed_registry.rs:181`：`i64 -> i64` 多余转换（导致 runtime-mgr lib 编译失败）。
- `crates/protocol/src/lib.rs:5647`：对单元素做 for 循环。
- `crates/protocol/src/lib.rs:5853`：多余借用。

---

## 3. 逐项核验

### 3.1 P0

| ID | 判定 | 已做到 | 仍存在的问题（证据） |
|---|---|---|---|
| AGT-01 | 部分修复 | 执行信任门 `core-bus/src/lib.rs:9119-9193` 只允许 HumanUi 授信，其他调用者必须已受信；测试 `h01_local_cli_cannot_grant_or_bypass_exec_trust`（`lib.rs:20637`） | ① **首写即受信旁路**：`record_project_write`（`lib.rs:5639-5642`，decision/spec/board/issue 等写操作都走它）、smart_configure（`:5149`）、board sync（`:3839`）都会调 `reindex_project_from_fs`，新行默认 `trusted=1` 且绑定自身根目录（`index.rs:607-641`）。Agent 对一个新克隆的项目写一次卡片，项目就变成受信。② L-C smoke 在 `WPMMCC_VALIDATE_LC_SMOKE=1` 或 `CI=true` 时完全不查信任（`pm-engine/src/template.rs:737-751`）。③ 授信写入仍是 `let _ =`（`lib.rs:9140-9144`）；`insert_pending_l3_request` 仍 `let _ =` 且无上限（`:996`）。④ 拒绝提示里的命令写成 `project trust set <id>`（`:9182`），实际命令是 `projects trust --project-id <id>`。⑤ DOC-03/DOC-05 的边界说明没补 |
| IMP-01 | 部分修复 | `index.sqlite` v6 新增 `trusted_root_path`/`trusted_at`；迁移与未来版本 fail-closed（`index.rs:2780-2836`）；执行门比对规范化后的根目录 | ① **重绑 bug**：`set_project_exec_trusted` 绑定的是 DB 里的 `root_path`（`index.rs:498-517`），不是当前运行目录。副本被 reindex 时 `ON CONFLICT` 会把 `root_path` 改成副本路径（`:618-625`），之后用户给原项目授信，信任会绑到副本上。② 与 AGT-01 ① 叠加：副本首写即重新受信。③ `AGENTS.md:72` 仍写 `index.sqlite v4` |
| IMP-02 | **未修复** | — | 导入（`core-bus/src/lib.rs:2010-2016`）、`project.reindex`（`:4026-4036`）、云端安装（`:10708-10717`）、P2P（`:12051`、`:12946`）仍是"先写受信，再 `let _ =` 改为不受信"。`index.rs:4112` 的测试仍断言默认受信 |
| IMP-03 | **未修复** | — | 覆盖实例化官方模板仍置信（`lib.rs:2664-2670`）；新增的 demo promote 有同样问题（`:2792-2797`）；upgrade/adopt 不重置信任（`:4183-4224`、`:13026`、`:13055`） |
| RUN-01 | 部分修复 | 规则集中在 `recipe-parser/src/compose_security.rs:29-122`；真实 `compose up` 路径调用（`env-providers/src/compose_isolation.rs:161-176`，由 `env-providers/src/lib.rs:3406` 进入）；L-C 经 `validate_docker_config` 间接生效；`host_ip` 缺省或 `0.0.0.0`、短语法端口、`network_mode/pid/ipc=host`、宿主绑定挂载都会被拒；`x-wpmmcc.enforce_least_privilege` 只能收紧，模板不能给自己开例外 | ① **云端扫描不调用这套规则**（`apps/cloud-api/src` 中没有 `validate_compose_security`），"单一规则源"没有做到。② 服务级 `gpus` 不在 `DENY_PRESENT`（`compose_security.rs:31-37`），只拦了 `deploy.resources.reservations.devices`。③ `build.privileged`、`build.network: host`、`build.entitlements`、`build.ssh` 都不检查。④ 远程构建上下文（`https://github.com/...`）能通过 `path_escapes_project`（`:302-314`）；`_project_root_hint` 参数未使用（`:253`）。⑤ `security_opt` 允许自定义 `seccomp=<file>` 和 `label=type:spc_t`。⑥ `host_ip: localhost` 这里放行（`:238`），L-C 却拒绝（`template_lc.rs:709-713`），两条路径不一致。⑦ 没有任何"人工批准的例外"机制。⑧ 测试全是纯 JSON 函数测试（`:353-428`），运行路径、L-C、云端都没有测试 |
| PUB-01 / IMP-04 | 部分修复 | 共用 `normalize` 与 `collision_key`（`protocol/src/archive_path.rs:50-117`）；客户端 `pm-engine/src/lib.rs:98-113`，重复条目与排除名致命（`template.rs:3262-3278`）；服务器 `template_scan.rs:192-203`、`:525-532`；排除名按折叠后的键比较（`pm-engine/src/lib.rs:298-381`） | ① 没有 NFC（无 `unicode-normalization` 依赖，`archive_path.rs:104-107` 注明延后），大小写折叠只处理 ASCII。② 反斜杠没有被拒绝，两端都先转成 `/`（`template_scan.rs:527`、`lib.rs:103`），与文档要求不符。③ **服务器没有排除名检查**：没有 `.git` 段检查，`is_agent_project_config_path` 区分大小写（`template_scan.rs:683-704`），服务器接受 `scaffold/.GIT/config`，客户端拒绝，扫描与安装结论仍然不同（客户端 fail-closed，所以不是可利用漏洞，但违背"一致"目标）。④ 目录条目的冲突检查只在客户端做（服务器只查文件，`template_scan.rs:163`）。⑤ 客户端用完整 `scaffold/...` 路径匹配 `.mcp.json` 等精确名，预览时永不命中，导入时静默跳过（`template.rs:1148`）而不是整包拒绝。⑥ 两端都没有"归档内重复/冲突条目"的测试 |
| PUB-02 | 部分修复 | 社区发布路由有 pre-body 门（`apps/cloud-api/src/lib.rs:836-856`、`templates.rs:99-150`），测试 `h05_*` | ① 3 个 admin 上传路由没有 pre-body 门。② 没有 `spawn_blocking` 或并发信号量。③ 仍对整包做 lossy 扫描（`template_scan.rs:110-112`）。④ 没有 `window_log_max`。⑤ 版本上传路由不在读体前查所有权。⑥ 限流只在单实例内存里。⑦ chunked 请求不能提前拒绝，相关测试现在失败（§2） |

### 3.2 P1 / P2：导入、升级、容器

| ID | 判定 | 证据与残留 |
|---|---|---|
| IMP-05 | **已修复** | 导入过滤 `template.rs:1136-1145`；锁文件重新过滤与清理 `:1837-1852`、`:1909-1914`、`:2150-2156`；预览提示 `:3428-3455`；测试 `imp05_import_filters_unsafe_managed_paths_and_upgrade_scrubs_poisoned_lock`。注意：允许列表含 `.agents/`（`:218`），与 IMP-06 重叠 |
| IMP-06 | 未修复（计划延后） | `11-active-execution-plan.md:68-70` 写明延后；预览没有"影响 Agent/IDE 的文件"分组 |
| IMP-07 | 未修复 | `core-bus/src/lib.rs:5106` 用 `project_root.join`，`:5125` 普通 `fs::create_dir_all`，`:5128` 写入；`deploy/` 为符号链接时仍会被跟随 |
| IMP-08 | 未修复 | 内容哈希（`template.rs:3503-3545`）不含 `description`、`author`、`category`、`primary_category`、`created_at`、`schema_version`；只改描述仍能通过验签 |
| IMP-09 | 未修复 | `core-bus/src/lib.rs:1964` 先 `preview_template`，`:1999` 再 `import_template_with_wizard`（`require_signature: false`，`:1993`），归档读两次 |
| IMP-10 | 部分修复 | 只加了"已签名降为未签名"的拦截（`template.rs:1798-1821`）。官方豁免仍读可编辑锁文件里的 `origin_kind`（`:1800`），把它改成 `official_builtin` 即可绕过签名者检查；未签名→签名直接落到 `_ => {}`，不需要确认；`TemplateAdopt` 用 `..Default::default()`，没有显式 `enforce_same_signer`（`core-bus/src/lib.rs:4213-4217`）；新分支无测试 |
| IMP-11 | 未修复 | `render_placeholders_with_answers`（`template.rs:4132-4158`）顺序 `replace`，会多轮替换；答案不拒绝换行（只校验键，`:3700`） |
| RUN-02 | 未修复 | 非预算路径校验后由 `compose_command(...)` 重新读文件启动（`env-providers/src/lib.rs:3411-3419`），只有预算路径通过 stdin 传入已校验模型（`:3440-3442`）；L-C 同样（`template_lc.rs:233-270`） |
| RUN-03 | 未修复 | `crates/preview-proxy` 相对基线没有任何改动；`dispatch_incoming_connection`（`:504-546`）不查 `Host`/`Origin`，HTTP 处理丢弃入站 `Host` 并改写 `Origin`（`:678-704`），WebSocket 改写 `Origin` 而非校验（`:608-611`）；DNS 重绑定仍可行 |

### 3.3 镜像与注册表

| ID | 判定 | 证据与残留 |
|---|---|---|
| MIR-01 | 部分修复 | `DigestPinPolicy` 默认 Soft，由模板自带 lock 的 `policy` 选择启用（`runtime-mgr/src/lib.rs:361-376`；`env-providers/src/lib.rs:2496-2544`）；digest 来自项目文件或本地首次使用即信任。非 CN 区不改写 compose（`:2396-2400`）；CN 区 DenyUnpinned 失败时回落原文件，等于 fail-open（`:2427-2430`）；社区镜像仍不限 digest。**`lookup_trusted_digest` 按去掉 tag 的仓库名匹配**（`runtime-mgr/src/lib.rs:387-403`），`nginx:1.27` 的 digest 会被用来钉 `nginx:latest`；`strip_oci_image_tag` 对 `@sha256:` 处理错误 |
| MIR-02 | 部分修复 | `is_safe_mirror_url` 只收 https（`lib.rs:1801`）；但回环判断仍是前缀匹配（`lib.rs:4161-4165`、`smart_resolver.rs:606-610`），`http://127.0.0.1.evil.com` 会被当成本机 |
| MIR-03 | 未修复 | `hw-advisor/src/lib.rs` 无改动：仍 `tee` 覆盖 `/etc/docker/daemon.json`（`:762`、`:766`、`:843`、`:851`），仍推荐 `curl \| bash`（`:849`、`:854`） |
| MIR-04 | 未修复 | `:769-779` 仍非原子写、`let _ =` 吞错 |
| MIR-05 | 未修复 | 本地覆盖的 `mirrors.json` 加载时仍不验签 |
| REG-01 | 未修复 | 防回滚状态仍按文件名存，自定义与官方同目录（`core-bus/src/lib.rs:2835`、`profile.rs:156`），一次自定义刷新仍可冻结官方更新。10 号文档把 `key_id` 首片划掉，但核心问题没解决 |
| REG-02 | 部分修复 | `expires_at` 已签入；304 仍不校验即视为成功（`signed_registry.rs:522-543`）；无 `issued_at`/序号 |
| REG-03 | 部分修复 | 状态损坏 fail-closed（`:98-114`）；先 prepare 全部资产再写（`:565-596`）；但提交仍非 `fs_atomic`（`:427-431`），中途失败不回滚 |

### 3.4 云端

| ID | 判定 | 证据与残留 |
|---|---|---|
| PUB-03 | 部分修复 | 新增 revoke/delist/relist，两套存储 + openapi；仍不能停用邀请码、改可见性；CDN 下载不再查授权；只有 SQLite 测试。另见 §4.3 审核绕过 |
| PUB-04 | 未修复 | 兑换无限流；不检查码强度；blake3 无密钥；码冲突返回 500 |
| PUB-05 | 部分修复 | 验签逻辑正确，降级签名不能获得官方信任；但 `owner_id`/`visibility` 验证后未使用；环境变量 `WPMMCC_TEMPLATE_REGISTRY_PUBKEY` 可覆盖根公钥 |
| PUB-06 | 未修复 | 模板包与 relay 票据仍共用一把在线私钥（Track-B 已有独立环境变量密钥） |
| PUB-07 | 未修复 | 扫描规则未扩充；新版本扫描通过即推给全部授权用户 |
| PUB-08 | 部分修复 | 拒绝低于 latest 的版本；预发布版本排序缺失；`latest_version` 更新不在事务里，并发上传可回退 |
| PUB-09 | 部分修复（薄片） | CDN HMAC 绑定 uid + nonce；但 nonce 不存储，TTL 内可重放；下载不鉴权 uid；S3 路径无绑定；webhook nonce 仍与授权分属不同事务 |

### 3.5 PERF / STAB / COMP

| ID | 判定 | 说明 |
|---|---|---|
| PERF-01..04 | 未修复 | 发布内存放大、列表无分页、批量授权逐行查询、下载无上限均无改动 |
| PERF-05 | 未修复 | import/instantiate/upgrade/adopt 仍不在 `spawn_blocking` |
| PERF-06 | 未修复 | 升级仍做全量检查点 |
| STAB-01 | 未修复 | upgrade/adopt 中途失败不回滚 |
| STAB-02 | 未修复 | 恢复标记写入失败仍被吞 |
| STAB-03 | 未修复 | `wpmmcc.json` 损坏时覆盖导入仍静默生成新身份 |
| STAB-04 | 未修复 | 导入不锁目标目录；回落提交路径无回滚 |
| STAB-05 | 未修复 | 云端本地对象写入非原子；孤儿清理允许 `min_age_secs = 0` |
| STAB-06 | 未修复 | PG 约束不含 `banned`；`max_uses` 范围两端不同 |
| STAB-07 | 未修复 | 云端安装后写索引的错误仍被吞 |
| COMP-01 | 未修复 | lock 与 manifest 不校验 `schema_version` |
| COMP-02 | 未修复 | 打包仍统一 0644，脚本丢执行位 |
| COMP-03 | 部分修复 | 共用规范化拒绝 `:`、保留名、结尾点/空格；反斜杠被转换而非拒绝；NFC 延后，只做 ASCII 折叠。副作用见 §4.1 |
| COMP-04 | 未修复 | 验证包签名仍靠重新序列化结构体 |
| COMP-05 | 部分修复 | openapi 只在一处补了 `primary_category` |
| COMP-06 | 无法判定 | 需在 nginx 与 R2 自定义域名上实测 |

---

## 4. 修复引入的新问题

### 4.1 检查点 / 打包 / 同步对普通文件整体失败（高，已读代码确认）

`normalize_safe_rel_path`（`pm-engine/src/lib.rs:98-113`）改用严格归档规范化后，会拒绝含控制字符、`:`、结尾点或空格、Windows 保留名（按主名匹配，`aux.rs`、`con.js`、`src/aux/` 都算）的路径。它在遍历用户工作区时用 `?` 传播错误：

- 检查点创建 `checkpoint.rs:1081`、`checkpoint_cas.rs:286`；恢复 `:450`；读旧检查点 `:636`、`:997`；
- 打包 `template.rs:1555`；
- P2P `sync_bundle.rs:266`、`:314`、`:1281`、`:2201` 等。

后果：macOS 文件夹图标文件 `Icon\r`、Rust 项目常见的 `src/aux.rs`、或任何带冒号的文件名，都会让检查点创建失败。检查点是 upgrade、adopt、覆盖导入、smart_configure 覆盖写的前置条件，所以这些操作一起失败；旧检查点中含这类路径的也无法恢复。增量检查点则静默跳过这些文件。**归档规则应只用于 `.tplpkg` 内容，不应套到用户工作区遍历上。**

### 4.2 工作区排除名大小写折叠（中）

`is_workspace_excluded` 现在对每一段做大小写折叠（`pm-engine/src/lib.rs:357-371`）。`Target/`、`Releases/`、`Venv/` 等目录会被静默排除出快照和检查点，打包时则直接致命。

### 4.3 云端 delist/relist 可绕过审核（高，已读代码确认）

`apps/cloud-api/src/templates.rs:2085-2204`：

- delist 把任何非 `suspended` 状态置为 `suspended`（`:2098-2102`），包括 `pending_review`；
- relist 把它恢复为 `active/approved`（`:2149-2155`）；
- admin-hold 只看 `rejected` 和特定审计动作。

于是作者可以对待审模板先 delist 再 relist，跳过审核直接上架。另外：admin-hold 查询不含 `template.review.approve`，被拒后再被批准的模板仍无法复架；delist 复用 `suspended` 会挡住作者发新版本（`:1271`）；新端点没有 PG 测试；openapi 缺 403/429 响应。

### 4.4 注册表信封新旧不兼容（中）

信封新增的必填字段没有 `serde(default)`，签名前缀仍是 `wpmmcc-registry-v1`，新旧客户端与服务器双向无法互认。服务器启动时只签一次并缓存信封（`registry_dist.rs:433-437`），30 天后新客户端拿到的是过期信封而失败，持有 ETag 的客户端却因 304（`:369`、`:383`）一直"成功"。registry refresh 的错误码一律是 `GuardrailSecretDetected`（`core-bus/src/lib.rs:2853`），用户看到的原因是错的。

### 4.5 可能的回归，需要实测

- **所有 `build:` 服务可能在 up 路径被拒**：`docker compose config --format json` 会把 `build.context` 解析成绝对路径，而 `path_escapes_project` 把以 `/` 开头的路径视为越界（`compose_security.rs:307`）。若属实，`build: .` 在 `env-providers/src/lib.rs:3406` 和 L-C 都会失败；与此同时远程 URL 上下文反而能通过。
- `compose config` 输出是否保留顶层 `x-wpmmcc`（决定 H08 开关能否生效）。
- Docker 是否接受 `host_ip: localhost`。

### 4.6 第三方一键运行门实际作用有限

`THIRD_PARTY_ONE_CLICK_PUBLIC_ENABLED=false`（`third_party_one_click.rs:28`），唯一生产调用点是 `demo_run.rs:179`，而该函数已有 demo 白名单（`:180-186`），新门没有增加约束。`assert_one_click_origin_allowed` 没有非测试调用者。CLI/MCP/桌面端的 `env up`/`prepare`/导入路径都不经过它。

---

## 5. 证据与文档的准确性问题

1. `evidence/h0x-*.json` 全部写 `candidate_sha=02da5fa`，但对应代码是未提交改动，SHA 无法复现这些修复。
2. `h03-compose-security.json` 称规则"已接入"并有 7 个测试；接入属实，但测试全是纯函数测试，运行路径无测试。
3. `h04-archive-path-normalize.json` 称"pm-engine 与 cloud-api 共用"；规范化函数共用属实，排除名逻辑服务器没有。
4. 10 号文档把 IMP-05、PUB-05、PUB-08、PUB-09、REG-01..03 的部分内容划掉；其中只有 IMP-05 真正完成，其余都还有本报告列出的残留。
5. 11 号文档自称 B0–B8 完成，但同一文档仍列出 IMP-06..11 延后、H05/H06b 余项。
6. 11 号文档的修复包编号与 10 号不同（11 号 H06 = 镜像钉扎，即 10 号 MIR-01；11 号 H06b = 10 号注册表 H06；11 号 H07 = 日志脱敏；11 号 H08 = 最小权限开关），跨文档引用容易对错号。
7. `AGENTS.md:72` 仍写 `index.sqlite v4`，实际已是 v6。

---

## 6. 确实受本机 / runner 条件限制的项

以下项目本机无法完成验证，不计入"未修复"：

- COMP-06：nginx 请求头上限与 R2 自定义域名预签名 URL，需要真实部署环境。
- Linux 真机 compose 冒烟（evidence 文件自己标为 pending），以及 §4.5 的三项实测。
- A07 非开发者人工走查、T10 Claude Code/Codex 双客户端真实会话、六平台安装包签名（AGENTS.md 已标 `blocked`）。

除此之外，§3 中"未修复"和"部分修复"的残留都可以在本机完成和用单测覆盖，不依赖签名证书或人工条件。

---

## 7. 建议修复顺序

1. **先修回归与门禁**：§4.1 检查点回归（工作区遍历改回宽松规则，归档规则只用于 `.tplpkg`）；§4.3 delist/relist 审核绕过；修好 3 个失败测试和 3 个 clippy 错误。
2. **补齐 P0 信任链**：IMP-02（导入/reindex/云安装/P2P 改为一开始就写"不受信"，并传播错误）；IMP-03（覆盖实例化、demo promote、upgrade、adopt 重置信任）；AGT-01 首写旁路（`reindex_project_from_fs` 新行默认不受信）；IMP-01 重绑（授信绑定调用时的真实根目录）；去掉 L-C smoke 的环境变量豁免。
3. **RUN-01 收口**：云端扫描调用同一规则；补 `gpus`、`build.*` 特权键、远程构建上下文；统一 `localhost` 处理；增加运行路径测试；实测 §4.5。随后做 RUN-02（统一用已校验模型启动）、RUN-03（`Host` 校验返回 421）。
4. **PUB-01/IMP-04 对齐**：服务器补排除名与目录冲突检查；反斜杠改为拒绝；补归档级重复/冲突测试。
5. **镜像与注册表**：`lookup_trusted_digest` 按完整引用匹配；CN 区 DenyUnpinned 改为 fail-closed；回环判断改为解析主机名；REG-01 分目录；REG-02 校验 304；修复信封兼容。
6. 其余 P1/P2（IMP-06..11、MIR-03..05、PUB-02 余项、PUB-03..09 余项、PERF、STAB、COMP）按 10 号文档原计划推进。
7. 修复提交后，按真实提交 SHA 重新生成 evidence，并同步 10/11 号文档与 `AGENTS.md`。
