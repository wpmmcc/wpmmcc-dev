# 12 · 剩余可执行任务单（2026-12-09 汇总）

[总览](README.md) · [任务原表](08-execution-backlog.md) · [安全问题](10-template-market-container-agent-security.md) · [主动计划](11-active-execution-plan.md)  
对照核验：`iss/template-market-security-fix-verification-2026-12-08.md`  
异议/不合理项：`iss/task-disagreements-and-scope-notes-2026-12-09.md`

**原则：** 除**签名证书 / 公证冷钥**与**真人 R4 走通**外，本机可完成项一律排入并落地；不跳过、不把「延后」当完成。  
**基线：** 工作区相对 `02da5fa` 的未提交安全修复；提交后须按真实 SHA 重生 evidence。

---

## 0. 文档源汇总（本轮认真阅读）

| 目录/文档 | 对本轮的作用 |
|---|---|
| `docs/modular-workspace-evolution/08–11` | T/Q/H 任务、安全 51 项、批次进度与 Remaining debt |
| `docs/modular-workspace-evolution/01–07` | 模块模型、流程、兼容、镜像可靠性 |
| `docs/architecture/09/11/16/17/19/20` | 迭代波次、Docker/镜像规则、安装协同、公测执行、六平台签名 |
| `docs/11-public-beta-readiness…` + `release-readiness-audit/*` | 公测门禁；R01–R13；非签名自动化 vs 签名/真人 |
| `docs/panorama/*` | 全景业务流与测试矩阵 |
| `docs/05` / `compatibility.md` | MCP 11/0、兼容水位 |
| `iss/template-market-security-fix-verification-2026-12-08.md` | 对 10 号文档修复的独立核验（曾指出 P0 未齐、回归、证据夸大） |

---

## 1. 明确排除（本单不排工程实现，只留模板/门禁）

| 项 | 原因 |
|---|---|
| T13 六平台**签名包** / Apple 公证 / Azure Trusted Signing / Minisign 生产冷钥 | 需密钥与发行环境 |
| A07 / T14 **真人**观察试玩；T10 **真实** Claude/Codex 桌面会话；作者+验收者 R4 | 需真人 |
| COMP-06 R2 自定义域名实测；公网对称 NAT P2P；真实收退款 | 需生产/外网环境 |
| R01 生产直连写（若上位规则仍禁） | 规则冲突，见异议文档 |

---

## 2. 安全修复剩余（认同并必须做）

### 2.1 立即批 A — 信任与一键边界

| ID | 内容 | 验收 |
|---|---|---|
| AGT-01-L3 | `insert_pending_l3_request` 错误上抛；Profile 待审上限（如 20）+ 同参合并 | 单测：超限/失败可见 |
| AGT-01-DOC | DOC-03 / DOC-05 写明：能跑 shell 的 Agent 上 L0–L2 沙箱是协作约束非安全边界 | 文档 diff |
| GATE-1CLICK | `assert_one_click_*` 挂到 `env prepare/up`（非 demo 白名单且第三方 origin） | 负例单测；官方 demo 仍可 |
| IMP-06-NARROW | 预览「Agent/IDE 行为文件」分组+全文；**仅** hooks/自动运行类默认进 quarantine；受信后放行 API | 未受信时 `.vscode/tasks.json` 不在原位 |

### 2.2 立即批 B — PUB-02 / 扫描资源

| ID | 内容 |
|---|---|
| PUB-02-ADMIN | admin 上传路由同等 pre-body（至少鉴权+大小；配额策略与社区对齐或显式豁免文档） |
| PUB-02-SCAN | `spawn_blocking` + 全局/单用户扫描信号量；`window_log_max`；去掉整包 lossy 文本扫描 |
| PUB-02-OWN | 版本上传读体前校验所有权 |

### 2.3 立即批 C — H08 PERF

| ID | 内容 |
|---|---|
| PERF-01 | 发布流式落临时对象，避免 body+base64+解码三份同驻 |
| PERF-02 | 模板列表 keyset 分页 + openapi |
| PERF-03 | CSV 批量授权集合化查询 / 分块 blocking |
| PERF-04 | 客户端下载按 `MAX_TPLPKG_*` 流式+哈希；CDN `ReaderStream` |
| PERF-05 | import/instantiate/upgrade/adopt → `spawn_blocking` |
| PERF-06 | 升级改为受影响路径增量检查点（或明确全量仅官方大包） |

### 2.4 立即批 D — STAB / COMP / REG / PUB-09

| ID | 内容 |
|---|---|
| STAB-04 | 导入 `ProjectWriteLock`；空目录回落提交也要可回滚或等价安全 |
| STAB-07 | 复核云端安装索引错误路径（探针称已修，补回归测） |
| COMP-04 | Validation Bundle 对原始规范 JSON 字节验签 |
| COMP-05 | openapi 全量补齐 `primary_category` |
| COMP-01-REMAIN | 未知字段原样保留（若仍 typed-drop） |
| REG-03 | 注册表资产提交改用 `fs_atomic`；失败回滚暂存 |
| REG-02-REMAIN | `issued_at`/单调序号（可选同批） |
| PUB-09-TX | webhook nonce 与 grant **同事务**；失败不消耗 nonce |
| PUB-09-CDN | CDN nonce 一次性存储或撤销后立即失效（在 TTL 内） |
| RUN-SEC | 收紧 `security_opt`（禁自定义 seccomp 文件 / 危险 label）；人审例外若做则走显式 `[security] allow` |

### 2.5 证据与诚实

| ID | 内容 |
|---|---|
| EV-SHA | 提交后用真实 HEAD 重生 `evidence/h0x-*.json`；limits 写清 R0 纯函数 vs 运行路径 |
| DOC-10/11 | 划掉项与核验一致；编号交叉对照保留 |
| CLIPPY/TEST | 每批结束：`cargo test --workspace`、`clippy -D warnings`、MCP self-check |

---

## 3. 产品迭代剩余（非签名/非真人，认同可做）

| 来源 | 项 | 说明 |
|---|---|---|
| 08 / 11 | T04 独立工作台导航/服务器页 | UI 抬升 · **已落地**全局 containers/servers/agents 轨 |
| 08 / 11 | T11 独立关联映射页 | 登记薄片已过 · **已落地**项目 `resources` 关联映射页 |
| 08 / 11 | T12 A04 端到端「租约→免票 deploy」本机/lab 脚本化 | 可用 lab-c；不算真人 · **脚本已诚实注明缺口（仍 per-op ticket）** |
| 08 | T15 运行中停机/保留策略 | bind UI 已过 · **已落地 require_stopped∥retain_running** |
| release R11 | 文档保存基线冲突 | 协议+UI · **已落地** |
| release R12 | 文案/契约数字漂移收敛 | 主入口指向当前标准 |
| architecture W 余项 | 官方大模板 L-C 进 release 门禁（无签名 runner 可先挂） | 不顶替 T13 签名 |

---

## 4. 执行顺序（本机连续）

```text
A (信任/一键/IMP-06窄) → B (PUB-02) → C (PERF) → D (STAB/COMP/REG/PUB-09)
→ 产品 UI/协议薄片 (T04/T11/R11) → EV-SHA（提交后）
```

并行约束：同机勿并行 batch2∥beginner（Q06）。

---

## 5. 进度勾选（落地时改本表）

- [x] AGT-01-L3 / AGT-01-DOC / GATE-1CLICK / IMP-06-NARROW
- [x] PUB-02-* (ADMIN pre-body auth+size / SCAN spawn_blocking+semaphores+window_log_max+per-entry stream / OWN version ownership pre-body; admin community-quota intentionally skipped)
- [x] PERF-01..06
- [x] STAB-04 / STAB-07 / COMP-04 / COMP-05 / REG-03 / PUB-09-TX / PUB-09-CDN / RUN-SEC
  - STAB-04: import `ProjectWriteLock` on overwrite + empty-dir fallback; fallback uses checkpoint/rollback
  - STAB-07: regression `stab07_cloud_install_index_write_errors_propagate` (no swallow)
  - COMP-04: attestation verify prefers original JSON bytes; unknown `schema_version` rejected
  - COMP-05: openapi list/publish/admin schemas + list query `primary_category`
  - REG-03: registry commit via UUID temp + stage-dir rollback (`fs_atomic` pattern)
  - PUB-09-TX: webhook nonce+grant one transaction (failure does not burn nonce)
  - PUB-09-CDN: one-time `cdn_download_nonces`; revoke deletes outstanding within TTL
  - RUN-SEC: reject custom `seccomp=<file>` + dangerous labels; `[security] allow` left unimplemented per disagreements doc
- [x] R11 文档保存基线：已有文件缺/旧 `expected_sha256` → `VersionConflict`；Overview UI 冲突提示
- [x] T15 运行中停机/保留：`require_stopped` ∥ `retain_running`；仍拒 `delete_volumes`；Owner UI 显式 retain
- [x] T12 e2e：`verify-t12-lab-direct-ssh-compose.py` 诚实注明「Staging 租约→免票 deploy」为优选路径但本脚本仍走 per-op ticket（缺口未假装完成）
- [x] T04 独立工作台导航/服务器页 · T11 独立关联映射页（Desktop 全局 rails + 项目 `resources` 映射页；MCP 仍 11/0）
- [x] EV-SHA：已提交 `f3dbb0fa2a6e…` 并重生 evidence `candidate_sha`
