# 14 · 统一执行现状快照（W1–W5 收口）

| 属性 | 内容 |
|---|---|
| **状态** | **主线已收口**（W1–W5 全部 ✅；S2/S3/S4 仍有可选加深项） |
| **快照日期** | 2026-12-04 |
| **对应看板** | [11-unified-execution-plan.md](./11-unified-execution-plan.md) |
| **对应迭代** | [09-iteration-plan.md](./09-iteration-plan.md) S0–S4 |
| **评审来源** | [10-review-config-template-and-relationship.md](./10-review-config-template-and-relationship.md) C-01～C-13 |
| **HEAD 参考** | `52e57d5`（`feat(template): wire L-C compose smoke harness for six-platform CI`） |

---

## 1. 一句话结论

产品三目标（模板流畅 · GitHub Soft Scan · 项目↔Agent）对应的 **W1–W5 工程波次已全部落地并推送 `main`**；模板包架构未重做；正式验收仍以 **GitHub 六平台 Runner** 为准，本机仅开发调试。

---

## 2. 约束与决策（未改动）

| 约束 | 状态 |
|---|---|
| 模板架构不调整（配置化分发已满足） | 维持 |
| 正式验收 = GitHub 六平台 Runner，不以本机冒烟签字 | 维持 |
| Q1–Q19 已锁定（见 [00](./00-open-questions.md)） | 维持 |
| 云端不做权威「本机能否拉起」解析 | 维持；仅结构预检 + Bundle 核验 |

---

## 3. 波次完成总表

### 3.1 W1 — 安全与语义底座 ✅

| # | 交付 | 关键落点 |
|---|---|---|
| W1.1 | pack/scan 排除项目级 Agent MCP 配置 | `is_agent_project_config_path`；cloud scan 拒收 |
| W1.2 | 镜像 blob / OCI / `docker save` 路径与魔数黑名单 | `pm-engine` pack + cloud scan |
| W1.3 | `code_baseline` 强类型；pack 剥离 | `protocol` + init/import |
| W1.4 | `template.adopt`（无 lock 采纳） | 引擎 + protocol/CLI/core-bus |
| W1.5 | 删卷默认保留；勾选删卷 L3 | `delete_volumes` 默认 false |
| W1.6 | 流程规范短文 | [12-flow-command-norms.md](./12-flow-command-norms.md) |

### 3.2 W2 — 发布可信 + 六平台 CI ✅

| # | 交付 | 关键落点 |
|---|---|---|
| W2.1 | Validation Bundle schema | `protocol::ValidationBundle`；`template.validate`；CLI `--bundle-out` |
| W2.2 | L-A / L-B / L-C harness | L-B 临时实例化；L-C compose pull/up/health/digest/`down -v` |
| W2.3 | 云端 publish 验 Bundle | 无 Bundle / 级别不足 / sha 不一致 → 4xx |
| W2.4 | `template-flow-6platform.yml` | **六平台 L-B** + **linux-x64 L-C**（pinned `nginx:1.27-alpine` fixture） |
| W2.5 | 浮动 tag | L-A 警告；付费/官方 Fail-Closed；官方 bookstack/umami 已钉版本 |

**L-C 启用条件**：`WPMMCC_VALIDATE_LC_SMOKE=1` 或环境变量 `CI=true`；否则 Fail-Closed（本机单测不会误报「已验证可部署」）。

**CI 脚本**：

- `scripts/template-flow-validate.sh` — pack + validate + Bundle 断言  
- `scripts/template-lc-fixture.sh` — 固定镜像 compose 夹具  
- `.github/workflows/template-flow-6platform.yml` — 矩阵门禁  

### 3.3 W3 — GitHub 公开仓探测 ✅

| # | 交付 | 关键落点 |
|---|---|---|
| W3.1 | Coolify 对标矩阵 | [13-github-smart-scan-matrix.md](./13-github-smart-scan-matrix.md) |
| W3.2 | Soft Scan + `DetectionReport` | `github.soft_scan`；Compose > Dockerfile |
| W3.3 | 缺失才写治理文件 | `ensure_missing_governance_files`；`--ensure-governance` |
| W3.4 | 默认不 `env up` | 启动仍走既有 `env up`（L3） |
| W3.5 | `crates/recipe-parser` 叶子 crate | env-providers 再导出；cloud-api 共用 provider 白名单（关 C-09） |

### 3.4 W4 — 项目管理 ↔ Agent ✅

| # | 交付 | 关键落点 |
|---|---|---|
| W4.1 | brief 注入 Soft Scan 摘要 | `ProjectBriefData.github_detection` |
| W4.2 | 推荐接入 Agent（不自动装） | brief.`recommended_agents` |
| W4.3 | Agent 跑测台账 | brief.`agent_runs` + `agent.run.list` |
| W4.4 | Git remote get/set | `project.git_remote.*`；set = L3 |

### 3.5 W5 — 文档与收尾 ✅

| # | 交付 | 关键落点 |
|---|---|---|
| W5.1 | 孤儿卷墓碑 | 删项目记 tombstone；本机清理入口（L3） |
| W5.2 | DOC-04 ↔ 代码（C-11） | DOC-04 v1.1：3 件套布局 + `TemplateManifest`；云端 `MAX_TPLPKG_BYTES` = **64 MiB** |
| W5.3 | S0 文档勾选回写 | 01/02/04/05/07/09/10 验收项与进度板已勾 |

---

## 4. S0–S4 进度对照

| 阶段 | 状态 | 说明 |
|---|---|---|
| **S0** 规范冻结 | ✅ | Q15–Q19；DOC-04 对齐；评审 10 确认 |
| **S1** 流程落地 | ✅ 基本完成 | Bundle / adopt / pack 安全 / 删卷 / 浮动 tag 等 |
| **S2** 六平台证据 | 进行中（主门禁已挂） | L-B×6 + L-C linux fixture 已通；**官方大模板全量 L-C** 可继续扩 |
| **S3** 解析/Git/孤儿卷 | 进行中（主项已落） | Soft Scan / governance / git remote / orphan / recipe-parser 已做 |
| **S4** 增强 | 部分 | S4-2 推荐 Agent、S4-4 DOC-04 已做；S4-1 requirements / S4-3 宿主徽章可选 |

---

## 5. 关键代码与文档地图

| 主题 | 路径 |
|---|---|
| 模板 pack / validate / L-C smoke | `crates/pm-engine/src/template.rs` |
| Validation Bundle 类型 | `crates/protocol/src/lib.rs`（`ValidationBundle` / `TemplateValidationLevel`） |
| 配方叶子解析 | `crates/recipe-parser/` |
| 云端 scan + 64 MiB 上限 | `apps/cloud-api/src/template_scan.rs` |
| Soft Scan | `crates/pm-engine/src/github_scan.rs` |
| 六平台 workflow | `.github/workflows/template-flow-6platform.yml` |
| 包结构基线（已与代码对齐） | `docs/04-template-standard-and-acl-ecosystem.md` v1.1 |
| 流程命令面 | [12-flow-command-norms.md](./12-flow-command-norms.md) |

**`.tplpkg` 权威布局（实现）**：

```text
template.json + 可选 wizard.schema.json + scaffold/**
```

云端 `slug` / `visibility` / ACL **不进** `TemplateManifest`（在 registry DB / publish API）。

---

## 6. 近期落地提交（节选）

| Commit | 摘要 |
|---|---|
| `52e57d5` | L-C compose smoke + 六平台 workflow 要求 linux L-C |
| `0588317` / `066fcc9` | 抽出 `recipe-parser`；刷新 lock |
| `5c2bd13` | DOC-04 对齐；云端 64 MiB；S0/C-11 关闭 |
| `569618f` | 孤儿卷墓碑 |
| `4398a08` / `0280206` / `0f7625f` | Agent 台账、推荐接入、brief Soft Scan |
| `b5854f3` / `8bc4045` | Soft Scan + 缺失治理文件 |
| `90fec1e` / `5788bf5` | 浮动 tag + Validation Bundle / `template.validate` |

---

## 7. 可选后续（非阻塞）

1. **官方内嵌大模板**（WordPress / Appsmith 等）在 release 流水线产出全量 L-C Bundle（超时、缓存、按 profile 分批；C-02 / C-08）。  
2. **recipe-parser** 加深：compose 片段解析、与 `SecurityPreview` 字段进一步统一。  
3. **S4-1 / S4-3**：模板 `requirements` 仅推荐+预检；市场「已验证宿主」徽章。  
4. 监视 `template-flow-6platform` 在真实 Runner 矩阵上的首次全绿。

以上均 **不重开模板架构**，不把本机一次绿灯当作正式发布依据。

---

## 8. 与看板的关系

- **日常勾选 / 下一件**：继续维护 [11](./11-unified-execution-plan.md)。  
- **本文件**：2026-12-04 主线收口时的**现状快照**；重大波次完成后再追加修订段，避免与 11 双源漂移时以 11 为准更新本快照的「下一件」节。

修订：2026-12-04 — 初版：W1–W5 收口快照。
