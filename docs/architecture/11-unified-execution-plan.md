# 11 · 统一执行计划（持续跟进）

| 属性 | 内容 |
|---|---|
| **状态** | **执行中** |
| **产品三目标** | ① 模板创建→使用流畅 ② 从 0 + 公开 GitHub 探测达行业水平 ③ 项目管理 ↔ Agent 对接 |
| **约束** | 模板架构不调整；正式验收=GitHub 六平台 Runner；本机仅开发调试 |
| **上游** | [09](./09-iteration-plan.md) · [00](./00-open-questions.md) · [10](./10-review-config-template-and-relationship.md) |
| **日期** | 2026-12-04 |

---

## 1. 三目标 × 工作流映射

| 产品目标 | 用户可感知结果 | 工程波次 | 关键工作包 |
|---|---|---|---|
| **A. 模板流畅** | 建项/采纳/升级/一键环境语义清晰；付费/官方「能跑」有证据 | W1 → W2 | S1-7/8/9/12/13，S1-1～4，S2-* |
| **B. GitHub 探测** | 贴公开仓 URL → Smart Scan（Compose 优先）；默认不 up；失败仍建项 | W3 | S3-3/4，对标 Coolify |
| **C. Agent 对接** | 项目锁 MCP；pack 不泄配置；brief/环境/Issue 好用；推荐接入 | W1 + W4 | S1-7，S4-1/2，DOC-06 体验 |

并行原则：**先堵泄漏与语义（W1）→ 门禁与六平台证据（W2）→ GitHub 探测（W3）→ Agent 体验增强（W4）**。

---

## 2. 波次排期（持续跟进看板）

### W1 — 安全与语义底座（立即）

| # | 任务 | 状态 | 验收 |
|---|---|---|---|
| W1.1 | pack/scan 排除项目级 Agent 配置（S1-7） | ✅ | `is_agent_project_config_path` + cloud scan 拒收 |
| W1.2 | 镜像 blob 路径黑名单（S1-6） | ✅ | `oci-layout` / `blobs/sha256` / `*.docker.tar` 等 |
| W1.3 | `code_baseline` 强类型 + pack 剥离（S1-8） | ✅ | protocol 字段；init/import 写入；pack 剥离 |
| W1.4 | `template.adopt` + 三入口文案（S1-9） | ✅ | 引擎 + `template.adopt` 协议/CLI/core-bus |
| W1.5 | 删卷开关默认留卷（S1-10） | ✅ | `delete_volumes` 默认 false；compose `down -v`；桌面勾选 |
| W1.6 | 流程规范短文（命令/错误码）（S1-13 初稿） | ✅ | [12-flow-command-norms.md](./12-flow-command-norms.md) |

### W2 — 发布可信 + 六平台 CI

| # | 任务 | 状态 | 验收 |
|---|---|---|---|
| W2.1 | Validation Bundle schema（S1-1） | ✅ | protocol + `template.validate` + CLI `--bundle-out` |
| W2.2 | L-B / L-C harness（S1-2/3） | ✅ | L-A/L-B；L-C compose pull/up/health/digest/down `-v`（需 `WPMMCC_VALIDATE_LC_SMOKE=1` 或 `CI=true`） |
| W2.3 | 云端 publish 验 Bundle（S1-4/5/11/12） | ✅ | 无 Bundle / 级别不够 / sha 不一致 → 4xx |
| W2.4 | `template-flow-6platform` workflow（S2-1/2/4） | ✅ | 六平台 L-B + linux-x64 L-C（pinned nginx fixture + digest） |
| W2.5 | 浮动 tag 警告/禁止（S1-12） | ✅ | L-A 警告；付费/官方 Fail-Closed；官方 bookstack/umami 已钉版本 |

### W3 — GitHub 公开仓探测（行业对标）

| # | 任务 | 状态 | 验收 |
|---|---|---|---|
| W3.1 | 对标矩阵（Coolify Smart Scan 能力表） | ✅ | [13-github-smart-scan-matrix.md](./13-github-smart-scan-matrix.md) |
| W3.2 | 公开仓 clone + DetectionReport（S3-3） | ✅ | `github.soft_scan`；Compose>Dockerfile；clone 失败软返回 |
| W3.3 | 缺失才写治理文件 / gitignore（C-13） | ✅ | `ensure_missing_governance_files` + `--ensure-governance` |
| W3.4 | 「尝试启动」手动（S3-4，Q13） | ✅ | Soft Scan / 建项默认不 up；启动仍走既有 `env up`（L3） |
| W3.5 | `recipe-parser` 抽出（S3-1，可与 W3 前期并行设计） | ✅ | `crates/recipe-parser`；cloud 去手抄白名单 |

### W4 — 项目管理 ↔ Agent

| # | 任务 | 状态 | 验收 |
|---|---|---|---|
| W4.1 | AGENTS.md / brief 注入探测失败与环境摘要 | ✅ | `ProjectBriefData.github_detection` + detection-report.json |
| W4.2 | 项目「推荐接入」卡片（S4-1/2，可选 requirements） | ✅ | brief.`recommended_agents`；不自动装 |
| W4.3 | 项目 Agent 台账（安装/认领只读） | ✅ | brief.`agent_runs` + 既有 `agent.run.list` |
| W4.4 | Git remote 项目设置（S3-2） | ✅ | `project.git_remote.get/set`；set=L3 |

### W5 — 收尾

| # | 任务 | 状态 |
|---|---|---|
| W5.1 | 孤儿卷墓碑（S3-5） | ✅ |
| W5.2 | DOC-04 与代码对齐（C-11） | ✅ |
| W5.3 | S0 剩余文档回写勾选 | ✅ |

---

## 3. 当前执行指针

- **已完成**：W1–W5.3 + W3.5 + W2.4（L-C smoke harness + 六平台 workflow）  
- **下一件**：可选 — 官方大模板矩阵 smoke 证据进 release 门禁；recipe-parser 加深 compose 片段  
- **本机**：只写代码与单测；矩阵验收留给 GitHub Runner

---

## 4. 跟进规则

1. 每完成一项：勾选本表 + 更新 [09](./09-iteration-plan.md) 进度板。  
2. 每完成一小波次：提交并推远程（不含密钥）。  
3. 阻塞超过 1 个决策点：写入 00 开放问题，不空转。  
4. 不重开模板架构；不把本机冒烟当正式通过。
