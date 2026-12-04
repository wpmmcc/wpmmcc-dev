# 07 · 架构可行性验证与当前工程改造清单

| 属性 | 内容 |
|---|---|
| **状态** | 验证报告（对照 2026-12-04 已锁定 Q1–Q6） |
| **对照决策** | [00-open-questions.md](./00-open-questions.md) |
| **对照正文** | [01](./01-template-project-container-model.md)–[06](./06-agent-code-vs-runtime-boundary.md) |
| **验证日期** | 2026-12-04 |
| **方法** | 对照 `pm-engine` / `env-providers` / `core-bus` / `app-cli` / `cloud-api` / desktop / portal 实码与命令面 |
| **Q7–Q14** | **已确认**；执行计划见 [09-iteration-plan.md](./09-iteration-plan.md) |

---

## 0. 总判

| 维度 | 结论 |
|---|---|
| **方向可行性** | **可行**。与现有「配置化 `.tplpkg` + 本地解析 + 项目中心 + 创建≠up」主轴一致，无颠覆性架构冲突。 |
| **与现状差距** | **中高**：发布门禁（Q2）与 Validation Bundle **基本缺失**；其余多为增强/语义收口。 |
| **可否渐进落地** | **可以**。建议按下方 P0→P2 分期，不阻塞现有本地创建/环境/Agent 主路径。 |

```text
已对齐（可直接当底座）          缺口（必须改）
─────────────────────          ─────────────────────
本地配方解析 (pm-engine)        发布 L-B/L-C + Validation Bundle
创建/导入 ≠ auto env up         pack/扫描显式拒镜像 blob
活升级 = managed_paths          初始版本元数据标记 (baseline)
compose down 默认不带 -v         已有项目「导入」vs「升级」语义
project.delete = L3             删卷独立开关 + L3
                                项目 Git remote 管理面
```

---

## 1. 决策对照矩阵

| 决策 | 可行性 | 现状 | 证据摘要 | 改造动作 |
|---|---|---|---|---|
| **Q1=A** 本地共用解析台 | 可行 | **部分完成** | `pm-engine::validate_template_recipes`；`env-providers::parse_and_validate_workspace_recipe`；CLI/桌面经 `core-bus` 调 `template.preview/import/pack`。云端 `template_scan.rs` 仅静态结构扫描（符合「云端不做权威可用性」）。 | 抽出统一契约（`RecipeGraph` / `ValidationReport` / `SecurityPreview`）；cloud-api **复用同一 crate** 做结构校验，去掉分叉 TOML 校验逻辑。MCP 不必暴露完整解析，brief/status 摘要即可。 |
| **Q2=A** 发布门禁 L-B/L-C | 可行，工作量最大 | **缺失** | `cloud-api::publish_template_bytes` 只做 `scan_tplpkg` + 配额/ACL；**无** Validation Bundle、无 L-B 实例化、无 L-C env up。门户可上传；**无** CLI `template publish` 门禁流水线。 | 见 §3 发布门禁设计落点。 |
| **Q3=D** 仅版本元数据标记 | 可行 | **部分完成** | 空目录创建/导入：**无** auto git commit、**无**强制 checkpoint（符合「不自动 commit」）。有 `.template-lock.json`（血缘），但 **无** 产品级 `baseline_revision` 标记。overwrite/upgrade 会 auto checkpoint（安全备份，≠ 初始版本语义）。 | 创建/导入成功后写入明确 baseline 元数据；保持不自动 commit。 |
| **Q4=B** image 引用 + L-C 证明 pull | 可行 | **部分完成** | 官方模板广泛使用 compose `image:`；pack 有体积上限与缓存目录排除；**无** 针对 `docker save`/OCI tar 的显式黑名单。L-C 证明依赖 Q2，尚未存在。 | pack + cloud scan 增加 blob 拒绝；L-C harness 记录 pull/健康证据。 |
| **Q5=A** 已有项目仅合 managed | 可行 | **部分完成** | `template.upgrade*` = managed_paths 三方合并（**符合**）。但 `template.import` + `overwrite=true` 仍会 **整包覆盖 scaffold**。 | 产品语义收口：「导入到已有项目」默认走 upgrade；全量 overwrite 降为显式危险选项。 |
| **Q6=C** 删项目默认留卷可配置 | 可行 | **部分完成** | `project.delete` 为 L3；`purge_files` 默认 false；compose `down` **不带 `-v`** → 引擎卷默认保留。缺「删卷」独立设置/勾选与单独 L3 文案。 | 增加 `delete_volumes`（默认 false）+ UI/设置；为 true 时 `down -v` 或等价删卷，且 L3 确认文案区分「删目录」与「删数据卷」。 |

### 附加项（架构正文要求，非 Q 编号）

| 项 | 现状 | 改造 |
|---|---|---|
| 创建 ≠ auto up | **已完成** | 保持；发布 L-C 的临时验证项目除外 |
| 项目 Git remote 管理 | **缺失**（仅有 checkpoint） | 项目设置：origin URL/状态只读；push=L3 |
| Agent 对接记录按项目 | **部分**（作用域安装 + audit + Issue claim） | 可选：项目「Agent」页持久化对接台账 |
| `registry/templates/` 目录 | **不存在**；官方模板嵌在 Rust 源码 | 可保持嵌入；或后期外置，非阻塞 |

---

## 2. 可行性说明（为什么说「可行」）

1. **配置化模板已是主路径**：`.tplpkg` = tar.zst 配置+骨架；DOC-04 已禁运行时二进制；与 [02](./02-template-config-distribution.md) 同向。
2. **解析已在本地**：无需新建云端重解析集群；Q1=A 是「收口契约」而非「换架构」。
3. **L-C 可复用现有 env 栈**：batch2 官方模板串行 `env up` + 探针已在 QA 中跑通，可改编为「发布前临时项目验证器」。
4. **项目中心模型已存在**：大厅 → 项目 → 环境/测试/安全；缺口在 Git remote、版本标记、删卷开关、发布门禁，而非推倒重来。
5. **风险点**：L-C 耗时/磁盘/作者机器无引擎；需产品上 Fail-Closed + 清晰错误，而不是静默降级发布（与 Q2 一致）。

---

## 3. 发布门禁落点（P0，对应 Q2+Q4）

### 目标流

```text
作者本地
  template pack
  → template validate --level instantiate|env_live
       L-B: 临时目录 instantiate + 解析台
       L-C: + env prepare/up（真实 pull）+ smoke + down/清理
  → 产出 Validation Bundle（签名/登录态绑定）
  → publish（CLI 或门户上传附带 bundle）

云端
  → 验 bundle 与 package_sha256 一致
  → free_public 要求 level≥instantiate
  → designated_paid / official 要求 level=env_live
  → 无 bundle 或级别不够 → 拒绝
```

### 建议改动面

| 模块 | 改动 |
|---|---|
| `protocol` | `ValidationBundle` 类型；`template.validate` / `template.publish` 命令（或 CLI 编排现有命令） |
| `pm-engine` | pack 黑名单；validate 编排入口；baseline 元数据写入 |
| `env-providers` / `core-bus` | L-C harness：临时 `project_id`、up/smoke/down、收集 pull/健康 |
| `app-cli` | `wpmmcc-dev template validate|publish` |
| `apps/desktop` | 发布向导：跑验证 → 展示报告 → 再上传 |
| `apps/cloud-api` | `publish_template_bytes` Fail-Closed 校验 bundle；门户同步传凭证 |
| `apps/web-portal` | 上传表单附带 bundle；级别不足禁止提交 |

---

## 4. 分期改造清单（按优先级）

> 细项 ID、验收清单与依赖图以 **[09-iteration-plan.md](./09-iteration-plan.md)** 为准（下文为摘要）。

### I0 本迭代

发布门禁 Bundle + L-B/L-C（官方一律 L-C）· blob 黑名单 · `code_baseline` · upgrade 默认 · 删卷策略 · 权益严检（免费可本地 pack、禁云端上架）· 付费/官方「可部署」文案

### I1 / I2

解析去重 · Git remote · GitHub 默认只探测+手动尝试启动 · Agent 台账等 → 见 09

---

## 5. 明确「现在不用改 / 保持」

| 项 | 原因 |
|---|---|
| 创建/导入后不自动 `env up` | 已符合 01；终端用户路径保持 |
| overwrite/upgrade 前 auto checkpoint | 安全备份 ≠ Q3 禁止的「初始版本强制 commit」；可保留 |
| 云端不做 live up | 符合 Q1=A |
| 模板不含 project_id / 密钥 | 已符合 |
| Agent 经 MCP 管环境、FS 改代码 | 已符合 06 |

---

## 6. 工作量粗估（量级，非排期承诺）

| 包 | 量级 | 说明 |
|---|---|---|
| P0 发布门禁端到端 | **大** | 新类型 + harness + CLI/桌面/云/门户联调；可复用 batch2 探针 |
| P0 baseline 元数据 + blob 黑名单 | **小～中** | 字段与校验规则 |
| P1 Q5/Q6/Q1 收口 | **中** | 命令语义、UI 文案、删卷路径 |
| P2 Git / Agent 台账 | **中** | 偏产品面，不阻塞模板可信发布 |

---

## 7. 验收标准（落地后怎么算齐）

- [x] 无 Validation Bundle 的 publish → 云端 4xx（W2.3）
- [x] 付费/官方包 level≠env_live → 拒绝；社区 <instantiate → 拒绝（W2.x）
- [x] L-C 证据 schema + 本机无引擎 Fail-Closed；完整六平台 smoke 归 Runner（W2.4）
- [x] 含 `docker save`/镜像 tar / 魔数黑名单 → pack 失败（W1.2）
- [x] 新项目存在可读的 `code_baseline`；无自动 git commit（W1.3）
- [x] 无 lock → `template.adopt`；有 lock → upgrade；overwrite 显式危险（W1.4）
- [x] 删除项目默认不删卷；勾选删卷须 L3；孤儿卷墓碑（W1.5/W5.1）

---

## 8. 决策状态

Q7–Q11 **已确认**（同意建议）。实施范围以 §4「本迭代 / 下一迭代」为准。

---

## 附录 · Q7–Q11 已采纳结论（原建议稿）

| 编号 | 锁定 | 要点 |
|---|---|---|
| Q7 | **A** | 已有项目默认 upgrade；overwrite 显式危险 |
| Q8 | **A** | `code_baseline` 写在 `wpmmcc.json` |
| Q9 | **B** | 全局默认留卷 + 删除弹窗可覆盖 |
| Q10 | **C** | Fail-Closed + 平台审计后门默认关 |
| Q11 | **A** | 本迭代 P0 + Q5/Q6；下一轮 Q1 收口与 Git |
