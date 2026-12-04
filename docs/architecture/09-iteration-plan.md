# 09 · 后续迭代计划（流程标准化 · 非模板本体改造）

| 属性 | 内容 |
|---|---|
| **状态** | 执行计划（2026-12-04 按产品确认改版） |
| **决策真源** | [00-open-questions.md](./00-open-questions.md)（Q1–Q19） |
| **评审真源** | [10-review-config-template-and-relationship.md](./10-review-config-template-and-relationship.md) |
| **业务流** | [08](./08-business-flow-access-github-soft-bootstrap.md) |
| **测试策略** | **不以本机狗粮替代验收**；流程/门禁/官方 L-C 证据在 **GitHub Actions 六平台 Runner** 上跑全量（对齐 `release-6platform.yml` 矩阵） |

---

## 0. 产品已确认的边界

| 边界 | 含义 |
|---|---|
| **模板架构不调整** | 现有 `.tplpkg` 已是配置 + 骨架；`image:` 为 registry 引用；限额已能挡住常规镜像 tar。**不做「模板体系重做」** |
| **要做的是标准化** | 把 **模板 ↔ 项目 ↔ 容器 ↔ Agent ↔ 机器/账号层** 的关系、建项/采纳/升级/发布/删除流程写成规范并落到协议、CLI、CI |
| **测试在 Runner** | 后续全面测试在 **GitHub runner · 六平台**（win-x64 / win-arm64 / darwin-x64 / darwin-arm64 / linux-x64 / linux-arm64）；本机仅开发调试，**不作正式验收环境** |

计划原则：

1. **规范化优先于加功能**：先统一术语、入口、证据格式、排除规则、CI 门禁。  
2. **配置化只确认、不翻修**：I0 对模板本体最多「显式黑名单 + pack 排除 Agent 配置」等补强。  
3. **官方 L-C 证据在 CI**：内嵌官方模板不经云端 publish，证据由六平台 workflow 产出（见 Q16）。  
4. **社区/付费上架**仍走客户端 Bundle + 云端核验（流程标准化，非换模板格式）。

---

## 1. 需求变化 → 实际要改什么（对照文档 10）

| 主题 | 不做 | 要标准化 / 要改 |
|---|---|---|
| 配置化模板 | 重做包结构、换分发模型 | 文档定性「现状已满足」；可选补魔数黑名单；DOC-04 与代码对齐 |
| 发布可信 | 在作者本机当唯一验收 | **统一 Validation Bundle 格式**；云端验 Bundle；**官方 L-C → 六平台 CI** |
| 项目/模板关系 | 新模板生态 | **import / upgrade / adopt** 三入口；`code_baseline` 强类型；pack 剥离控制面字段 |
| 容器关系 | 换引擎模型 | compose project 命名、删卷/孤儿卷流程写清并实现开关 |
| Agent | 模板内自动装 Agent | pack **排除**项目级 MCP 配置；模板仅 `requirements` 推荐（I2） |
| 测试 | 本机串行冒烟当门禁 | **GitHub 六平台** workflow：实例化 / env / 冒烟 / 证据产物 |

---

## 2. 迭代总览

```text
S0  规范冻结（文档 + 决策 Q15–Q19）     ← 本轮文档
S1  流程标准化落地（协议/pack/入口/云端） ← 原 I0，已吸收 10 的修订
S2  六平台 CI 门禁 + 官方证据            ← 测试主战场迁到 Runner
S3  解析叶子 crate + Git/Adopt 体验      ← 原 I1 收口
S4  requirements 推荐卡片等增强          ← 原 I2 可选
```

| 阶段 | 一句话 | 测试落点 |
|---|---|---|
| **S0** | 回写 00–08/10，冻结关系模型与术语 | 文档评审 |
| **S1** | Bundle、pack 安全、adopt/baseline、删卷、权益核验 | 单测 + **开始**挂 runner 工作流（可先 linux-x64） |
| **S2** | 官方/流程 **六平台全矩阵** L-B/L-C 证据；缺证据禁 release | **强制** `ubuntu/windows/macos` × x64/arm64 |
| **S3** | `recipe-parser`、GitHub 软探测（默认只扫）、孤儿卷 | 六平台回归 |
| **S4** | `requirements` 推荐接入等 | 按需 |

---

## 3. S0 — 规范冻结（文档）

- [x] 评审文档 10：配置化已满足、模板不调整  
- [x] 锁定 Q15–Q19（见 00）  
- [x] 回写 01–06 / 08：三层归属、adopt、CI L-C、pack 排除 Agent 配置（W1–W5 落地后勾选）  
- [x] 02 改为「现状已满足」  
- [x] DOC-04 与代码对齐完成（C-11 / W5.2）；不再作为文档债阻塞  

---

## 4. S1 — 流程标准化落地（工程）

**退出标准**：关系与流程在协议层可执行；社区上架有 Bundle；pack 不再泄漏项目级 Agent 配置；免费上架已核验。

| ID | 工作包 | 来源 | 量级 |
|---|---|---|---|
| **S1-1** | Validation Bundle 类型 + 生成/校验（统一证据格式，供云端与 CI） | Q2, C-07 | 中 |
| **S1-2** | L-B harness（临时实例化） | Q2 | 中 |
| **S1-3** | L-C harness 库（可被 CLI **与** GHA 调用） | Q2/Q4 | 大 |
| **S1-4** | 云端 publish 验 Bundle；社区 ≥ L-B；designated_paid ≥ L-C | Q2 | 中 |
| **S1-5** | 无引擎 Fail-Closed + 平台审计后门默认关 | Q10 | 小～中 |
| **S1-6** | pack/scan：**显式**镜像 blob 魔数黑名单（补强，非新架构） | C-01 | 小 |
| **S1-7** | pack/scan：排除并拦截项目级 Agent 配置（自 `agent-adapters.json`） | C-05 **优先** | 小 |
| **S1-8** | `code_baseline` 强类型 + pack 剥离 | C-03 / Q8 | 小 |
| **S1-9** | `template.adopt` + 文档化 import/upgrade/adopt | C-04 / Q7 | 中 |
| **S1-10** | 删卷开关（默认留卷）+ L3 文案 | Q6/Q9 | 中 |
| **S1-11** | 权益：**核验**免费禁上架已实现 + 补测；无 grant 禁拉 | F-5 / Q14 | 小 |
| **S1-12** | L-A：付费/官方警告或禁止浮动 `latest` tag；证据记 digest | C-07 | 小～中 |
| **S1-13** | 流程规范文档落地（命令面、状态机、错误码）进 compatibility / protocol 注释 | 标准化目标 | 中 |

**S1 明确不做**：模板包格式重做、官方模板内容大改、本机替代六平台验收。

---

## 5. S2 — GitHub 六平台全面测试（主验收）

**退出标准**：六平台矩阵上，官方内嵌模板 L-C 证据齐全；release/tag 流水线缺证据则失败；社区门禁用例在至少 linux-x64 + 一 Darwin/Windows 上绿。

### 5.1 矩阵（与现有 release 对齐）

| name | runs-on（现网） |
|---|---|
| win-x64 | `windows-latest` |
| win-arm64 | `windows-11-arm` |
| darwin-x64 | `macos-15-intel` |
| darwin-arm64 | `macos-latest` |
| linux-x64 | `ubuntu-22.04` |
| linux-arm64 | `ubuntu-24.04-arm` |

### 5.2 工作包

| ID | 工作包 | 说明 |
|---|---|---|
| **S2-1** | Workflow：`template-flow-6platform.yml`（或扩展现有） | 六平台：pack 安全用例、instantiate、（有引擎时）env up/smoke |
| **S2-2** | 官方内嵌模板 L-C 证据生成 | 升级 `scripts/verify-all-profile-containers.py` → 按模板输出 Bundle 兼容 JSON（pull digest、健康、冒烟）；**缺证据 → release 失败**（Q16） |
| **S2-3** | 云端/发布消费同一证据 schema | 与 S1-1 格式一致 |
| **S2-4** | 禁止「仅本机通过」作为合并/发布依据 | CONTRIBUTING / AGENTS / 本计划写明；PR 检查挂 runner |
| **S2-5** | 大镜像超时/缓存策略 | C-08：服务超时、进度、验证栈 `down -v` |

### 5.3 本机角色（收窄）

| 允许 | 不允许 |
|---|---|
| 开发者本地复现失败用例 | 用本机一次绿灯宣布「官方模板全平台可用」 |
| 调试 harness / 修脚本 | 以本机代替 S2 矩阵签字 |

---

## 6. S3 — 解析统一 · Git · 孤儿卷

| ID | 工作包 | 来源 |
|---|---|---|
| **S3-1** | 抽出 `crates/recipe-parser`，env-providers / pm-engine / cloud-api 共用 | C-09 |
| **S3-2** | 项目 Git remote 管理（push=L3） | 05 |
| **S3-3** | GitHub Soft Scan（**默认只探测**，Q13）+ 缺失才写治理文件 | C-13 / Q13 |
| **S3-4** | 「尝试启动」手动触发；失败保留项目 | Q13 |
| **S3-5** | 删除墓碑 + 本机环境「孤儿卷」清理（L3） | C-12 |

---

## 7. S4 — 增强（可选）

| ID | 工作包 |
|---|---|
| **S4-1** | 模板可选 `requirements`（仅推荐+预检，不自动安装）（Q15） |
| **S4-2** | 项目「推荐接入 Agent」卡片 |
| **S4-3** | 市场「已验证宿主」徽章（按 supported_targets + digest） |
| **S4-4** | ~~DOC-04 全面与代码对齐（C-11）~~ → **已于 W5.2 完成** |

---

## 8. 关系与流程规范（S0/S1 必须写成可执行定义）

沿用 [10 §3](./10-review-config-template-and-relationship.md) 三层模型与 R1–R8，流程最小集：

| 流程 | 规范要点 |
|---|---|
| **建项（模板）** | 解析 → 渲染 scaffold → lock → `code_baseline`；**不**自动 up |
| **建项（从 0）** | 最小治理；可配 remote；人人可建 |
| **建项（GitHub）** | clone → 探测 → 缺失才写；默认不 up（S3） |
| **采纳 adopt** | 无 lock：managed 空基线合并，冲突人工确认 → 写 lock |
| **升级 upgrade** | 有 lock 且同 template_id：仅 managed |
| **发布（社区/付费）** | L-A → L-B/L-C Bundle → 云端验；免费不可上架 |
| **发布（官方内嵌）** | **六平台 CI 证据**，不经作者本机签字 |
| **删除** | 停栈；默认留卷；墓碑；删卷 L3 |
| **Agent** | 改项目代码；环境经 `env_control`；项目级 MCP **不进 pack** |

---

## 9. 依赖顺序

```text
S0 规范冻结
  └─ S1-7 pack 排除 Agent 配置（先堵泄漏）
  └─ S1-1 Bundle schema
        ├─ S1-2/3 harness
        ├─ S1-4 云端
        └─ S2-2/3 CI 证据（同一 schema）
  └─ S1-8/9/10 项目流程语义
S2 六平台绿灯 ──► 方可宣称「官方可部署」矩阵
S3 recipe-parser ──► 再扩 GitHub 软探测（避免第三份解析）
S4 requirements
```

---

## 10. 进度板

| 阶段 | 状态 | 备注 |
|---|---|---|
| **S0** | ✅ 完成 | 文档 10 + Q15–Q19；01/02/04/05 验收勾选；DOC-04 v1.1（W5.2/W5.3） |
| **S1** | ✅ 基本完成 | S1-1～13 已落地（L-C smoke 经 `WPMMCC_VALIDATE_LC_SMOKE` / CI 启用） |
| **S2** | 进行中 | 六平台 L-B + linux-x64 L-C fixture smoke 已挂；官方大模板全量证据可继续扩 |
| **S3** | 进行中 | Soft Scan / governance / git remote / 孤儿卷 / **recipe-parser（W3.5）** 已落地 |
| **S4** | 部分 | S4-2/4 已做；S4-1/3 可选 |

修订：2026-12-04 — 按产品确认「模板不调整、标准化关系流程、测试改 GitHub 六平台」改版；吸收文档 10 的 C-01～C-13。  
修订：2026-12-04 — W2.1/W2.3 + L-B harness 落地（见 [11](./11-unified-execution-plan.md)）。
