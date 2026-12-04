# 10 · 评审：配置化模板现状核实 + 项目/模板/容器/Agent 工具关系梳理

| 属性 | 内容 |
|---|---|
| **状态** | **产品已确认**（2026-12-04）：模板架构不调整；重心=关系/流程标准化；测试=GitHub 六平台 Runner |
| **评审对象** | 本目录 [00](./00-open-questions.md)–[09](./09-iteration-plan.md) |
| **对照代码** | `main@61b9aff`，以及评审时工作区里的未提交改动（membership 目录、batch2 官方模板等） |
| **日期** | 2026-12-04 |
| **结论一句话** | 模板**已经是配置化分发**，没有「模板发布成镜像」的实现，模板架构**不需要调整**。要做的是把关系与流程**标准化/规范化**；正式测试在 **GitHub runner 六平台**，不在本机签字。C-01～C-13 已吸收进 [09](./09-iteration-plan.md) S0–S4 与 Q15–Q19。 |

---

## 0. 结论摘要

### 0.1 前提核实：模板没有被发布成镜像

| 核对项 | 代码事实 | 结论 |
|---|---|---|
| `.tplpkg` 内容 | `pm-engine/src/template.rs::pack_template_with_options` 只写入 `template.json`、`wizard.schema.json`、`scaffold/**`，格式为 tar.zst，可带 Ed25519 签名 | 已是「配置 + 骨架源码」 |
| 包体限额 | 本地：压缩包 64 MiB、单文件 16 MiB、解压总量 128 MiB、最多 10,000 个文件（`DEFAULT_MAX_TPLPKG_*`）；云端：25 MiB / 100 MiB（`cloud-api/src/template_scan.rs`） | `docker save` 产生的镜像 tar 通常超过单文件上限，实际上已被拦截 |
| 官方模板的容器 | `official_templates.rs` + `official_templates_batch2.rs` 中 **约 40 个** `image:` 全是公共仓库引用（postgres、mariadb、n8n、directus 等），**0 个 `build:`，0 处 docker save/load** | 镜像在 `env up` 时按需拉取 |
| 交付包 | `crates/delivery`：源码 + 改写后的 compose（重写 build context），**不导出镜像** | 与模板无关，也不是镜像包 |

> 因此 [02](./02-template-config-distribution.md) 的「禁止完整镜像包」应定性为**现状确认 + 补一条显式黑名单**，不是一次改造。用户已确认：**模板架构不做调整**。

### 0.2 00–09 总体评价

- **方向合理**：配置化模板、本地解析、项目中心、创建 ≠ 自动 up、发布前验证、免费可本地 pack，这些都和现有主轴一致。
- **需要修订的问题**（详见 §2）：
  - 4 处事实描述与代码不符（C-01、C-09、C-10、C-11）；
  - 4 处会在实施时卡住的语义冲突（C-02 官方模板双通道、C-03 baseline 落盘、C-04 无 lock 项目无法 upgrade、C-13 GitHub 建项写文件）；
  - 3 处未覆盖的风险（C-05 Agent 配置被打进模板包、C-07 L-C 证据的可信度与时效、C-12 孤儿卷）；
  - 1 处模型表述过于绝对（C-06「项目为唯一管理维度」）。

---

## 1. 文档声明 × 代码事实 核对表

| # | 文档声明 | 代码证据 | 判定 |
|---|---|---|---|
| F-1 | 模板 = 配置 + 骨架（01/02） | `template.rs` 的 pack 布局与限额 | ✅ 已满足 |
| F-2 | 配方允许 `image:` 引用（Q4=B） | 官方模板全部是 registry 引用 | ✅ 已满足 |
| F-3 | 本地共用解析台（Q1=A） | `pm-engine::validate_template_recipes` 直接调用 `wpmmcc_env_providers::parse_and_validate_workspace_recipe` | ✅ 本地已统一 |
| F-4 | 云端不做权威解析（03） | `template_scan.rs::validate_workspace_toml` 自己写 TOML 校验，provider 白名单是从 env-providers **手工复制**的 | ⚠️ 云端仍分叉（07 的描述正确） |
| F-5 | 免费用户不能云端上架（08/Q14） | `templates.rs::publish_template_bytes` 已校验有效付费会员 + 100 个上限 + visibility 白名单 | ✅ **已实现**（09 的 I0-10 应改为「核验 + 补测」） |
| F-6 | Validation Bundle / `template validate` | protocol / CLI / cloud 都没有 | ❌ 缺失 |
| F-7 | `code_baseline` 写入 `wpmmcc.json`（Q8） | `protocol::WpmmccProject` 没有这个字段 | ❌ 缺失，且有落盘冲突（C-03） |
| F-8 | 删项目默认保留卷（Q6） | `ProjectDelete { project_id, purge_files }`；compose down 不带 `-v` | ✅ 默认留卷已满足；❌ 没有删卷开关 |
| F-9 | Git remote / GitHub 探测 | 无 remote 管理，无 DetectionReport | ❌ 缺失 |
| F-10 | Agent 按项目作用域接入（05/06） | `agent-adapters::install_adapter_scoped(project/global)`；MCP 按 `cwd` 锁定单一项目（DOC-05） | ✅ 已满足 |
| F-11 | 包结构以 DOC-04 为准（01 §6） | DOC-04 写的是 6 段目录 + `slug/visibility/supported_targets/hardware_requirements` 等字段；实际 `TemplateManifest` 和布局都不同 | ⚠️ 基线文档漂移（C-11） |
| F-12 | 官方模板走发布门禁（Q12） | 官方模板**内嵌在二进制里**（`list_official_templates` / `instantiate_official_template`），另有云端 `admin_publish_official_template` 通道 | ⚠️ 双通道（C-02） |

---

## 2. 冲突与问题清单

| ID | 位置 | 问题 | 代码事实 | 建议 | 优先级 |
|---|---|---|---|---|---|
| **C-01** | 02 全文、07 §1 Q4、09 I0-6 | 把「禁止镜像包」写成新约束 / 改造项 | 现状已是配置化；单文件 16 MiB 上限已能拦住常规镜像 tar | 02 状态改为「现状已满足」；I0-6 缩成「补扩展名/魔数黑名单（`*.tar` 里的 OCI `manifest.json`/`oci-layout`、`blobs/sha256/`）」，工作量：小 | 低 |
| **C-02** | 04 §2、08 §3、09 I0-4 | Q12「官方一律 L-C」只设计在**云端 publish** 校验 Bundle | 官方模板主要以 Rust 源码内嵌、随安装包发布，**根本不经过云端 publish** | 内嵌官方模板的 L-C 放到 **发布 CI**：把 `scripts/verify-all-profile-containers.py` 升级为证据生成器（按模板输出 pull/健康/冒烟结果 + 镜像 digest），缺证据则 release 门禁失败。云端官方通道复用同一份证据格式 | **高** |
| **C-03** | 05 §2、Q8 | `code_baseline` 写进 `wpmmcc.json` | `WpmmccProject` 是强类型结构体，pm-engine 用 `atomic_write_json(&proj)` 整体回写，**没声明的字段会在下次写入时被吞掉**；非 clean 模式 pack 会把 `wpmmcc.json` 带进包，把源项目的 baseline 泄漏给下游 | protocol 增加 `code_baseline: Option<CodeBaseline>`（`#[serde(default)]`，同步 bindings/schema）；pack 一律剥离该字段；沙箱把它列为控制面字段，Agent 只读 | **高** |
| **C-04** | 01 §3、05 §7、Q5/Q7、09 I0-8 | 「已有项目导入模板 = 默认 upgrade」 | `template.upgrade` 必须有 `.template-lock.json` **且 `template_id` 一致**（测试 `t3_t4_upgrade_rejects_mismatched_template…`）；`TemplateImport` 本质是「建新项目」。空白项目、GitHub 项目、换模板的项目都**无法 upgrade** | 增加明确的第三种操作 **「采纳模板（adopt）」**：对没有 lock 的项目，仅对 managed_paths 做「空基线三方合并」，已有文件一律列为冲突、由人逐条确认，完成后写 lock。文档把 import / upgrade / adopt 三个入口定义清楚 | **高** |
| **C-05** | 02/04/06 均未提及 | **项目作用域的 Agent 配置会被打进模板包** | `is_workspace_excluded` 只排除 `.git/.wpmmcc-dev/node_modules/target/.venv/releases/.env*`。`registry/agent-adapters.json` 里的项目级配置（`.mcp.json`、`.cursor/mcp.json`、`.vscode/mcp.json`、`.codex/config.toml`、`.trae/mcp.json`、`.qoder/settings.json`、`.kimi-code/mcp.json`、`.factory/mcp.json`、`.cline/mcp.json`、`.gemini/settings.json`、`opencode.jsonc`、`.agents/plugins/wpmmcc-dev/`）都不在排除列表。这些文件含本机绝对路径（如 `~/.wpmmcc-dev/bin/wpmmcc-dev-mcp`，会暴露用户名），也可能含用户其他 MCP 服务的 env 令牌 | pack 的排除列表从 `agent-adapters.json` 的 `project_path` **自动生成**；L-A 静态检查和云端 scan 命中即报错；`.agents/skills/**` 作为模板正当内容继续保留 | **高** |
| **C-06** | 05 §1「唯一管理维度」 | 表述过于绝对 | 容器引擎、托管运行时（`runtimes_dir`）、镜像缓存、镜像源、模型、全局 Agent MCP 安装都是**机器级**共享资源；权益、插件暂存（工作区里的 `membership_dir/plugins_dir`）是**账号级**资源；桌面端已有「本机环境」「账号与会员」等全局视图 | 改为「**项目是运营与治理的主维度**；共享资源归机器层/账号层，项目只按名称+版本引用」，采用 §3 的三层归属模型 | 中 |
| **C-07** | 04 §3、08 §4 | L-C 证据被当成「开箱可部署」的硬承诺 | ① `client_attestation` 由客户端生成，改过的客户端可以伪造，云端无法证明本地真的跑过；② 证据只覆盖**作者这一台机器的 OS/Arch/引擎**；③ 镜像 tag 可变，官方模板里已有 `lscr.io/linuxserver/bookstack:latest`、`ghcr.io/umami-software/umami:postgresql-latest`，今天通过不代表明天能用 | Bundle 定位为「作者自证 + 与包哈希绑定」；证据记录**镜像 digest** 与宿主矩阵；付费/官方模板禁止（或强警告）`latest` 类浮动 tag；「可部署」徽章只对已验证的 `supported_targets` 展示；平台侧对付费模板定期抽检复跑，失败降级徽章 | **高** |
| **C-08** | 04 §5、09 风险 | L-C 成本只写了「耗时/磁盘」 | 官方模板含 appsmith、home-assistant、metabase 等大镜像 | L-C harness 复用本机镜像缓存、设单服务超时、展示拉取进度；验证项目使用独立 compose project 名，结束后 `down -v` 清理（验证卷与用户卷隔离） | 中 |
| **C-09** | 03 §3 落点图 | 「解析在 pm-engine，env-providers 只消费」 | 实际依赖方向相反：**解析器在 env-providers**，pm-engine 依赖 env-providers；云端为了不引入 runtime-mgr 等重依赖才自己写了一份 | I1-1 改为抽出**叶子 crate `crates/recipe-parser`**（只依赖 protocol），供 env-providers / pm-engine / cloud-api 共同使用，顺带消除云端分叉和手抄白名单 | 中 |
| **C-10** | 07 §1、09 §10 | 现状快照已过时 | I0-10 免费禁上架已实现；工作区里有未入文档的大改动（membership 隔离目录、batch2 官方模板约 4200 行、插件目录） | 合并上述改动后刷新 07/09 的现状列与进度板 | 中 |
| **C-11** | 01 §6 引用 DOC-04 为准 | DOC-04 与代码三处不一致 | ① 目录：DOC-04 写 6 段结构，实际是 `template.json` + `wizard.schema.json` + `scaffold/**`；② 字段：DOC-04 的 `slug/visibility/supported_targets/hardware_requirements/package_sha256` 在 `TemplateManifest` 中都不存在；③ 体积：DOC-04「常规 50KB–10MB」、本地 64 MiB、云端 25 MiB | 以代码为准回写 DOC-04；本地与云端限额统一（建议云端上限 = 本地上限，或在本地 pack 时就提示云端上限） | 中 |
| **C-12** | 05 §6、Q6/Q9 | 默认留卷后**孤儿卷没人管** | `purge_files=true` 删掉目录后卷仍在，但项目已从索引消失，UI 里找不到入口清理 | 删除项目时在索引里留墓碑（compose project 名 + 卷列表）；「本机环境」增加「孤儿数据卷」列表，清理走 L3 | 中 |
| **C-13** | 08 §5.3、09 I1-3/4 | GitHub 建项流程只写了 clone + 探测 | `project.init` 会写 `wpmmcc.json`、`AGENTS.md`、`workspace.toml`、`standards/` 等，进入用户仓库后造成脏工作区，也可能和仓库自带的 `AGENTS.md` 冲突 | 先 clone，再「缺失才写」治理文件；已有 `AGENTS.md` 时用 `<!-- wpmmcc-dev:begin/end -->` 段落合并（agent-adapters 已有同款 rule bridge）；`.wpmmcc-dev/` 自动加入 `.gitignore`；探测到 compose 时生成 `provider="compose"` 的服务并**引用**仓库原 compose 文件，不改写 | 中 |

---

## 3. 推荐的关系模型：项目 · 模板 · 容器 · Agent 工具 · 运行时

### 3.1 三层归属

| 层 | 资源 | 权威存储 | 生命周期 |
|---|---|---|---|
| **机器层**（本机共享） | 容器引擎（Docker/Podman）、镜像缓存、托管运行时（uv/mise/node…）、Ollama 模型、镜像源/签名源、**外部 Agent 工具本体**（Claude Code、Cursor、Codex…）、全局 MCP 配置 | 引擎存储、`runtimes_dir`、各 Agent 的全局配置文件 | 跟随机器；多个项目共享；项目只引用，不拥有 |
| **账号层** | 登录态、会员权益、付费/指定模板授权、插件暂存 | 云端 + 本地 membership 目录 | 跟随账号；切换账号时切换 |
| **项目层**（主治理维度） | `wpmmcc.json`、代码、配方副本（`workspace.toml`/compose/`run.json`）、`.template-lock.json`、治理文件（`AGENTS.md`/skills/constitution）、项目级 MCP 配置文件、compose 栈 `wpmmcc-{id}` + 卷 + 端口租约、Issue/看板/Agent runs、checkpoint、Git | 项目目录 + 本地索引库 + 引擎里带 `com.wpmmcc.project_id` 标签的对象 | 跟随项目；删除项目时按 Q6/Q9 处理卷 |
| **模板**（不属于以上任何运行层） | `template.json` + `wizard.schema.json` + `scaffold/**` | `.tplpkg` 文件 / 云端对象存储 / 内嵌官方目录 | 只在「建项 / 采纳 / 升级」时被读取，**之后不参与运行** |

### 3.2 关系图

```mermaid
flowchart LR
    subgraph Machine["机器层（共享）"]
        Engine["容器引擎 + 镜像缓存"]
        RT["托管运行时 / 模型"]
        AgentTool["外部 Agent 工具本体"]
        GlobalMCP["全局 MCP 配置"]
    end
    subgraph Account["账号层"]
        Ent["会员权益 / 模板授权"]
    end
    Tpl["模板 .tplpkg\n配置 + 骨架，无身份"]
    subgraph Project["项目层（主治理维度）"]
        Meta["wpmmcc.json + 索引"]
        Code["代码工作区 + Git/checkpoint"]
        Recipe["配方副本 workspace.toml / compose"]
        Gov["AGENTS.md / skills / 项目级 MCP 配置"]
        Lock[".template-lock.json"]
        Stack["compose 栈 wpmmcc-{id}\n卷 + 端口租约"]
        Runs["Issue / 看板 / Agent runs"]
    end

    Ent -->|决定能否拉取/发布| Tpl
    Tpl -->|建项 / 采纳 / 升级 managed_paths| Recipe
    Tpl --> Gov
    Tpl --> Lock
    Recipe -->|env up 解析| Stack
    Stack -->|按需 pull| Engine
    Recipe -->|runtimes / models 引用| RT
    AgentTool -->|stdio MCP，cwd 锁项目| Gov
    GlobalMCP -.可选.-> AgentTool
    AgentTool -->|改文件| Code
    AgentTool -->|env_control| Stack
    AgentTool --> Runs
    Project -->|pack 只导出模板层内容| Tpl
```

### 3.3 关系规则（建议写入基线）

1. **R1 模板只声明、不承载**：模板声明需要哪些镜像、运行时、模型、引擎和推荐的 Agent，但不携带镜像 blob、运行时二进制、`project_id`、端口、密钥。
2. **R2 项目拥有副本**：配方和治理文件实例化后就归项目所有；模板升级只能改 `managed_paths`，业务代码永远归项目。
3. **R3 容器从项目配方派生**：容器栈只能由项目配方经解析器 → `env up` 产生，一个项目对应一个 compose project；不存在「随模板安装的全局容器」。
4. **R4 机器资源共享、按引用使用**：镜像层、运行时、模型可被多项目复用；项目里只记录名称 + 版本（付费/官方模板记录 digest），清理共享资源不得误伤其他项目。
5. **R5 Agent 工具是机器级的，接入是项目级的**：Agent 本体与全局 MCP 属于机器层；它与项目的关系 = 项目级 MCP 配置 + `AGENTS.md`/skills + MCP 的 `cwd` 项目锁。Agent 改的是项目代码，管环境只能通过 `env_control`。
6. **R6 项目级 Agent 配置不进模板**：项目级 MCP 配置文件含本机路径，pack 时必须排除（见 C-05）；`AGENTS.md` 与 `.agents/skills/**` 属于模板可管理内容。
7. **R7 模板只能推荐 Agent，不能安装**：见 §4。
8. **R8 删除按层处理**：删项目 ≠ 删共享镜像 / 运行时；卷默认保留并进入孤儿卷列表；删卷需 L3。

---

## 4. 模板依赖声明（推荐 + 预检，不自动安装）

按产品确认（模板可以声明推荐的 Agent / MCP / Skills / 托管运行时，但**只作为推荐和预检**），建议在 `template.json` 增加一个**可选**的 `requirements` 块，旧包没有此块时完全兼容：

```json
{
  "requirements": {
    "engines": ["compose"],
    "runtimes": { "node": "20", "uv": "*" },
    "models": ["llama3.2:3b"],
    "hardware": { "min_ram_gb": 8, "min_disk_gb": 10 },
    "recommended_agents": ["claude-code", "cursor"],
    "skills": [".agents/skills/wpmmcc-workflow/SKILL.md"]
  }
}
```

| 字段 | 来源 | 校验 | 使用方式 |
|---|---|---|---|
| `engines` / `runtimes` / `models` | **解析器从 `workspace.toml` 自动推导**；作者手写的值必须与推导结果一致 | 不一致 → L-A 报错 | 建项预览展示；「本机环境」缺失时提示一键安装托管运行时（需人工确认） |
| 镜像列表 | **不手写**，由解析器从 compose 提取 | — | 安全预览单 + L-C 证据 |
| `hardware` | 对齐 DOC-04 的 `hardware_requirements` | 字段形状校验 | 与硬件体检结果比对，只警告不拦截 |
| `recommended_agents` | 取值必须是 `registry/agent-adapters.json` 中的 id | 未知 id → 警告（不报错） | 建项完成后在项目「问题与 Agent」页显示「推荐接入」卡片，**一键安装需人工确认，默认项目作用域**，绝不自动写全局 Agent 配置 |
| `skills` | 必须是包内 `scaffold/.agents/skills/**` 下真实存在的文件 | 不存在 → L-A 报错 | 在 brief / AGENTS.md 中提示 |

门禁关系：只有 `engines` 和镜像会进入 L-C；`recommended_agents` 和 `skills` 不影响能否发布。

---

## 5. 对 00–09 的修订清单（执行状态）

> **已确认执行**：Q15–Q19 写入 [00](./00-open-questions.md)；[09](./09-iteration-plan.md) 改版为 S0–S4（流程标准化 + 六平台 CI）；[02](./02-template-config-distribution.md) 标为现状已满足。下列文件级回写随 S0 继续勾选。

| 文件 | 位置 | 修订建议 | 关联 |
|---|---|---|---|
| README | 文档索引 | 加入本文件 10 | 做 |
| 00 | 决策表 | 新增待确认决策：**Q15** 模板 `requirements` 仅推荐 + 预检（§4）；**Q16** 内嵌官方模板的 L-C 在 CI 执行；**Q17** pack 排除项目级 Agent 配置；**Q18** 三层归属模型；**Q19** 无 lock 项目使用 adopt 操作 | C-02/04/05/06 |
| 01 | §6 | 「包结构以 DOC-04 为准」改为「以代码 + 修订后的 DOC-04 为准」；§3 增加 adopt 路径 | C-04/C-11 |
| 02 | 状态、§5 | 改为「现状已满足」；验收清单前两项标记已满足；新增「付费/官方禁止浮动 tag + 记录 digest」 | C-01/C-07 |
| 03 | §3 落点 | 改为抽出叶子 crate `recipe-parser`；注明当前解析器在 env-providers | C-09 |
| 04 | §2/§3/§5 | 补充 Bundle 的可信边界、宿主矩阵、digest；补充内嵌官方模板的 CI 路径；L-C 清理需 `down -v` 且只针对验证用 compose project | C-02/07/08 |
| 05 | §1/§2/§6 | 「唯一」改为「主维度」+ 三层模型；`code_baseline` 定义为 protocol 强类型字段并在 pack 时剥离；增加孤儿卷治理 | C-03/06/12 |
| 06 | §4 | 增加 R5/R6/R7：项目级 MCP 文件不进模板；模板只推荐 Agent | C-05 |
| 07 | §1、§4 | 刷新现状（F-3/F-5 已完成）；把 C-02/C-04/C-05/C-12 加入改造清单 | C-10 |
| 08 | §4、§5.3 | 「开箱可部署」限定为已验证的宿主矩阵 + 固定 digest；GitHub 建项增加「缺失才写 / 段落合并 / gitignore / 引用原 compose」规则 | C-07/C-13 |
| 09 | §3–§5 | I0-10 改为「核验 + 补测」；I0-6 缩成小项；新增下表工作包 | 见下 |

建议新增的工作包：

| ID | 工作包 | 量级 | 理由 |
|---|---|---|---|
| **I0-12** | pack / 云端 scan 排除并拦截项目级 Agent 配置（列表从 `agent-adapters.json` 生成） | 小 | C-05，涉及隐私与令牌泄漏，应最先做 |
| **I0-13** | 内嵌官方模板 L-C 证据进入发布 CI（复用 `verify-all-profile-containers.py`） | 中 | C-02 |
| **I0-14** | `template.adopt`：无 lock 项目首次采纳模板（空基线三方合并 + 逐条确认） | 中 | C-04，否则 Q5/Q7 对空白/GitHub 项目无法落地 |
| **I0-15** | `code_baseline` 强类型字段 + pack 剥离 | 小 | C-03，替换原 I0-7 的实现方式 |
| **I1-7** | 抽出 `crates/recipe-parser`，cloud-api 复用 | 中 | C-09，替换原 I1-1 的落点 |
| **I1-8** | 删除墓碑 + 「本机环境」孤儿卷清理（L3） | 中 | C-12 |
| **I2-5** | 模板 `requirements` + 项目「推荐接入」卡片 | 中 | §4 |

---

## 6. 建议的执行优先级

1. **先堵风险**：I0-12（Agent 配置进包）→ C-07 的 digest/浮动 tag 规则写进 L-A。
2. **再定语义**：确认 Q15–Q19 → 修订 00/01/05/06 → 再开工 I0-1 ~ I0-4 发布门禁，避免门禁按旧语义实现后返工。
3. **门禁双通道同时落地**：云端 Bundle 校验（I0-4）与官方 CI 证据（I0-13）使用同一份证据格式。
4. **I1 起统一解析器**（I1-7），之后再做 GitHub 软探测（避免第三份解析逻辑）。
5. **模板依赖声明**（I2-5）放在门禁稳定之后。

---

## 7. 证据索引

| 主题 | 文件 |
|---|---|
| 模板打包 / 导入 / 升级 / 限额 / managed_paths | `crates/pm-engine/src/template.rs`（`pack_template_with_options`、`upgrade_template_with_options`、`default_managed_paths`、`validate_template_recipes`） |
| pack 排除规则 | `crates/pm-engine/src/lib.rs::is_workspace_excluded` |
| 官方模板（内嵌） | `crates/pm-engine/src/official_templates.rs`、`official_templates_batch2.rs`（未提交） |
| 配方解析 / provider 白名单 | `crates/env-providers/src/lib.rs`（`WorkspaceRecipe`、`ServiceSpec`、`normalize_provider_name`、`parse_and_validate_workspace_recipe`） |
| 云端扫描 / 发布 / 授权 | `apps/cloud-api/src/template_scan.rs`、`apps/cloud-api/src/templates.rs`（`publish_template_bytes`、`admin_publish_official_template`、`grant_csv`） |
| 交付打包 | `crates/delivery/src/lib.rs` |
| 项目与模板清单类型 | `crates/protocol/src/lib.rs`（`WpmmccProject`、`TemplateManifest`、`ProjectDelete`、`TemplateImport`、`TemplateUpgrade`） |
| Agent 适配器作用域 / 项目级配置路径 | `crates/agent-adapters/src/lib.rs`、`registry/agent-adapters.json` |
| L-C 候选 harness | `scripts/verify-all-profile-containers.py` |
