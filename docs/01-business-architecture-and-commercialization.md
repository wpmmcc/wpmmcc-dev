# 文档 01：完整业务架构、双维项目管理与商业化体系

| 文档属性 | 内容 |
|---|---|
| **文档编号** | `DOC-01`（对应文件名 `01-business-architecture-and-commercialization.md`） |
| **版本状态** | `v1.0.0` · 正式立项基线 |
| **上游依赖文档** | [00-project-charter-and-positioning.md](./00-project-charter-and-positioning.md) |
| **下游关联文档** | [04-template-standard-and-acl-ecosystem.md](./04-template-standard-and-acl-ecosystem.md), [05-unified-control-plane-cli-mcp-protocol.md](./05-unified-control-plane-cli-mcp-protocol.md), [07-ui-ux-and-domain-adaptive-interaction.md](./07-ui-ux-and-domain-adaptive-interaction.md), [08-p2p-collaboration-cloud-and-billing.md](./08-p2p-collaboration-cloud-and-billing.md), [09-delivery-packaging-and-external-triggers.md](./09-delivery-packaging-and-external-triggers.md), [10-qa-sre-dogfooding-and-roadmap.md](./10-qa-sre-dogfooding-and-roadmap.md) |
| **对应工程模块** | `crates/pm-engine`, `apps/web-portal`, `apps/cloud-api` |

---

## 一、行业竞品与业务流派对标分析

围绕“帮助用户规范化项目管理并与 AI Agent 协同开发”，当前国内外开源与商业市场已形成 4 大成熟流派，但均存在结构性空白：

| 业务流派 | 代表产品（开源 / 商业） | 值得吸收的设计精华 | 致命短板（`wpmmcc-dev` 的切入点） |
|---|---|---|---|
| **1. 规范驱动开发流（SDD）** | GitHub Spec Kit（开源）、AWS Kiro（商业）、OpenSpec（开源）、BMAD Method（开源）、Traycer（商业） | 1. Spec Kit 的项目宪法（Constitution）阶段门禁；<br/>2. OpenSpec 的增量变更夹（`ADDED/MODIFIED/REMOVED` Delta）；<br/>3. Traycer 针对执行落差的 Plan-Verify 校验 | 纯 Markdown/CLI 门槛极高，小白根本审不动；没有本地真实运行环境与可视化验收台；BMAD 仪式感过重 |
| **2. Agent 任务编排流** | Linear for Agents（商业）、Vibe Kanban（开源）、Task Master / Beads / Archon（开源） | 1. 原生人机交接态（待人工确认 / 待测试）与 Diff 审阅；<br/>2. 机器可读任务依赖与多 Agent 认领锁 | 假设用户已备好需求与容器环境，缺乏前端“意图澄清与立项标准化”及下游标准交付出口 |
| **3. 云端全栈 Vibe Coding** | Replit Agent（商业）、Lovable / Bolt / v0（商业） | 极低门槛立项、即时预览、Agent 自动浏览器反思抓错闭环 | 强绑定云端与按席位/Token 计费；**只支持 Web**，无法覆盖本地 LLM/客户端/App/智能硬件；无法接入用户自有最强 Agent |
| **4. 本地环境控制流** | FlyEnv（开源）、LocalWP（商业）、Podman Desktop（开源） | 隐藏底层端口/进程复杂性、一键启停、导出交付包、内置 MCP 感知环境 | 只有环境工具，完全缺乏需求标准化、迭代规范、验收闭环与多人 P2P 模板商业生态 |

**结论**：`wpmmcc-dev` 抢占的是 **「本地优先 + 全领域多引擎环境 + 面向小白的可视化 SDD + 兼容外部任意 Agent + 商业化模板与 P2P 协同生态」** 这一尚未被单一产品占据的生态位。

---

## 二、全局业务架构（6 大业务域 × 7 阶段生命周期）

```mermaid
flowchart TB
    subgraph Dom1["域 1：立项、硬件匹配与意图标准化"]
        A1["1. 选模板或目标\n(实时硬件匹配灯)"]
        A2["2. 填极简启动卡\n(自动生成项目宪法)"]
        A3["3. 外部 Agent 白话澄清\n(选择题 -> 冻结规格书 Spec)"]
    end

    subgraph Dom2["域 2：本机协助与多引擎环境治理"]
        B1["按 workspace.toml 配方\n装配 Docker Compose/Mise/uv/Ollama"]
        B2["多项目 5 层隔离与资源软休眠"]
    end

    subgraph Dom3["域 3：双维协同与迭代演进"]
        C1["维度 1：本地 4 列看板 + 变更单 Delta"]
        C2["维度 2：付费 P2P 共享协同\n(远程协助配置 / 拉取本地处理回传)"]
        C3["影子时光机快照 (gitoxide)"]
    end

    subgraph Dom4["域 4：软体检与多形态验收闭环"]
        D1["软性冒烟与宪法体检\n(异常仅告警不死锁)"]
        D2["多形态测试台\n(Web 反代 / 脚本与 AI 表单 / 串口)"]
        D3["高信噪比 Issue 闭环\n(白话截图 + 自动堆栈 -> 复测)"]
    end

    subgraph Dom5["域 5：知识资产与模板生命周期"]
        E1["Issue 关闭 -> 避坑知识沉淀"]
        E2["项目打包为 .tplpkg 发布\n(活模板升级 + 万级授权)"]
    end

    subgraph Dom6["域 6：标准化离线交付与密钥安全"]
        F1["发版安检 (密钥/硬编码扫描)"]
        F2["L3 确认导出标准离线交付包\n(.tar.gz + DEPLOY.md 多平台手动导入指引)"]
    end

    A1 --> A2 --> B1
    A2 --> A3 --> C1
    B1 --> C1
    C1 --> D1 --> D2 --> D3
    D3 -->|"修复复测通过"| E1
    D2 -->|"验收通过"| F1 --> F2
    C1 <-->|"P2P 直连或计量中转"| C2
    E1 -.->|"反哺下一轮 Brief"| A3
    F2 -.->|"增量迭代"| C1
```

---

## 三、零内置 LLM 的人机共创机制（需求标准化闭环）

为了做到**主包 ~15MB、免费免登录可用、且不跟外部 Agent 抢模型入口**，需求标准化采用「平台出容器与契约表单 + 外部强 Agent 反向共创」：

```mermaid
sequenceDiagram
    actor User as 小白用户 (甲方)
    participant App as wpmmcc-dev 桌面端
    participant Core as Rust 内核 (pm-engine)
    participant Agent as 外部 Agent (乙方)

    User->>App: 1. 选模板并填 3-5 题极简项目启动卡
    App->>Core: 写入 wpmmcc.json + charter.md + 领域 constitution.md
    Core->>Core: 初始化多引擎隔离环境并就绪

    User->>App: 2. 点击「在 XXX Agent 中开始」
    Agent->>Core: MCP 调用 brief.get (读取启动卡、宪法与本机硬件)
    Agent->>Core: 发现业务细节缺失 -> 调用 decision.create 提交白话选择题
    Core-->>App: 顶部弹出「AI 需要你拍板 3 个问题」决策卡片
    User->>App: 点选偏好答案 (如：需邮箱登录 / 导出 Excel)
    Agent->>Core: 读取人类决策 -> 调用 spec.propose 生成白话规格书与验收单
    Core-->>App: GUI 渲染功能清单与验收要点
    User->>App: 确认细节并点「冻结基线」 (也可跳过直奔开发)

    Agent->>Core: 3. 开发完成 -> 调用 test.submit 推送白话验收清单
    Core-->>App: 运行软性自检后亮起「待我测试」
```

### 八大标准业务契约（双语分治）

| 契约单据 | 真源落盘路径 | 对小白展示（GUI） | 对 Agent 暴露（CLI / MCP） | 写权限与拍板边界 |
|---|---|---|---|---|
| **1. 启动卡 (Charter)** | `wpmmcc.json` + `specs/charter.md` | 极简项目档案卡 | `brief.get` 顶层项目意图 | 人类创建；双方可提议，人类确认 |
| **2. 项目宪法 (Constitution)** | `standards/constitution.md` + `rules.json` | 开关式“给 AI 的规矩” | 注入 `AGENTS.md` + 软合规告警依据 | 平台按类型预置 + 人类开关；**Agent 只读** |
| **3. 冻结规格书 (Spec)** | `specs/baseline.md` + `acceptance.json` | 功能清单 + 白话验收要点 | `spec.get` / `spec.propose` | Agent 起草；人类**独占冻结权 (L3)** |
| **4. 增量变更单 (Delta)** | `changes/CHG-xxx/` (`proposal.md`, `delta.json`) | “本次新增/修改/删除”差异卡 | OpenSpec 风格 `ADDED/MODIFIED/REMOVED` | 双方发起；防迭代改崩旧功能 |
| **5. 任务卡片 (Task)** | `board/TASK-xxx.json` | 4 列看板 + 验收完成度徽章 | 带 `depends_on` 的任务状态机 | Agent 推进 (`L1`)；人类标完成 (`L3`) |
| **6. 澄清决策卡 (Decision)** | `decisions/DEC-xxx.json` | 置顶白话选择题（附推荐项） | `decision.create` | Agent 发起 (`L1`)；人类拍板 (`L3`) |
| **7. 测试与缺陷单 (Run/Issue)** | `run.json` + `issues/ISS-xxx.json` | 预览标注 / 运行表单 / 待复测绿条 | 截图 + 堆栈 + 脱敏日志 + 认领锁 | 系统/人类提单；Agent 修；人类关闭 (`L3`) |
| **8. 知识与交付包** | `knowledge/KB-xxx.md` + `releases/vX.Y.Z/` | 避坑记事本 / 交付向导 | `asset.upsert` + `release.prepare` | 人类独占离线交付导出 (`release.export`, `L3`) |

---

## 四、治理哲学：流程软引导 + 安全 L3 硬红线

### 1. 三级自适应通道（防劝退）
* **通道 A（向导式立项）**：从 0 建项目 → 启动卡 → Agent 澄清 → 冻结 Spec → 开发验收。
* **通道 B（增量变更 Delta）**：老项目加功能 → 生成 `CHG-xxx` 明确增改删范围 → 验收后合并回基线。
* **通道 C（快速微调）**：改文案/修小样式 → 跳过 Spec 文档直接提 Issue 或对话，自动打影子快照兜底。

### 2. 软规范 vs 硬红线边界
* **流程软引导（Advisory）**：Agent 未先提 Spec 就编码、看板未建卡就提测、或提测前自动冒烟发现非阻断告警时，**平台不粗暴拒绝执行**，而是在返回信封附加 `advisory_warnings` 并在桌面卡片挂上柔和提醒徽章（如 `未关联规格`、`自检发现 1 项提示`）。
* **安全硬红线（L3 不可绕过）**：无论用户开不开专家模式，**L3 指令绝对不进入 `wpmmcc-dev-mcp` 工具列表**，非交互 Shell 调用 CLI 一律拦截：包括跨项目读写、真实 `.env` 值读取、远程 Git Push、导出标准离线交付包（绝不直连生产服务器或远程触发运维面板）、P2P 远程协助在宿主机执行命令、删除项目。

---

## 五、双维项目管理与商业化分层体系

### 1. 商业权益矩阵（席位计费 · 组织为共享容器）

| 维度 | 免费版（**免登录即可用**） | 付费席位（**$15 / 年 / 人** · 官网登录） | 组织（**$0** · 共享容器） | 增值流量包（**$3 / 1 TB**） |
|---|---|---|---|---|
| **定位与准入** | 个人极速开箱，零登录墙 | 可创建/加入组织；云会话与中转额度 | 命名空间：成员、共享项目、模板库、Skill 库 | 重度中转按需叠加 |
| **本地硬件与系统协助** | ✅ 全功能 | ✅ 全功能 | — | — |
| **本地多引擎环境 & CLI/MCP** | ✅ 不限项目数 | ✅ 不限项目数 | — | — |
| **本地项目管理 / 测试 / 交付** | ✅ 全功能 | ✅ 全功能 | — | — |
| **本地官方 Skill 导入** | ✅ 内嵌官方目录 | ✅ | 组织 Skill 库分发（仅包分发，不云端执行） | — |
| **模板导入能力** | ✅ 无限导入公开免费 / 内嵌官方模板 | ✅ 公开 + 指定授权 + **组织内 `visibility=org`** | 组织私有模板库 | — |
| **模板创建与云端发布** | ❌（仅本地私有导出复用） | ✅ 发布到公开/指定付费或**当前组织** | 组织配额池（默认每组织 ≤100 共享项目） | — |
| **共享项目（维度二）** | ❌ | ✅ 须持有效席位；项目成员 ⊆ 组织成员 | 取消「每项目硬 5 人」；成员上限 = 组织内已付费席位人数 | — |
| **共享协同网络** | ❌ | ✅ P2P 直连免费；每席默认送 **1 TB** 中转（**10 Mbps**） | 中转优先扣组织池（若配置），否则扣个人席位额度 | ✅ **$3 / 1 TB** |
| **组织环境引用 / Staging / P2P 暴露** | ❌ | 持席成员可用 | 分阶段：环境引用 → Staging Secret-Broker → P2P 临时端口暴露 | — |

**计费铁律**：计费原子永远是**席位**；组织不收年费。邀请入组织的成员必须持有效席位（延续创作者飞轮）。Guest 角色首期也占席，不做免费旁观。

### 2. B2B2C 增长飞轮设计
1. **免费免登录获取海量自然流量**：靠“本机硬件体检 + 零配置搭 AI/Web/脚本环境 + 免费模板库”建立零门槛口碑；**底层本机能力永久免费**。
2. **席位 + 组织驱动付费转化**：讲师/工作室以组织共享项目·模板·Skill；被邀请协作者须自备 **$15/年** 席位，作者每拉入一名协作者即为平台引入一席。
3. **席位到期宽容机制**：到期后**本地项目代码、环境和本地管理 100% 永久可用不锁死**，仅暂停组织写权限、云发布/拉取付费或组织模板、新 P2P 共享与中转。

---

## 六、单位经济成本核算与商业风控（关键防线）

定价 **$15/席位/年（含 1TB 中转）** 与 **$3/1TB** 在不同网络区域的成本差异极大，必须从架构第一天写入风控规则：

1. **海外 vs 中国大陆带宽成本差异**：
   * 海外主流云/边缘节点出网成本约 **$0.3–$1.2 / TB**，卖 **$3 / 1TB** 毛利高达 **60%–90%**；
   * 中国大陆 BGP 公网出网成本约 **¥600–¥800（$85–$110）/ TB**，若国内用户大量走大陆 BGP 中转节点消耗 1TB，将会严重亏损。
2. **4 道架构级成本控制防线**：
   * **防线 A（P2P 直连率最大化）**：优先利用 **局域网 mDNS** 与 **IPv6 直连**（中国大陆宽带/4G/5G IPv6 普及率极高，IPv6 端到端无 NAT 直连零中转费），次选 QUIC UDP 打洞，打通后立刻退出中转。
   * **防线 B（`.syncignore` 智能减重）**：共享同步严格只传源码、规范、配置与小型资源，强制剔除 `node_modules/`、`.venv/`、`target/`、构建缓存和大模型权重文件，把单次协作传输从数 GB 压到几 MB。
   * **防线 C（模板下载与中转物理分离）**：模板包全部走 **Cloudflare R2（零出口费）/ 低成本 CDN** 直出，绝不经过中转服务器，也不扣减用户 1TB 中转额度。
   * **防线 D（票据专网与区域计费预留）**：中转网关严格校验 `shared_project_id` 会话票据防止被当成廉价代理滥用；前期中转集群部署在亚太/欧美高性价比节点（新加坡/日本/美西/欧洲），并为高成本专网线路预留独立倍率配置位；赠送的 1TB 随年费周期重置，加购的 `$3/1TB` 保留长期有效窗口；单账号限制 **3–5 台**活跃设备防止多人拼号滥用。
