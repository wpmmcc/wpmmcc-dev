# 00 · 决策确认记录

| 属性 | 内容 |
|---|---|
| **状态** | **已确认**（2026-12-04） |
| **确认来源** | 产品拍板 Q1–Q14；文档 10 评审后确认 Q15–Q19 + 测试策略 |
| **执行计划** | [09-iteration-plan.md](./09-iteration-plan.md)（S0–S4） |

---

## 已锁定结论

| 编号 | 主题 | 结论 |
|---|---|---|
| **Q1** | 解析台 | **A** — 本地共用；云端只核验（I1/S3 抽 `recipe-parser`） |
| **Q2** | 发布门禁 | **A** — 社区 ≥ L-B；付费/指定 **L-C** |
| **Q3** | 初始版本 | **D** — 仅元数据；不自动 commit |
| **Q4** | `image:` | **B** — 允许引用；L-C 须真实 pull+健康 |
| **Q5** | 已有项目合模板 | **A** — 仅 managed_paths |
| **Q6** | 删卷 | **C** — 可设置；默认留卷；删卷 L3 |
| **Q7** | 导入入口 | **A** — 默认 upgrade；overwrite 危险；无 lock 用 **adopt**（Q19） |
| **Q8** | baseline | **A** — `wpmmcc.json` 强类型字段；**pack 时剥离** |
| **Q9** | 删卷 UI | **B** — 全局默认 + 弹窗可覆盖 |
| **Q10** | 无引擎 L-C | **C** — Fail-Closed + 平台后门默认关 |
| **Q11** | 顺序 | 改为 **S0→S4**（见 09）；模板本体不迭代 |
| **Q12** | 官方 L-C | **A** — 官方免费+付费一律 L-C |
| **Q13** | GitHub | **B** — 默认只探测；手动「尝试启动」 |
| **Q14** | 免费 pack | **A** — 允许本地 pack；禁云端上架 |
| **Q15** | 模板 requirements | **仅推荐 + 预检**，不自动安装 Agent/运行时 |
| **Q16** | 官方 L-C 通道 | **内嵌官方模板在 GitHub 六平台 CI 出证据**；与 Bundle schema 同源；缺证据禁 release |
| **Q17** | pack 与 Agent 配置 | **必须排除**项目级 MCP/适配配置（自 `agent-adapters.json` 生成列表） |
| **Q18** | 管理维度 | 项目是**主治理维度**；机器层/账号层共享资源按引用使用（三层模型，见 10§3） |
| **Q19** | 无 lock 合模板 | 使用 **`template.adopt`**（空基线三方合并 + 人工确认冲突），与 import/upgrade 三分 |
| **Q20** | 容器底座引擎 | **统一固定 Docker Engine + Docker Compose v2**（废止 Podman/Docker 双后端并行冲突；默认 macOS Colima+Lima / Windows WSL2+开源 Docker CE / Linux Docker CE，可选复用外部已装 Docker 方案但不捆绑闭源本体；`recipe-parser` 保留 `"podman-compose"` 兼容别名；见 [16](./16-unified-docker-and-smart-image-rules.md)） |
| **Q21** | 智能容器规则定位 | **`capability-catalog.json` + 智能镜像规则引擎**仅作「新建项目 / 制作模板」的**辅助配置合成器**，输出标准 `workspace.toml` + `deploy/docker-compose.yml`；**不改造 `.tplpkg` 包结构**，保持已有 `import/upgrade/adopt` 与 L-B/L-C 零破坏 |
| **Q22** | 跨 OS 与硬件边界 | 坚持「容器 + 原生」双轨与诚实边界：不支持跨内核场景（如 Win 下编 iOS、macOS 下 Win32 GUI、无 GPU 大模型）**绝不伪装容器支持**；容器继续保障跨平台后端/中间件，端侧明确降级提示 |
| **Q23** | 安装首检与磁盘分流 *(W6 规划)* | 首次启动检测 `runtimes_dir` 磁盘余量（Win C 盘 `<20 GiB` 先引导搬盘）并新增 `hw.setup_check` 聚合探针（硬件 + Docker 双段 + 加速镜像源 + Agent 扫读）只警告不死锁；见 [17](./17-installer-layout-collab-analysis-and-iteration-plan.md) |
| **Q24** | 菜单与镜像语义布局 *(W7 规划)* | `MachineView` 重构为 4 子 Tab 明确区分「软件下载加速源」与「能力镜像目录 (`capability-catalog.json`)+本机镜像缓存清理」；`EnvironmentView` 增加项目内智能规则微调入口；见 [17](./17-installer-layout-collab-analysis-and-iteration-plan.md) |
| **Q25** | 独立合作协同交接 *(W8 规划)* | 针对小白 + 付费会员 `100×5` 独立合作场景，新增 `p2p.env_check` 对齐缺失 Keyring 键名/Docker 镜像与「代码/配置/规范」分组变更阅览 + 看板指派指纹复制；MCP 严守 11 工具 0 L3 不扩展；见 [17](./17-installer-layout-collab-analysis-and-iteration-plan.md) |

### 产品边界（非编号，同等效力）

| 项 | 结论 |
|---|---|
| **模板架构** | **不调整** `.tplpkg` 归档格式与解析协议；新增「镜像能力目录 + 智能规则」仅作建项/制模板阶段的配置合成层，仍走既有配置分发模型 |
| **工作重心** | **关系与流程标准化 / 规范化** + **底层收敛单主 Docker 引擎并落地智能镜像规则** |
| **测试策略** | **正式验收在 GitHub Actions 六平台 Runner**；本机不作发布/矩阵签字环境 |

---

## 修订记录

| 日期 | 说明 |
|---|---|
| 2026-12-04 | 确认 Q1–Q19 及「模板架构不调整 / 六平台 Runner 验收」边界 |
| 2026-12-05 | 新增 Q20–Q22：容器底座固定标准 Docker + 开源默认安装、能力目录与智能镜像规则仅作生成期合成器、跨 OS/硬件诚实降级（详见 [16](./16-unified-docker-and-smart-image-rules.md)） |
| 2026-12-05 | 增补 Q23–Q25（W6–W8 演进规划）：安装首检与分流、`MachineView` 4-Tab 概念分层布局、独立合作环境对齐检查与对应测试矩阵（详见 [17](./17-installer-layout-collab-analysis-and-iteration-plan.md)） |
