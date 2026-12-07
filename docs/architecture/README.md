# 架构决策目录（`docs/architecture`）

本目录沉淀 **产品级架构结论**：模板 / 项目 / 容器边界、配置化模板、解析台服务、发布校验门禁、以及「以项目为唯一管理维度」的后续治理。

与正式基线文档（`docs/00`–`docs/11`）的关系：

| 类型 | 位置 | 用途 |
|---|---|---|
| 立项基线 | `docs/0x-*.md` | 已锁定的工程与商业规范 |
| 架构决策（本目录） | `docs/architecture/` | 近期产品澄清与落地约束；确认后可回写基线 |
| 实测/QA 记录 | `docs/product-qa-*.md`、`docs/local-product-*.md` | 证据与缺口，不替代架构决策 |

## 文档索引

| 文件 | 主题 |
|---|---|
| [00-open-questions.md](./00-open-questions.md) | **已确认**决策记录（Q1–Q19） |
| [01-template-project-container-model.md](./01-template-project-container-model.md) | 模板 · 项目 · 容器三体关系 |
| [02-template-config-distribution.md](./02-template-config-distribution.md) | 模板仅配置分发（禁止完整镜像包） |
| [03-recipe-parser-platform-service.md](./03-recipe-parser-platform-service.md) | 独立配置解析台服务 |
| [04-template-publish-client-validation-gate.md](./04-template-publish-client-validation-gate.md) | 发布前客户端验证门禁 |
| [05-project-centric-management-and-vcs.md](./05-project-centric-management-and-vcs.md) | 项目维度管理、版本与 Git |
| [06-agent-code-vs-runtime-boundary.md](./06-agent-code-vs-runtime-boundary.md) | Agent 改项目代码 vs 管运行时 |
| [07-feasibility-and-implementation-gaps.md](./07-feasibility-and-implementation-gaps.md) | **可行性验证 + 与现码差距 / 改造清单** |
| [08-business-flow-access-github-soft-bootstrap.md](./08-business-flow-access-github-soft-bootstrap.md) | **业务流：权益/创建路径/付费可部署承诺/GitHub 软引导** |
| [09-iteration-plan.md](./09-iteration-plan.md) | **迭代计划 S0–S4**（流程标准化；六平台 Runner 验收） |
| [10-review-config-template-and-relationship.md](./10-review-config-template-and-relationship.md) | **评审**：配置化已满足；关系模型；C-01～C-13 |
| [11-unified-execution-plan.md](./11-unified-execution-plan.md) | **统一执行看板**（三目标 × W1–W5，持续跟进） |
| [12-flow-command-norms.md](./12-flow-command-norms.md) | 模板 import/upgrade/adopt/delete 命令与错误码规范 |
| [13-github-smart-scan-matrix.md](./13-github-smart-scan-matrix.md) | GitHub Soft Scan 对标 Coolify 能力矩阵 |
| [14-execution-status-snapshot.md](./14-execution-status-snapshot.md) | **执行现状快照**（W1–W5 收口；交付与后续可选） |
| [15-integrated-environment-acceptance.md](./15-integrated-environment-acceptance.md) | **项目环境闭环**：运行时成熟度、端到端与规模验收 |
| [16-unified-docker-and-smart-image-rules.md](./16-unified-docker-and-smart-image-rules.md) | **统一容器架构**：单 Docker 引擎与安装 · 能力镜像目录 · 智能容器规则 |
| [17-installer-layout-collab-analysis-and-iteration-plan.md](./17-installer-layout-collab-analysis-and-iteration-plan.md) | **综合分析与迭代规划**：安装首检 · 客户端布局调整 · 独立合作协同 · CLI/MCP/测试规范（W6–W9） |
| [18-remote-deployment-broker-and-plan.md](./18-remote-deployment-broker-and-plan.md) | **远程部署控制面与规划**：Secret-Brokered 执行 · 6+ 热门面板连接器 · 轻量原生部署 · 多机拆分/集成 · Agent CLI 授权改配置（W10–W13） |
| [19-public-release-execution-plan.md](./19-public-release-execution-plan.md) | **公开免费桌面发布执行看板**：DoD · G0–G5 · 审计 R/F 对照 · 与 ARCH-14/18 关系 |
| [20-signed-six-platform-matrix.md](./20-signed-six-platform-matrix.md) | **G3/R04 六平台签名矩阵**：工作流 · 冷装/升级/卸载验收 · releases 职责 · SHA 回填 |
| [21-paid-collab-separate-signoff.md](./21-paid-collab-separate-signoff.md) | **G5 付费/协作单独签核**：不挡免费桌面 · R08 L-C · R10 授权环境 · 文案边界 |

## 一句话总览

```text
模板（配置 + 骨架代码，无项目身份、无镜像 blob）
        │  创建 / 导入（本地解析台；官方/付费发布须 L-C 含真实 pull）
        ▼
项目（唯一管理单元：初始版本元数据标记 · 环境栈 · 测试 · 打包 · Agent · Git 可选）
        │  env up（按项目解析配方）
        ▼
容器/运行时实例（按项目隔离；删项目默认留卷可配置）
```

**已锁定**：Q1–Q22 → [00](./00-open-questions.md)（含 W6–W9 演进规划 Q23–Q25）  
**边界**：模板架构**不调整**（配置化已满足）；做关系/流程**标准化**；正式测试在 **GitHub 六平台 Runner**  
**执行**：[09](./09-iteration-plan.md)（S0–S4） · 看板 [11](./11-unified-execution-plan.md) · 现状 [14](./14-execution-status-snapshot.md) · **W6–W9 规划 [17](./17-installer-layout-collab-analysis-and-iteration-plan.md)** · **W10–W13 远程部署规划 [18](./18-remote-deployment-broker-and-plan.md)** · **公开免费桌面 [19](./19-public-release-execution-plan.md)** · 签名矩阵 [20](./20-signed-six-platform-matrix.md) · 付费签核 [21](./21-paid-collab-separate-signoff.md)  
**评审**：[10](./10-review-config-template-and-relationship.md) · [17](./17-installer-layout-collab-analysis-and-iteration-plan.md) · [18](./18-remote-deployment-broker-and-plan.md)

## 修订记录

| 日期 | 说明 |
|---|---|
| 2026-12-04 | 初稿：按「配置化模板 + 项目中心管理 + 发布前本地验证」整理 |
| 2026-12-04 | 锁定 Q1=A Q2=A Q3=D Q4=B Q5=A Q6=C；正文改为已确认 |
| 2026-12-04 | 新增 07：可行性验证与 P0–P2 改造清单 |
| 2026-12-04 | 锁定 Q7=A Q8=A Q9=B Q10=C Q11=A（附 Q5/Q6 同迭代） |
| 2026-12-04 | 新增 08：权益与创建路径、付费模板可部署承诺、GitHub 软探测 |
| 2026-12-04 | 锁定 Q12=A Q13=B Q14=A；新增 09 迭代计划 |
| 2026-12-04 | 确认文档 10：模板不调整；09 改版 S0–S4；Q15–Q19；测试改六平台 Runner |
| 2026-12-04 | 新增 14：W1–W5 主线收口执行现状快照；索引补全 12/13 |
| 2026-12-05 | 新增 16：统一 Docker 容器底座、镜像能力目录与完整业务智能镜像规则架构定稿 |
| 2026-12-05 | 新增 17：安装首检、桌面菜单布局重组、CLI/Agent/MCP 治理与独立合作协同迭代计划及测试调整 |
| 2026-12-07 | 新增 18：远程部署 Broker 控制面、多面板连接器、原生非容器部署、多机拆分/集群与 W10–W13 全量实施计划 |
| 2026-12-07 | 新增 19–21：公开免费桌面执行看板、六平台签名矩阵、付费/协作单独签核 |
