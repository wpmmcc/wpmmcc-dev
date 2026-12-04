# 01 · 模板 · 项目 · 容器三体关系

| 属性 | 内容 |
|---|---|
| **状态** | **已确认**（Q1–Q11 见 [00-open-questions.md](./00-open-questions.md)） |
| **关联基线** | [DOC-04](../04-template-standard-and-acl-ecosystem.md)、[DOC-03](../03-hardware-advisor-and-multi-engine-env.md) |
| **日期** | 2026-12-04 |

---

## 1. 定位一句话

| 实体 | 是什么 | 不是什么 |
|---|---|---|
| **模板** | 可复用的「骨架代码 + 环境/治理/测试/交付配置」 | 不是具体项目；不含 `project_id`、真实密钥、运行中容器、镜像 blob |
| **项目** | 本机唯一管理单元：代码、环境、测试、打包、Agent 对接与版本 | 不是模板商店条目；不是裸 Docker 容器列表 |
| **容器/运行时** | 项目环境配方落地后的进程实例（Compose 栈等） | 不是模板本身；不是业务源码的权威存储 |

---

## 2. 生命周期（强制顺序）

```mermaid
flowchart TD
    T["模板包 .tplpkg\n配置 + scaffold"]
    Parse["解析台服务\n校验配方合法性"]
    P["项目目录\nwpmmcc.json + 代码 + workspace.toml"]
    V0["初始版本 v0\n= 导入/创建时的骨架"]
    Agent["Agent / 人类改代码\n→ 后续版本"]
    Env["env up\n按项目解析配方"]
    C["本项目 Compose 栈\nwpmmcc-{env_project_id}"]

    T --> Parse --> P
    P --> V0 --> Agent
    P --> Env --> C
```

硬规则：

1. **创建/导入模板 ≠ 自动起容器**。实例化只写出项目文件与配方；`env up` 是独立动作。
2. **模板不携带项目信息**。`project_id`、端口租约、本机路径、密钥明文均在项目侧生成。
3. **容器始终挂在项目下**。多项目 = 多套栈；清理/启停按项目作用域，禁止全局 prune 误伤。

---

## 3. 进入项目的路径（详见 [08](./08-business-flow-access-github-soft-bootstrap.md)）

| 路径 | 结果 |
|---|---|
| **从模板创建项目** | 新目录 + 新 `project_id` + 渲染后的 scaffold/配方；写 `.template-lock.json` 血缘；权益见 08§2 |
| **已有项目 + 已有 lock** | **`template.upgrade`**：仅 `managed_paths`（Q5/Q7） |
| **已有项目 · 无 lock**（空白/GitHub/init） | **`template.adopt`**：空基线合并 managed；已有文件冲突须 `accept_conflicts`（Q19）；禁止用 import overwrite 当默认 |
| **危险重建** | `template.import --overwrite`：整包覆盖，仅显式危险确认 |
| **从 0 创建（空白）** | 人人可建；最小骨架 + `code_baseline`；无模板 lock |
| **从 0 + GitHub** | 写 remote + 软探测/可选尝试部署；**失败不回滚建项**；后续 Agent 可续作 |

模板路径完成后：**项目已集成模板里的代码与容器配方**；容器实例仍需该项目执行 `env prepare/up` 才出现（付费模板以 L-C 承诺「可部署成功」）。

---

## 4. 多项目多容器时谁管谁

```text
项目 A ── compose -p wpmmcc-proj_A ── 容器/网络/卷 A + 端口租约 A
项目 B ── compose -p wpmmcc-proj_B ── 容器/网络/卷 B + 端口租约 B
                 ▲
         镜像层可共享（按需 pull）
```

- **控制面视图**：按项目（大厅卡片 → 环境 Tab）。
- **引擎视图**：Compose Project Name + `com.wpmmcc.project_id` 标签。
- **同类对齐**：Coolify Service / Portainer Stack / CasaOS App = 一应用一栈；与本模型一致。

---

## 5. 边界对照表（防混用）

| 问题 | 答案归属 |
|---|---|
| 这段 PHP/主题/前端源码改哪里？ | **项目代码**（工作区文件） |
| Postgres/Redis/官方 CMS 内核从哪来？ | **镜像引用**（配方里的 `image:`），运行时拉取 |
| 端口为什么是 18330？ | **项目端口租约**，不进模板 |
| 模板作者修了启动坑，老用户怎么受益？ | **活模板升级**（managed 路径），业务代码不强制覆盖 |
| Agent 改完功能存哪？ | **项目版本**（Git / checkpoint），不是模板、不是容器层 |

---

## 6. 与基线文档的衔接

- 包结构、`.tplpkg`、活升级、ACL → 以 **代码实现 + 修订后的 [DOC-04](../04-template-standard-and-acl-ecosystem.md) v1.1** 为准（`template.json` + 可选 `wizard.schema.json` + `scaffold/**`；云端 `slug`/`visibility` 不进 `TemplateManifest`）。本文件强调 **三层归属语义** 与「配置非镜像」硬约束。
- 端口租约、五层隔离 → [DOC-03](../03-hardware-advisor-and-multi-engine-env.md)。
