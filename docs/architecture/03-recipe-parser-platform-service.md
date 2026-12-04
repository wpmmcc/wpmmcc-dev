# 03 · 独立配置解析台服务

| 属性 | 内容 |
|---|---|
| **状态** | **已确认**（**Q1=A**：本地共用解析模块；云端不做权威可用性解析） |
| **关联基线** | [DOC-04](../04-template-standard-and-acl-ecosystem.md)、[DOC-05](../05-unified-control-plane-cli-mcp-protocol.md)、`crates/pm-engine` |
| **日期** | 2026-12-04 |

---

## 1. 目标

本应用必须具备 **独立的、可复用的配置解析能力**（下称「解析台服务」），专门吃模板/项目里的声明式配置，产出：

1. **结构化配方模型**（服务列表、引擎类型、镜像引用、端口占位、卷、健康检查、依赖边）；
2. **校验报告**（schema 错误、非法路径、危险钩子、缺失字段、平台不支持项）；
3. **安全预览单**（将拉取什么、需要什么权限、暴露哪些端口类别）；
4. **可执行计划**（交给 `env-providers` 的 prepare/up 输入，而不是让 UI/Agent 直接拼 docker 命令）。

「独立」含义：

- 解析逻辑 **不绑死在某一个 UI 页面**；
- CLI、桌面、MCP（只读摘要）、发布门禁、云端预检（若有） **共用同一套解析契约**；
- 与「真正拉容器」解耦：解析成功 ≠ 环境已 up。

---

## 2. 输入 / 输出契约（逻辑）

### 输入

| 输入 | 说明 |
|---|---|
| 模板包或项目工作区 | `.tplpkg` 解压树，或已实例化项目根 |
| 向导答案（可选） | `wizard.schema.json` 渲染变量 |
| 宿主上下文（可选） | OS/Arch、已装引擎、信任标记；用于「可行性」而非改写业务语义 |

### 输出

| 输出 | 说明 |
|---|---|
| `RecipeGraph` | 服务节点、依赖、引擎、image refs、port keys |
| `ValidationReport` | errors[] / warnings[]；`recipe_valid: bool` |
| `SecurityPreview` | 镜像列表、能力声明、禁止项命中（如静默 shell 钩子） |
| `RenderPlan`（可选） | 将写入项目的文件清单（managed + scaffold） |

Fail-Closed：任一 **error** → 禁止导入完成、禁止发布、禁止 MCP 自动 `env up`（与 B3 信任门禁叠加）。

---

## 3. 落点（工程，Q1=A / C-09 / W3.5）

```text
crates/recipe-parser          ← 叶子 crate（仅依赖 protocol）
  ├─ WorkspaceRecipe / ServiceSpec
  ├─ normalize_provider_name / SUPPORTED_PROVIDER_ALIASES
  ├─ parse_and_validate_workspace_recipe（严格）
  └─ collect_workspace_toml_scan_errors（云端静态：schema + provider 白名单）

crates/env-providers
  └─ 再导出类型；编排 prepare/up 消费已校验 Recipe

crates/pm-engine
  └─ validate_template_recipes / 安全预览 → 调 env-providers / recipe-parser

apps/cloud-api
  └─ template_scan 用 recipe-parser 静态扫描（去掉手抄白名单）

被谁调用
  ├─ 桌面：创建/导入预览、发布前验证
  ├─ CLI：template preview / pack / publish
  ├─ 发布门禁（见 04）：recipe_valid=true + 级别对应的实例化 / live 证明
  └─ env-providers：只消费已校验 Recipe，不重复发明解析语义
```

**云端**：仅元数据、配额、ACL、包签名、Validation Bundle **核验**与配方**结构**预检；**不做**权威「本机能否拉起」解析。可用性以客户端门禁为准（见 [04](./04-template-publish-client-validation-gate.md)）。

---

## 4. 解析台不做的事

- 不执行任意模板内嵌 Shell 作为「安装脚本」（零静默钩子，见 DOC-04）。
- 不分配本机真实端口（端口租约属于项目/索引层）。
- 不写入 `.env` 明文密钥（密钥由项目 secrets 流程处理）。
- 不把「解析」伪装成「已运行」；UI 必须区分 *配方合法* 与 *环境健康*。

---

## 5. 与 Agent 的关系

- Agent 通过 `get_project_brief` / `env_control(status)` 看到 **已解析摘要**，不直接解析原始巨石配置。
- Agent **不得**绕过解析台私自改 compose 后要求内核「无校验 up」；写入仍受项目沙箱与受控路径策略约束。
