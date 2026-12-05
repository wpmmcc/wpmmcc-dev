# 文档 06：外部 Agent 三层对接规范（AGENTS.md / Skills / MCP 插件）

| 文档属性 | 内容 |
|---|---|
| **文档编号** | `DOC-06`（对应文件名 `06-agent-integration-skills-and-plugins.md`） |
| **版本状态** | `v1.0.0` · 正式立项基线 |
| **上游依赖文档** | [02-technical-architecture-and-oss-compliance.md](./02-technical-architecture-and-oss-compliance.md), [05-unified-control-plane-cli-mcp-protocol.md](./05-unified-control-plane-cli-mcp-protocol.md) |
| **下游关联文档** | [07-ui-ux-and-domain-adaptive-interaction.md](./07-ui-ux-and-domain-adaptive-interaction.md), [10-qa-sre-dogfooding-and-roadmap.md](./10-qa-sre-dogfooding-and-roadmap.md) |
| **对应工程模块** | `crates/agent-adapters`, `crates/app-mcp`, `registry/agent-adapters.json` |

---

## 一、三层渐进式对接架构（省 Token · 跨工具 · 不绑架）

遵循 2026 年主流开放标准（`AGENTS.md` + `SKILL.md` 渐进式披露 + 官方 `MCP`），外部 Agent 对接分为三层，避免一次性往上下文塞入数万字规则导致指令稀释：

```mermaid
flowchart LR
    Agent["外部 AI Agent 会话\n(Claude Code / Codex / TRAE / WorkBuddy / Qoder / Kimi / Cursor / OpenCode)"]

    subgraph L1["Layer 1：AGENTS.md (项目根目录 · 严格 < 1.5KB)"]
        A["项目身份 + 领域核心红线 + 启动第一步必须调 get_project_brief"]
    end

    subgraph L2["Layer 2：.agents/skills/ (按需加载工作流)"]
        S1["wpmmcc-spec-elicit/SKILL.md\n(立项白话澄清与起草 Spec)"]
        S2["wpmmcc-domain-dev/SKILL.md\n(Web/脚本/AI/硬件特化排障指南)"]
        S3["wpmmcc-release/SKILL.md\n(发版前检查与 DEPLOY.md 规范)"]
    end

    subgraph L3["Layer 3：wpmmcc-dev-mcp (rmcp stdio-first · 11 L0-L2) + wpmmcc-dev CLI"]
        M1["stdio 通道：~/.wpmmcc-dev/bin/wpmmcc-dev-mcp\n(全局安装 · 按 cwd 自动锁定 project_id · 0 L3)"]
        M2["CLI 通道：wpmmcc-dev --json\n(脚本/终端直调 · 同源 Owner 路由)"]
    end

    Agent -->|"1. 会话开局必读"| L1
    Agent -->|"2. 命中对应任务再懒加载"| L2
    Agent -->|"3. 真实工具读写与环境 exec"| L3
```

---

## 二、声明式热更新 Agent 适配矩阵（`agent-adapters.json`）

所有外部 Agent 的探测信号、配置路径与格式规则全部抽离到 `registry/agent-adapters.json`（支持轨道 B 应用内热更新，任何外部工具升级改路径都不需要重发客户端）：

| 工具名称 | 扫描探测信号（只读） | MCP 全局 / 项目配置路径与格式 | Skills / 规则约定 | 注入策略 |
|---|---|---|---|---|
| **腾讯 CodeBuddy / WorkBuddy** | `codebuddy` CLI、`~/.codebuddy/`、`CODEBUDDY_CONFIG_DIR` | `~/.codebuddy/.mcp.json` (JSON `mcpServers`) | `~/.codebuddy/skills/` + `AGENTS.md` | 自动局部合并 |
| **字节 TRAE（国内 / 国际版）** | `/Applications/TRAE.app`、Win 注册表、`~/.trae/` | 项目 `.trae/mcp.json`；全局通过设置页 | `.agents/skills/` + `~/.trae/skills/` | 项目级自动写 + 全局 3 步复制引导 |
| **阿里 Qoder CLI / IDE** | `qoder` CLI、`~/.qoder/` | `~/.qoder/settings.json` (`mcpServers`) | `.qoder-plugin/` + `.agents/skills/` | 优先调 `qoder mcp add` 或无损合并 |
| **Kimi Code** | `kimi` / `kimi-code` CLI、`~/.kimi-code/` | `~/.kimi-code/mcp.json` (JSON) | `AGENTS.md` + `.agents/skills/` | 自动局部合并 |
| **Claude Code** | `claude` CLI、`~/.claude.json`、`~/.claude/` | 全局 `~/.claude.json`；项目 `.mcp.json` | `CLAUDE.md` + `.claude/skills/` | 优先调 `claude mcp add-json` 或局部合并 |
| **OpenAI Codex CLI** | `codex` CLI、`~/.codex/` | `~/.codex/config.toml` (**TOML 格式**) | `AGENTS.md` + `.codex/skills/` | **`toml_edit`** 保留注释精准插入 `[mcp_servers.wpmmcc-dev]` |
| **Factory Droid** | `droid` CLI、`~/.factory/` | `~/.factory/mcp.json` (JSON) | `AGENTS.md` + `.factory/skills/` | 自动局部合并 |
| **OpenCode** | `opencode` CLI、`~/.config/opencode/` | `~/.config/opencode/opencode.json(c)` (**根键 `mcp`，数组命令**) | `AGENTS.md` + `.opencode/` | `jsonc-parser` 注释保留局部注入 |
| **Cursor / VS Code / Windsurf** | Cursor 的 `cursor-agent` / `cursor`、安装包路径、`~/.cursor/`、`~/.codeium/windsurf/` | Cursor `.cursor/mcp.json`（项目）或 `~/.cursor/mcp.json`（全局）；VS Code `.vscode/mcp.json` (`servers`)；Windsurf `mcp_config.json` | `.agents/skills/` / `.cursor/rules/` | 自动局部合并；不支持项目级的客户端自动隐藏开关 |

---

## 三、五步无损安装流水线（绝不损坏用户原有配置）

用户在桌面端「连接 Agent 工具」页面点选安装时，`crates/agent-adapters` 严格执行 5 步流水线：

1. **变更前滚存备份**：写入任何第三方配置前，备份至 `~/.wpmmcc-dev/backups/<agent>/<filename>.<ts>.bak`（每个工具保留最近 5 份）。
2. **外科手术式局部合并（Surgical Merge）**：绝不整文件覆写！使用 `toml_edit` 或 `jsonc-parser` 仅增删名为 `wpmmcc-dev` 的 MCP 节点，完整保留用户已有其他 MCP 服务与注释。
3. **永久不变二进制路径**：全局安装始终指向 `~/.wpmmcc-dev/bin/wpmmcc-dev-mcp`，主程序升级只原子替换该文件（配合软同步或拷贝），用户建 20 个新项目都不必重新配置 Agent 插件。
4. **安装后即时自检**：后台执行 `wpmmcc-dev-mcp --self-check` 验证二进制可执行权限、配置文件解析有效及握手文件可读，通过后再将界面卡片亮绿灯。
5. **一键干净卸载**：精准移除 `wpmmcc-dev` 节点与专属 Skill 目录，用户原有配置零残留。对加密存储全局配置或关闭文件直写权限的封闭式桌面 IDE，自动降级为「一键复制标准配置 JSON + 3 步指引 + 我已粘贴检测连接」。

---

## 四、多项目并行与多 Agent 协同的 3 道防呆防线

1. **会话级 `project_id` 强制监禁（Scoped Session Token）**：
   * `wpmmcc-dev-mcp` 启动时**仅以自身工作目录 `cwd` 向上查找 `wpmmcc.json`**，向桌面守护进程换取**仅绑定单一 `project_id` 的作用域 Token**。
   * 绝不依赖桌面 GUI “当前选中的项目”！用户在窗口 1 用 Claude Code 改项目 A、窗口 2 用 Codex 改项目 B，哪怕桌面端正在浏览项目 C，两端也绝不串台越权。
2. **跨项目错窗粘贴自动拦截**：
   * 用户在桌面端点击「复制指令给 AI」时，指令默认携带身份指纹（例如：`请处理 [proj:ai-rag-kb] 的 ISS-004`）。
   * 若小白切错终端窗口粘贴给了项目 B 的 Agent，Agent 调 `manage_issues` 传入或核对指纹时，`wpmmcc-dev-mcp` 直接返回明确报错提示，让 Agent 在终端立刻提醒用户“你粘贴错了项目窗口”。
3. **多 Agent 并发独占认领锁（`claimed_by`）**：
   * 同一项目同时连入多个 Agent（例如一个用 TRAE 改前端，一个用 Claude Code 修后端 Issue）时，`ISS-xxx.json` 记录 `claimed_by: { agent, session_id, claimed_at }`；已被认领且 30 分钟内活跃的 Issue 会明确告知后来者避免重复修改撞车，配合环境操作互斥锁保障安全并行。
