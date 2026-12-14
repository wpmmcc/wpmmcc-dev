# T10 · Claude Code / Codex 真实工作区会话（模板 · 待真人/客户端填写）

对照 [04 § A05/A06](../04-rollout-and-acceptance.md)、[08 · T10](../08-execution-backlog.md)、[09 · T10](../09-test-architecture-and-environments.md)。  
**本文件是会话记录模板，不是通过证据。** 状态列一律 **deferred**，留给真实 Claude Code + Codex 工作区会话后填写；禁止由 Agent 代勾或伪造 R4 通过。

| 元数据 | 值 |
|---|---|
| 候选 SHA | `02da5fae51cf666284c8adef53ca4ae936200a8f` |
| 级别 | R0 记录模板（真实会话签核仍属 **R4**；本 stub **不**宣称 R4） |
| 证据 JSON | [`t10-adapter-session.json`](t10-adapter-session.json)（当前 `result=blocked`，尚无真人/双客户端跑） |
| 客户端 | Claude Code + Codex（两客户端；不扩 MCP 工具数） |
| MCP 契约 | **11 / 0 L3**（stdio）；本片不新增工具 |
| 环境代号 | （真人填写，仅代号；**禁止**公网 IP / 家目录绝对路径 / 凭据） |

关联自动化（**不顶替**本清单）：`t10-mcp-four-domain.json`（自检 11/0 + 跨项目负例单元）。

## 过关条件（摘要 · 尚未满足）

1. 两客户端在真实工作区同读项目根 **`AGENTS.md` 单源**（不靠互相矛盾的旁路副本冒充权威）。  
2. 授权撤销与版本/配置更新后，新请求被拒或规则一致可读；旧配置不被破坏性覆盖。  
3. 跨项目 / 错窗请求拒绝（项目 A 会话不得读写项目 B）。  
4. MCP 仍 **11 工具、0 L3**；无生产端点、密钥或未经许可的动作。  
5. 本清单与 `t10-adapter-session.json` 改为 `pass` 前，须有真人/操作者签字式记录；**禁止**把 MCP 自检绿当成 R4 签核。

## 记录项（状态均为 deferred）

状态取值：`deferred` · `通过` · `失败` · `跳过（注明原因）` · `卡点（需提示/中断）`。  
**本模板落地时全部为 `deferred`。**

| # | 记录项 | 期望 | 状态 | 观察备注（无密钥/IP） |
|---|---|---|---|---|
| 1 | **AGENTS.md 单源** | Claude Code 与 Codex 均从项目根同一 `AGENTS.md` 读到权威规则；旁路桥接不覆盖/不分歧 | deferred | |
| 2 | **两客户端真实工作区** | 两客户端各自打开真实工作区并完成一轮合法 MCP/规则握手（非仅 Cursor） | deferred | |
| 3 | **授权撤销** | 撤销项目/适配器授权后，新工具调用被拒绝；审计可见 | deferred | |
| 4 | **版本 / 配置更新** | 规则或适配器版本更新后两客户端读到一致内容；用户既有外部配置未破坏 | deferred | |
| 5 | **跨项目拒绝** | 项目 A 会话对项目 B 的 brief/board/资源等错窗请求失败关闭 | deferred | |
| 6 | **MCP 11/0 不变** | 会话全程工具数仍 11、L3 仍 0；无新 MCP 工具 | deferred | |
| 7 | **会话收尾** | 记录操作者代号、日期、客户端版本代号；更新本表与证据 JSON（仅在真人跑完后） | deferred | |

## 明确非目标（本模板）

- 不伪造 R4 通过；R0 stub `blocked` ≠ 签核。  
- 不新增 MCP 工具、不改 11/0。  
- 不要求六平台签名冷装（T13）、T09 双角色跨入口完整复验、A07 非开发走通。  
- `t10-mcp-four-domain` 自动化通过 **≠** 本 Claude Code / Codex 真实工作区会话。

## 复验 / 证据命令（会话结束后）

```bash
# after human/client fill: update JSON result/notes, then validate (no secrets/IPs in notes)
python3 scripts/evidence_manifest.py check docs/modular-workspace-evolution/evidence/t10-adapter-session.json
python3 scripts/evidence_manifest.py check-dir docs/modular-workspace-evolution/evidence
cargo run -p wpmmcc-app-mcp -- --self-check
```

写回证据时：真实签核用 `level=R4` 且仅在上表非 deferred 后才可 `result=pass`；本 stub 保持 `level=R0`、`result=blocked` 直至真人会话完成。`suite=t10-adapter-session`，`candidate_sha` 与上表一致；`limits` 写清未覆盖面；`notes` 可链到本清单文件名。
