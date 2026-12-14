# A07 / M2 · 非开发用户独立走通（模板 · 待真人填写）

对照 [04 § A07](../04-rollout-and-acceptance.md) 与 [08 · T07](../08-execution-backlog.md)。  
**本文件是走通模板，不是通过证据。** 状态列留给真人会话后填写；禁止由 Agent 代勾或伪造「通过」。

| 元数据 | 值 |
|---|---|
| 候选 SHA | `02da5fae51cf666284c8adef53ca4ae936200a8f` |
| 级别 | R4（真人 · 真机） |
| 证据 JSON | [`a07-human-walkthrough.json`](a07-human-walkthrough.json)（当前 `result=blocked`，尚无真人跑） |
| 操作者角色 | 非开发用户（不改 YAML、不装/开 Agent、不登录产品账号） |
| 环境代号 | （真人填写，仅代号，如 `mac-operator-home`；**禁止**公网 IP / 家目录绝对路径 / 凭据） |

关联自动化（**不顶替**本清单）：`t07-no-agent-mainline.json`（CLI 烟测）、Q07 A02 prepare 计时片。

## 过关条件（摘要）

1. 至少一位非开发用户**独立**完成下表主线（无口头逐步提示；若需提示，记入卡点）。  
2. 设置差异经用户确认后才应用；原项目目录不移动；无远程 `git push`。  
3. 人工反馈可追溯到项目 / 步骤 / 版本；Agent **不能**代签通过。  
4. 本清单与 `a07-human-walkthrough.json` 同步改为 `pass` 前，须有真人签字式记录（日期、操作者代号、观察备注）；仓内仍禁止密钥与地址。

## 走通步骤

状态取值：`待填` · `通过` · `失败` · `跳过（注明原因）` · `卡点（需提示/中断）`。

| # | 步骤 | 期望 | 状态 | 观察备注（无密钥/IP） |
|---|---|---|---|---|
| 1 | **安装 / 打开（无 Agent）** | 用本机安装包或已装客户端打开产品；不安装、不启用 Agent/MCP；不登录产品账号 | 待填 | |
| 2 | **体检 / 预算可见** | 能看到主机体检或资源预算摘要；文案可读，无需改配置文件 | 待填 | |
| 3 | **设置：新建默认目录** | 更改「新建项目默认目录」并确认差异；**不**搬迁已有项目 | 待填 | |
| 4 | **设置：项目 Git 署名** | 切换/设置项目 Git 署名（姓名或邮箱展示）；确认后生效；**无**远程 push | 待填 | |
| 5 | **运行官方演示或建正式项目** | 选已审核模板：跑演示到业务页 **或** 独立建正式项目并可打开；演示与项目资源可区分 | 待填 | |
| 6 | **停止 / 清理边界（若跑了演示）** | 停止或清理演示只影响本演示；正式项目（若有）数据仍在 | 待填 | |
| 7 | **人工反馈** | 在真实页面提反馈或 Issue（失败步骤可记）；引用能落到项目 / 步骤 / 版本；**不**由 Agent 勾选通过 | 待填 | |
| 8 | **离线导出（若产品提供）** | 在无外部服务可达或显式离线时，仍能完成导出/打包准备；产物不含密钥明文 | 待填 | |
| 9 | **会话收尾** | 记录操作者代号、日期、是否全程无引导；卡点写入备注；更新本表状态与证据 JSON | 待填 | |

## 明确非目标（本模板）

- 不要求六平台签名冷装（见 T13）。  
- 不要求服务器登记 / Staging 租约 / 生产写（A04 / M3）。  
- 不要求作者+验收者双角色跨 Agent 复验（T09 D2 R4）。  
- CLI/`t07-no-agent-mainline` 自动化通过 **≠** 本 A07 真人走通。

## 复验 / 证据命令（会话结束后）

```bash
# after human fill: update JSON result/notes, then validate (no secrets/IPs in notes)
python3 scripts/evidence_manifest.py check docs/modular-workspace-evolution/evidence/a07-human-walkthrough.json
python3 scripts/evidence_manifest.py check-dir docs/modular-workspace-evolution/evidence
```

写回证据时：`level=R4`，`suite=a07-human-walkthrough`，`candidate_sha` 与上表一致；`limits` 写清未覆盖面；`notes` 可链到本清单文件名。
