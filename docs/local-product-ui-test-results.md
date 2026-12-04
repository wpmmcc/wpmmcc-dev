# 本机产品测试结果簿

对应计划：`docs/local-product-ui-test-plan.md`  
业务线依赖编排：`docs/product-qa-business-line-test-map.md` · 入口 `python3 scripts/run-product-qa-flow.py`  
策略：失败记录缺口后继续；批次结束与总结束各汇总一次。

## 环境快照

| 项 | 值 |
|---|---|
| 日期 | 2026-12-03 |
| 本机 | macOS darwin 23.6.0 |
| API | http://127.0.0.1:8787（healthy, sqlite） |
| Portal | http://127.0.0.1:5180 |
| 客户端 | /Applications/wpmmcc-dev.app + target/release/* |
| 测试账号 | `docs/local-product-qa-accounts.json`（free-qa-355a29 / pro-qa-355a29）+ collab-qa-11be55 |
| 测试 profile 前缀 | product-qa- |
| Docker/Colima | 已启动（深测前曾因 `HOME` 被 `/tmp/wpmmcc-qa-runtime-*` 污染导致 DNS 失败，已恢复 `HOME=/Users/macos`） |
| Chrome | /Applications/Google Chrome.app |
| uv | 本机已安装 `~/.local/bin/uv`（B3 前补齐） |
| Podman | 未安装 |
| 深测项目根 | `~/wpmmcc-projects-product-qa-deep/`（`--keep`） |

## 批次结果

### B0 基线准备
| 用例 | 结果 | 证据 | 缺口 |
|---|---|---|---|
| API health | PASS | `ok:true` | |
| Portal :5180 | PASS | HTTP 200 | |
| release bins | PASS | cli/desktop/mcp/cloud-api | |
| portal/desktop frontend build | PASS | vite build ok | |
| 自动注册 free/pro + sandbox Pro | PASS | local-product-qa-accounts.json | |

### B1 自动化安全网
| 用例 | 结果 | 证据 | 缺口 |
|---|---|---|---|
| MCP --self-check | PASS | 11 tools / 2.1 | |
| desktop pnpm test | PASS | 55/55 | |
| portal node test | PASS | 22/22 | |
| cargo test workspace | PASS | desktop updater 单测已修后通过 | |
| verify-6platform-runner | PASS（回归） | 7/7；本机 release cloud-api K29=410 | GAP-B1-01 已关闭 |
| run-mcp-full-e2e | PASS | 15/15 | |
| run-local-mock-e2e | PASS | 16 checks | |
| run-external-api-mock-e2e | PASS | 30 asserts | |
| membership scenario | PASS | 账号隔离 | |
| portal browser e2e | PASS | 6 panels / 16 | |
| beginner --no-containers | PASS（回归） | 63 pass / 1 skip；A4 backups→membership 路径 | GAP-B1-02 已关闭 |
| native-window e2e | PASS | 8 tabs + 向导 + updater | |

### B2 客户端壳 + 向导
| 用例 | 结果 | 证据 | 缺口 |
|---|---|---|---|
| Native 全局/项目 8 导航 + 向导 | PASS | native-window e2e | |
| 六画像官方模板创建 + env status | PASS | 6/6 `local-product-qa-profile-matrix.json` | |
| 账号登录确认/遗留 token 拒绝 | PASS | native deeplink code 路径 | |

### B3 六画像环境
| 用例 | 结果 | 证据 | 缺口 |
|---|---|---|---|
| verify-all-profile-containers | PASS | 6/6 容器画像 | |
| matrix env prepare/up/down（补 uv 后） | PASS | 6/6 | 初跑缺 uv→GAP-B3-01 已缓解 |
| **深测：真实项目 + 每容器 live 探针（--keep）** | PASS | `local-product-qa-deep-containers.json`；01 Redis PING、02 MQTT CONNACK、03 web/api HTTP 200、04 frontend 200、05 Qdrant healthz+collection、06 WP install.php、06b compose config | 项目保留于 `~/wpmmcc-projects-product-qa-deep/` |
| Podman 引擎路径 | SKIP | 本机无 podman | GAP-B3-02 |

### B4 Agent 对接
| 用例 | 结果 | 证据 | 缺口 |
|---|---|---|---|
| agents scan | PASS | local-product-qa-agents.json | |
| cursor surgical_merge install/uninstall + handshake | PASS | connected_healthy | |
| vscode project scope install/uninstall | PASS | --scope project | |
| trae guided_manual install + snippet | PASS | guided_snippet 产出 | |
| trae uninstall（回归） | PASS | guided_manual_global 无 global_path 时仍可卸载 | GAP-B4-01 已关闭 |
| MCP self-check | PASS | 11 tools | |
| **真人 Cursor 冷启动调 MCP** | PASS | 安装 `~/.cursor/mcp.json` + monorepo 项目 MCP；`agent mcp enable wpmmcc-dev`；stdio 冷启动 5/5；Cursor Agent 实调 `get_project_brief` + `env_control` → `proj_dc2db476…` / ports 18330–18332 | GAP-B4-02 已关闭；证据 `local-product-qa-cursor-mcp.json` |

### B5 免费 vs 付费
| 用例 | 结果 | 证据 | 缺口 |
|---|---|---|---|
| free `is_paid_member=false` | PASS | /v1/me | |
| pro sandbox 会员 + 1TB relay | PASS | /v1/me | |
| free 创建共享项目 403 升级文案 | PASS | QUOTA_EXCEEDED | |
| free 模板目录浏览 | PASS | 4 items | |
| 客户端 Account 页文案对照 | PARTIAL | 依赖 API/账号数据已验 | GAP-B5-01 未逐屏截图 Account UI |

### B6 项目共享 / 协同
| 用例 | 结果 | 证据 | 缺口 |
|---|---|---|---|
| Pro 创建共享项目 | PASS | | |
| 邀请 Free 收件箱为空（防枚举/配额） | PASS（设计如此） | inbox=[] | 记 GAP-B6-01 产品行为需产品确认是否符合预期 |
| Pro→Pro 邀请→接受→成员列表 | PASS | local-product-qa-share-accept.json | |
| **深测：真实 monorepo 双端 + 桌面 ui-bridge L3 + Relay E2EE** | PASS | `local-product-qa-collab-deep.json`（18/18）：identity、pack/diff/apply、Assist 拒绝+批准、邀请接受、push/pull、sync-inbox；项目 `~/wpmmcc-projects-product-qa-deep/collab/` | GAP-B6-02 已关闭 |
| portal SharedProjectsPanel | PASS | browser e2e #08 | |

### B7 官网用户旅程
| 用例 | 结果 | 证据 | 缺口 |
|---|---|---|---|
| Legal / Account / Billing sandbox / Templates / Shared / Admin | PASS | portal browser e2e | |
| 用户向模板浏览（非运营发布主路径） | PASS | catalog + market panel | |
| 桌面↔portal PKCE 联调真人点击 | PARTIAL | 代码交换在 portal e2e 有 | GAP-B7-01 双端同屏未做 |

### B8 端到端狗粮
| 用例 | 结果 | 证据 | 缺口 |
|---|---|---|---|
| Free：登录→立项→env up→cursor→MCP→交付→共享墙 | PASS | local-product-qa-b8-dogfood.json | |
| Pro：登录→ai-llm 立项→env up→cursor→MCP→交付→可建共享 | PASS | 同上 | |
| Issues/看板人工点选深路径 | PARTIAL | MCP 全链路 B1 已覆盖 | GAP-B8-01 桌面看板深 UI 未逐项点 |

## 总缺口表

| ID | 严重度 | 描述 | 复现 | 建议 |
|---|---|---|---|---|
| ~~GAP-B1-01~~ | ~~P1~~ | ~~K29 POST /members 应为 410~~ | — | **已关闭**：release cloud-api 回归 7/7 |
| ~~GAP-B1-02~~ | ~~P2~~ | ~~claude-code 备份目录~~ | — | **已关闭**：backups 落 membership 路径 |
| GAP-B3-02 | P3 | 无 Podman，仅测了 Docker/Colima | — | 可选装 Podman 补测 |
| ~~GAP-B4-01~~ | ~~P2~~ | ~~trae uninstall 失败~~ | — | **已关闭**：guided_manual_global 无 path 可卸载 |
| ~~GAP-B4-02~~ | ~~P1~~ | ~~未做真人 IDE 冷启动 MCP~~ | — | **已关闭**：Cursor Agent 实调 MCP（见 `local-product-qa-cursor-mcp.json`） |
| GAP-B5-01 | P2 | Account 页未逐屏截图像素级验收 | — | B 批补 UI 截图 |
| GAP-B6-01 | P2 | 邀请 Free 不进收件箱（可能是设计） | Pro invite free | 产品确认文案/行为 |
| ~~GAP-B6-02~~ | ~~P1~~ | ~~桌面 Collab P2P/Live Assist 深测未完成~~ | — | **已关闭**：`run-product-qa-collab-deep.py` 18/18 |
| GAP-B7-01 | P2 | 桌面+portal PKCE 同屏联调未做 | — | 手工一次 |
| GAP-B8-01 | P2 | 桌面看板/Issue UI 深路径未逐点 | — | 下批 |

## 业务线依赖流编排（接 B9）

| 项 | 说明 |
|---|---|
| 映射 | [product-qa-business-line-test-map.md](./product-qa-business-line-test-map.md) |
| 入口 | `python3 scripts/run-product-qa-flow.py --bin-dir target/release` |
| 干跑 / 列计划 | `--dry-run` / `--list` |
| 套件 | `full` · `free-local` · `paid-collab` · `portal-ops` · `containers` |
| 报告 | `docs/local-product-qa-flow-report.json`（含 `by_line` / `uncovered_lines`） |
| **本轮实跑（2026-12-03 21:07）** | 初跑 11 PASS / 1 FAIL · 缺口簿 [local-product-qa-flow-gaps.md](./local-product-qa-flow-gaps.md) |
| ~~GAP-FLOW-02~~ | **已关闭**：release 缺 `ui-e2e` feature → `--ui-e2e` 被忽略挂 GUI；已 fail-closed + `--features ui-e2e` 重建；P1 native 回归全 PASS → **L02/L14 打通** |
| 前端真表单 | Portal CDP 扩至踢会话/UI 邀请接受/Admin 封禁退款/找回密码；`frontend-lines` 套件；**22 PASS** |

## 总结论（B9 + 深测）

- **本机 T3 狗粮结论：** 主路径可用；六画像容器深测 6/6、Collab 18/18、**Cursor MCP 冷启动+实调**均通过。
- **P0 开放数：** 0
- **P1 开放数：** 0
- **建议下一步（可选 P2）：** Account UI 截图（GAP-B5-01）、PKCE 同屏（GAP-B7-01）、看板深 UI（GAP-B8-01）；常驻官网栈建议用 release `wpmmcc-cloud-api`；日常回归优先跑 `run-product-qa-flow.py`。
