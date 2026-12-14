# 产品 QA：业务线依赖顺序 × 测试脚本映射

| 文档属性 | 内容 |
|---|---|
| **关联业务线** | [user-operation-business-lines.md](./user-operation-business-lines.md) v1.3 |
| **编排入口** | `python3 scripts/run-product-qa-flow.py` |
| **原则** | 按**用户操作流 + 业务依赖**串行；失败记结果继续；桌面/官网表单拆表面测 |

---

## 一、用户操作流（依赖序）

```mermaid
flowchart TD
  P0["P0 预检<br/>API/Portal 健康"]
  P1["P1 壳层与本机<br/>L14 · L02"]
  P2["P2 立项开箱<br/>L01"]
  P3["P3 Agent/MCP<br/>L08"]
  P4["P4 规范·看板·缺陷·L3 + 交付<br/>L04 L05 L07 L09 L10"]
  P5["P5 环境·验收<br/>L03 L06"]
  P7["P7 账号计费<br/>L11 桌面登录态 + 官网表单"]
  P8["P8 共享协同<br/>L12"]
  P9["P9 运营后台<br/>L13 · Legal⊂L14"]

  P0 --> P1 --> P2 --> P3 --> P4
  P2 --> P5
  P0 --> P7 --> P8
  P7 --> P9
  P7 -.->|"Pro 解锁"| P8
```

| 阶段 | 依赖 | 覆盖业务线 | 用户角色 |
|---|---|---|---|
| **P0** | — | 栈可用（DOWN→FAIL，失败继续） | 全部 |
| **P0b** | P0（`--include-safety-net`） | 旧 B1 安全网 | 工程 |
| **P1** | P0 | L14、L02 | 免费 |
| **P2** | P1 | L01（六画像创建） | 免费 |
| **P3** | P2 | L08 | 免费 |
| **P4** | P2+P3 | L04、L05、L07、L09、**L10**（原 P6 并入 beginner） | 免费 |
| **P5** | P2 | L03、L06（六画像容器/env） | 免费 |
| **P7** | P0 | L11（⚠ 桌面登录 ≠ 官网表单；portal 自启 API） | 免费→会员 |
| **P8** | P7 Pro | L12 | 会员 |
| **P9** | P7 | L13；Legal∈L14（与 P7.portal 同跑，显式标记） | 管理员 / 访客 |

---

## 二、阶段 → 脚本（完善后的主编排）

| 阶段 | 默认脚本 | 关键参数 | 产出证据 |
|---|---|---|---|
| P0 | 编排器内置 health | `--api` `--portal` | JSON `preflight` |
| P1 | `run-native-window-e2e.py` | `--binary` release desktop | 壳层 8 Tab / 设置 |
| P2 | `run-product-qa-profile-matrix.py` | 默认不 `--with-env-up` | `local-product-qa-profile-matrix.json` |
| P3 | `run-mcp-full-e2e.py` | `--target-dir` release | MCP 11 tools |
| P3b（可选） | Cursor 冷启动已有证据 / 手工 `agent mcp` | — | `local-product-qa-cursor-mcp.json` |
| P4（含原 P6/L10） | `verify-beginner-workflow-e2e.py` | `--no-containers --bin-dir` | beginner 报告 |
| P5 | `verify-all-profile-containers.py` | `--keep --work-root` | `local-product-qa-deep-containers.json` |
| P5b（轻量） | `run-product-qa-profile-matrix.py --with-env-up` | `--skip-containers` | matrix env |
| P5c（原生项目补充） | `verify-native-app-project-e2e.py` | macOS + 新 `--report` | 双 AppKit 窗口、事件、隔离、停启保数据 |
| P5d（官方模板补充） | `verify-n8n-workflow-e2e.py` / `verify-postgres-jobs-e2e.py` | 本机 `DOCKER_HOST` + 新 `--report` | 真实工作流 / SQL、重建保数据、精准清理 |
| P5 Compose 并发回归 | `verify-compose-running-services.py` | `--cli target/debug/wpmmcc-dev` | CI Fast 独立 Linux Job；两套真实 PostgreSQL 测隔离、总览、停止及数据保留 |
| P7a | `run-local-membership-scenario-e2e.py` | `--cloud` 指定二进制，自启临时 SQLite API；L-C 需本机 Docker | 账户与目录隔离 |
| P7b+P9 | `run-web-portal-browser-e2e.py` | `--target-dir` release + dist（自启 API） | 6 panels 含 Admin/Legal |
| P8 | `run-product-qa-collab-deep.py` | `--keep` | `local-product-qa-collab-deep.json` |
| P0b（可选） | `verify-6platform-runner.py` | `--include-safety-net` | 6platform |

编排命令：

```bash
# 列出依赖序计划
python3 scripts/run-product-qa-flow.py --list

# 干跑看顺序
python3 scripts/run-product-qa-flow.py --dry-run

# 默认：按依赖跑全流（失败继续）
python3 scripts/run-product-qa-flow.py --bin-dir target/release

# 免费本地核心（P0–P5，L10 在 P4），跳过门户/协同/重容器
python3 scripts/run-product-qa-flow.py --suite free-local --skip-containers

# CI Fast 烟雾（P3 MCP + P4 beginner）；pipefail 包装见 scripts/run-product-qa-flow-ci.sh
bash scripts/run-product-qa-flow-ci.sh target/debug

# Fit / Skills / 黄金 demo / recovery CTA 核心缺口门禁
python3 scripts/verify-core-product-gaps-e2e.py --bin-dir target/debug

# 附带旧 B1 安全网
python3 scripts/run-product-qa-flow.py --include-safety-net --bin-dir target/release

# 从账号阶段起（假设栈已起）
python3 scripts/run-product-qa-flow.py --from P7 --bin-dir target/release

# 只要协同深测
python3 scripts/run-product-qa-flow.py --only P8 --bin-dir target/release
```

---

## 三、既有脚本缺口与完善项

| 缺口 | 影响业务线 | 完善方式 |
|---|---|---|
| 无「按依赖一键编排」 | 全部 | ✅ 新增 `run-product-qa-flow.py` |
| L11 桌面/官网表单混测 | L11 | 编排拆 **P7a membership** + **P7b portal**；文档附录 B 已标 ⚠ |
| L03 只跑 matrix 摘要 | L03 | 默认深测走 **containers**；无 Docker 时降级 `--with-env-up` |
| Cursor 冷启动未进编排 | L08 | 阶段 P3b：`optional`，有证据文件则记 PASS/SKIP |
| Admin 在 portal 里但计划弱化 | L13 | P9 与 portal 同跑；suite `ops` 可单跑 portal |
| 结果簿不按业务线汇总 | 报告 | 编排写出 `docs/local-product-qa-flow-report.json`（按 phase/line） |

**暂不重写**的大脚本（已够用，只被编排调用）：

- `verify-beginner-workflow-e2e.py`（L04–L10 主路径）
- `run-product-qa-collab-deep.py`（L12）
- `run-web-portal-browser-e2e.py`（L11 表单 + L13 + Legal）
- `verify-all-profile-containers.py`（L03/L06×六画像）

---

## 四、套件预设

| `--suite` | 包含阶段 | 用途 |
|---|---|---|
| `full`（默认） | P0→P5、P7→P9（L10∈P4） | 完整依赖流 |
| `free-local` | P0–P5 | 免登录本地狗粮（含 L10） |
| `paid-collab` | P0、P7、P8 | 会员+协同 |
| `portal-ops` | P0、P7、P9 | 官网用户+Admin |
| `containers` | P0、P2、P5 | 六画像容器 |
| `frontend-lines` | P0、P1、P7、P9 | **前端真表单优先**（native + Chrome CDP；跳过 API membership） |

---

## 五、与旧 B0–B9 批次对照

| 旧批次 | 新阶段 |
|---|---|
| B0 | P0 |
| B1 | （可选 `--include-safety-net`，默认关闭以免拖垮主路径） |
| B2 | P1 + P2 |
| B3 | P5 |
| B4 | P3 |
| B5 | P7a |
| B6 | P8 |
| B7 | P7b + P9 |
| B8 | P2+P3+P4+P5 串联（`free-local` / `full`；L10∈P4） |
| B9 | 编排结束写 `local-product-qa-flow-report.json`（含 `by_line`） |
