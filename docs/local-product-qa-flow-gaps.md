# 产品 QA 依赖流执行缺口（现场记录）

| 属性 | 值 |
|---|---|
| 开始 | 2026-12-03T21:07:42+08:00 |
| 结束 | 2026-12-03T21:10:26+08:00 |
| 入口 | `scripts/run-product-qa-flow.py --suite full --bin-dir target/release` |
| 报告 | `docs/local-product-qa-flow-report.json` |
| 策略 | 失败记录后继续；优先跑测 |
| 汇总（初跑） | pass=11 / fail=1 / skip=0 · `ok=False` |
| 汇总（P1 修复后） | P1.native **PASS**（~10s）；GAP-FLOW-02 关闭；L02/L14 打通 |

## 缺口清单

| ID | 阶段 | 严重度 | 现象 | 备注 |
|---|---|---|---|---|
| GAP-FLOW-01 | P0 | P2 | 首轮 `nohup &` 后台栈/flow 被会话回收，P0 误报 DOWN | 已改用持久 terminal 托管 API/Portal 后重跑通过 |
| ~~GAP-FLOW-02~~ | ~~P1~~ | ~~P1~~ | ~~`wpmmcc-desktop --ui-e2e` 挂起~~ | **已关闭**：根因是 **release 未开 `--features ui-e2e`**，`--ui-e2e` 被静默忽略后进普通 GUI。已：① `main.rs` 无 feature 时 `--ui-e2e` **exit 2**；② 重建 `cargo build -p wpmmcc-desktop --release --features ui-e2e`；③ harness 用 `strings` 预检 `finish_ui_e2e`。回归 native e2e **全 PASS**（8 tabs / ~10s） |
| ~~GAP-FLOW-03~~ | ~~编排~~ | ~~P3~~ | ~~`python … \| tee` 未开 `pipefail` 时，流程 `ok=False` 仍可能 shell exit 0~~ | **已关闭（CI）**：`scripts/run-product-qa-flow-ci.sh` 使用 `set -o pipefail` + 二次校验 JSON `ok`；本地仍建议以报告为准 |

## 阶段结果快照

| 阶段 | 结果 | 耗时 |
|---|---|---|
| P0.api / P0.portal | PASS / PASS | ~0s |
| P1.native | **PASS**（修复后复测） | 9.89s |
| P2.matrix | PASS | 1.64s |
| P3.mcp / P3.cursor | PASS / PASS | 3.42s / 0s |
| P4.beginner | PASS | 6.82s |
| P5.containers | PASS | 66.65s |
| P7.membership / P7.portal | PASS / PASS | 1.10s / 11.86s |
| P8.collab | PASS | 1.76s |
| P9.mark | PASS | 0s |

## by_line（最坏状态）

L01–L13：PASS（其中 L11/L12/L13 含 portal/collab）  
**L02 / L14：PASS**（P1 修复后）

## 修复摘要（GAP-FLOW-02）

1. `apps/desktop/src-tauri/src/main.rs`：无 `ui-e2e` feature 时遇 `--ui-e2e` **exit 2**（不再静默开 GUI）。
2. QA 二进制：`cargo build -p wpmmcc-desktop --release --features ui-e2e`。
3. `scripts/run-native-window-e2e.py`：`strings` 预检 `finish_ui_e2e`。

## 残留建议

- 日常/CI 跑 P1 必须带 `--features ui-e2e`（或 debug）；安装包 release 可继续默认关 feature。
- 跑测管道建议 `set -o pipefail`，以 JSON `ok` 为准（GAP-FLOW-03）。

## 前端真表单补强（2026-12-03 夜）

| 项 | 说明 |
|---|---|
| 脚本 | `run-web-portal-browser-e2e.py` 扩展：踢会话、UI 注册+订阅协作者、UI 接受邀请、Admin 封禁/解封/赠送/退款、找回密码 |
| 原则 | 网页业务表单用 Chrome CDP 点击；支付 webhook 仅作渠道模拟，不替代下单表单 |
| 套件 | `run-product-qa-flow.py --suite frontend-lines`（跳过 API membership） |
| 回归 | Portal CDP **22 PASS**（含 Panel 2b/5/6A/7） |
