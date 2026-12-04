# 本机全量产品测试计划（客户端 UI · 框架 · 官网 · Agent · 付费/共享）

> 目标：在本机完成**用户可感知**的全功能验证。以**客户端 UI 操作**为主线，覆盖框架能力、官网、免费/付费、项目共享、Agent 对接与项目跑通；**六种项目画像环境**全面测。  
> 原则：分阶段分批；本地默认栈 + 自动注册用户；**失败记录缺口后继续**，阶段末与全部结束后汇总。  
> 非重心：管理员「模板发布」流水线（仅作后台前置，不作为用户旅程主路径）。  
> **按业务线依赖编排（推荐）：** 见 [product-qa-business-line-test-map.md](./product-qa-business-line-test-map.md)；入口 `python3 scripts/run-product-qa-flow.py --bin-dir target/release`。

## 0. 约定

| 项 | 约定 |
|---|---|
| 主机 | 本机 macOS（当前开发机） |
| 官网栈 | `python3 scripts/run-local-official-stack.py` → API `http://127.0.0.1:8787` + portal |
| 客户端本地 API | `WPMMCC_ALLOW_LOCAL_API_URL=1`，自定义 API 填 `http://127.0.0.1:8787` |
| 账号 | 自动注册；Pro 用 sandbox checkout + HMAC（或 stack `--grant-pro`）；admin 仅用 `X-Admin-Secret: dev-admin-secret` 做必要后台 |
| 隔离 | 全程 `--profile product-qa-*` 或独立 `HOME`，避免污染日常数据 |
| 第三方 | Stripe/支付宝/微信/S3/邮件/Updater/Board → 既有 mock；**不跑真实扣款** |
| 失败策略 | 记入 `docs/local-product-ui-test-results.md`（缺口表）→ 继续下一项 → 批次/总汇总 |
| 证据 | 每批保留：命令输出摘要、截图/报告 JSON、失败 command_id / 复现步骤 |

### 六种官方项目画像（必须全测）

| Profile ID | 代表官方模板（每画像至少 1 条主路径 + 有余力扩全量模板） |
|---|---|
| `web` | `official-web-vite-api`（主）、`official-web-wordpress-cms`（容器） |
| `script` | `official-script-python-uv`（主）、`official-script-etl-batch`（容器） |
| `ai-llm` | `official-ai-mcp-agent`（主/Agent）、`official-ai-llm-rag`（容器） |
| `monorepo` | `official-monorepo-fullstack` |
| `app` | `official-app-tauri-desktop`（主）、`official-app-flutter`（扩） |
| `hardware` | `official-hardware-iot-telemetry`（主）、`official-hardware-pio`（扩） |

### 客户端壳层（UI 必过）

- **全局 5：** 首页 / 模板 / 机器 / 账号 / 设置  
- **项目 8：** 概览 / 环境 / 看板 / 预览测试 / 问题与 Agent / 安全与密钥 / 协同 / 交付  

---

## 批次总览

| 批次 | 名称 | 重心 | 依赖 | 预估 |
|---|---|---|---|---|
| **B0** | 基线准备 | 构建、本机官网栈、账号工厂、结果簿 | — | 0.5h |
| **B1** | 自动化安全网 | 单元 + 既有 e2e（不替代 UI 旅程） | B0 | 2–4h |
| **B2** | 客户端壳 + 向导 | 全局/项目导航、创建项目、i18n、机器/设置 | B0 | 1–2h |
| **B3** | 六画像环境跑通 | 每画像：创建→环境 up→健康检查→预览/运行 | B0 + 容器引擎 | 3–6h |
| **B4** | Agent 对接 | Issues/Agent UI + adapters 安装/扫描；MCP self-check；尽量冷启动抽检 | B2–B3 | 2–4h |
| **B5** | 免费 vs 付费 | 账号页权益、sandbox 升级、付费能力开/关 | 官网栈 | 1–2h |
| **B6** | 项目共享 / 协同 | 邀请同意、双账号、P2P pack/apply、Live Assist L3 | Pro 账号 | 2–3h |
| **B7** | 官网用户旅程 | 注册登录、计费、模板浏览/使用、共享面板、账号导出 | portal + Chrome | 1–2h |
| **B8** | 端到端狗粮 | Free/Pro 各一条「立项→Agent→改→测→交付」 | B3–B7 | 2–4h |
| **B9** | 汇总与缺口 | 结果簿、可修项排序、阻塞项清单 | 全部 | 0.5h |

---

## B0 — 基线准备

**自动化**
1. `pnpm install --frozen-lockfile`
2. `pnpm --filter wpmmcc-desktop build && pnpm --filter wpmmcc-web-portal build`
3. `cargo build -p wpmmcc-app-cli -p wpmmcc-app-mcp -p wpmmcc-desktop -p wpmmcc-cloud-api --release`（或 debug，批次内统一）
4. 启动：`python3 scripts/run-local-official-stack.py --skip-build`（常驻）
5. 账号工厂脚本/手记：注册 `free-qa-*@local.test`、`pro-qa-*@local.test`；Pro 走 sandbox webhook

**产出：** API/portal 健康；结果簿文件创建；测试 profile 名约定。

---

## B1 — 自动化安全网（记录缺口，不阻塞 UI 批次）

按序跑；失败写入缺口表后继续：

1. `cargo test --workspace`（可按 crate 切片若太久）
2. `cargo run -p wpmmcc-app-mcp -- --self-check`
3. `pnpm --filter wpmmcc-desktop test`
4. `pnpm --filter wpmmcc-web-portal test`（或 `node --test apps/web-portal/tests/*.mjs`）
5. `python3 scripts/verify-6platform-runner.py --bin-dir <bins>`
6. `python3 scripts/run-mcp-full-e2e.py`
7. `python3 scripts/run-local-mock-e2e.py --skip-build`
8. `python3 scripts/run-external-api-mock-e2e.py`
9. `python3 scripts/run-native-window-e2e.py --binary <desktop>`（需 `ui-e2e` feature 的专用构建，或 debug）
10. `python3 scripts/run-web-portal-browser-e2e.py`
11. （有 Docker）`verify-fix-review-r01-17.py`、`verify-iss-01-23.py`、`run-postgres-prod-e2e.py` — 可并行排到夜间批

**注意：** 本批证明「框架/协议没塌」，**不替代**后续真人 UI 旅程。

---

## B2 — 客户端壳层与创建项目（UI）

**方式：** 安装包或 `wpmmcc-desktop` + 本机 API；逐步点选；能脚本辅助的用 ui-bridge/native e2e 补强。

### B2.1 全局壳
- [ ] 首页：项目列表、新建入口、空态文案（用户向，无内部黑话）
- [ ] 模板：浏览官方模板（用户视角），打开详情/选用入口
- [ ] 机器：硬件医生、运行时/镜像、跨项目停服
- [ ] 账号：未登录态、登录确认框（一次性码/浏览器授权，**拒绝遗留 token**）
- [ ] 设置：中英切换、更新检查、诊断导出、Owner 重启

### B2.2 创建项目向导（每画像至少一次）
对 `web|script|ai-llm|monorepo|app|hardware`：
- [ ] 向导选画像 → 选官方模板 → 目录落到 profile 工程根 → 生成 `wpmmcc.json` / 工作区文件
- [ ] 进入项目后 8 个导航可点、无白屏、关键控件有 `data-testid` 或可见标签

### B2.3 项目内冒烟（任一 web 项目）
- [ ] 概览：规范/摘要加载
- [ ] 环境：服务列表可见
- [ ] 看板：四列渲染
- [ ] 预览：代理区可见
- [ ] 问题与 Agent：适配器列表可扫描
- [ ] 安全：L3 队列区、密钥区
- [ ] 协同：登录/身份区
- [ ] 交付：预检区可见

---

## B3 — 六画像环境全面测试

每画像一条**主路径**（必须）：

1. UI 或官方模板实例化项目  
2. **环境** tab：prepare → up → 健康/日志可读  
3. 按画像主 CTA：`web` 开预览；`script` 跑任务；`ai-llm` 评估/服务；其余管理服务  
4. down / 停服不留脏进程  
5. （可选）Machine「停止全部」

**容器矩阵（必须，对齐客户端支持环境）：**  
`python3 scripts/verify-all-profile-containers.py`  
失败项记缺口；对失败画像补手工 UI 复验。

**扩展（时间允许）：** 15 个官方模板各做一次「创建 + 环境探测」（无强制全容器 up）。

---

## B4 — Agent 工具对接与「跑项目」

### B4.1 客户端 Issues / Agent UI
- [ ] `agents scan` 结果在 UI 展示（已装/未装/guided）
- [ ] 对至少 3 类 `install_mode` 各测 1 个：
  - `surgical_merge`（如 `cursor` 或 `vscode`）
  - `cli_or_merge` 或 `toml_edit_merge` / `jsonc_merge`（择一可得环境）
  - `guided_manual_global`（`trae`：验证引导文案与项目级文件，不要求真贴全局）
- [ ] install → `wpmmcc-dev-mcp --self-check` 绿 → uninstall 可回滚

### B4.2 MCP 11 工具业务链（可用脚本 + 项目内验证）
在已创建项目上：`get_project_brief` → `manage_spec` → `update_board_card` / `manage_issues` → `env_control` → `submit_for_testing` → `vcs_checkpoint` → `prepare_release_artifacts`（L3 经桌面审批）

### B4.3 真人 Agent 抽检（记入手工）
- [ ] 若本机有 Cursor/Claude Desktop：装适配器后开一会话，确认能调到 MCP（冷启动）  
- 无对应 IDE：记 **缺口：缺本机 IDE**，不阻断批次

### B4.4 「跑完一个小项目」定义（B8 复用）
最小闭环：立项 → 环境可用 → Agent/MCP 改一处可验证变更 → 预览或测试通过 → 打一个交付包。

---

## B5 — 免费 vs 付费（用户向）

账号：自动注册 Free / Pro（sandbox）。

| 能力 | Free 期望 | Pro 期望 |
|---|---|---|
| 本地项目 / 官方模板 | ✅ | ✅ |
| 账号页对比表文案 | 显示免费限制 | 显示会员权益 |
| 云端共享项目创建/邀请 | ❌ 或明确引导升级 | ✅ ≤产品限额 |
| 协同 / relay 配额展示 | 无或锁定 | 有额度 |
| 付费模板/授权内容 | 不可用或升级提示 | 可用（若目录有样例） |
| 登出再登录 | membership 目录隔离 | 同左 |

**客户端 UI：** Account + Collab 登录/升级路径（sandbox，不接真 PSP）。  
**官网：** BillingPanel sandbox 收据。  
**回归：** `run-local-membership-scenario-e2e.py` 作隔离旁证。

---

## B6 — 项目共享与协同

双账号（Pro A 主理人，Pro B 成员；或 Free 被拒邀请作对照）：

1. **官网或客户端**创建共享项目 → 邀请 B  
2. B **同意**邀请（拒绝旧版直接加成员）  
3. 成员列表可见；移除成员  
4. 桌面 Collab：P2P identity → pack → 对端 diff/apply（或 sync inbox）  
5. Live Assist：发起 → 主机 L3 批准/拒绝各一次  
6. Free 用户触达付费墙文案正确  

失败继续；网络/密钥类记缺口。

---

## B7 — 官网功能（用户旅程）

在 `http://127.0.0.1:<portal>/`：

- [ ] 注册 / 登录 / 登出  
- [ ] 账号：会话、导出、S4 无串号  
- [ ] 计费：sandbox 升级 Pro、收据号  
- [ ] 模板市场：**用户浏览/使用**（非运营发布主路径）  
- [ ] 共享项目面板：创建/邀请/成员  
- [ ] 法律合规页可打开  
- [ ] （可选）桌面 PKCE：portal 授权 → 桌面确认框 → 登录成功  

脚本：`run-web-portal-browser-e2e.py` + 对照手工抽检。

---

## B8 — 端到端狗粮（两条主故事）

### 故事 F（Free）
1. 桌面登录 Free  
2. 从模板创建 `web` 项目  
3. 环境 up + 预览  
4. 安装一款可自动 merge 的 Agent 适配器 + MCP self-check  
5. 经 MCP/看板提交一处变更或 Issue  
6. 交付导出成功  
7. 尝试共享 → 应被产品规则挡住并提示升级  

### 故事 P（Pro）
1. Sandbox 升级 Pro  
2. 创建 `ai-llm` 或 `monorepo` 项目并环境跑通  
3. 共享邀请第二账号并接受  
4. Collab 一次 pack/apply 或 assist  
5. 交付导出  
6. 切换账号确认本机 membership 数据不串  

---

## B9 — 汇总格式

维护 `docs/local-product-ui-test-results.md`：

```markdown
## 批次 Bx — <日期>
| 用例 ID | 结果 | 证据 | 缺口/备注 |
|---|---|---|---|
| B3-web-up | PASS/FAIL | ... | ... |

## 总缺口
| ID | 严重度 | 描述 | 复现 | 建议 |
|---|---|---|---|---|
```

严重度：`P0` 阻断主路径 · `P1` 画像/付费/共享受损 · `P2` 文案/体验 · `P3` 环境缺失（无 IDE 等）

---

## 明确不纳入本计划「通过」条件的项

- 真实 Stripe/支付宝/微信扣款与退款  
- Apple 公证 / 多 OS 安装包矩阵  
- 公网双 NAT P2P  
- 运营后台「发布模板」作为用户主路径（仅后台准备数据时使用）  

上述若触达，一律记 **外部依赖缺口**，不挡本机产品 GO 的阶段结论（本机结论 = T3 狗粮级）。

---

## 执行顺序（给你确认后开跑）

```
B0 → B1（可夜间）→ B2 → B3 → B4 → B5 → B6 → B7 → B8 → B9
```

建议每次只宣布一批；批末贴缺口摘要再开下一批。
