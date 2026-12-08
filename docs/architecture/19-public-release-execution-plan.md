# 19 · 公开免费桌面发布执行看板

| 属性 | 内容 |
|---|---|
| **状态** | 执行中（文档与门禁台账）；产品放行仍以 [release-readiness-audit/06](../release-readiness-audit/06-release-gates.md) 回写为准 |
| **终点** | **公开免费桌面可发布**（付费/协作不在本终点内） |
| **审计台账** | [docs/release-readiness-audit/](../release-readiness-audit/README.md) · 关闭项回写 [06-release-gates.md](../release-readiness-audit/06-release-gates.md) |
| **关联** | [ARCH-14](./14-execution-status-snapshot.md)（W1–W5 正交）· [ARCH-18](./18-remote-deployment-broker-and-plan.md)（Secret-Broker）· [ARCH-20](./20-signed-six-platform-matrix.md) · [ARCH-21](./21-paid-collab-separate-signoff.md) |

---

## 1. Definition of Done（公开免费桌面）

当且仅当同时满足：

1. **规则对齐**：上位规则与实现一致；远程部署按 Q26–Q29 **Secret-Broker** 合法化；MCP 仍 **0 L3**（无 `remote.*` L3）。
2. **P0 关闭**：**R02**（未来库拒写）、**R03**（官网可下载签名客户端）、**R04**（六平台同一候选签名冷装/升级/卸载证据）、**R09**（官网静态资产冷装可交接）。
3. **发布体验与并发**：**F01–F06**；**R05**（跨 Profile 端口）、**R07**（覆盖导入回滚语义）、**R11**（文档冲突不静默覆盖）。
4. **真人走通**（≥1 次非开发用户）：下载 → 建项 → 验收失败 → Agent 修复 → 复验 → 离线导出。远程部署可为可选演示，**不挡**免费桌面。

**不在本终点内（见 G5 / ARCH-21）**：真实商户收退款、公网 NAT 中继计量、生产级 RTO/RPO、官方大模板全量业务 L-C（**R08 / R10**）。

---

## 2. 门禁板 G0–G5

状态列含义：`代码意图` = 本仓库当前代码/文档所 intentionally 覆盖或指向的状态；`审计关闭` = 已在 `06-release-gates.md` 正式勾销（证据齐全）。**公开下载宣称就绪前，审计关闭列必须为「已关」。**

| Gate | 范围 | 代码意图（文档看板） | 审计关闭 | 证据 / 产出 |
|---|---|---|---|---|
| **G0** | 规则与远程部署合法化（原 R01 → 方案 2） | **已落地**：AGENTS/DOC-00/09/compat/ARCH-18/panorama；`remote-deploy` 工作区切片 + go-nogo MCP/tplpkg/许可证断言 | 自动化契约绿；06 正式勾销仍待签核 | Secret-Broker 最小切片；脱敏回归 |
| **G1** | 数据安全 **R02** + 假回滚 **R07** | **已落地**：双库/单侧未来水位 Fail-Closed 单测；覆盖导入恢复失败文案 | 自动化绿（见 §7）；06 正式勾销仍待签核 | `verify-release-gates-nonsign.py` + R02 cargo |
| **G2** | 官网下载 **R03** + 静态冷装 **R09** | **已落地**：访客 DesktopDownloadPanel + `/releases/manifest.json`（本机同域可读，**不依赖 Clash**；`available:false` 属 G3 未签，非网络故障）；ops 空卷冷装 §5 | 自动化绿（UI/E2E/契约）；签名资产仍属 G3 | 访客安装区；`portal_dist` / releases；N→N+1→N |
| **G3** | 同一候选六平台签名 **R04** | **文档/清单就绪；签名与公证待密钥** | 待密钥+真机证据（本轮刻意排除） | [ARCH-20](./20-signed-six-platform-matrix.md) |
| **G4** | UX / 并发 **F01–F06 + R05 + R11 + R06** | **已落地**：QR/同步/可见性/凭据绑定/退出文案；宿主端口；asset SHA；看板步骤「提缺陷」绑定卡+基线并在复验清勾选 | 自动化绿（见 §7）；真人走通仍待 | 支付 QR、刷新、发布、端口、文档冲突、真人验收 |
| **G5** | 付费 / 协作单独签核 | **与免费桌面分离；不挡本终点** | 单独台账 | [ARCH-21](./21-paid-collab-separate-signoff.md) |

```mermaid
flowchart LR
  P0a[G0_Rules_Remote] --> P0b[G1_DataSafety]
  P0b --> P0c[G2_Portal_Download]
  P0c --> P0d[G3_Signed_SixPlatform]
  P0d --> P1[G4_UX_Concurrency]
  P1 --> Gate[Public_Free_Desktop]
  Gate --> Paid[G5_Paid_Collab_Separate]
```

---

## 3. 审计 ID 对照（R01–R13 / F01–F06）

来源：[06-release-gates.md](../release-readiness-audit/06-release-gates.md)、[07-final-mock-rehearsal.md](../release-readiness-audit/07-final-mock-rehearsal.md)。

| ID | 摘要 | 归属 Gate | 挡免费桌面？ |
|---|---|---|---|
| **R01** | 规则冲突 → Secret-Broker 合法化 | G0 | 是（未关不得宣称） |
| **R02** | 未来库拒写 Fail-Closed | G1 | 是（P0） |
| **R03** | 官网访客桌面安装入口 | G2 | 是（P0） |
| **R04** | 六平台同一候选签名证据 | G3 | 是（P0） |
| **R05** | 跨 Profile 宿主端口协调 | G4 | 是（未修须缩承诺） |
| **R06** | Issue↔卡步骤稳定引用 | G4（可与真人验收同波） | 建议同波；可缩协作承诺 |
| **R07** | 覆盖导入回滚语义 | G1 | 是（未修须缩覆盖导入承诺） |
| **R08** | 模板业务探针 L-C 覆盖 | G5 | **否**（单独签核） |
| **R09** | 官网空卷冷装交接 | G2 | 是（P0；与 R03 联动） |
| **R10** | 真实支付/中继/备份 | G5 | **否**（单独签核） |
| **R11** | 文档 upsert 冲突 | G4 | 是（未修须缩共编辑承诺） |
| **R12** | 文案/架构漂移 | 维护债 | 否（P2） |
| **R13** | 新手失败恢复 UX | 体验债；真人走通关联 | 否（P2；走通可暴露） |
| **F01** | 本机支付 URI→可扫 QR | G4 | 是（体验阻断） |
| **F02** | 刷新不得假「已同步」 | G4 | 是 |
| **F03** | 弹窗显示真实订单状态 | G4 | 建议同波 |
| **F04** | 验证凭据绑定 package SHA/版本 | G4 | 是 |
| **F05** | 可见性 `free_public \| designated_paid` | G4 | 是 |
| **F06** | 本地退出 vs 远端吊销分文案 | G4 | 是 |

---

## 4. 与 ARCH-14 / ARCH-18 的关系

| 文档 | 关系 |
|---|---|
| **[ARCH-14](./14-execution-status-snapshot.md)** | **正交**。W1–W5 是内核能力收口（模板/环境/Agent 主线）；本看板是**发行与商业闭环**（下载、签名、官网冷装、公开承诺边界）。W1–W5 绿不自动等于可对公下载。 |
| **[ARCH-18](./18-remote-deployment-broker-and-plan.md)** | **G0 依赖面**。规则锁定 Secret-Broker（Q26–Q29）；公开发布只承诺最小切片（Direct SSH Compose + Keyring + L3 + 脱敏）。W12/W13 全量面板/多机属实验，不挡免费桌面；不得让 MCP 持有 L3 或明文凭据。 |

---

## 5. 建议执行顺序

1. **G0 文档规则先合入**（避免继续在「禁止 russh」叙事下堆远程代码）。
2. **并行**：G1（R02/R07）∥ G0 远程最小切片入库与脱敏回归。
3. **G2 Portal 下载页**（可用占位哈希；G3 产出后替换）。
4. **G3 签名候选**（依赖锁定含 G0/G1 的 SHA；**密钥/公证前置**）。
5. **G4** 与 G3 尾部并行；**真人验收**在 G3+G4 之后。
6. **G5** 独立里程碑（不挡免费桌面放行）。

### 并行风险备忘

- `remote-deploy` 体量大：入库前 `cargo test -p wpmmcc-remote-deploy`、许可证扫描、MCP 渗漏检查。
- 六平台签名缺密钥时：**不得**宣称公开下载就绪（见 ARCH-20）。

---

## 6. 回写约定

- 本文件是**执行看板**，不替代审计结论。
- Gate / R / F **正式关闭**时：更新 [06-release-gates.md](../release-readiness-audit/06-release-gates.md) 与本表「审计关闭」列，并附证据链接（run、哈希、签核记录）。
- 运维交接细节：[ops-dr-runbook.md](../ops-dr-runbook.md)「Portal / releases 空卷冷装交接」。
- Manifest 示例：[apps/web-portal/public/releases/manifest.example.json](../../apps/web-portal/public/releases/manifest.example.json)。

## 7. 非签名自动化验证（本轮）

**范围：** 除 **R04 生产签名** 与 **真人走通** 外，其余挡免费桌面的 R/F 用模拟 + 现有 Portal UI 架构断言 + GitHub Runner 验证。

| 层 | 入口 | 覆盖 |
|---|---|---|
| 源码契约 + 相关 cargo | `python3 scripts/verify-release-gates-nonsign.py`（CI Fast 步骤） | R01–R03、R05–R07、R09、R11、F01–F06、G0/G5 文档锚点 |
| Portal 单元 | `pnpm --filter wpmmcc-web-portal test`（含 `tests/desktop-download.test.mjs`） | R03 manifest / 面板接线 |
| Portal CDP E2E | `scripts/run-web-portal-browser-e2e.py`（CI Fast / Nightly） | 访客下载区 R03、退出文案 F06 |
| core-bus | `cargo test -p core-bus r11_asset_upsert_baseline_conflict_rejects_stale_sha` | R11 旧 SHA 冲突拒写 |
| Runner 无签名打包 | `Release 6-Platform Matrix` `workflow_dispatch`（非 `v*` 签发表） | 六平台产物链路，**不含**公证/签名 |

**本地一次绿：** `verify-release-gates-nonsign.py --skip-cargo` → `32 passed`；含 cargo 过滤器约 `37` / `RELEASE_GATES_NONSIGN_OK`。  
**Runner：** 六平台无签名矩阵已绿 → https://github.com/wpmmcc/wpmmcc-dev/actions/runs/47890377186 （`21100e1`，6/6）；CI Fast（含 Deep Docker：git-import / residency / compose / restore + Broker mock）→ https://github.com/wpmmcc/wpmmcc-dev/actions/runs/47987339343 （`5029cbe`，3/3 绿）。

### 7.1 实现可信度分层（排除 R04 / 真人；2026-12-08 代码审计）

| 档 | ID | 含义 |
|---|---|---|
| **行为测较强** | R02、R05、R06、R07、R11；R03/F01–F06（Portal CDP + 契约）；G0；Broker mock；深 Docker（git-import/residency/compose/restore，CI Fast） | cargo / CDP / mock / Docker E2E（R07 含 FS 覆盖失败回滚 + 注入恢复失败） |
| **实现在、测偏浅** | R09 空卷冷装（需部署机演练）；G0 Direct SSH 真机；多数面板 `remote logs`（仅 1Panel/Komodo 实拉） | Runner/本机不具备生产站与真 SSH 面板条件 |
| **正确不挡** | G5 / R08 / R10 | 单独签核台账，不挡免费桌面 |

**诚实边界：** `verify-release-gates-nonsign.py --skip-cargo` 对部分项主要是契约扫描；CI Fast 另跑对应 cargo 过滤器与 Deep Docker。不得把「契约绿」写成「06 已正式勾销」。R11：目标资产**已存在**时 `expected_sha256` **必填**（缺/旧 → `VersionConflict`）；仅新建路径可省略。桌面 Overview 同会话二次保存带基线，冲突时提示合并。

### 7.2 Mock → 真实 API 可否「换 endpoint 直接用」

| 面 | 换凭证/URL 即可？ | 说明 |
|---|---|---|
| **Stripe / 支付宝 / 微信**（`run-external-api-mock-e2e`） | **同协议代际下可以** | `cloud-api` 经 `WPMMCC_STRIPE_API_BASE` / `ALIPAY_GATEWAY` / `WECHAT_API_BASE` 指向 mock；生产默认 Stripe=`https://api.stripe.com`。换真实商户密钥+回调 URL 走同一套代码。**厂商改签名/字段**时要改 `payment_providers.rs` + mock，不只改 URL。 |
| **本地 mock 的 `provider=sandbox`**（`run-local-mock-e2e`） | **不可以当成真实网关** | 内部 HMAC `/v1/billing/webhook`，与 Stripe/Alipay/WeChat 不是同一协议。Portal 仅在 `apiBase` 为 loopback 时展示 sandbox。 |
| **远程面板 / Secret-Broker**（`run-remote-agent-broker-e2e`） | **同 `connection_kind` 可以** | `panel_config.api_base` + Keyring token；驱动硬编码如 `panel_1panel_v2` 的 `/api/v2/...`。**大版本（v2→v3）要加新 kind/驱动**，不是只改 URL。Mock 覆盖探测/部署子集；宝塔等日志未实装会明确报错而非假日志。 |
| **S3 / 邮件 / GitHub·Plane issue sync** | **大体可以** | 经 env / `api_base`；邮件假设 Resend 风格 `{base}/emails`，换 ESP 可能要改客户端。 |

生产 crate **无**写死 mock 面板 URL；支付 mock checkout fallback 在生产模式被拒绝。

## 修订记录

| 日期 | 说明 |
|---|---|
| 2026-12-08 | §7.2：Mock→真实 API 换用边界；R07 FS 注入；sandbox 仅 loopback；面板假日志改为明确报错 |
| 2026-12-08 | §7：回写 CI Fast `47987339343`（Deep Docker 全绿；SeaweedFS 改 Python SigV4） |
| 2026-12-08 | §7.1：排除密钥/真人后的实现可信度分层；更新 Runner 链接 |
| 2026-12-08 | §7：非签名自动化（模拟/UI/Runner）；G0–G4 审计列区分「自动化绿」与正式勾销 |
| 2026-12-07 | 初稿：公开免费桌面 DoD、G0–G5、R/F 对照、ARCH-14/18 关系与执行顺序 |
