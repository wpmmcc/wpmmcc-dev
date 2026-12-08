# 12 三机实验室：接近真实部署与深测计划

| 文档属性 | 内容 |
|---|---|
| **日期** | 2026-12-08 |
| **仓库** | `wpmmcc-dev` @ `test/compose-inventory-runner` |
| **凭据** | 仅本机 macOS Keychain（`wpmmcc-lab-{a,b,c}-*`）；**禁止**写入 git / 文档正文 |
| **原则** | 可停既有业务腾资源；保留 etcd 法定人数除非整簇退役；证据落本目录旁 JSON/日志 |

---

## 1 盘点结论（无密钥）

三台均为 Ubuntu 22.04、约 2 GiB RAM / 50G 盘、AdsOS4 HA `ov01` 成员（WireGuard `10.240.0.1/2/3`），公网 `:443` 被 `haproxy`（`adsos4-ov01-sni-ingress`）占用。

| 代号 | 公网 IP | 内网 / 角色现状 | Docker | 本机直连 |
|---|---|---|---|---|
| **A** | `43.131.22.181` | `10.240.0.1` ov1；无 `docker` 二进制；跑 Patroni/etcd + **adsos4-mock** + adsos-site* | 未装 | **KEX 即断**（疑似来源策略）；须经 **B ProxyJump** |
| **B** | `43.166.233.171` | `10.240.0.2` ov2；Docker **29.1.3 active**；**无** compose 插件；有 `wpmmcc-agent :51859` | 有 daemon | OK |
| **C** | `43.155.213.206` | `10.240.0.3` ov3；Docker **installed 但 inactive**；有 compose plugin；`/opt/wpmmcc` 旧 hub+Caddy+Rauthy 栈 | 需 `systemctl start` | OK |

内存紧张：深测前在目标机 **stop** `adsos4-ov01-site-*` / `sni-ingress`（及 A 上 `adsos-site-*` 若占 RAM）；**默认保留** etcd + Patroni，避免整簇脑裂。若单机仍 OOM，再按机停 Patroni（只停非法定多数侧）。

---

## 2 三角色分工（本轮）

| 角色 | 主机 | 模拟业务 | 关键验证 |
|---|---|---|---|
| **Portal + Cloud API** | **C** | 接近生产的官网 / `cloud-api` + Postgres（优先 `deploy/docker-compose.prod.yml` 瘦身：api+pg+caddy；旧 `/opt/wpmmcc` hub 作对照或替换） | HTTPS/健康检查、桌面登录兑换、sandbox 下单、Admin |
| **External Mock + Relay** | **B** | `run-external-api-mock` 同源协议 mock（Stripe/支付宝/微信/Mail/S3）+ `relay-server` 指到 C 的 cloud-api | Mock→live URL 切换、中继房间/配额、跨机 HMAC |
| **Direct SSH Compose 靶机** | **C 次要命名空间** 或 **B 独立 compose 项目**；A 仅作跳板可达补充 | Secret-Broker：`remote.target.upsert` → `probe` → Staging `lease` → `deploy`/`rollback` | 本机桌面/CLI 真公网 SSH（**不用** A 作默认靶，因无 ProxyJump 切片） |
| **本机 Colima** | Mac | 容器 / 模板 / 项目管理全链路（QA 矩阵之外补跑） | P2–P5 深容器、官方模板、Compose 隔离、PM beginner、MCP |

A 本轮：经 B 跳板做 **只读对照 + 可选停 mock 腾资源**；不阻塞主路径。若后续 remote-deploy 支持 `ProxyJump`，再把 A 纳为第三靶。

---

## 3 可模拟的业务测试面

1. **项目管理**：画像创建、看板/缺陷、交付包、beginner 全流程（本机 CLI/桌面）。
2. **模板**：官方模板 create-only → env-serial → runtime / object-restore；L-B/L-C。
3. **容器**：六画像 `verify-all-profile-containers`、Compose 双 PG 隔离、residency、docker residency。
4. **官网 + 账号计费**：C 上 portal/cloud；本机 `run-web-portal-browser-e2e` 改指向公网 base URL（或保留本地对照）。
5. **外部支付/邮件/S3**：B 上 mock；cloud-api 环境变量切到 B 公网端口（**非** Stripe 真沙箱）。
6. **P2P / Relay**：B relay ↔ 本机桌面；配额与房间。
7. **远程部署**：C（或 B）Direct SSH Compose；Keyring 存密码；Staging 租约；失败回滚。
8. **Agent/MCP**：本机 11 tools；远程目标仅 L0 probe（MCP 0×L3 remote）。

---

## 4 执行波次

### Wave 0 — 安全与可达性
- Keychain 已写入三机密码；SSH 助手：`~/.cache/wpmmcc-lab/ssh_run.py`。
- `~/.ssh/config` 增加 A 的 `ProxyJump`（无密码明文）。
- 各机：记录 `ss -lntp` / `free` 快照 → `docs/panorama/lab-evidence/`。

### Wave 1 — 腾资源 + Docker 就绪
- **B**：安装 `docker-compose-plugin`；按需 stop site/sni。
- **C**：`systemctl enable --now docker`；按需 stop site/sni；确认 `/opt/wpmmcc` 与新 `deploy/` 不抢同一 compose project 名。
- **A**（跳板）：确认 mock 端口列表；不装 Docker 除非 Wave 3 有余力。

### Wave 2 — 本机深测（与远程并行）
```bash
cd /Users/macos/wpmmcc-dev
python3 scripts/run-product-qa-flow.py --list
# 优先：compose 隔离、模板 batch2、beginner、deep-containers（资源允许）
python3 scripts/verify-compose-running-services.py --cli target/release/wpmmcc-dev
python3 scripts/test-official-templates-batch2-create-only.py
python3 scripts/verify-beginner-workflow-e2e.py --bin-dir target/release
```

### Wave 3 — C Portal/Cloud
- 生成 lab `.env`（仅服务器本地 `chmod 600`，不入库）。
- 构建或拉取 `cloud-api` / portal 静态；Caddy 占用原 80/443（sni 已停）或 lab 端口 `8080/8443`。
- 验收：`/health`、注册/登录、sandbox checkout。

### Wave 4 — B Mock + Relay
- 部署与 `run-external-api-mock-e2e` 对齐的 mock 监听；relay 指向 `http(s)://C:8787`。
- 本机改短时 env 跑一截 external-mock 或手工 curl 签名路径。

### Wave 5 — Direct SSH 远程部署
- 桌面/CLI：目标 C（密码 Keyring ref）；Staging plan → probe → deploy 样例 Compose（nginx 或官方轻模板）→ logs → rollback。

### Wave 6 — 证据与缺口
- 写入 `lab-evidence/SUMMARY.md`：通过项 / 跳过项（签名、真支付商户、A 直连、ProxyJump）。
- **测完后轮换三机密码**（人工）。

---

## 5 风险与约束

- **2G RAM**：禁止三机同时起全量 adsos4 site + 全量 wpmmcc 生产镜像；单角色单机。
- **A 直连失败**：不把「本机→A Secret Broker」标为本轮必过。
- **旧 `/opt/wpmmcc`**：属 hub/Loco 官网，与 `apps/web-portal`+`cloud-api` 不同世代；对照时可起，但主路径以 `deploy/docker-compose.prod.yml` 为准。
- **密码**：三台为常驻测试机，凭据留本机 Keychain 长期复用即可（不必轮换）。

---

## 6 成功标准（本轮）

- [x] 本机：Compose 隔离 **PASS**；模板 batch2 部分 PASS（listmonk 卡住后停）；beginner **FAIL@T4**（见 evidence）。
- [x] C：既有 hub portal `:5150` **200**（cloud-api linux 镜像仍待）；HTTPS ACME/DNS 有噪点。
- [x] B：external mock 经 `:443` nginx 对本机可达；C `:18090` 亦可。
- [x] Direct SSH：对 C 完成 upsert → probe → **deploy nginx OK**（`lab-evidence/remote-ssh-c.log`）。
- [x] 证据目录无明文密码；Keychain-only。
