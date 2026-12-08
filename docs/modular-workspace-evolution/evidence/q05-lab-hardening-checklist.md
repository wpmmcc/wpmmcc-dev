# Q05 · 实验室加固清单（执行前不计入 T12）

主机只用代号：`lab-a` / `lab-b` / `lab-c`。凭据仅 Keychain；本文件不含地址与口令。

| # | 项 | 目标 | 状态 |
|---|---|---|---|
| 1 | 撤销 `docker.sock` `666` | 恢复安全权限；查明 SSH 非登录会话缺 `docker` 组原因（改用密钥+组或 rootless） | **完成**（`lab-c`：`660 root:docker`；非交互 SSH 已含 `docker` 组，无需 666。`lab-b`：本已 `660`，已将 `ubuntu` 加入 `docker`。`lab-a`：无 Docker / 直连不可达） |
| 2 | SSH 密钥认证 | 三机部署专用 ed25519；口令仅作应急 | **完成**（专用 ed25519 在仓外 cache；已写入 `lab-a/b/c` `authorized_keys`；`~/.ssh/config` Prefer publickey、口令仍为 Keychain 应急；未关闭服务器 `PasswordAuthentication`；`ssh wpmmcc-lab-c 'echo ok'` BatchMode 无口令提示） |
| 3 | 传输加固 | WireGuard 内网或 SSH 隧道；确需公网则 TLS；收紧 CORS | **完成**（CORS 已收紧；`lab-c` portal Caddy 在 **8443** 终止 TLS（自签，仓外 `~/.cache/wpmmcc-lab-tls` → `deploy-lab/tls/`，勿提交 PEM）；未占用 hub `:443`、未动 AdsOS etcd/Patroni。**首选客户端路径：** SSH 本地转发到 `127.0.0.1`；实验室信任自签见下方） |
| 4 | 文档脱敏 | 仓内只留主机代号；原始日志仓外 | **部分完成**（Q01 门禁；本清单与 evidence 仅主机代号） |
| 5 | 与其他集群隔离 | 记录 etcd/Patroni 共存风险，或换独立机 | **完成**（风险已记录；未换独立机，见下 RISK） |
| 6 | 轮换策略统一 | 与「口令常驻 Keychain 复用」产品决定对齐后文档化 | **完成**（产品决定：口令永久常驻 Keychain、**不轮换**；SSH 密钥为日常主认证；服务器 `PasswordAuthentication` 保留作应急；本阶段不关闭口令登录） |

过关：上表逐项复核后，R3 Direct SSH 部署+回滚证据才计入 **T12**。当前 #1–#6 均至少部分完成，且 `lab-c` 已有 HTTPS:8443 + SSH 隧道路径（非仅明文公网 HTTP）。

## #3 · TLS / SSH 隧道（lab-c，实验室专用）

**为何不用主机 `:443`：** `wpmmcc-caddy`（hub）已占用 `80/443`。portal 另映射 **`8443→容器443`**，避免抢端口、避免动 AdsOS HA。

**生成证书（仅主机，勿入库）：**

```bash
# on lab-c, from deploy-lab checkout or synced files
./gen-lab-tls.sh   # writes ~/.cache/wpmmcc-lab-tls + copies into ./tls/
docker compose -f docker-compose.lab.yml --env-file .env.lab up -d --no-deps portal
```

**实验室如何信任自签（仅 lab）：**

- 操作机首选 **SSH 本地转发**，浏览器/`curl` 只打本机回环；可用 `curl -k` 或把 `cert.pem` 导入系统/浏览器「仅用于实验室」信任库。
- 钉扎指纹（示例命令，无地址）：`ssh wpmmcc-lab-c 'openssl x509 -in ~/.cache/wpmmcc-lab-tls/cert.pem -noout -fingerprint -sha256'`
- **不要**把私钥或主机公网 IP 写进 git。

**首选：SSH 本地转发（加密到机，再走本机 HTTP/HTTPS）：**

```bash
ssh -N \
  -L 8080:127.0.0.1:8080 \
  -L 8443:127.0.0.1:8443 \
  -L 8787:127.0.0.1:8787 \
  wpmmcc-lab-c
# then: http://127.0.0.1:8080/  or  https://127.0.0.1:8443/  (curl -k)
```

明文 `8080`/`8787` 仍可能对公网监听（历史 lab 端口）；加固入口以 **8443 TLS** 与 **SSH 转发** 为准，后续可再收紧绑定到 `127.0.0.1`。

## RISK · 与其他集群共存（#5，仅主机代号）

探针（BatchMode 密钥 SSH；无地址/口令）：

| 主机 | 观测 | RISK |
|---|---|---|
| `lab-a` | `adsos4-ov01-etcd` + `adsos4-ov01-patroni` **active**；本机无 Docker；无 kubelet/k3s 进程 | 与 AdsOS HA 法定人数同机；资源/重启/误停 etcd·Patroni 可致整簇脑裂。本机无 Docker，不宜作 Direct SSH Compose 靶机 |
| `lab-b` | 同上 etcd/Patroni **active**；Docker 在跑（含 lab mock）；无 kubelet/k3s | 与 HA 法定人数同机；Docker 负载与 Patroni/etcd 争内存/IO。Jump 机角色勿停 etcd/Patroni |
| `lab-c` | 同上 etcd/Patroni **active**；Docker 承载 portal/cloud-api 等；无 kubelet/k3s | 主实验靶机仍与 HA 法定人数同机；Compose 部署/回滚压力或 OOM 可能波及 Patroni/etcd。**kubepods** cgroup slice 残留可见，但无 kubelet/k3s，不视为在役 k8s |

**结论：** 三机均为另一套 AdsOS4 etcd/Patroni 成员；未迁独立机。T12 试验须默认 **保留** etcd/Patroni；禁停法定多数侧服务；优先只在 `lab-c` 做 Compose 冒烟并监控内存。独立机替换仍为后续缓解项，非本轮阻断关闭条件（风险已书面接受）。

## 验证摘录（无地址）

```bash
# key auth (no password prompt): Host aliases prefer publickey
ssh -o BatchMode=yes wpmmcc-lab-c 'echo ok'
ssh -o BatchMode=yes wpmmcc-lab-b 'echo ok'
ssh -o BatchMode=yes wpmmcc-lab-a 'echo ok'   # via ProxyJump lab-b

# lab-c / lab-b password helper still available (Keychain; does not rotate)
# ~/.cache/wpmmcc-lab/ssh_run.py + venv
ssh_run.py c 'stat -c "%a %U:%G" /var/run/docker.sock; id -nG | grep -w docker; docker info -f "{{.ServerVersion}}"'
# expect: 660 root:docker ; docker in groups ; version string

ssh_run.py b 'stat -c "%a %U:%G" /var/run/docker.sock; id -nG | grep -w docker; docker ps -q | head -1'
# expect: 660 root:docker ; docker in groups

# CORS (lab-c): must not be *
ssh_run.py c 'docker inspect deploy-lab-cloud-api-1 --format "{{range .Config.Env}}{{println .}}{{end}}" | grep CORS'

# TLS portal on lab-c (self-signed; -k for lab only)
ssh -o BatchMode=yes wpmmcc-lab-c 'curl -fsSk -o /dev/null -w "%{http_code}\n" https://127.0.0.1:8443/; curl -fsSk -o /dev/null -w "%{http_code}\n" https://127.0.0.1:8443/api/health; systemctl is-active adsos4-ov01-etcd adsos4-ov01-patroni'

# SSH local-forward smoke (operator → lab-c loopback only)
ssh -o BatchMode=yes -f -N -L 18443:127.0.0.1:8443 wpmmcc-lab-c
curl -fsSk -o /dev/null -w "%{http_code}\n" https://127.0.0.1:18443/api/health
pkill -f '18443:127.0.0.1:8443' || true

# cluster coexistence (host codes only in notes): etcd/Patroni units active; no kubelet
ssh -o BatchMode=yes wpmmcc-lab-c 'systemctl is-active adsos4-ov01-etcd adsos4-ov01-patroni; pgrep -c kubelet || true'
```

## 非交互 SSH 与 docker 组（结论）

历史 `chmod 666` 是为绕过「会话缺 docker 组」。当前 `lab-c`/`lab-b` 密码 SSH（`UsePAM yes`）补充组已含 `docker`，`docker.socket` 单元本身即 `SocketMode=0660`。恢复 660 后无需 `ssh -t` / ForceCommand；若将来会话缺组，优先 `sg docker -c …` 或重新登录，禁止再改 666。
