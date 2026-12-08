# T12 · Direct SSH Compose deploy + rollback（lab-c，首片计入）

主机只用代号：`lab-c`。凭据仅 Keychain / 仓外 SSH 密钥；本文件不含地址与口令。

| # | 项 | 期望 | 本片结果 |
|---|---|---|---|
| 1 | Q05 加固已过 | sock/密钥/TLS 路径可用 | **完成**（见 `q05-lab-hardening.json`） |
| 2 | Secret-Broker 目标登记 | `remote.target.upsert` + host-key 钉扎；密钥进 Vault | **完成**（`--ssh-privkey-file`，未传口令、未轮换 Keychain） |
| 3 | 审批绑定 | 无票拒绝；`--ui-ticket` 后执行 | **完成**（桌面 UI Bridge `approve-l3-request`） |
| 4 | Direct SSH Compose 部署 | nginx（或官方 demo）健康 | **完成**（`nginx:1.27-alpine`，HTTP 200） |
| 5 | 二次发布 + 回滚 | `.previous_release` → `remote.rollback` | **完成**（v1→v2→回滚 v1） |
| 6 | 卷保留 | 回滚 / `compose down` 默认不删卷 | **完成**（named volume marker 仍在） |
| 7 | 共置 AdsOS | etcd/Patroni 保持 active | **完成** |
| 8 | 生产签核 | 不开放生产写 | **未宣称**（刻意） |

## 复验命令（无密钥明文）

```bash
# key auth smoke
ssh -o BatchMode=yes wpmmcc-lab-c 'echo ok'

# full harness (isolated HOME profile; L3 via local UI bridge)
python3 scripts/verify-t12-lab-direct-ssh-compose.py --write-evidence
python3 scripts/evidence_manifest.py check docs/modular-workspace-evolution/evidence/t12-lab-direct-ssh-compose.json
```

## 相对完整 A04 的缺口

- 栈根目录产品路径固定 `/opt/wpmmcc/stacks/<slug>`（本片用唯一 slug，非 `/tmp`）。
- Staging **租约**授予为 UI-only；本片用每次操作的 `--ui-ticket`，未走限时租约代理路径。
- T11 桌面登记/关联体验与私有映射仍有余项。
- 无生产环境写、无多面板/多机、无正式生产签核。
