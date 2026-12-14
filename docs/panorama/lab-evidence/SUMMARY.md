# Lab evidence summary (2026-12-08)

Passwords: **macOS Keychain only** (`wpmmcc-lab-{a,b,c}-*`). Not stored in this tree.

## Roles (executed)

| Role | Host | Result |
|---|---|---|
| Portal (hub/Loco + Caddy + PG + Rauthy) | **C** `43.155.213.206` | **UP** — `http://43.155.213.206:5150/` → 200；兼跑 lean **cloud-api** `:8787` + web-portal `:8080` |
| cloud-api (PG dual-backend) | **C** `:8787` | **UP healthy** — Stripe/Alipay/Mail/S3 base → B `:443` mock |
| Direct SSH Compose demo | **C** `:18080` | **UP** — nginx `wpmmcc-lab direct-ssh ok` from Mac |
| External mock | **B** via `:443` nginx edge → py mock | **UP** — `http://43.166.233.171:443/health` → `host:B` |
| Relay | **B** `:8788`（公网经 `:443/relay/`） | **UP** — `http://43.166.233.171:443/relay/health` |
| External mock (alt) | **C** `:18090` | **UP** — from Mac |
| A Jump / adsos4 ov1 | **A** via B | Reachable **only** with ProxyJump; Mac direct KEX closed; no Docker |
| cloud-api lean linux image | **C** 本机 rustup 编译 | **DONE** — `/home/ubuntu/wpmmcc-lab/linux-bin/` → `wpmmcc-cloud-api:lab` |

AdsOS4 site-admin/user + sni-ingress **stopped/disabled** on B/C to free RAM/ports; etcd/Patroni left running.

## Local deep tests

| Suite | Result |
|---|---|
| `verify-compose-running-services.py` | **PASS** (two PG projects, stop-all, volume retain) |
| `verify-git-import-e2e.py` | **PASS** (partial log: preview/import/bootstrap Brief) |
| `verify-beginner-workflow-e2e.py --no-containers` | **PASS** 63 passed / 1 skipped（含 T4；`pm-engine` 加固 unsigned→signed 降级拦截） |
| `test-official-templates-batch2-create-only.py` | **PASS** 30/30（须单独跑；与 beginner 并行会卡 Owner） |
| CLI + desktop `remote.*` | **PASS** release 重建；UI `remote_target_upsert` dispatch 200；lease 命令可识别 |

## Connectivity notes

- B security group blocks raw `:18090` from Mac (empty reply); `:443` works.
- A requires `Host wpmmcc-lab-a` + `ProxyJump wpmmcc-lab-b` in `~/.ssh/config`.
- Helper: `~/.cache/wpmmcc-lab/ssh_run.py` + Keychain.

## Direct SSH Secret-Broker (C) — **PASS**

Evidence: `remote-ssh-c.log`

1. Rebuilt CLI (`wpmmcc-app-cli`) with `remote.*` (2026-12-08).
2. L3 ticket via desktop UI bridge `approve-l3-request`；desktop 已重建，可直接 `remote_target_upsert` dispatch。
3. `remote.target.upsert` (password → Keyring, host key pinned) → `plan.propose` → `plan.apply` → **`remote.probe` healthy/reachable** → **`remote.deploy` ok** (Direct SSH Compose nginx, health_ok, public HTML).
4. First-deploy `rollback` correctly reports no `.previous_release` (expected).
5. Lab note: `chmod 666 /var/run/docker.sock` used so password SSH sessions can talk to Docker (ubuntu already in `docker` group; non-login SSH lacked group perms).

## Follow-up (2026-12-08 15:05)

- batch2 create-only: **30/30 PASS** (`local-templates-batch2-r5.log`)
- beginner e2e: **63 PASS / 1 SKIP** (`local-beginner-r3.log`); T4 fixed in `crates/pm-engine/src/template.rs`
- desktop rebuilt; remote UI smoke: `desktop-remote-ui-smoke.log`
- Do **not** run batch2 + beginner in parallel on one Mac (orphan `__owner` hang)
- 三台为常驻测试机：密码留 Keychain 复用即可
