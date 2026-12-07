# wpmmcc-dev Cloud & Relay Operations, Backup & Disaster Recovery Runbook

## 1. Recovery Objectives (RPO / RTO)

| Component | Authoritative Store | RPO Target | RTO Target | Backup Mechanism |
|---|---|---|---|---|
| **Cloud API (`apps/cloud-api`)** | PostgreSQL 16 (`wpmmcc_cloud`, 12 tables) | `<= 24h` (daily full dump) / `<= 15m` with WAL archiving | `<= 30m` | `scripts/backup-postgres.sh` + encrypted off-site S3/R2 copy |
| **Relay Server (`apps/relay-server`)** | `relay.sqlite` (`relay_transfers`, `relay_chunks`, `relay_usage_outbox`) | `<= 15m` | `<= 15m` | Persistent Docker volume (`relay_data`) + `POST /v1/relay/flush` settlement |
| **Template Packages & Object Store** | S3 / Cloudflare R2 (`templates/*.tplpkg`) | `<= 1h` | `<= 30m` | Bucket versioning enabled + lifecycle retention for noncurrent versions |
| **Desktop / CLI Client Local State** | Local Git + `.wpmmcc-dev/checkpoints` + `control.sqlite` | User-managed | Immediate | Local shadow checkpoints (`vcs.checkpoint.restore`) & `index.sqlite.pre-v4.bak` |

---

## 2. Scheduled PostgreSQL Backup Procedure (`scripts/backup-postgres.sh`)

### 2.1 Daily Automated Backup
Run `scripts/backup-postgres.sh` via host `systemd` timer or `cron` against the running `postgres` container or `WPMMCC_DATABASE_URL`:

```bash
# Example systemd / cron invocation (retention: 14 days local)
BACKUP_DIR=/var/backups/wpmmcc-postgres \
RETENTION_DAYS=14 \
POSTGRES_CONTAINER=deploy-postgres-1 \
/srv/wpmmcc/scripts/backup-postgres.sh
```

`scripts/backup-postgres.sh` performs:
1. Custom-format compressed `pg_dump --format=custom --no-owner --no-acl` into a temporary file.
2. Atomic rename to `wpmmcc-cloud-<UTC_TIMESTAMP>.dump` plus `.sha256` checksum sidecar.
3. Optional encrypted off-site replication (recommended via `age` or `gpg` before uploading to an isolated backup bucket):

```bash
sha256sum -c /var/backups/wpmmcc-postgres/wpmmcc-cloud-*.dump.sha256
age -r "$BACKUP_AGE_RECIPIENT" -o "${DUMP_FILE}.age" "$DUMP_FILE"
aws s3 cp "${DUMP_FILE}.age" "s3://${OFFSITE_BACKUP_BUCKET}/postgres/"
```

---

## 3. Restore Drill Verification (`scripts/restore-drill.sh`)

Execute `scripts/restore-drill.sh` on a non-production staging instance (or ephemeral Docker Postgres 16 container) **at least weekly** and before every major release:

```bash
MIN_USERS=1 /srv/wpmmcc/scripts/restore-drill.sh \
  /path/to/wpmmcc-cloud.sql.gz /path/to/wpmmcc-cloud.sql.gz.sha256
```

`scripts/restore-drill.sh` verifies:
1. Mandatory SHA-256 sidecar verification and `gzip -t` before restoring.
2. Restore plain SQL with `psql -v ON_ERROR_STOP=1` into an isolated drill database.
3. **All 12 core tables** exist (`users`, `sessions`, `memberships`, `relay_quotas`, `billing_orders`, `membership_grants`, `quota_topup_batches`, `billing_refund_events`, `templates`, `template_grants`, `shared_projects`, `admin_audit_logs`).
4. When present, the `schema_migrations` table records at least six applied migrations.
5. `users` row count `>= MIN_USERS`.
6. **Zero foreign-key orphans** for `billing_orders`, `membership_grants`, and `quota_topup_batches` referencing users.
7. Automatic cleanup of the temporary drill database unless `KEEP_DRILL_DB=1` is set.

For a local check, run `python3 scripts/run-postgres-prod-e2e.py` with the debug binaries and a local
Docker engine. It populates a disposable loopback PostgreSQL 16 through commercial and governance
flows. To use Chromium Portal forms and sandbox payments instead, build the Portal and add
`--portal-restore`. Both modes run the backup and restore scripts, require a checksum mismatch to
be rejected, and compare counts and full-row SHA-256 fingerprints for 12 nonempty tables. Neither
mode connects to production, and the SQL drill does not restore template object storage.

### Local PostgreSQL + S3 template restore drill

Run `python3 -B scripts/verify-template-object-restore-e2e.py` with the debug Cloud API,
CLI and Desktop binaries, a local Docker engine, and `curl` with AWS SigV4 support.
Pre-cache `postgres:16-alpine`, `nginx:1.27-alpine`, and the pinned
[SeaweedFS 4.56](https://github.com/seaweedfs/seaweedfs/releases/tag/4.56) image:

```bash
docker pull docker.io/chrislusf/seaweedfs@sha256:01e431db4f26c46be5c9a038e52931e7a067066b4d1fa3cbf08f720481f8466d
```

The drill publishes two versions of one designated paid template through Cloud API with real
L-C evidence and grants one fixture account access. For each checkpoint it stops the source
Cloud writer, takes a SQL dump with the existing backup script, and captures the S3 objects
referenced by that checkpoint's version rows. The manifest records the dump and checksum names,
versions, object keys and SHA-256 values. The source database and bucket are removed before
restoring to a separate PostgreSQL instance and a fresh S3 instance per checkpoint.

1. Restore the SQL dump using `restore-drill.sh`. Compare the recovered catalog and version
   metadata with the manifest and restore verified bytes under the original object keys.
2. With the recovered Cloud API, obtain a fresh presigned URL as the restored authorized
   account. Compare download bytes and SHA-256. Anonymous and paid-but-ungranted requests
   must not receive a URL. The acquire route serves the latest version, so the drill verifies
   1.0.0 and 1.1.0 at separate recovery points and checks that the newer checkpoint also
   preserves the historical 1.0.0 object.
3. With a pinned test registry key, install 1.1.0 using the CLI. Remove only the fixture
   object, then place the 1.0.0 archive at the 1.1.0 key. The CLI must report the missing
   object and SHA-256 mismatch respectively, without importing either case.

This uses generated fixture identities and separate loopback endpoints, and removes the
temporary containers, volumes and backup files. It does not exercise production S3/R2,
bucket versioning, continuous writes during backup, signer-key continuity, or production
RTO/RPO. A production recovery plan must preserve its registry signing identity separately
and pair a consistent database recovery point with the exact object versions it references.

### Post-Restore Production Smoke Checks
After restoring into production:
1. Verify `GET /health` returns `200 OK` on both `cloud-api` and `relay-server`.
2. Verify `GET /metrics` returns valid Prometheus samples and `up{job="wpmmcc-cloud-api"} == 1`.
3. Trigger `POST /v1/relay/flush` on `relay-server` if `wpmmcc_relay_pending_flush_reports > 0`.

---

## 4. Prometheus Alerting & Incident Triage (`deploy/alerts.yml`)

Prometheus (`deploy/prometheus.yml`) loads `deploy/alerts.yml` (mounted read-only at `/etc/prometheus/alerts.yml` in `deploy/docker-compose.prod.yml`).

| Alert Name | Metric Expression | Severity | First Response |
|---|---|---|---|
| `WpmmccCloudApiDown` | `up{job="wpmmcc-cloud-api"} == 0` | `critical` | Check `docker compose ps`, `cloud-api` logs, and `postgres` connectivity (`pg_isready`). |
| `WpmmccRelayServerDown` | `up{job="wpmmcc-relay-server"} == 0` | `critical` | Check `relay-server` container logs, disk space for `relay_data`, and port `8788`. |
| `WpmmccCloudApiHigh5xxRate` | `rate(wpmmcc_cloud_http_requests_5xx_total[5m]) / clamp_min(rate(wpmmcc_cloud_http_requests_total[5m]), 1) > 0.05` | `critical` | Inspect recent `cloud-api` structured errors, DB lock contention, and upstream S3/payment timeouts. |
| `WpmmccCloudApiRateLimitSpike` | `rate(wpmmcc_cloud_rate_limited_total[5m]) > 1` | `warning` | Inspect Caddy access logs for abusive client IPs and verify `WPMMCC_RATE_LIMIT_PER_MIN`. |
| `WpmmccRelayUsageOutboxBacklog` | `wpmmcc_relay_pending_flush_reports > 50 or wpmmcc_relay_pending_flush_bytes > 104857600` | `warning` | Verify `WPMMCC_INTERNAL_HMAC_SECRET` parity and invoke `POST /v1/relay/flush`. |
| `WpmmccRelayTicketRejectionSpike` | `rate(wpmmcc_relay_ticket_rejections_total[5m]) > 0.5` | `warning` | Verify NTP clock skew (`<= 60s`) and `WPMMCC_CLOUD_PUB_B64` synchronization. |
| `WpmmccCloudTemplatesPendingReviewBacklog` | `wpmmcc_cloud_templates_count{status="pending_review"} > 20` | `warning` | Review quarantined `.tplpkg` submissions in Admin Console. |
| `WpmmccCloudEmailOutboxFailures` | `wpmmcc_cloud_email_outbox_count{status="failed"} > 0 or increase(wpmmcc_cloud_email_failed_total[15m]) > 0` | `warning` | Check `WPMMCC_MAIL_API_URL` / provider credentials and inspect `email_outbox` `last_error`. |
| `WpmmccCloudWechatCertExpiringSoon` | `wpmmcc_cloud_wechat_platform_certs_expiring_soon > 0` | `warning` | Stage the new WeChat Pay platform certificate in `WPMMCC_WECHAT_PLATFORM_CERTS_JSON` during overlap window before expiry. |

---

## 5. Portal / releases 空卷冷装交接（R03/R09）

关闭审计 **R03**（访客可取得正确桌面安装包）与 **R09**（官网静态卷可交接）前，平台方须在**空卷**上完成一次冷装，并演练静态资产 **N → N+1 → N** 回滚。卷定义见 [`deploy/docker-compose.prod.yml`](../deploy/docker-compose.prod.yml)：`portal_dist` → Caddy `/srv/www/portal`，`releases_data` → `/srv/releases`。

关联看板：[ARCH-19](./architecture/19-public-release-execution-plan.md) G2 · [ARCH-20](./architecture/20-signed-six-platform-matrix.md)（签名包）· Manifest 示例 [`apps/web-portal/public/releases/manifest.example.json`](../apps/web-portal/public/releases/manifest.example.json)。

### 5.1 构建 Portal（禁止回环默认进生产包）

在发布机构建访客 Portal 时注入**非 loopback** 公开基址与候选版本：

一键脚本（推荐）：

```bash
# 拒绝回环 API；产物默认写入 dist/portal_dist，可挂入 compose portal_dist 卷
VITE_CLOUD_API_URL="https://api.example.com" \
VITE_RELEASES_BASE_URL="/releases" \
VITE_DESKTOP_RELEASE_VERSION="0.1.0" \
./scripts/build-portal-release.sh
```

或手工：

```bash
cd apps/web-portal
# 代码读取 VITE_CLOUD_API_URL（发行计划口语中的 VITE_CLOUD_API_BASE 与此同义）
export VITE_CLOUD_API_URL="https://api.example.com"          # 公网 Cloud API，禁止 http://127.0.0.1 或 localhost
export VITE_RELEASES_BASE_URL="https://example.com/releases" # 与 Caddy /releases 对外 URL 一致
export VITE_DESKTOP_RELEASE_VERSION="1.2.3"                  # 与签名候选 / manifest.version 一致
npm ci
npm run build
```

验收构建产物：打包后的 JS/HTML **不得**仍默认指向 `127.0.0.1` / `localhost` 作为生产 API；Cloud API 不可用时下载区与离线指南仍应可读（模板市场下载文案与客户端安装文案分离）。

### 5.2 装载 `portal_dist` 卷

将 `apps/web-portal/dist/`（或 CI 产物）同步进 Docker 命名卷 `portal_dist`，使 Caddy 只读挂载的 `/srv/www/portal` 为完整静态站（含 `index.html` 与资产）。空卷场景下**不要**依赖手工改浏览器里的 API 地址来“修好”官网。

示例（路径按宿主调整）：

```bash
# 示意：把构建树拷入 portal_dist 卷（也可用一次性 helper 容器）
docker run --rm -v portal_dist:/dst -v "$PWD/apps/web-portal/dist:/src:ro" alpine \
  sh -c 'rm -rf /dst/* && cp -a /src/. /dst/'
```

Admin 静态站若使用 `admin_dist`，按同一纪律单独构建与装载，勿与 Portal 混目录。

### 5.3 挂载签名 releases 到 `releases_data`

将 G3 产出的六平台签名包 + `manifest.json`（schema 同 `manifest.example.json`）写入 `releases_data`，对外路径与 `VITE_RELEASES_BASE_URL` 对齐，例如 `/releases/<version>/wpmmcc-dev_darwin-arm64.dmg`。

```bash
docker run --rm -v releases_data:/dst -v /path/to/signed-release:/src:ro alpine \
  sh -c 'mkdir -p /dst/1.2.3 && cp -a /src/. /dst/1.2.3/'
```

未签名或占位产物保持 `available: false`；不得对公宣称六平台已就绪（见 ARCH-20）。

### 5.4 各验一次：访客下载页 · 管理员 · 旧客户端

| 角色 | 最小检查 |
|---|---|
| **访客（未登录）** | 从主入口打开桌面安装区；选对系统/架构；版本、发布者、SHA-256（若已发布）可辨认；能下载或看到诚实的「未发布」；Cloud API 断开时安装说明仍可读 |
| **管理员** | 管理端入口可登录；与 Portal 静态版本一致（无串用旧 admin bundle）；审计/模板审核等烟雾通过 |
| **旧客户端** | 指向本 releases 基址的上一版桌面仍能读更新清单或失败可理解；不因本次静态切换而误装错误架构包 |

记录每个平台公开 URL ↔ 文件名 ↔ SHA-256，附候选 Git SHA。

### 5.5 静态回滚 N → N+1 → N

1. **N**：当前生产 Portal + releases 快照（卷备份或对象副本 + 清单哈希）。  
2. **N+1**：装载新 Portal build 与新 releases 目录；按 5.4 复验。  
3. **回滚 N**：恢复卷内容或切换 Caddy 指向的上一快照；再验访客下载页与旧客户端一次。  

要求：回滚后访客不再拿到 N+1 独有包（或清单不再宣称其 `available`）；缓存（CDN/浏览器）有失效或版本化路径策略。本演练关闭 R09；与 PostgreSQL DR（上文 §2–§3）相互独立，但同一次大版本发布建议都做。
