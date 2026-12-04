# Batch-2 官方模板（每画像 +5）创建 / 串行容器冒烟结论

日期：2026-12-03  
工作目录：`~/wpmmcc-projects-batch2-create-only/`  
报告：`create-only-results.json`、`compose-config-only-results.json`、`env-serial-results.json`

## 交付物

- 新增 30 个 compose-first 功能型官方模板（六画像各 5），总计官方模板 **45**
- 模块：`crates/pm-engine/src/official_templates_batch2.rs`（由 `scripts/codegen/gen_official_templates_batch2.py` 生成）
- 创建后靠 `workspace.toml` + `deploy/docker-compose.yml` 启栈，不依赖 Agent 再搭
- 契约：`provider = podman-compose`、`compose_file`、动态 `health_url`（`{{port}}`）、离线 `scripts/check_stack.py`、密钥防火墙

## 测试结果（未同时创建模板与跑容器）

| 阶段 | 结果 |
| --- | --- |
| 单元测试 `official_templates`（含 batch2 API/协议契约） | **PASS** |
| create-only（`template official-use`） | **30/30 PASS** |
| `docker compose config` | **30/30 PASS** |
| 串行 `env up` 冒烟（修复后复测） | **30/30 PASS** |

## 已修复的测试缺陷

1. **MinIO 镜像**：`minio/minio` / `bitnami/minio` 不可拉 → `bitnamilegacy/minio:2024.12.18-debian-12-r1`
2. **n8n**：错误数据目录导致 `EACCES`；`N8N_HOST` 误用为 bind 地址；改为 `N8N_USER_FOLDER=/files` + `user: 0:0`（避免 `/home/` 触发打包防火墙）
3. **pgweb**：`command` 重复 `pgweb` 导致重启；改为 flags-only + `PGWEB_DATABASE_URL`
4. **PostgREST / Supabase-lite**：`GRANT anon TO authenticator`；复测时 `-v` 清旧卷
5. **Zigbee2MQTT**：无硬件时用 nginx HTTP health 平面；z2m 放入 `dongle` profile
6. **BookStack**：有效 Laravel `APP_KEY`（`base64:` + 32 bytes）
7. **env.control RESOURCE_BUSY**：CLI `dispatch_with_wait` + operation poll
8. **DevLocal 密钥自动预配**：禁止把随机 token 填进 `*_URL`/`*_URI`；改为从 `.env` 导入 / 由密码合成连接串；`APP_KEY` 生成合法 base64 密钥

## 磁盘 / 镜像

- 主机 Data 可用约 **88Gi**；Colima 根盘约 **17Gi** 可用
- 已删除未使用镜像（如 `postgres:16-alpine`/`mariadb:10.6` 闲置层、重复 legacy MinIO）
- 测试后建议：`docker image prune`（勿动 greenpng/ubuntu-sync 在用卷）

## 画像覆盖（batch-2）

- web：Ghost / Drupal / Wiki.js / BookStack / NocoDB  
- script：MinIO / Postgres-jobs / RabbitMQ / Meilisearch / n8n  
- ai-llm：Chroma / Weaviate / Typesense / Redis Stack / Flowise  
- monorepo：Umami / Listmonk / Metabase / Appsmith / Grafana+Loki  
- app：PocketBase / Supabase-lite / Hasura / PostgREST / SurrealDB  
- hardware：Node-RED / Zigbee2MQTT / Influx+Telegraf / Home Assistant / MQTT+Grafana
