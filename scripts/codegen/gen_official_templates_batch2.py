#!/usr/bin/env python3
"""Generate crates/pm-engine/src/official_templates_batch2.rs (30 compose-first templates)."""
from __future__ import annotations

from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "crates/pm-engine/src/official_templates_batch2.rs"


def esc(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def rust_raw(s: str) -> str:
    hashes = "#"
    while f'r{hashes}"' in s or f'"{hashes}' in s:
        hashes += "#"
    return f'r{hashes}"{s}"{hashes}'


def check_py(name: str) -> str:
    return f'''#!/usr/bin/env python3
"""Offline stack self-check for {name} (no containers required)."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
compose = root / "deploy" / "docker-compose.yml"
readme = root / "README.md"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args()
    ok = compose.is_file() and readme.is_file() and "services:" in compose.read_text(encoding="utf-8")
    print(json.dumps({{
        "ok": ok,
        "template": "{name}",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{{{project_slug}}}}",
    }}, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
'''


def workspace(profile: str, port: int, health: str, label: str) -> str:
    # offline-check uses port+90 to avoid colliding with secondary published ports
    return f'''schema_version = "1.0"
profile = "{profile}"

[[services]]
id = "stack"
label = "{label}"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = {port}
health_url = "{health}"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = {port + 90}
start_cmd = "python3 scripts/check_stack.py --port {{{{port}}}}"
health_url = "http://127.0.0.1:{{{{port}}}}/"
optional = true

[services.runtimes]
python = "3.12"
'''


def run_json() -> str:
    return '''{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "stack_check",
      "label": "离线校验 Compose / README（无需 Docker）",
      "description": "验证模板自带编排与说明完整，容器启动在 env up 阶段执行",
      "command": "python3 scripts/check_stack.py --port 0",
      "inputs": [],
      "smoke_command": "python3 scripts/check_stack.py --port 0"
    }
  ]
}
'''


def readme(title: str, upstream: str, notes: str) -> str:
    return f'''# {{{{project_name}}}} · {title}

上游参考：{upstream}

## 能力
{notes}

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
'''


def env_example(name: str, keys: list[str]) -> str:
    lines = [
        f"# {name} — secrets via OS Keyring / env (do not commit real values)",
        "APP_ENV=development",
    ]
    for k in keys:
        if k == "PUBLIC_URL":
            lines += ["# 独立运行时填写完整访问地址；桌面本机运行使用当前端口租约。", "PUBLIC_URL="]
        else:
            lines.append(f'{k}=\"\"')
    return "\n".join(lines) + "\n"


# Tuple: id, name, profile, category, desc, tags, port, health, compose, upstream, notes, env_keys, extra_files
# extra_files: list[(relpath, body)]
TEMPLATES: list[tuple] = []

# ---- WEB (5) — avoid duplicating existing wordpress / headless(Directus) ----
TEMPLATES += [
(
"official-web-ghost-cms", "Ghost 博客 CMS（MySQL）", "web", "cms",
"Ghost 5 + MySQL 8 官方镜像编排，开箱可建站的博客/CMS 模板。",
["web", "cms", "ghost", "mysql", "free"],
18400, "http://127.0.0.1:{{port}}/",
'''services:
  ghost:
    image: docker.io/library/ghost:5-alpine
    restart: unless-stopped
    depends_on:
      db:
        condition: service_healthy
    environment:
      url: ${PUBLIC_URL:?configure PUBLIC_URL}
      database__client: mysql
      database__connection__host: db
      database__connection__user: ghost
      database__connection__password: ${GHOST_DB_PASS:?configure GHOST_DB_PASS}
      database__connection__database: ghost
    ports:
      - "${WPMMCC_PORT_STACK:-18400}:2368"
  db:
    image: docker.io/library/mysql:8.4
    restart: unless-stopped
    environment:
      MYSQL_DATABASE: ghost
      MYSQL_USER: ghost
      MYSQL_PASSWORD: ${GHOST_DB_PASS:?configure GHOST_DB_PASS}
      MYSQL_ROOT_PASSWORD: ${GHOST_DB_ROOT_PASS:?configure GHOST_DB_ROOT_PASS}
    volumes:
      - ghost_mysql:/var/lib/mysql
    healthcheck:
      test: ["CMD", "mysqladmin", "ping", "-h", "127.0.0.1", "-uroot", "-p$$MYSQL_ROOT_PASSWORD"]
      interval: 5s
      timeout: 5s
      retries: 20
volumes:
  ghost_mysql:
''',
"https://github.com/TryGhost/Ghost",
"- 完整 Ghost 管理后台与主题\n- MySQL 持久化\n- 适合内容站 / 博客\n- 独立运行 Compose 时必须提供 `PUBLIC_URL` 完整站点地址；不沿用桌面预览地址。",
["PUBLIC_URL", "GHOST_DB_PASS", "GHOST_DB_ROOT_PASS"],
[],
),
(
"official-web-drupal-cms", "Drupal CMS（MariaDB）", "web", "cms",
"Drupal 11 + MariaDB 官方镜像，企业级 CMS / 内容站起步包。",
["web", "cms", "drupal", "mariadb", "free"],
18410, "http://127.0.0.1:{{port}}/",
'''services:
  drupal:
    image: docker.io/library/drupal:11-apache
    restart: unless-stopped
    depends_on:
      db:
        condition: service_healthy
    environment:
      DRUPAL_DATABASE_HOST: db
      DRUPAL_DATABASE_PORT: 3306
      DRUPAL_DATABASE_NAME: drupal
      DRUPAL_DATABASE_USERNAME: drupal
      DRUPAL_DATABASE_PASSWORD: ${DRUPAL_DB_PASS:?configure DRUPAL_DB_PASS}
    ports:
      - "${WPMMCC_PORT_STACK:-18410}:80"
    volumes:
      - drupal_sites:/var/www/html/sites
  db:
    image: docker.io/library/mariadb:11
    restart: unless-stopped
    environment:
      MYSQL_DATABASE: drupal
      MYSQL_USER: drupal
      MYSQL_PASSWORD: ${DRUPAL_DB_PASS:?configure DRUPAL_DB_PASS}
      MYSQL_ROOT_PASSWORD: ${DRUPAL_DB_ROOT_PASS:?configure DRUPAL_DB_ROOT_PASS}
    volumes:
      - drupal_db:/var/lib/mysql
    healthcheck:
      test: ["CMD", "healthcheck.sh", "--su-mysql", "--connect", "--innodb_initialized"]
      interval: 5s
      timeout: 5s
      retries: 20
volumes:
  drupal_sites:
  drupal_db:
''',
"https://github.com/drupal/drupal",
"- 企业 CMS\n- 模块生态\n- MariaDB 持久化",
["DRUPAL_DB_PASS", "DRUPAL_DB_ROOT_PASS"],
[],
),
(
"official-web-wikijs", "Wiki.js 知识库（Postgres）", "web", "docs",
"Wiki.js 2 + PostgreSQL，开源团队知识库 / 文档站。",
["web", "wiki", "docs", "postgres", "free"],
18420, "http://127.0.0.1:{{port}}/",
'''services:
  wiki:
    image: docker.io/requarks/wiki:2
    restart: unless-stopped
    depends_on:
      db:
        condition: service_healthy
    environment:
      DB_TYPE: postgres
      DB_HOST: db
      DB_PORT: 5432
      DB_USER: wikijs
      DB_PASS: ${WIKI_DB_PASS:?configure WIKI_DB_PASS}
      DB_NAME: wiki
    ports:
      - "${WPMMCC_PORT_STACK:-18420}:3000"
  db:
    image: docker.io/library/postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: wiki
      POSTGRES_USER: wikijs
      POSTGRES_PASSWORD: ${WIKI_DB_PASS:?configure WIKI_DB_PASS}
    volumes:
      - wikijs_pg:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U wikijs -d wiki"]
      interval: 5s
      timeout: 5s
      retries: 20
volumes:
  wikijs_pg:
''',
"https://github.com/requarks/wiki",
"- Markdown 知识库\n- 多存储后端\n- 适合内部文档",
["WIKI_DB_PASS"],
[],
),
(
"official-web-bookstack", "BookStack 文档 CMS（MariaDB）", "web", "cms",
"BookStack + MariaDB，书籍式文档 CMS。",
["web", "cms", "bookstack", "mariadb", "free"],
18430, "http://127.0.0.1:{{port}}/",
'''services:
  bookstack:
    image: lscr.io/linuxserver/bookstack:version-v25.05.1
    restart: unless-stopped
    depends_on:
      db:
        condition: service_healthy
    environment:
      PUID: 1000
      PGID: 1000
      APP_URL: ${PUBLIC_URL:?configure PUBLIC_URL}
      APP_KEY: ${BOOKSTACK_APP_KEY:?configure BOOKSTACK_APP_KEY}
      DB_HOST: db
      DB_PORT: 3306
      DB_USERNAME: bookstack
      DB_PASSWORD: ${BOOKSTACK_DB_PASS:?configure BOOKSTACK_DB_PASS}
      DB_DATABASE: bookstack
    ports:
      - "${WPMMCC_PORT_STACK:-18430}:80"
    volumes:
      - bookstack_data:/config
  db:
    image: docker.io/library/mariadb:11
    restart: unless-stopped
    environment:
      MYSQL_DATABASE: bookstack
      MYSQL_USER: bookstack
      MYSQL_PASSWORD: ${BOOKSTACK_DB_PASS:?configure BOOKSTACK_DB_PASS}
      MYSQL_ROOT_PASSWORD: ${BOOKSTACK_DB_ROOT_PASS:?configure BOOKSTACK_DB_ROOT_PASS}
    volumes:
      - bookstack_db:/var/lib/mysql
    healthcheck:
      test: ["CMD", "healthcheck.sh", "--su-mysql", "--connect", "--innodb_initialized"]
      interval: 5s
      timeout: 5s
      retries: 20
volumes:
  bookstack_data:
  bookstack_db:
''',
"https://github.com/BookStackApp/BookStack",
"- 书籍/章节结构\n- 权限与搜索\n- 企业文档站\n- 独立运行 Compose 时必须提供 `PUBLIC_URL` 完整站点地址；不沿用桌面预览地址。",
["PUBLIC_URL", "BOOKSTACK_DB_PASS", "BOOKSTACK_DB_ROOT_PASS", "BOOKSTACK_APP_KEY"],
[],
),
(
"official-web-nocodb", "NocoDB 智能表格（Postgres）", "web", "data-app",
"NocoDB + PostgreSQL，开源 Airtable 替代，数据库转电子表格应用。",
["web", "nocodb", "postgres", "spreadsheet", "free"],
18440, "http://127.0.0.1:{{port}}/",
'''services:
  nocodb:
    image: docker.io/nocodb/nocodb:0.258.0
    restart: unless-stopped
    depends_on:
      db:
        condition: service_healthy
    environment:
      NC_DB: "pg://db:5432?u=nocodb&p=${NOCODB_DB_PASS:?configure NOCODB_DB_PASS}&d=nocodb"
      NC_AUTH_JWT_SECRET: ${NOCODB_JWT:?configure NOCODB_JWT}
    ports:
      - "${WPMMCC_PORT_STACK:-18440}:8080"
  db:
    image: docker.io/library/postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: nocodb
      POSTGRES_USER: nocodb
      POSTGRES_PASSWORD: ${NOCODB_DB_PASS:?configure NOCODB_DB_PASS}
    volumes:
      - nocodb_pg:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U nocodb -d nocodb"]
      interval: 5s
      timeout: 5s
      retries: 20
volumes:
  nocodb_pg:
''',
"https://github.com/nocodb/nocodb",
"- 无代码表格 UI\n- REST API\n- 适合运营数据台",
["NOCODB_DB_PASS", "NOCODB_JWT"],
[],
),
]

# ---- SCRIPT (5) ----
JOBS_SQL = """CREATE TABLE IF NOT EXISTS jobs (
  id BIGSERIAL PRIMARY KEY,
  payload JSONB NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"""

TEMPLATES += [
(
"official-script-minio-objects", "MinIO 对象存储批处理", "script", "storage",
"MinIO S3 兼容对象存储 + Python 离线校验，适合批处理落盘与工件归档。",
["script", "minio", "s3", "batch", "free"],
18450, "http://127.0.0.1:{{port}}/minio/health/live",
'''services:
  minio:
    # docker.io/minio/minio and bitnami/minio are gated; bitnamilegacy remains publicly pullable.
    image: docker.io/bitnamilegacy/minio:2024.12.18-debian-12-r1
    restart: unless-stopped
    environment:
      MINIO_ROOT_USER: ${MINIO_ROOT_USER:-minioadmin}
      MINIO_ROOT_PASSWORD: ${MINIO_ROOT_PASSWORD:?configure MINIO_ROOT_PASSWORD}
      MINIO_CONSOLE_PORT_NUMBER: 9001
    ports:
      - "${WPMMCC_PORT_STACK:-18450}:9000"
      - "${WPMMCC_PORT_STACK_CONSOLE:-18650}:9001"
    volumes:
      - minio_data:/bitnami/minio/data
    healthcheck:
      test: ["CMD", "curl", "-f", "http://127.0.0.1:9000/minio/health/live"]
      interval: 5s
      timeout: 5s
      retries: 20
volumes:
  minio_data:
''',
"https://github.com/minio/minio",
"- S3 API\n- Console\n- 批处理工件桶",
["MINIO_ROOT_USER", "MINIO_ROOT_PASSWORD"],
[],
),
(
"official-script-postgres-jobs", "Postgres 任务库 + Worker", "script", "data-etl",
"PostgreSQL 16 任务表 + pgweb 健康入口 + Python worker 脚本。",
["script", "postgres", "jobs", "etl", "free"],
18455, "http://127.0.0.1:{{port}}/",
'''services:
  db:
    image: docker.io/library/postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: jobs
      POSTGRES_USER: jobs
      POSTGRES_PASSWORD: ${JOBS_DB_PASS:?configure JOBS_DB_PASS}
    volumes:
      - jobs_pg:/var/lib/postgresql/data
      - ../sql/init.sql:/docker-entrypoint-initdb.d/init.sql:ro
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U jobs -d jobs"]
      interval: 5s
      timeout: 5s
      retries: 20
  pgweb:
    image: docker.io/sosedoff/pgweb:0.16.2
    restart: unless-stopped
    depends_on:
      db:
        condition: service_healthy
    environment:
      # Full URL kept in env (never embed user:password@ in template files — secret firewall)
      PGWEB_DATABASE_URL: ${JOBS_DATABASE_URL:?configure JOBS_DATABASE_URL}
    # Image ENTRYPOINT is already `pgweb`; only pass flags (avoid `pgweb pgweb ...`).
    command: ["--bind=0.0.0.0", "--listen=8081"]
    ports:
      - "${WPMMCC_PORT_STACK:-18455}:8081"
volumes:
  jobs_pg:
''',
"https://www.postgresql.org/",
"- jobs 表初始化\n- worker 离线可跑\n- 适合 ETL 调度",
["JOBS_DB_PASS", "JOBS_DATABASE_URL"],
[
("sql/init.sql", JOBS_SQL),
("src/worker_sample.py", 'print({"ok": True, "hint": "connect DATABASE_URL and claim jobs"})\n'),
],
),
(
"official-script-rabbitmq-worker", "RabbitMQ 消息工人", "script", "messaging",
"RabbitMQ 管理镜像 + Python 发布/消费示例，消息驱动批处理。",
["script", "rabbitmq", "queue", "worker", "free"],
18460, "http://127.0.0.1:{{port}}/",
'''services:
  rabbitmq:
    image: docker.io/library/rabbitmq:3.13-management-alpine
    restart: unless-stopped
    environment:
      RABBITMQ_DEFAULT_USER: ${RABBITMQ_USER:-wpmmcc}
      RABBITMQ_DEFAULT_PASS: ${RABBITMQ_PASS:?configure RABBITMQ_PASS}
    ports:
      - "${WPMMCC_PORT_STACK:-18460}:15672"
      - "${WPMMCC_PORT_AMQP:-18640}:5672"
    healthcheck:
      test: ["CMD", "rabbitmq-diagnostics", "-q", "ping"]
      interval: 5s
      timeout: 5s
      retries: 20
''',
"https://github.com/rabbitmq/rabbitmq-server",
"- Management UI\n- AMQP\n- 工人脚本样例",
["RABBITMQ_USER", "RABBITMQ_PASS"],
[
("src/publish_sample.py", 'print({"ok": True, "hint": "publish to amqp when stack is up"})\n'),
],
),
(
"official-script-meilisearch-index", "Meilisearch 索引批处理", "script", "search",
"Meilisearch 全文检索引擎 + 样例索引脚本。",
["script", "meilisearch", "search", "index", "free"],
18465, "http://127.0.0.1:{{port}}/health",
'''services:
  meilisearch:
    image: docker.io/getmeili/meilisearch:v1.12
    restart: unless-stopped
    environment:
      MEILI_ENV: development
      MEILI_MASTER_KEY: ${MEILI_MASTER_KEY:?configure MEILI_MASTER_KEY}
    ports:
      - "${WPMMCC_PORT_STACK:-18465}:7700"
    volumes:
      - meili_data:/meili_data
    healthcheck:
      test: ["CMD", "wget", "-q", "-O", "-", "http://127.0.0.1:7700/health"]
      interval: 5s
      timeout: 5s
      retries: 20
volumes:
  meili_data:
''',
"https://github.com/meilisearch/meilisearch",
"- 即时搜索 API\n- 批量子文档导入\n- 轻量",
["MEILI_MASTER_KEY"],
[
("src/index_sample.py", 'print({"ok": True, "hint": "POST documents to Meilisearch when stack is up"})\n'),
],
),
(
"official-script-n8n-workflows", "n8n 工作流自动化", "script", "automation",
"n8n 工作流引擎官方镜像，可视化自动化与 webhook 批处理。",
["script", "n8n", "automation", "workflow", "free"],
18470, "http://127.0.0.1:{{port}}/healthz",
'''services:
  n8n:
    image: docker.io/n8nio/n8n:1.72.1
    restart: unless-stopped
    environment:
      # N8N_HOST is the public hostname (not bind addr). Listen on all interfaces separately.
      N8N_HOST: ${N8N_HOST:-localhost}
      N8N_PORT: 5678
      N8N_LISTEN_ADDRESS: 0.0.0.0
      N8N_PROTOCOL: ${N8N_PROTOCOL:-http}
      N8N_EDITOR_BASE_URL: ${PUBLIC_URL:?configure PUBLIC_URL}
      WEBHOOK_URL: ${PUBLIC_URL:?configure PUBLIC_URL}
      GENERIC_TIMEZONE: Asia/Shanghai
      # Keep workflow state in the project-owned named volume.
      N8N_USER_FOLDER: /files
    ports:
      - "${WPMMCC_PORT_STACK:-18470}:5678"
    # node user cannot mkdir on a fresh named volume without chown; root is OK for smoke templates.
    user: "0:0"
    volumes:
      - n8n_data:/files
volumes:
  n8n_data:
''',
"https://github.com/n8n-io/n8n",
"- 可视化工作流\n- Webhook\n- 适合集成批跑\n- 独立运行 Compose 时必须提供 `PUBLIC_URL` 完整访问地址；如通过反向代理访问，也请核对 `N8N_HOST` 和 `N8N_PROTOCOL`。",
["PUBLIC_URL"],
[],
),
]

# ---- AI-LLM (5) — avoid duplicating existing Qdrant RAG ----
TEMPLATES += [
(
"official-ai-chromadb", "ChromaDB 向量库", "ai-llm", "vector-db",
"Chroma 向量数据库服务，RAG 起步向量层。",
["ai-llm", "chromadb", "rag", "vector", "free"],
18475, "http://127.0.0.1:{{port}}/api/v1/heartbeat",
'''services:
  chromadb:
    image: docker.io/chromadb/chroma:0.5.23
    restart: unless-stopped
    environment:
      IS_PERSISTENT: "TRUE"
      ANONYMIZED_TELEMETRY: "FALSE"
    ports:
      - "${WPMMCC_PORT_STACK:-18475}:8000"
    volumes:
      - chroma_data:/chroma/chroma
volumes:
  chroma_data:
''',
"https://github.com/chroma-core/chroma",
"- 向量 CRUD API\n- 本地持久化\n- RAG 底座",
[],
[],
),
(
"official-ai-weaviate", "Weaviate 向量搜索", "ai-llm", "vector-db",
"Weaviate 向量搜索引擎，支持混合检索。",
["ai-llm", "weaviate", "rag", "vector", "free"],
18480, "http://127.0.0.1:{{port}}/v1/.well-known/ready",
'''services:
  weaviate:
    image: cr.weaviate.io/semitechnologies/weaviate:1.27.6
    restart: unless-stopped
    environment:
      QUERY_DEFAULTS_LIMIT: 25
      AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED: "true"
      PERSISTENCE_DATA_PATH: /var/lib/weaviate
      DEFAULT_VECTORIZER_MODULE: none
      CLUSTER_HOSTNAME: node1
    ports:
      - "${WPMMCC_PORT_STACK:-18480}:8080"
    volumes:
      - weaviate_data:/var/lib/weaviate
volumes:
  weaviate_data:
''',
"https://github.com/weaviate/weaviate",
"- 混合检索\n- GraphQL/REST\n- RAG 知识库",
[],
[],
),
(
"official-ai-typesense", "Typesense 检索 / RAG 前置", "ai-llm", "search-rag",
"Typesense 低延迟检索引擎，适合 RAG 前置索引层。",
["ai-llm", "typesense", "rag", "search", "free"],
18485, "http://127.0.0.1:{{port}}/health",
'''services:
  typesense:
    image: docker.io/typesense/typesense:27.1
    restart: unless-stopped
    command: "--data-dir /data --api-key=${TYPESENSE_API_KEY:?configure TYPESENSE_API_KEY} --enable-cors"
    ports:
      - "${WPMMCC_PORT_STACK:-18485}:8108"
    volumes:
      - typesense_data:/data
volumes:
  typesense_data:
''',
"https://github.com/typesense/typesense",
"- 低延迟检索\n- 文档索引\n- 可与 LLM 编排组合",
["TYPESENSE_API_KEY"],
[],
),
(
"official-ai-redis-stack", "Redis Stack 搜索/向量", "ai-llm", "vector-db",
"Redis Stack（Search + JSON）+ RedisInsight HTTP 健康入口。",
["ai-llm", "redis", "search", "vector", "free"],
18490, "http://127.0.0.1:{{port}}/",
'''services:
  redis-stack:
    image: docker.io/redis/redis-stack-server:7.4.0-v1
    restart: unless-stopped
    volumes:
      - redis_stack:/data
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 5s
      timeout: 3s
      retries: 20
  redis-insight:
    image: docker.io/redis/redisinsight:2.66
    restart: unless-stopped
    depends_on:
      - redis-stack
    ports:
      - "${WPMMCC_PORT_STACK:-18490}:5540"
volumes:
  redis_stack:
''',
"https://github.com/redis-stack/redis-stack",
"- RediSearch\n- JSON\n- 向量字段扩展",
[],
[],
),
(
"official-ai-flowise", "Flowise LLM 编排 UI", "ai-llm", "llm-ops",
"Flowise 可视化 LLM 编排（含 SQLite 数据卷），低代码 Agent 流。",
["ai-llm", "flowise", "llmops", "rag", "free"],
18495, "http://127.0.0.1:{{port}}/",
'''services:
  flowise:
    image: docker.io/flowiseai/flowise:2.1.3
    restart: unless-stopped
    environment:
      PORT: 3000
      FLOWISE_USERNAME: ${FLOWISE_USER:-admin}
      FLOWISE_PASSWORD: ${FLOWISE_PASS:?configure FLOWISE_PASS}
    ports:
      - "${WPMMCC_PORT_STACK:-18495}:3000"
    volumes:
      - flowise_data:/root/.flowise
volumes:
  flowise_data:
''',
"https://github.com/FlowiseAI/Flowise",
"- 拖拽式 LLM 流\n- 本地持久化\n- 适合 RAG 原型",
["FLOWISE_USER", "FLOWISE_PASS"],
[],
),
]

# ---- MONOREPO (5) ----
TEMPLATES += [
(
"official-monorepo-umami", "Umami 分析栈（Postgres）", "monorepo", "analytics",
"Umami 开源分析 + PostgreSQL，前后端一体站点分析栈。",
["monorepo", "umami", "analytics", "postgres", "free"],
18500, "http://127.0.0.1:{{port}}/",
'''services:
  umami:
    image: ghcr.io/umami-software/umami:postgresql-latest
    restart: unless-stopped
    depends_on:
      db:
        condition: service_healthy
    environment:
      DATABASE_URL: ${UMAMI_DATABASE_URL:?configure UMAMI_DATABASE_URL}
      APP_SECRET: ${UMAMI_APP_SECRET:?configure UMAMI_APP_SECRET}
    ports:
      - "${WPMMCC_PORT_STACK:-18500}:3000"
  db:
    image: docker.io/library/postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: umami
      POSTGRES_USER: umami
      POSTGRES_PASSWORD: ${UMAMI_DB_PASS:?configure UMAMI_DB_PASS}
    volumes:
      - umami_pg:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U umami -d umami"]
      interval: 5s
      timeout: 5s
      retries: 20
volumes:
  umami_pg:
''',
"https://github.com/umami-software/umami",
"- 隐私友好分析\n- 多站点\n- Postgres",
["UMAMI_DB_PASS", "UMAMI_DATABASE_URL", "UMAMI_APP_SECRET"],
[],
),
(
"official-monorepo-listmonk", "Listmonk 邮件订阅栈", "monorepo", "growth",
"Listmonk + PostgreSQL，自托管 Newsletter / 邮件列表全栈。",
["monorepo", "listmonk", "email", "postgres", "free"],
18505, "http://127.0.0.1:{{port}}/",
'''services:
  listmonk:
    image: docker.io/listmonk/listmonk:v4.1.0
    restart: unless-stopped
    depends_on:
      db:
        condition: service_healthy
    command: [sh, -c, "./listmonk --install --idempotent --yes && ./listmonk --upgrade --yes && ./listmonk"]
    environment:
      LISTMONK_app__address: 0.0.0.0:9000
      LISTMONK_db__host: db
      LISTMONK_db__port: 5432
      LISTMONK_db__user: listmonk
      LISTMONK_db__password: ${LISTMONK_DB_PASS:?configure LISTMONK_DB_PASS}
      LISTMONK_db__database: listmonk
      LISTMONK_db__ssl_mode: disable
    ports:
      - "${WPMMCC_PORT_STACK:-18505}:9000"
  db:
    image: docker.io/library/postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: listmonk
      POSTGRES_USER: listmonk
      POSTGRES_PASSWORD: ${LISTMONK_DB_PASS:?configure LISTMONK_DB_PASS}
    volumes:
      - listmonk_pg:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U listmonk -d listmonk"]
      interval: 5s
      timeout: 5s
      retries: 20
volumes:
  listmonk_pg:
''',
"https://github.com/knadh/listmonk",
"- 订阅列表\n- 活动邮件\n- 管理后台",
["LISTMONK_DB_PASS"],
[],
),
(
"official-monorepo-metabase", "Metabase 分析仓（Postgres）", "monorepo", "bi",
"Metabase + PostgreSQL，开源 BI 问数栈。",
["monorepo", "metabase", "bi", "postgres", "free"],
18510, "http://127.0.0.1:{{port}}/api/health",
'''services:
  metabase:
    image: docker.io/metabase/metabase:v0.51.2
    restart: unless-stopped
    depends_on:
      db:
        condition: service_healthy
    environment:
      MB_DB_TYPE: postgres
      MB_DB_DBNAME: metabase
      MB_DB_PORT: 5432
      MB_DB_USER: metabase
      MB_DB_PASS: ${METABASE_DB_PASS:?configure METABASE_DB_PASS}
      MB_DB_HOST: db
    ports:
      - "${WPMMCC_PORT_STACK:-18510}:3000"
  db:
    image: docker.io/library/postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: metabase
      POSTGRES_USER: metabase
      POSTGRES_PASSWORD: ${METABASE_DB_PASS:?configure METABASE_DB_PASS}
    volumes:
      - metabase_pg:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U metabase -d metabase"]
      interval: 5s
      timeout: 5s
      retries: 20
volumes:
  metabase_pg:
''',
"https://github.com/metabase/metabase",
"- 仪表盘\n- SQL 问数\n- 嵌入报表",
["METABASE_DB_PASS"],
[],
),
(
"official-monorepo-appsmith", "Appsmith 低代码后台", "monorepo", "lowcode",
"Appsmith 低代码内部工具平台（官方 compose 精简）。",
["monorepo", "appsmith", "lowcode", "internal-tools", "free"],
18515, "http://127.0.0.1:{{port}}/",
'''services:
  appsmith:
    image: docker.io/appsmith/appsmith-ce:v1.51
    restart: unless-stopped
    ports:
      - "${WPMMCC_PORT_STACK:-18515}:80"
    volumes:
      - appsmith_stacks:/appsmith-stacks
    environment:
      APPSMITH_ENCRYPTION_PASSWORD: ${APPSMITH_ENCRYPTION_PASSWORD:?configure APPSMITH_ENCRYPTION_PASSWORD}
      APPSMITH_ENCRYPTION_SALT: ${APPSMITH_ENCRYPTION_SALT:?configure APPSMITH_ENCRYPTION_SALT}
volumes:
  appsmith_stacks:
''',
"https://github.com/appsmithorg/appsmith",
"- 内部管理台\n- 数据源连接\n- 低代码 UI",
["APPSMITH_ENCRYPTION_PASSWORD", "APPSMITH_ENCRYPTION_SALT"],
[],
),
(
"official-monorepo-grafana-loki", "Grafana + Loki 可观测栈", "monorepo", "observability",
"Grafana + Loki 本地可观测性栈（compose-first）。",
["monorepo", "grafana", "loki", "observability", "free"],
18520, "http://127.0.0.1:{{port}}/api/health",
'''services:
  grafana:
    image: docker.io/grafana/grafana:11.3.1
    restart: unless-stopped
    ports:
      - "${WPMMCC_PORT_STACK:-18520}:3000"
    environment:
      GF_SECURITY_ADMIN_PASSWORD: ${GRAFANA_ADMIN_PASS:?configure GRAFANA_ADMIN_PASS}
    volumes:
      - grafana_data:/var/lib/grafana
    depends_on:
      - loki
  loki:
    image: docker.io/grafana/loki:3.2.1
    restart: unless-stopped
    command: -config.file=/etc/loki/local-config.yaml
    ports:
      - "${WPMMCC_PORT_LOKI:-18610}:3100"
volumes:
  grafana_data:
''',
"https://github.com/grafana/grafana",
"- 仪表盘\n- 日志聚合\n- 本地可观测",
["GRAFANA_ADMIN_PASS"],
[],
),
]

# ---- APP (5) ----
POSTGREST_SQL = """DO $$ BEGIN
  CREATE ROLE anon NOLOGIN;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;
CREATE TABLE IF NOT EXISTS items (id SERIAL PRIMARY KEY, name TEXT NOT NULL);
GRANT USAGE ON SCHEMA public TO anon;
GRANT SELECT ON items TO anon;
-- PostgREST connects as authenticator then SET ROLE anon (required to avoid HTTP 503).
DO $$ BEGIN
  GRANT anon TO CURRENT_USER;
EXCEPTION WHEN OTHERS THEN NULL;
END $$;
"""

TEMPLATES += [
(
"official-app-pocketbase", "PocketBase 移动/桌面后端", "app", "baas",
"PocketBase 单文件 BaaS（SQLite），适合移动/桌面客户端后端。",
["app", "pocketbase", "baas", "sqlite", "free"],
18525, "http://127.0.0.1:{{port}}/api/health",
'''services:
  pocketbase:
    image: ghcr.io/muchobien/pocketbase:0.22.27
    restart: unless-stopped
    ports:
      - "${WPMMCC_PORT_STACK:-18525}:8090"
    volumes:
      - pb_data:/pb_data
    healthcheck:
      test: ["CMD", "wget", "--no-verbose", "--tries=1", "--spider", "http://127.0.0.1:8090/api/health"]
      interval: 10s
      timeout: 5s
      retries: 12
volumes:
  pb_data:
''',
"https://github.com/pocketbase/pocketbase",
"- Auth/Realtime/Files\n- Admin UI\n- 移动端友好",
[],
[],
),
(
"official-app-supabase-lite", "Supabase 精简栈（Postgres + Kong）", "app", "baas",
"Postgres + PostgREST + Kong 网关的精简自托管后端体验（对标 Supabase 核心路径）。",
["app", "supabase", "postgres", "baas", "free"],
18530, "http://127.0.0.1:{{port}}/",
'''services:
  kong:
    image: docker.io/kong:2.8.1
    restart: unless-stopped
    depends_on:
      rest:
        condition: service_started
    environment:
      KONG_DATABASE: "off"
      KONG_DECLARATIVE_CONFIG: /var/lib/kong/kong.yml
      KONG_DNS_ORDER: LAST,A,CNAME
      KONG_PLUGINS: request-transformer,cors,key-auth,acl
    ports:
      - "${WPMMCC_PORT_STACK:-18530}:8000"
    volumes:
      - ../deploy/kong.yml:/var/lib/kong/kong.yml:ro
  rest:
    image: docker.io/postgrest/postgrest:v12.2.3
    restart: unless-stopped
    depends_on:
      db:
        condition: service_healthy
    environment:
      PGRST_DB_URI: ${SUPABASE_DB_URI:?configure SUPABASE_DB_URI}
      PGRST_DB_SCHEMAS: public
      PGRST_DB_ANON_ROLE: anon
      PGRST_SERVER_PORT: 3000
  db:
    image: docker.io/library/postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: app
      POSTGRES_USER: authenticator
      POSTGRES_PASSWORD: ${SUPABASE_DB_PASS:?configure SUPABASE_DB_PASS}
    volumes:
      - supabase_pg:/var/lib/postgresql/data
      - ../sql/init.sql:/docker-entrypoint-initdb.d/init.sql:ro
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U authenticator -d app"]
      interval: 5s
      timeout: 5s
      retries: 20
volumes:
  supabase_pg:
''',
"https://github.com/supabase/supabase",
"- Postgres + PostgREST\n- Kong 网关\n- 移动端友好 API",
["SUPABASE_DB_PASS", "SUPABASE_DB_URI"],
[
("sql/init.sql", POSTGREST_SQL),
("deploy/kong.yml", '''_format_version: "2.1"
services:
  - name: postgrest
    url: http://rest:3000/
    routes:
      - name: postgrest
        paths:
          - /
'''),
],
),
(
"official-app-hasura", "Hasura GraphQL 引擎", "app", "api",
"Hasura + PostgreSQL，即时 GraphQL API，适配合客户端。",
["app", "hasura", "graphql", "postgres", "free"],
18535, "http://127.0.0.1:{{port}}/healthz",
'''services:
  hasura:
    image: docker.io/hasura/graphql-engine:v2.42.0
    restart: unless-stopped
    depends_on:
      db:
        condition: service_healthy
    environment:
      HASURA_GRAPHQL_DATABASE_URL: ${HASURA_DATABASE_URL:?configure HASURA_DATABASE_URL}
      HASURA_GRAPHQL_ENABLE_CONSOLE: "true"
      HASURA_GRAPHQL_DEV_MODE: "true"
      HASURA_GRAPHQL_ADMIN_SECRET: ${HASURA_ADMIN_SECRET:?configure HASURA_ADMIN_SECRET}
    ports:
      - "${WPMMCC_PORT_STACK:-18535}:8080"
  db:
    image: docker.io/library/postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: hasura
      POSTGRES_USER: hasura
      POSTGRES_PASSWORD: ${HASURA_DB_PASS:?configure HASURA_DB_PASS}
    volumes:
      - hasura_pg:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U hasura -d hasura"]
      interval: 5s
      timeout: 5s
      retries: 20
volumes:
  hasura_pg:
''',
"https://github.com/hasura/graphql-engine",
"- GraphQL Console\n- 权限模型\n- 客户端友好",
["HASURA_DB_PASS", "HASURA_DATABASE_URL", "HASURA_ADMIN_SECRET"],
[],
),
(
"official-app-postgrest", "PostgREST 自动 API", "app", "api",
"PostgREST + PostgreSQL，表结构即 REST API。",
["app", "postgrest", "postgres", "rest", "free"],
18540, "http://127.0.0.1:{{port}}/",
'''services:
  rest:
    image: docker.io/postgrest/postgrest:v12.2.3
    restart: unless-stopped
    depends_on:
      db:
        condition: service_healthy
    environment:
      PGRST_DB_URI: ${PGRST_DB_URI:?configure PGRST_DB_URI}
      PGRST_DB_SCHEMAS: public
      PGRST_DB_ANON_ROLE: anon
      PGRST_SERVER_PORT: 3000
    ports:
      - "${WPMMCC_PORT_STACK:-18540}:3000"
  db:
    image: docker.io/library/postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: app
      POSTGRES_USER: authenticator
      POSTGRES_PASSWORD: ${PGRST_DB_PASS:?configure PGRST_DB_PASS}
    volumes:
      - postgrest_pg:/var/lib/postgresql/data
      - ../sql/init.sql:/docker-entrypoint-initdb.d/init.sql:ro
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U authenticator -d app"]
      interval: 5s
      timeout: 5s
      retries: 20
volumes:
  postgrest_pg:
''',
"https://github.com/PostgREST/postgrest",
"- 零后端代码 REST\n- schema 驱动\n- 移动/桌面客户端",
["PGRST_DB_PASS", "PGRST_DB_URI"],
[
("sql/init.sql", POSTGREST_SQL),
],
),
(
"official-app-surrealdb", "SurrealDB 多模型库", "app", "database",
"SurrealDB 多模型数据库服务，适合端侧同步原型。",
["app", "surrealdb", "database", "realtime", "free"],
18545, "http://127.0.0.1:{{port}}/health",
'''services:
  surrealdb:
    image: docker.io/surrealdb/surrealdb:v2.1.2
    restart: unless-stopped
    user: root
    command: start --log info --user root --pass ${SURREAL_PASS:?configure SURREAL_PASS} surrealkv:/data
    ports:
      - "${WPMMCC_PORT_STACK:-18545}:8000"
    volumes:
      - surreal_data:/data
    healthcheck:
      test: ["CMD", "curl", "-f", "http://127.0.0.1:8000/health"]
      interval: 5s
      timeout: 5s
      retries: 20
      start_period: 10s
volumes:
  surreal_data:
''',
"https://github.com/surrealdb/surrealdb",
"- 文档/图/关系\n- SQL-like\n- 实时订阅",
["SURREAL_PASS"],
[],
),
]

# ---- HARDWARE (5) ----
MOSQUITTO_CONF = """listener 1883
allow_anonymous true
"""

Z2M_YAML = """homeassistant: false
permit_join: false
mqtt:
  base_topic: zigbee2mqtt
  server: mqtt://mosquitto:1883
serial:
  port: /dev/ttyACM0
frontend:
  enabled: true
  port: 8080
"""

TELEGRAF_CONF = """[agent]
  interval = "10s"
  flush_interval = "10s"

[[outputs.influxdb_v2]]
  urls = ["http://influxdb:8086"]
  # Leave empty in scaffold; inject via env/OS Keyring at env-up time (secret firewall).
  token = ""
  organization = "wpmmcc"
  bucket = "telemetry"

[[inputs.cpu]]
  percpu = false
"""

TEMPLATES += [
(
"official-hardware-nodered", "Node-RED 物联网编排", "hardware", "iot",
"Node-RED 流程编排，传感器/MQTT 可视化自动化。",
["hardware", "nodered", "iot", "flow", "free"],
18550, "http://127.0.0.1:{{port}}/",
'''services:
  nodered:
    image: docker.io/nodered/node-red:4.0.5
    restart: unless-stopped
    ports:
      - "${WPMMCC_PORT_STACK:-18550}:1880"
    volumes:
      - nodered_data:/data
volumes:
  nodered_data:
''',
"https://github.com/node-red/node-red",
"- 拖拽流\n- MQTT 节点\n- 边缘自动化",
[],
[],
),
(
"official-hardware-zigbee2mqtt", "Zigbee2MQTT 桥", "hardware", "iot",
"Zigbee2MQTT + Mosquitto，Zigbee 设备桥接 MQTT（含 broker 健康入口）。",
["hardware", "zigbee2mqtt", "mqtt", "iot", "free"],
18555, "http://127.0.0.1:{{port}}/",
'''services:
  mosquitto:
    image: docker.io/library/eclipse-mosquitto:2
    restart: unless-stopped
    ports:
      - "${WPMMCC_PORT_MQTT:-18620}:1883"
    volumes:
      - ./mosquitto.conf:/mosquitto/config/mosquitto.conf:ro
  # HTTP health plane for template/env contract (MQTT itself is TCP-only).
  health:
    image: docker.io/library/nginx:1.27-alpine
    restart: unless-stopped
    ports:
      - "${WPMMCC_PORT_STACK:-18555}:80"
    volumes:
      - ./health-www:/usr/share/nginx/html:ro
  # Requires a real Zigbee adapter; enable with: docker compose --profile dongle up
  zigbee2mqtt:
    profiles: ["dongle"]
    image: docker.io/koenkk/zigbee2mqtt:1.42.0
    restart: unless-stopped
    depends_on:
      - mosquitto
    environment:
      TZ: Asia/Shanghai
    ports:
      - "${WPMMCC_PORT_Z2M_UI:-18621}:8080"
    volumes:
      - z2m_data:/app/data
      - ./zigbee2mqtt.yaml:/app/data/configuration.yaml
volumes:
  z2m_data:
''',
"https://github.com/Koenkk/zigbee2mqtt",
"- Zigbee 设备\n- MQTT 桥\n- 家居/工业传感",
[],
[
("deploy/mosquitto.conf", MOSQUITTO_CONF),
("deploy/zigbee2mqtt.yaml", Z2M_YAML),
("deploy/health-www/index.html", "<!doctype html><title>mqtt-ok</title><p>mqtt broker up</p>\n"),
],
),
(
"official-hardware-influx-telegraf", "InfluxDB + Telegraf 时序", "hardware", "telemetry",
"InfluxDB 2 + Telegraf，硬件遥测时序采集栈。",
["hardware", "influxdb", "telegraf", "telemetry", "free"],
18560, "http://127.0.0.1:{{port}}/health",
'''services:
  influxdb:
    image: docker.io/library/influxdb:2.7
    restart: unless-stopped
    environment:
      DOCKER_INFLUXDB_INIT_MODE: setup
      DOCKER_INFLUXDB_INIT_USERNAME: ${INFLUX_USER:-admin}
      DOCKER_INFLUXDB_INIT_PASSWORD: ${INFLUX_PASS:?configure INFLUX_PASS}
      DOCKER_INFLUXDB_INIT_ORG: wpmmcc
      DOCKER_INFLUXDB_INIT_BUCKET: telemetry
      DOCKER_INFLUXDB_INIT_ADMIN_TOKEN: ${INFLUX_TOKEN:?configure INFLUX_TOKEN}
    ports:
      - "${WPMMCC_PORT_STACK:-18560}:8086"
    volumes:
      - influx_data:/var/lib/influxdb2
  telegraf:
    image: docker.io/library/telegraf:1.32
    restart: unless-stopped
    depends_on:
      - influxdb
    volumes:
      - ./telegraf.conf:/etc/telegraf/telegraf.conf:ro
volumes:
  influx_data:
''',
"https://github.com/influxdata/influxdb",
"- 时序写入\n- Telegraf 采集\n- 传感指标",
["INFLUX_USER", "INFLUX_PASS", "INFLUX_TOKEN"],
[
("deploy/telegraf.conf", TELEGRAF_CONF),
],
),
(
"official-hardware-homeassistant", "Home Assistant 核心", "hardware", "iot",
"Home Assistant Core 容器，智能家居/设备编排中枢。",
["hardware", "homeassistant", "iot", "automation", "free"],
18565, "http://127.0.0.1:{{port}}/",
'''services:
  homeassistant:
    image: docker.io/homeassistant/home-assistant:2024.12.0
    restart: unless-stopped
    ports:
      - "${WPMMCC_PORT_STACK:-18565}:8123"
    volumes:
      - ha_config:/config
    environment:
      TZ: Asia/Shanghai
volumes:
  ha_config:
''',
"https://github.com/home-assistant/core",
"- 设备集成\n- 自动化\n- 仪表盘",
[],
[],
),
(
"official-hardware-mosquitto-grafana", "MQTT + Grafana 遥测看板", "hardware", "telemetry",
"Mosquitto + Grafana，轻量传感遥测可视化。",
["hardware", "mqtt", "grafana", "telemetry", "free"],
18570, "http://127.0.0.1:{{port}}/api/health",
'''services:
  mosquitto:
    image: docker.io/library/eclipse-mosquitto:2
    restart: unless-stopped
    ports:
      - "${WPMMCC_PORT_MQTT:-18630}:1883"
    volumes:
      - ./mosquitto.conf:/mosquitto/config/mosquitto.conf:ro
  grafana:
    image: docker.io/grafana/grafana:11.3.1
    restart: unless-stopped
    ports:
      - "${WPMMCC_PORT_STACK:-18570}:3000"
    environment:
      GF_SECURITY_ADMIN_PASSWORD: ${GRAFANA_ADMIN_PASS:?configure GRAFANA_ADMIN_PASS}
    volumes:
      - grafana_hw:/var/lib/grafana
volumes:
  grafana_hw:
''',
"https://github.com/eclipse/mosquitto",
"- MQTT broker\n- Grafana 看板\n- 传感可视化",
["GRAFANA_ADMIN_PASS"],
[
("deploy/mosquitto.conf", MOSQUITTO_CONF),
],
),
]


def main() -> None:
    assert len(TEMPLATES) == 30, len(TEMPLATES)
    counts = Counter(t[2] for t in TEMPLATES)
    assert all(v == 5 for v in counts.values()), dict(counts)
    ids = [t[0] for t in TEMPLATES]
    assert len(ids) == len(set(ids)), "duplicate template ids"

    lines: list[str] = []
    lines.append("//! Batch-2 official templates: 5 runnable CMS/OSS stacks per profile (compose-first).")
    lines.append("//! These are functional orchestrations (not blank scaffolds). Instantiation does not start containers.")
    lines.append("")
    lines.append("use wpmmcc_protocol::ProjectProfile;")
    lines.append("")
    lines.append("use super::OfficialTemplateSpec;")
    lines.append("")
    lines.append("pub(super) const OFFICIAL_TEMPLATES_BATCH2: &[OfficialTemplateSpec] = &[")

    for (
        tid,
        name,
        profile,
        category,
        desc,
        tags,
        port,
        health,
        compose,
        upstream,
        notes,
        env_keys,
        extras,
    ) in TEMPLATES:
        prof_enum = {
            "web": "ProjectProfile::Web",
            "script": "ProjectProfile::Script",
            "ai-llm": "ProjectProfile::AiLlm",
            "monorepo": "ProjectProfile::Monorepo",
            "app": "ProjectProfile::App",
            "hardware": "ProjectProfile::Hardware",
        }[profile]
        tags_rs = ", ".join(f'"{t}"' for t in tags)
        ws = workspace(profile, port, health, name)
        rj = run_json()
        env = env_example(name, env_keys)
        rm = readme(name, upstream, notes)
        cp = check_py(tid)
        files = [
            ("deploy/docker-compose.yml", compose),
            ("scripts/check_stack.py", cp),
            ("README.md", rm),
        ]
        files.extend(extras)

        lines.append("    OfficialTemplateSpec {")
        lines.append(f'        id: "{tid}",')
        lines.append(f'        name: "{esc(name)}",')
        lines.append('        version: "1.0.0",')
        lines.append(f"        profile: {prof_enum},")
        lines.append(f'        category: "{category}",')
        lines.append(f'        description: "{esc(desc)}",')
        lines.append(f"        tags: &[{tags_rs}],")
        lines.append(f"        workspace_toml: {rust_raw(ws)},")
        lines.append(f"        run_json: {rust_raw(rj)},")
        lines.append(f"        env_example: {rust_raw(env)},")
        lines.append("        files: &[")
        for rel, body in files:
            lines.append("            (")
            lines.append(f'                "{rel}",')
            lines.append(f"                {rust_raw(body)},")
            lines.append("            ),")
        lines.append("        ],")
        lines.append("    },")

    lines.append("];")
    lines.append("")

    OUT.parent.mkdir(parents=True, exist_ok=True)
    text = "\n".join(lines) + "\n"
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT} bytes={OUT.stat().st_size} templates={len(TEMPLATES)} by_profile={dict(counts)}")


if __name__ == "__main__":
    main()
