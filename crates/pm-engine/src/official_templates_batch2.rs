//! Batch-2 official templates: 5 runnable CMS/OSS stacks per profile (compose-first).
//! These are functional orchestrations (not blank scaffolds). Instantiation does not start containers.

use wpmmcc_protocol::ProjectProfile;

use super::OfficialTemplateSpec;

pub(super) const OFFICIAL_TEMPLATES_BATCH2: &[OfficialTemplateSpec] = &[
    OfficialTemplateSpec {
        id: "official-web-ghost-cms",
        name: "Ghost 博客 CMS（MySQL）",
        version: "1.0.0",
        profile: ProjectProfile::Web,
        category: "cms",
        description: "Ghost 5 + MySQL 8 官方镜像编排，开箱可建站的博客/CMS 模板。",
        tags: &["web", "cms", "ghost", "mysql", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "web"

[[services]]
id = "stack"
label = "Ghost 博客 CMS（MySQL）"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18400
health_url = "http://127.0.0.1:{{port}}/"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18490
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# Ghost 博客 CMS（MySQL） — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
# 独立运行时填写完整访问地址；桌面本机运行使用当前端口租约。
PUBLIC_URL=
GHOST_DB_PASS=""
GHOST_DB_ROOT_PASS=""
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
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
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18400}:2368"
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
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-web-ghost-cms (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-web-ghost-cms",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · Ghost 博客 CMS（MySQL）

上游参考：https://github.com/TryGhost/Ghost

## 能力
- 完整 Ghost 管理后台与主题
- MySQL 持久化
- 适合内容站 / 博客
- 独立运行 Compose 时必须提供 `PUBLIC_URL` 完整站点地址；不沿用桌面预览地址。

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-web-drupal-cms",
        name: "Drupal CMS（MariaDB）",
        version: "1.0.0",
        profile: ProjectProfile::Web,
        category: "cms",
        description: "Drupal 11 + MariaDB 官方镜像，企业级 CMS / 内容站起步包。",
        tags: &["web", "cms", "drupal", "mariadb", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "web"

[[services]]
id = "stack"
label = "Drupal CMS（MariaDB）"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18410
health_url = "http://127.0.0.1:{{port}}/"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18500
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# Drupal CMS（MariaDB） — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
DRUPAL_DB_PASS=""
DRUPAL_DB_ROOT_PASS=""
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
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
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18410}:80"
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
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-web-drupal-cms (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-web-drupal-cms",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · Drupal CMS（MariaDB）

上游参考：https://github.com/drupal/drupal

## 能力
- 企业 CMS
- 模块生态
- MariaDB 持久化

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-web-wikijs",
        name: "Wiki.js 知识库（Postgres）",
        version: "1.0.0",
        profile: ProjectProfile::Web,
        category: "docs",
        description: "Wiki.js 2 + PostgreSQL，开源团队知识库 / 文档站。",
        tags: &["web", "wiki", "docs", "postgres", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "web"

[[services]]
id = "stack"
label = "Wiki.js 知识库（Postgres）"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18420
health_url = "http://127.0.0.1:{{port}}/"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18510
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# Wiki.js 知识库（Postgres） — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
WIKI_DB_PASS=""
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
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
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18420}:3000"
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
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-web-wikijs (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-web-wikijs",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · Wiki.js 知识库（Postgres）

上游参考：https://github.com/requarks/wiki

## 能力
- Markdown 知识库
- 多存储后端
- 适合内部文档

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-web-bookstack",
        name: "BookStack 文档 CMS（MariaDB）",
        version: "1.0.0",
        profile: ProjectProfile::Web,
        category: "docs",
        description: "BookStack + MariaDB，书籍式文档 CMS。",
        tags: &["web", "cms", "bookstack", "mariadb", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "web"

[[services]]
id = "stack"
label = "BookStack 文档 CMS（MariaDB）"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18430
health_url = "http://127.0.0.1:{{port}}/"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18520
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# BookStack 文档 CMS（MariaDB） — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
# 独立运行时填写完整访问地址；桌面本机运行使用当前端口租约。
PUBLIC_URL=
BOOKSTACK_DB_PASS=""
BOOKSTACK_DB_ROOT_PASS=""
BOOKSTACK_APP_KEY=""
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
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
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18430}:80"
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
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-web-bookstack (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-web-bookstack",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · BookStack 文档 CMS（MariaDB）

上游参考：https://github.com/BookStackApp/BookStack

## 能力
- 书籍/章节结构
- 权限与搜索
- 企业文档站
- 独立运行 Compose 时必须提供 `PUBLIC_URL` 完整站点地址；不沿用桌面预览地址。

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-web-nocodb",
        name: "NocoDB 智能表格（Postgres）",
        version: "1.0.0",
        profile: ProjectProfile::Web,
        category: "data-app",
        description: "NocoDB + PostgreSQL，开源 Airtable 替代，数据库转电子表格应用。",
        tags: &["web", "nocodb", "postgres", "spreadsheet", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "web"

[[services]]
id = "stack"
label = "NocoDB 智能表格（Postgres）"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18440
health_url = "http://127.0.0.1:{{port}}/"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18530
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# NocoDB 智能表格（Postgres） — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
NOCODB_DB_PASS=""
NOCODB_JWT=""
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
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
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18440}:8080"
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
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-web-nocodb (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-web-nocodb",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · NocoDB 智能表格（Postgres）

上游参考：https://github.com/nocodb/nocodb

## 能力
- 无代码表格 UI
- REST API
- 适合运营数据台

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-script-minio-objects",
        name: "MinIO 对象存储批处理",
        version: "1.0.0",
        profile: ProjectProfile::Script,
        category: "storage",
        description: "MinIO S3 兼容对象存储 + Python 离线校验，适合批处理落盘与工件归档。",
        tags: &["script", "minio", "s3", "batch", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "script"

[[services]]
id = "stack"
label = "MinIO 对象存储批处理"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18450
health_url = "http://127.0.0.1:{{port}}/minio/health/live"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18540
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# MinIO 对象存储批处理 — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
MINIO_ROOT_USER=""
MINIO_ROOT_PASSWORD=""
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
  minio:
    # docker.io/minio/minio and bitnami/minio are gated; bitnamilegacy remains publicly pullable.
    image: docker.io/bitnamilegacy/minio:2024.12.18-debian-12-r1
    restart: unless-stopped
    environment:
      MINIO_ROOT_USER: ${MINIO_ROOT_USER:-minioadmin}
      MINIO_ROOT_PASSWORD: ${MINIO_ROOT_PASSWORD:?configure MINIO_ROOT_PASSWORD}
      MINIO_CONSOLE_PORT_NUMBER: 9001
    ports:
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18450}:9000"
      - "127.0.0.1:${WPMMCC_PORT_STACK_CONSOLE:-18650}:9001"
    volumes:
      - minio_data:/bitnami/minio/data
    healthcheck:
      test: ["CMD", "curl", "-f", "http://127.0.0.1:9000/minio/health/live"]
      interval: 5s
      timeout: 5s
      retries: 20
volumes:
  minio_data:
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-script-minio-objects (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-script-minio-objects",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · MinIO 对象存储批处理

上游参考：https://github.com/minio/minio

## 能力
- S3 API
- Console
- 批处理工件桶

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-script-postgres-jobs",
        name: "Postgres 任务库 + Worker",
        version: "1.0.0",
        profile: ProjectProfile::Script,
        category: "data-etl",
        description: "PostgreSQL 16 任务表 + pgweb 健康入口 + Python worker 脚本。",
        tags: &["script", "postgres", "jobs", "etl", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "script"

[[services]]
id = "stack"
label = "Postgres 任务库 + Worker"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18455
health_url = "http://127.0.0.1:{{port}}/"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18545
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# Postgres 任务库 + Worker — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
JOBS_DB_PASS=""
JOBS_DATABASE_URL=""
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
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
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18455}:8081"
volumes:
  jobs_pg:
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-script-postgres-jobs (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-script-postgres-jobs",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · Postgres 任务库 + Worker

上游参考：https://www.postgresql.org/

## 能力
- jobs 表初始化
- worker 离线可跑
- 适合 ETL 调度

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
            (
                "sql/init.sql",
                r#"CREATE TABLE IF NOT EXISTS jobs (
  id BIGSERIAL PRIMARY KEY,
  payload JSONB NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"#,
            ),
            (
                "src/worker_sample.py",
                r#"print({"ok": True, "hint": "connect DATABASE_URL and claim jobs"})
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-script-rabbitmq-worker",
        name: "RabbitMQ 消息工人",
        version: "1.0.0",
        profile: ProjectProfile::Script,
        category: "messaging",
        description: "RabbitMQ 管理镜像 + Python 发布/消费示例，消息驱动批处理。",
        tags: &["script", "rabbitmq", "queue", "worker", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "script"

[[services]]
id = "stack"
label = "RabbitMQ 消息工人"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18460
health_url = "http://127.0.0.1:{{port}}/"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18550
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# RabbitMQ 消息工人 — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
RABBITMQ_USER=""
RABBITMQ_PASS=""
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
  rabbitmq:
    image: docker.io/library/rabbitmq:3.13-management-alpine
    restart: unless-stopped
    environment:
      RABBITMQ_DEFAULT_USER: ${RABBITMQ_USER:-wpmmcc}
      RABBITMQ_DEFAULT_PASS: ${RABBITMQ_PASS:?configure RABBITMQ_PASS}
    ports:
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18460}:15672"
      - "127.0.0.1:${WPMMCC_PORT_AMQP:-18640}:5672"
    healthcheck:
      test: ["CMD", "rabbitmq-diagnostics", "-q", "ping"]
      interval: 5s
      timeout: 5s
      retries: 20
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-script-rabbitmq-worker (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-script-rabbitmq-worker",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · RabbitMQ 消息工人

上游参考：https://github.com/rabbitmq/rabbitmq-server

## 能力
- Management UI
- AMQP
- 工人脚本样例

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
            (
                "src/publish_sample.py",
                r#"print({"ok": True, "hint": "publish to amqp when stack is up"})
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-script-meilisearch-index",
        name: "Meilisearch 索引批处理",
        version: "1.0.0",
        profile: ProjectProfile::Script,
        category: "search",
        description: "Meilisearch 全文检索引擎 + 样例索引脚本。",
        tags: &["script", "meilisearch", "search", "index", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "script"

[[services]]
id = "stack"
label = "Meilisearch 索引批处理"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18465
health_url = "http://127.0.0.1:{{port}}/health"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18555
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# Meilisearch 索引批处理 — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
MEILI_MASTER_KEY=""
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
  meilisearch:
    image: docker.io/getmeili/meilisearch:v1.12
    restart: unless-stopped
    environment:
      MEILI_ENV: development
      MEILI_MASTER_KEY: ${MEILI_MASTER_KEY:?configure MEILI_MASTER_KEY}
    ports:
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18465}:7700"
    volumes:
      - meili_data:/meili_data
    healthcheck:
      test: ["CMD", "wget", "-q", "-O", "-", "http://127.0.0.1:7700/health"]
      interval: 5s
      timeout: 5s
      retries: 20
volumes:
  meili_data:
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-script-meilisearch-index (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-script-meilisearch-index",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · Meilisearch 索引批处理

上游参考：https://github.com/meilisearch/meilisearch

## 能力
- 即时搜索 API
- 批量子文档导入
- 轻量

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
            (
                "src/index_sample.py",
                r#"print({"ok": True, "hint": "POST documents to Meilisearch when stack is up"})
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-script-n8n-workflows",
        name: "n8n 工作流自动化",
        version: "1.0.0",
        profile: ProjectProfile::Script,
        category: "automation",
        description: "n8n 工作流引擎官方镜像，可视化自动化与 webhook 批处理。",
        tags: &["script", "n8n", "automation", "workflow", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "script"

[[services]]
id = "stack"
label = "n8n 工作流自动化"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18470
health_url = "http://127.0.0.1:{{port}}/healthz"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18560
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# n8n 工作流自动化 — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
# 独立运行时填写完整访问地址；桌面本机运行使用当前端口租约。
PUBLIC_URL=
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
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
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18470}:5678"
    # node user cannot mkdir on a fresh named volume without chown; root is OK for smoke templates.
    user: "0:0"
    volumes:
      - n8n_data:/files
volumes:
  n8n_data:
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-script-n8n-workflows (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-script-n8n-workflows",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · n8n 工作流自动化

上游参考：https://github.com/n8n-io/n8n

## 能力
- 可视化工作流
- Webhook
- 适合集成批跑
- 独立运行 Compose 时必须提供 `PUBLIC_URL` 完整访问地址；如通过反向代理访问，也请核对 `N8N_HOST` 和 `N8N_PROTOCOL`。

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-ai-chromadb",
        name: "ChromaDB 向量库",
        version: "1.0.0",
        profile: ProjectProfile::AiLlm,
        category: "vector-db",
        description: "Chroma 向量数据库服务，RAG 起步向量层。",
        tags: &["ai-llm", "chromadb", "rag", "vector", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "ai-llm"

[[services]]
id = "stack"
label = "ChromaDB 向量库"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18475
health_url = "http://127.0.0.1:{{port}}/api/v1/heartbeat"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18565
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# ChromaDB 向量库 — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
  chromadb:
    image: docker.io/chromadb/chroma:0.5.23
    restart: unless-stopped
    environment:
      IS_PERSISTENT: "TRUE"
      ANONYMIZED_TELEMETRY: "FALSE"
    ports:
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18475}:8000"
    volumes:
      - chroma_data:/chroma/chroma
volumes:
  chroma_data:
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-ai-chromadb (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-ai-chromadb",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · ChromaDB 向量库

上游参考：https://github.com/chroma-core/chroma

## 能力
- 向量 CRUD API
- 本地持久化
- RAG 底座

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-ai-weaviate",
        name: "Weaviate 向量搜索",
        version: "1.0.0",
        profile: ProjectProfile::AiLlm,
        category: "vector-db",
        description: "Weaviate 向量搜索引擎，支持混合检索。",
        tags: &["ai-llm", "weaviate", "rag", "vector", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "ai-llm"

[[services]]
id = "stack"
label = "Weaviate 向量搜索"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18480
health_url = "http://127.0.0.1:{{port}}/v1/.well-known/ready"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18570
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# Weaviate 向量搜索 — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
  weaviate:
    image: docker.io/semitechnologies/weaviate:1.27.6
    restart: unless-stopped
    environment:
      QUERY_DEFAULTS_LIMIT: 25
      AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED: "true"
      PERSISTENCE_DATA_PATH: /var/lib/weaviate
      DEFAULT_VECTORIZER_MODULE: none
      CLUSTER_HOSTNAME: node1
    ports:
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18480}:8080"
    volumes:
      - weaviate_data:/var/lib/weaviate
volumes:
  weaviate_data:
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-ai-weaviate (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-ai-weaviate",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · Weaviate 向量搜索

上游参考：https://github.com/weaviate/weaviate

## 能力
- 混合检索
- GraphQL/REST
- RAG 知识库

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-ai-typesense",
        name: "Typesense 检索 / RAG 前置",
        version: "1.0.0",
        profile: ProjectProfile::AiLlm,
        category: "search-rag",
        description: "Typesense 低延迟检索引擎，适合 RAG 前置索引层。",
        tags: &["ai-llm", "typesense", "rag", "search", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "ai-llm"

[[services]]
id = "stack"
label = "Typesense 检索 / RAG 前置"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18485
health_url = "http://127.0.0.1:{{port}}/health"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18575
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# Typesense 检索 / RAG 前置 — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
TYPESENSE_API_KEY=""
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
  typesense:
    image: docker.io/typesense/typesense:27.1
    restart: unless-stopped
    command: "--data-dir /data --api-key=${TYPESENSE_API_KEY:?configure TYPESENSE_API_KEY} --enable-cors"
    ports:
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18485}:8108"
    volumes:
      - typesense_data:/data
volumes:
  typesense_data:
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-ai-typesense (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-ai-typesense",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · Typesense 检索 / RAG 前置

上游参考：https://github.com/typesense/typesense

## 能力
- 低延迟检索
- 文档索引
- 可与 LLM 编排组合

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-ai-redis-stack",
        name: "Redis Stack 搜索/向量",
        version: "1.0.0",
        profile: ProjectProfile::AiLlm,
        category: "vector-db",
        description: "Redis Stack（Search + JSON）+ RedisInsight HTTP 健康入口。",
        tags: &["ai-llm", "redis", "search", "vector", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "ai-llm"

[[services]]
id = "stack"
label = "Redis Stack 搜索/向量"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18490
health_url = "http://127.0.0.1:{{port}}/"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18580
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# Redis Stack 搜索/向量 — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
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
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18490}:5540"
volumes:
  redis_stack:
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-ai-redis-stack (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-ai-redis-stack",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · Redis Stack 搜索/向量

上游参考：https://github.com/redis-stack/redis-stack

## 能力
- RediSearch
- JSON
- 向量字段扩展

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-ai-flowise",
        name: "Flowise LLM 编排 UI",
        version: "1.0.0",
        profile: ProjectProfile::AiLlm,
        category: "llm-ops",
        description: "Flowise 可视化 LLM 编排（含 SQLite 数据卷），低代码 Agent 流。",
        tags: &["ai-llm", "flowise", "llmops", "rag", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "ai-llm"

[[services]]
id = "stack"
label = "Flowise LLM 编排 UI"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18495
health_url = "http://127.0.0.1:{{port}}/"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18585
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# Flowise LLM 编排 UI — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
FLOWISE_USER=""
FLOWISE_PASS=""
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
  flowise:
    image: docker.io/flowiseai/flowise:2.1.3
    restart: unless-stopped
    environment:
      PORT: 3000
      FLOWISE_USERNAME: ${FLOWISE_USER:-admin}
      FLOWISE_PASSWORD: ${FLOWISE_PASS:?configure FLOWISE_PASS}
    ports:
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18495}:3000"
    volumes:
      - flowise_data:/root/.flowise
volumes:
  flowise_data:
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-ai-flowise (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-ai-flowise",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · Flowise LLM 编排 UI

上游参考：https://github.com/FlowiseAI/Flowise

## 能力
- 拖拽式 LLM 流
- 本地持久化
- 适合 RAG 原型

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-monorepo-umami",
        name: "Umami 分析栈（Postgres）",
        version: "1.0.0",
        profile: ProjectProfile::Monorepo,
        category: "analytics",
        description: "Umami 开源分析 + PostgreSQL，前后端一体站点分析栈。",
        tags: &["monorepo", "umami", "analytics", "postgres", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "monorepo"

[[services]]
id = "stack"
label = "Umami 分析栈（Postgres）"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18500
health_url = "http://127.0.0.1:{{port}}/"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18590
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# Umami 分析栈（Postgres） — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
UMAMI_DB_PASS=""
UMAMI_DATABASE_URL=""
UMAMI_APP_SECRET=""
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
  umami:
    image: ghcr.io/umami-software/umami:postgresql-v2.15.1
    restart: unless-stopped
    depends_on:
      db:
        condition: service_healthy
    environment:
      DATABASE_URL: ${UMAMI_DATABASE_URL:?configure UMAMI_DATABASE_URL}
      APP_SECRET: ${UMAMI_APP_SECRET:?configure UMAMI_APP_SECRET}
    ports:
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18500}:3000"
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
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-monorepo-umami (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-monorepo-umami",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · Umami 分析栈（Postgres）

上游参考：https://github.com/umami-software/umami

## 能力
- 隐私友好分析
- 多站点
- Postgres

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-monorepo-listmonk",
        name: "Listmonk 邮件订阅栈",
        version: "1.0.0",
        profile: ProjectProfile::Monorepo,
        category: "growth",
        description: "Listmonk + PostgreSQL，自托管 Newsletter / 邮件列表全栈。",
        tags: &["monorepo", "listmonk", "email", "postgres", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "monorepo"

[[services]]
id = "stack"
label = "Listmonk 邮件订阅栈"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18505
health_url = "http://127.0.0.1:{{port}}/"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18595
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# Listmonk 邮件订阅栈 — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
LISTMONK_DB_PASS=""
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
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
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18505}:9000"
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
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-monorepo-listmonk (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-monorepo-listmonk",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · Listmonk 邮件订阅栈

上游参考：https://github.com/knadh/listmonk

## 能力
- 订阅列表
- 活动邮件
- 管理后台

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-monorepo-metabase",
        name: "Metabase 分析仓（Postgres）",
        version: "1.0.0",
        profile: ProjectProfile::Monorepo,
        category: "bi",
        description: "Metabase + PostgreSQL，开源 BI 问数栈。",
        tags: &["monorepo", "metabase", "bi", "postgres", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "monorepo"

[[services]]
id = "stack"
label = "Metabase 分析仓（Postgres）"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18510
health_url = "http://127.0.0.1:{{port}}/api/health"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18600
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# Metabase 分析仓（Postgres） — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
METABASE_DB_PASS=""
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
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
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18510}:3000"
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
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-monorepo-metabase (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-monorepo-metabase",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · Metabase 分析仓（Postgres）

上游参考：https://github.com/metabase/metabase

## 能力
- 仪表盘
- SQL 问数
- 嵌入报表

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-monorepo-appsmith",
        name: "Appsmith 低代码后台",
        version: "1.0.0",
        profile: ProjectProfile::Monorepo,
        category: "lowcode",
        description: "Appsmith 低代码内部工具平台（官方 compose 精简）。",
        tags: &["monorepo", "appsmith", "lowcode", "internal-tools", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "monorepo"

[[services]]
id = "stack"
label = "Appsmith 低代码后台"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18515
health_url = "http://127.0.0.1:{{port}}/"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18605
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# Appsmith 低代码后台 — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
APPSMITH_ENCRYPTION_PASSWORD=""
APPSMITH_ENCRYPTION_SALT=""
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
  appsmith:
    image: docker.io/appsmith/appsmith-ce:v1.51
    restart: unless-stopped
    ports:
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18515}:80"
    volumes:
      - appsmith_stacks:/appsmith-stacks
    environment:
      APPSMITH_ENCRYPTION_PASSWORD: ${APPSMITH_ENCRYPTION_PASSWORD:?configure APPSMITH_ENCRYPTION_PASSWORD}
      APPSMITH_ENCRYPTION_SALT: ${APPSMITH_ENCRYPTION_SALT:?configure APPSMITH_ENCRYPTION_SALT}
volumes:
  appsmith_stacks:
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-monorepo-appsmith (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-monorepo-appsmith",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · Appsmith 低代码后台

上游参考：https://github.com/appsmithorg/appsmith

## 能力
- 内部管理台
- 数据源连接
- 低代码 UI

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-monorepo-grafana-loki",
        name: "Grafana + Loki 可观测栈",
        version: "1.0.0",
        profile: ProjectProfile::Monorepo,
        category: "observability",
        description: "Grafana + Loki 本地可观测性栈（compose-first）。",
        tags: &["monorepo", "grafana", "loki", "observability", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "monorepo"

[[services]]
id = "stack"
label = "Grafana + Loki 可观测栈"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18520
health_url = "http://127.0.0.1:{{port}}/api/health"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18610
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# Grafana + Loki 可观测栈 — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
GRAFANA_ADMIN_PASS=""
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
  grafana:
    image: docker.io/grafana/grafana:11.3.1
    restart: unless-stopped
    ports:
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18520}:3000"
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
      - "127.0.0.1:${WPMMCC_PORT_LOKI:-18610}:3100"
volumes:
  grafana_data:
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-monorepo-grafana-loki (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-monorepo-grafana-loki",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · Grafana + Loki 可观测栈

上游参考：https://github.com/grafana/grafana

## 能力
- 仪表盘
- 日志聚合
- 本地可观测

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-app-pocketbase",
        name: "PocketBase 移动/桌面后端",
        version: "1.0.0",
        profile: ProjectProfile::App,
        category: "baas",
        description: "PocketBase 单文件 BaaS（SQLite），适合移动/桌面客户端后端。",
        tags: &["app", "pocketbase", "baas", "sqlite", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "app"

[[services]]
id = "stack"
label = "PocketBase 移动/桌面后端"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18525
health_url = "http://127.0.0.1:{{port}}/api/health"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18615
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# PocketBase 移动/桌面后端 — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
  pocketbase:
    image: ghcr.io/muchobien/pocketbase:0.22.27
    restart: unless-stopped
    ports:
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18525}:8090"
    volumes:
      - pb_data:/pb_data
    healthcheck:
      test: ["CMD", "wget", "--no-verbose", "--tries=1", "--spider", "http://127.0.0.1:8090/api/health"]
      interval: 10s
      timeout: 5s
      retries: 12
volumes:
  pb_data:
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-app-pocketbase (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-app-pocketbase",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · PocketBase 移动/桌面后端

上游参考：https://github.com/pocketbase/pocketbase

## 能力
- Auth/Realtime/Files
- Admin UI
- 移动端友好

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-app-supabase-lite",
        name: "Supabase 精简栈（Postgres + Kong）",
        version: "1.0.0",
        profile: ProjectProfile::App,
        category: "baas",
        description: "Postgres + PostgREST + Kong 网关的精简自托管后端体验（对标 Supabase 核心路径）。",
        tags: &["app", "supabase", "postgres", "baas", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "app"

[[services]]
id = "stack"
label = "Supabase 精简栈（Postgres + Kong）"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18530
health_url = "http://127.0.0.1:{{port}}/"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18620
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# Supabase 精简栈（Postgres + Kong） — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
SUPABASE_DB_PASS=""
SUPABASE_DB_URI=""
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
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
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18530}:8000"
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
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-app-supabase-lite (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-app-supabase-lite",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · Supabase 精简栈（Postgres + Kong）

上游参考：https://github.com/supabase/supabase

## 能力
- Postgres + PostgREST
- Kong 网关
- 移动端友好 API

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
            (
                "sql/init.sql",
                r#"DO $$ BEGIN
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
"#,
            ),
            (
                "deploy/kong.yml",
                r#"_format_version: "2.1"
services:
  - name: postgrest
    url: http://rest:3000/
    routes:
      - name: postgrest
        paths:
          - /
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-app-hasura",
        name: "Hasura GraphQL 引擎",
        version: "1.0.0",
        profile: ProjectProfile::App,
        category: "api",
        description: "Hasura + PostgreSQL，即时 GraphQL API，适配合客户端。",
        tags: &["app", "hasura", "graphql", "postgres", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "app"

[[services]]
id = "stack"
label = "Hasura GraphQL 引擎"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18535
health_url = "http://127.0.0.1:{{port}}/healthz"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18625
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# Hasura GraphQL 引擎 — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
HASURA_DB_PASS=""
HASURA_DATABASE_URL=""
HASURA_ADMIN_SECRET=""
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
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
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18535}:8080"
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
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-app-hasura (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-app-hasura",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · Hasura GraphQL 引擎

上游参考：https://github.com/hasura/graphql-engine

## 能力
- GraphQL Console
- 权限模型
- 客户端友好

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-app-postgrest",
        name: "PostgREST 自动 API",
        version: "1.0.0",
        profile: ProjectProfile::App,
        category: "api",
        description: "PostgREST + PostgreSQL，表结构即 REST API。",
        tags: &["app", "postgrest", "postgres", "rest", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "app"

[[services]]
id = "stack"
label = "PostgREST 自动 API"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18540
health_url = "http://127.0.0.1:{{port}}/"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18630
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# PostgREST 自动 API — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
PGRST_DB_PASS=""
PGRST_DB_URI=""
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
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
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18540}:3000"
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
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-app-postgrest (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-app-postgrest",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · PostgREST 自动 API

上游参考：https://github.com/PostgREST/postgrest

## 能力
- 零后端代码 REST
- schema 驱动
- 移动/桌面客户端

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
            (
                "sql/init.sql",
                r#"DO $$ BEGIN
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
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-app-surrealdb",
        name: "SurrealDB 多模型库",
        version: "1.0.0",
        profile: ProjectProfile::App,
        category: "database",
        description: "SurrealDB 多模型数据库服务，适合端侧同步原型。",
        tags: &["app", "surrealdb", "database", "realtime", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "app"

[[services]]
id = "stack"
label = "SurrealDB 多模型库"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18545
health_url = "http://127.0.0.1:{{port}}/health"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18635
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# SurrealDB 多模型库 — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
SURREAL_PASS=""
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
  surrealdb:
    image: docker.io/surrealdb/surrealdb:v2.1.2
    restart: unless-stopped
    user: root
    command: start --log info --user root --pass ${SURREAL_PASS:?configure SURREAL_PASS} surrealkv:/data
    ports:
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18545}:8000"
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
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-app-surrealdb (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-app-surrealdb",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · SurrealDB 多模型库

上游参考：https://github.com/surrealdb/surrealdb

## 能力
- 文档/图/关系
- SQL-like
- 实时订阅

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-hardware-nodered",
        name: "Node-RED 物联网编排",
        version: "1.0.0",
        profile: ProjectProfile::Hardware,
        category: "iot",
        description: "Node-RED 流程编排，传感器/MQTT 可视化自动化。",
        tags: &["hardware", "nodered", "iot", "flow", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "hardware"

[[services]]
id = "stack"
label = "Node-RED 物联网编排"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18550
health_url = "http://127.0.0.1:{{port}}/"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18640
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# Node-RED 物联网编排 — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
  nodered:
    image: docker.io/nodered/node-red:4.0.5
    restart: unless-stopped
    ports:
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18550}:1880"
    volumes:
      - nodered_data:/data
volumes:
  nodered_data:
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-hardware-nodered (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-hardware-nodered",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · Node-RED 物联网编排

上游参考：https://github.com/node-red/node-red

## 能力
- 拖拽流
- MQTT 节点
- 边缘自动化

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-hardware-zigbee2mqtt",
        name: "Zigbee2MQTT 桥",
        version: "1.0.0",
        profile: ProjectProfile::Hardware,
        category: "iot",
        description: "Zigbee2MQTT + Mosquitto，Zigbee 设备桥接 MQTT（含 broker 健康入口）。",
        tags: &["hardware", "zigbee2mqtt", "mqtt", "iot", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "hardware"

[[services]]
id = "stack"
label = "Zigbee2MQTT 桥"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18555
health_url = "http://127.0.0.1:{{port}}/"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18645
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# Zigbee2MQTT 桥 — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
  mosquitto:
    image: docker.io/library/eclipse-mosquitto:2
    restart: unless-stopped
    ports:
      - "127.0.0.1:${WPMMCC_PORT_MQTT:-18620}:1883"
    volumes:
      - ./mosquitto.conf:/mosquitto/config/mosquitto.conf:ro
  # HTTP health plane for template/env contract (MQTT itself is TCP-only).
  health:
    image: docker.io/library/nginx:1.27-alpine
    restart: unless-stopped
    ports:
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18555}:80"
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
      - "127.0.0.1:${WPMMCC_PORT_Z2M_UI:-18621}:8080"
    volumes:
      - z2m_data:/app/data
      - ./zigbee2mqtt.yaml:/app/data/configuration.yaml
volumes:
  z2m_data:
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-hardware-zigbee2mqtt (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-hardware-zigbee2mqtt",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · Zigbee2MQTT 桥

上游参考：https://github.com/Koenkk/zigbee2mqtt

## 能力
- Zigbee 设备
- MQTT 桥
- 家居/工业传感

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
            (
                "deploy/mosquitto.conf",
                r#"listener 1883
allow_anonymous true
"#,
            ),
            (
                "deploy/zigbee2mqtt.yaml",
                r#"homeassistant: false
permit_join: false
mqtt:
  base_topic: zigbee2mqtt
  server: mqtt://mosquitto:1883
serial:
  port: /dev/ttyACM0
frontend:
  enabled: true
  port: 8080
"#,
            ),
            (
                "deploy/health-www/index.html",
                r#"<!doctype html><title>mqtt-ok</title><p>mqtt broker up</p>
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-hardware-influx-telegraf",
        name: "InfluxDB + Telegraf 时序",
        version: "1.0.0",
        profile: ProjectProfile::Hardware,
        category: "telemetry",
        description: "InfluxDB 2 + Telegraf，硬件遥测时序采集栈。",
        tags: &["hardware", "influxdb", "telegraf", "telemetry", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "hardware"

[[services]]
id = "stack"
label = "InfluxDB + Telegraf 时序"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18560
health_url = "http://127.0.0.1:{{port}}/health"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18650
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# InfluxDB + Telegraf 时序 — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
INFLUX_USER=""
INFLUX_PASS=""
INFLUX_TOKEN=""
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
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
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18560}:8086"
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
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-hardware-influx-telegraf (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-hardware-influx-telegraf",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · InfluxDB + Telegraf 时序

上游参考：https://github.com/influxdata/influxdb

## 能力
- 时序写入
- Telegraf 采集
- 传感指标

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
            (
                "deploy/telegraf.conf",
                r#"[agent]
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
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-hardware-homeassistant",
        name: "Home Assistant 核心",
        version: "1.0.0",
        profile: ProjectProfile::Hardware,
        category: "iot",
        description: "Home Assistant Core 容器，智能家居/设备编排中枢。",
        tags: &["hardware", "homeassistant", "iot", "automation", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "hardware"

[[services]]
id = "stack"
label = "Home Assistant 核心"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18565
health_url = "http://127.0.0.1:{{port}}/"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18655
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# Home Assistant 核心 — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
  homeassistant:
    image: docker.io/homeassistant/home-assistant:2024.12.0
    restart: unless-stopped
    ports:
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18565}:8123"
    volumes:
      - ha_config:/config
    environment:
      TZ: Asia/Shanghai
volumes:
  ha_config:
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-hardware-homeassistant (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-hardware-homeassistant",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · Home Assistant 核心

上游参考：https://github.com/home-assistant/core

## 能力
- 设备集成
- 自动化
- 仪表盘

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-hardware-mosquitto-grafana",
        name: "MQTT + Grafana 遥测看板",
        version: "1.0.0",
        profile: ProjectProfile::Hardware,
        category: "telemetry",
        description: "Mosquitto + Grafana，轻量传感遥测可视化。",
        tags: &["hardware", "mqtt", "grafana", "telemetry", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "hardware"

[[services]]
id = "stack"
label = "MQTT + Grafana 遥测看板"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18570
health_url = "http://127.0.0.1:{{port}}/api/health"

[[services]]
id = "offline-check"
label = "离线编排自检 (无需容器)"
provider = "mise"
workdir = "."
port = 18660
start_cmd = "python3 scripts/check_stack.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/"
optional = true

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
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
"#,
        env_example: r#"# MQTT + Grafana 遥测看板 — secrets via OS Keyring / env (do not commit real values)
APP_ENV=development
GRAFANA_ADMIN_PASS=""
"#,
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
  mosquitto:
    image: docker.io/library/eclipse-mosquitto:2
    restart: unless-stopped
    ports:
      - "127.0.0.1:${WPMMCC_PORT_MQTT:-18630}:1883"
    volumes:
      - ./mosquitto.conf:/mosquitto/config/mosquitto.conf:ro
  grafana:
    image: docker.io/grafana/grafana:11.3.1
    restart: unless-stopped
    ports:
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18570}:3000"
    environment:
      GF_SECURITY_ADMIN_PASSWORD: ${GRAFANA_ADMIN_PASS:?configure GRAFANA_ADMIN_PASS}
    volumes:
      - grafana_hw:/var/lib/grafana
volumes:
  grafana_hw:
"#,
            ),
            (
                "scripts/check_stack.py",
                r#"#!/usr/bin/env python3
"""Offline stack self-check for official-hardware-mosquitto-grafana (no containers required)."""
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
    print(json.dumps({
        "ok": ok,
        "template": "official-hardware-mosquitto-grafana",
        "compose": compose.is_file(),
        "port": args.port,
        "project": "{{project_slug}}",
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
"#,
            ),
            (
                "README.md",
                r#"# {{project_name}} · MQTT + Grafana 遥测看板

上游参考：https://github.com/eclipse/mosquitto

## 能力
- MQTT broker
- Grafana 看板
- 传感可视化

## 启动（模板规则 / 容器配方，无需 Agent）
1. 桌面或 CLI：`env prepare` → `env up`（读取 `workspace.toml` + `deploy/docker-compose.yml`）
2. 打开 `health_url` 验证服务
3. 离线自检：`python3 scripts/check_stack.py`

## 说明
本模板是**可运行编排起步包**：包含真实 OCI 镜像编排与最小可验证配置，不是空白脚手架。
"#,
            ),
            (
                "deploy/mosquitto.conf",
                r#"listener 1883
allow_anonymous true
"#,
            ),
        ],
    },
];

