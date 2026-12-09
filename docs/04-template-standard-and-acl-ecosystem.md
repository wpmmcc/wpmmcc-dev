# 文档 04：项目模板标准化协议、活模板升级与万级授权生态

| 文档属性 | 内容 |
|---|---|
| **文档编号** | `DOC-04`（对应文件名 `04-template-standard-and-acl-ecosystem.md`） |
| **版本状态** | `v1.1.0` · 与实现对齐（C-11 / W5.2） |
| **上游依赖文档** | [01-business-architecture-and-commercialization.md](./01-business-architecture-and-commercialization.md), [02-technical-architecture-and-oss-compliance.md](./02-technical-architecture-and-oss-compliance.md), [03-hardware-advisor-and-multi-engine-env.md](./03-hardware-advisor-and-multi-engine-env.md) |
| **下游关联文档** | [05-unified-control-plane-cli-mcp-protocol.md](./05-unified-control-plane-cli-mcp-protocol.md), [07-ui-ux-and-domain-adaptive-interaction.md](./07-ui-ux-and-domain-adaptive-interaction.md), [08-p2p-collaboration-cloud-and-billing.md](./08-p2p-collaboration-cloud-and-billing.md), [09-delivery-packaging-and-external-triggers.md](./09-delivery-packaging-and-external-triggers.md), [10-qa-sre-dogfooding-and-roadmap.md](./10-qa-sre-dogfooding-and-roadmap.md) |
| **对应工程模块** | `crates/pm-engine`, `apps/cloud-api`, `apps/web-portal`, `registry/templates/` |

---

## 一、标准模板包（`.tplpkg`）归档结构（以代码为准）

为实现“一套模板同时交付环境、AI 规范、测试表单与上线配置”并保持极小传输体积，每个项目模板统一打包为可选 Ed25519 签名的 `.tplpkg`（`.tar.zst` 归档）。

**体积上限（本地与云端已对齐）**：压缩包 **≤ 64 MiB**；单条目解压 ≤ 16 MiB；总解压 ≤ 128 MiB；条目数 ≤ 10 000。  
云端创建模板与发布新版本（包括官方模板）以压缩包本身的字节数为准：二进制直传上限 **67,108,864 字节**；JSON 兼容接口对 Base64 解码后的包应用同一上限，完整 JSON 另有 **90,527,064 字节** 请求体上限（最大包的标准 Base64 编码加 1 MiB 元数据空间）。超限响应为 **HTTP `413`**，错误码 `PAYLOAD_TOO_LARGE`。未超限仍须通过原有权限、Validation Bundle 和内容检查。具体路由见 [Cloud OpenAPI](../apps/cloud-api/openapi.yaml)。

Portal 的社区/付费首发、新版本和管理员官方首发需选择同一版本、同一包的 `template validate --bundle-out` JSON。二进制请求用百分号编码后的 `X-Validation-Bundle`，Base64 兼容请求在 JSON 内传 `validation_bundle`。Cloud 保留最终的哈希、等级、权限及内容核验；选择验证文件不代表审核通过。

Cloud 核对上传包的哈希、包内 `template_id`、版本及必需服务。L-C 要求 `parser_contract_version=1.1`、真实 Docker 目标容器的就绪方式和镜像内容 ID，以及由 Cloud 钉扎的独立验证器签发的 `client_attestation`。无签名、未知密钥或签名后改动均拒绝；社区 L-B 仍可用本地实例化报告。当前验证器不为缺少可运行 Compose 服务、含必需原生服务或未验证的引擎出具 L-C，官方/付费不能降级。签名格式和运维配置见[发布验证门禁](./architecture/04-template-publish-client-validation-gate.md)。
**严禁**打入运行时二进制、依赖缓存、模型权重、OCI/`docker save` 镜像 blob、项目级 Agent MCP 配置。

### 1. 包内真实布局（`crates/pm-engine`）

实现中的权威布局是 **顶层清单 + 可选向导 + `scaffold/**` 业务骨架**，不是早期草案里的 6 段平铺目录：

```text
my-template.tplpkg/          # .tar.zst 内路径
├── template.json            # TemplateManifest（包身份；见下）
├── wizard.schema.json       # 可选；建项向导字段定义
└── scaffold/                # 导入后落到项目根的文件树
    ├── workspace.toml       # 多引擎配方（占位符 {{project_name}} 等）
    ├── run.json             # 可选；可视化跑测目标
    ├── AGENTS.md
    ├── standards/constitution.md
    ├── .agents/skills/...
    ├── deploy/              # 可选；Compose 等交付文件（受控路径）
    └── …业务骨架…
```

导入/采纳后由引擎写出 `.template-lock.json`（不在包内）。云端商店元数据（`slug` / `visibility` / ACL）存在 **registry DB**，**不是** `template.json` 必填字段。

### 2. `template.json` = `TemplateManifest`（protocol）

```json
{
  "schema_version": "1.0",
  "template_id": "tpl_ai_rag_starter",
  "name": "本地私有 AI 知识库工作台",
  "version": "1.2.0",
  "profile": "ai-llm",
  "description": "…",
  "author": "usr_9821",
  "managed_paths": [
    "workspace.toml",
    "run.json",
    "AGENTS.md",
    ".agents/skills/wpmmcc-workflow/SKILL.md",
    "standards/constitution.md",
    ".env.prod.example"
  ],
  "created_at": "2026-12-04T00:00:00Z",
  "content_blake3": "…",
  "signer_public_key_b64": null,
  "signature_b64": null,
  "migrations": { "renames": [] }
}
```

说明：

| 字段 | 位置 | 备注 |
|---|---|---|
| `template_id` / `name` / `version` / `profile` / `managed_paths` | **包内** `template.json` | 活升级血缘与受控路径 |
| `content_blake3` + Ed25519 签名 | **包内** 可选 | 供应链完整性 |
| `slug` / `visibility` / `category` / `tags` | **云端** publish API / DB | 上架与 ACL；不进 `TemplateManifest` |
| `supported_targets` / `hardware_requirements` / `package_sha256` | 发布证据 / 对象存储 | `package_sha256` 由上传字节计算；宿主矩阵见 Validation Bundle / CI |

默认 `managed_paths` 见 `default_managed_paths()`；另允许 `deploy/**`、`.agents/**`、`standards/**`、`specs/charter.md` 作为受控白名单前缀。

### 3. `wizard.schema.json` 向导动态表单示例与受支持校验子集

```json
{
  "schema_version": "1.0",
  "steps": [
    {
      "id": "basic",
      "title_zh": "给你的知识库起个名字",
      "fields": [
        { "key": "project_name", "type": "string", "label_zh": "项目名称", "required": true, "min_length": 2, "max_length": 64 },
        { "key": "llm_mode", "type": "select", "label_zh": "模型运行方式", "options": ["local_ollama", "cloud_api"], "default": "local_ollama" },
        { "key": "api_slug", "type": "string", "label_zh": "云端服务标识", "required": true, "pattern": "^[a-z][a-z0-9-]+$", "visible_when": { "key": "llm_mode", "equals": "cloud_api" } },
        { "key": "max_concurrency", "type": "integer", "label_zh": "并发数", "default": 2, "minimum": 1, "maximum": 16 },
        { "key": "enable_web_ui", "type": "boolean", "label_zh": "附带网页问答界面", "default": true }
      ]
    }
  ]
}
```

#### 受支持的 `wizard.schema.json` 校验与条件显隐子集（`crates/pm-engine`）
为保证桌面端、CLI 与安全预览的确定性执行，内核支持以下 JSON Schema 校验子集（兼容 `fields[]`、`steps[].fields[]` 与 `properties` + `required` 三种结构）：
- **`pattern`**：ECMA/Rust `regex` 正则表达式校验；`template.preview` 阶段若检测到非法正则，直接判定 `recipe_valid = false` 并阻止导入。
- **`min_length` / `minLength`、`max_length` / `maxLength`**：按 Unicode 字符数限制字符串长度；解析期校验 `min_length <= max_length`。
- **`minimum`、`maximum`**：有限数值区间校验（`field_type = "integer"` 时同步校验整数格式）；解析期校验 `minimum <= maximum`。
- **`visible_when` / `x-visible-if`**（`{ "key": "<parent_key>", "equals": "<scalar>" }`）：仅当父字段可见且当前有效值等于 `equals` 时，当前字段才展示并强制校验 `required` 与数值/正则约束；隐藏字段自动跳过校验。

---

## 二、6 大项目类型的模板差异化规范矩阵

> **容器口径对齐注记（2026-12-05 · Q20–Q21）**：下表中的容器部分均已统一对齐 **标准 Docker Compose**（历史模板与代码仍兼容 `"podman-compose"` 别名），并在新建项目/制作模板阶段引入可选「镜像能力目录 + 智能镜像规则」自动生成标准 `workspace.toml` / `deploy/docker-compose.yml`（不改动 `.tplpkg` 包结构）。完整扩展业务矩阵见 [16-unified-docker-and-smart-image-rules.md](./architecture/16-unified-docker-and-smart-image-rules.md)。

| 项目类型 (`profile`) | 环境配方 (`scaffold/workspace.toml`) | 领域宪法 (`scaffold/standards/constitution.md`) | 验收与冒烟 (`scaffold/run.json` 等) | 同步忽略清单 (`.syncignore`) | 标准交付导出 (`scaffold/deploy/` 等) |
|---|---|---|---|---|---|
| **`web`** (Web 全栈/CMS) | `Mise/Compose (Docker)` + DB/Redis + `Caddy(HTTPS)` | 禁止硬编码 `localhost`；必须提供 `/health`；密钥走 `.env` | Axum 反代预览 + HTTP 200 & 无 Console Error | `node_modules/`, `vendor/`, `.next/`, DB 卷 | `Dockerfile` + `compose.prod.yml` + `DEPLOY.md` (含 Linux Compose / 1Panel / 宝塔 / Coolify 离线导入指引) |
| **`script`** (后端脚本/自动化) | `uv`/`Mise` 或隔离 `Compose (Docker)` | 每写新脚本须同步维护 `run.json`；严禁写死宿主机绝对路径 | `run.json` 表单跑测 + `--self-check` 退出码 0 | `.venv/`, `__pycache__/`, 大型输出数据 | 可移植运行包 / `cron` / `systemd` / 容器定时任务 |
| **`ai-llm`** (AI/LLM 应用) | `uv`/`Pixi` + `Ollama` + 向量库容器 | 声明最低内存/显存；评测集与提示词解耦；严禁日志打印 Key | 批量评测样本表单 + 模型延迟与连通探针 | `*.gguf`, `*.safetensors`, `.pixi/`, 模型缓存 | API 编排包 + `models.lock` + 硬件需求卡 |
| **`app`** *(二期)* (桌面/移动 App) | `Mise` + `FVM` / Tauri / Android SDK | 明确目标平台 ABI；跨端路径与权限声明规范 | 一键构建唤起模拟器/客户端 + 崩溃日志采集 | `target/`, `build/`, `.gradle/`, `Pods/` | 多端安装包构建流水线 + GitHub/Gitee Releases 配置 |
| **`hardware`** *(三期)* (智能硬件/IoT) | `PlatformIO Core` / `Arduino CLI` | 锁死板卡 FQBN、引脚映射表与波特率；禁用高危熔丝命令 | 固件编译（检查 Flash/RAM 占用）+ 串口报文监视 | `.pio/build/`, 交叉编译缓存 | 烧录固件包 (`.bin/.hex`) + 接线/烧录白话指南 |
| **`monorepo`** (多服务复合) | `[[services]]` 自由组合以上任意引擎 | 定义跨服务接口契约与端口段防冲突规则 | 按子服务分组的多 Tab 预览与联合健康灯 | 各子服务忽略规则并集 | 多服务联合编排生产交付包 |

---

## 三、Copier 启发式「活模板升级机制」（`.template-lock.json`）

传统模板在项目初始化后即失去联系，作者修复了环境坑或升级了 AI 规范后，老用户无法受益。`wpmmcc-dev` 在项目根目录生成 `.template-lock.json` 维护模板血缘：

```json
{
  "schema_version": "1.0",
  "template_id": "tpl_ai_rag_starter",
  "installed_version": "1.2.0",
  "answers": { "project_name": "公司法务助手", "llm_mode": "local_ollama", "enable_web_ui": true },
  "managed_files": {
    "workspace.toml": "sha256:9a81...",
    "standards/constitution.md": "sha256:44cd..."
  }
}
```

### 安全受控升级与活迁移流程（新增 / 冲突 / 重命名 / 删除）
1. 检测到云端存在 `v1.3.0` 时，项目顶部显示温和提示「模板有更新（修复了容器启动兼容并增强 AI 规范）」。
2. 用户点确认升级 → 内核首先利用 `gitoxide` 创建**自动时光机影子快照**。
3. **三方比对（3-Way Merge）**：严格只针对 `managed_files` 范围内的环境、宪法、Skills 与交付模板执行更新；**对用户自己修改过的业务代码（`scaffold/` 衍生文件）绝不强行覆盖**，若 `managed_files` 曾被用户手工微调则保留本地文件并生成 `.template-new` 与差异预览，仅在显式 `accept_conflicts` 授权后覆盖。
4. **受控路径重命名与移除迁移（`migrations.renames[]` & `removed_managed_paths[]`）**：
   - `template.json` 可声明 `migrations: { "renames": [{ "from": "deploy/old.yml", "to": "deploy/new.yml" }] }`（所有 `from`/`to` 必须位于受控治理/交付路径白名单内，严禁触及业务源码）。
   - 未传入 `accept_renames` 时，重命名仅记录在 `pending_renames[]` 并置 `fully_applied = false`；若源文件 `from` 存在本地修改，未同时传入 `accept_conflicts` 时绝不删除 `from`（生成 `to.template-new` 提示人工审核）。
   - 上游模板不再包含的旧受控路径默认保留于本地并在 `removed_managed_paths[]` 提示；仅当用户显式传入 `accept_delete_paths`（且若本地有修改还需同时传入 `accept_conflicts`）时才执行删除并清理 `.template-lock.json` 记录。
   - CLI / 桌面端可通过 `template.upgrade_with_migrations` 传入 `accept_delete_paths` 与 `accept_renames`。

---

## 四、万级指定付费用户 ACL 授权与商业流转架构

依据商业规范：付费会员（`$15/年`）最多发布 **100 个**模板；可见性支持 **公开免费**（免费用户免登录即可无限导入）或 **指定付费用户可用**（单模板支持 **10,000+** 指定用户，且被授权人必须是有效付费会员）。

### 1. PostgreSQL 高性能数据模型

```sql
CREATE TABLE templates (
    id              TEXT PRIMARY KEY,
    owner_user_id   TEXT NOT NULL,
    slug            TEXT NOT NULL,
    visibility      TEXT NOT NULL CHECK (visibility IN ('free_public', 'designated_paid')),
    latest_version  TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('active', 'suspended', 'deleted')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (owner_user_id, slug)
);

-- 核心万级授权表：联合主键支持 10 万+ 授权记录下 1ms 级点查
CREATE TABLE template_grants (
    template_id     TEXT NOT NULL REFERENCES templates(id),
    grantee_user_id TEXT NOT NULL,
    grant_source    TEXT NOT NULL CHECK (grant_source IN ('manual', 'csv_batch', 'invite_code', 'webhook')),
    granted_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at      TIMESTAMPTZ,
    PRIMARY KEY (template_id, grantee_user_id)
);
CREATE INDEX idx_grants_user ON template_grants (grantee_user_id) WHERE revoked_at IS NULL;

-- 批量兑换码与邀请链接表（无需作者手动录入 1 万个邮箱）
CREATE TABLE template_invite_codes (
    code_hash       TEXT PRIMARY KEY,
    template_id     TEXT NOT NULL REFERENCES templates(id),
    max_uses        INT NOT NULL,
    used_count      INT NOT NULL DEFAULT 0,
    expires_at      TIMESTAMPTZ,
    disabled_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
```

### 2. 作者端 3 种万级批量授权方式
1. **CSV / 账号列表批量导入**：官网创作者后台或 `wpmmcc-dev template grant-csv` 一次性上传 1 万行用户 ID/邮箱，异步批处理入库并返回未注册/未付费明细。
2. **限次兑换码 / 专属邀请链接**：作者生成 1 条最多可被 10,000 人领取的链接；未付费学员点开链接时，引导先完成 `$15/年` 会员开通，支付成功自动绑定授权并拉起桌面端一键建项。作者可用 `POST /v1/templates/{id}/invite-codes/deactivate`（JSON：`{"code":"…"}`）停用单个码，重复停用返回 204。停用后兑换返回 404，不影响其他码或既有授权。
3. **外部平台 Webhook 自动发权**：提供签名 Webhook API，方便知识星球、小鹅通、Stripe、Gumroad 等课程/社群平台在成交后自动调用接口为用户开通指定模板权限。

### 3. 动态双重鉴权下载与宽容过期策略
1. 客户端导入 `designated_paid` 模板 → 请求 `POST /v1/templates/{id}/acquire`。
2. 云端原子校验：① 申请者是**有效付费会员**；② `template_grants` 存在未撤销记录；③ 模板 `status = 'active'`。
3. 通过后签发 **5 分钟短时效 CDN 签名 URL（Cloudflare R2 / OSS）**，客户端直接从边缘 CDN 高速拉取（不消耗应用服务器和 `app-relay` 带宽）。
4. **到期/撤销不锁本地代码**：会员到期或作者撤销授权后，用户本机**已经创建好并正在开发的项目 100% 保留完整运行能力**，仅禁止新建基于该模板的项目或拉取该模板后续新版本。

---

## 五、模板安全防投毒与三级信任治理

* **零静默钩子铁律**：严禁模板在导入或升级阶段静默执行任意宿主机 Shell 脚本！所有环境初始化必须通过受审声明式 `workspace.toml` 由 `env-providers` 解释执行；用户在点击创建前必须看到「模板安全预览单」（列出将拉取哪些托管引擎、需要哪些系统权限、暴露哪些本地端口）。
* **三级徽章与云端安检**：区分 `官方模板`、`认证创作者`、`普通社区模板`；发布 `.tplpkg` 时云端静态扫描危险命令、硬编码密钥与可疑外链，配合用户举报与云端**全网一键紧急下架熔断机制**。
