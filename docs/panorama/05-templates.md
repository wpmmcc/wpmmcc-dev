# 05 项目模板体系与 `.tplpkg` 活体生态

## 1 定位与边界

`wpmmcc-dev` 将**“零门槛开箱起步 + 长期可维护升级”**抽象为 `.tplpkg` 活体模板体系：

- **45 套内置官方免费模板**：免登录即可实例化，覆盖 6 大 `ProjectProfile` 业务形态；镜像与运行配方与模板引擎解耦。
- **`.tplpkg`（`.tar.zst`）标准格式**：内置 `template-manifest.json`、向导字段（`wizard_fields`）、受管路径清单（`managed_paths`）、`content_blake3` 摘要及可选 Ed25519 作者签名，打包与导入全程强制脱敏、防 Zip-Slip 与防符号链接越狱。
- **Copier 风格三路非破坏性活体升级**：升级模板脚手架（如 CI、Dockerfile、`AGENTS.md`）前自动创建影子检查点，绝不覆盖用户修改过的受管文件与业务源码；冲突文件自动生成 `<file>.template-new` 与 unified diff 预览。
- **分级验证与云端发布attestation**：区分 `static`（L-A）/ `instantiate`（L-B）/ `env_live`（L-C）三阶验证，支持生成带域分离签名的 `ValidationBundle`（`wpmmcc-validation-ed25519-v1`）。

---

## 2 架构与代码位置

| 模块 / 文件 | 核心职责 |
|---|---|
| [../../crates/pm-engine/src/template.rs](../../crates/pm-engine/src/template.rs) | 模板打包（`pack_template*`）、只读安全预览（`preview_template`）、三级校验（`validate_template`）、首次导入（`import_template*`）、无血缘收编（`adopt_template*`）与活体升级（`upgrade_template*`） |
| [../../crates/pm-engine/src/template_lc.rs](../../crates/pm-engine/src/template_lc.rs) | L-C `env_live` 容器引擎探测与隔离 Compose 真实拉取/健康检查沙盒（受 `WPMMCC_VALIDATE_LC_SMOKE=1` 或 `CI=true` 门控） |
| [../../crates/pm-engine/src/official_templates.rs](../../crates/pm-engine/src/official_templates.rs) & [official_templates_batch2.rs](../../crates/pm-engine/src/official_templates_batch2.rs) | 45 套内置免登录官方模板（15 + 30）规格定义与实例化引擎 |
| [../../crates/protocol/src/lib.rs](../../crates/protocol/src/lib.rs) | 定义 `TEMPLATE_CATEGORY_TAXONOMY`（8×33 分类）、`TemplateValidationLevel`、`ValidationBundle`、`TemplatePreviewReport`、`TemplateImportReport`、`TemplateUpgradeReport`、`MAX_TPLPKG_ARCHIVE_BYTES` 等契约 |
| [../../crates/core-bus/src/lib.rs](../../crates/core-bus/src/lib.rs) | 分发 15 个模板与云模板指令，执行权限边界、L3 审批、云端签名与目录索引更新 |
| [../../apps/desktop/src/views/TemplatesView.tsx](../../apps/desktop/src/views/TemplatesView.tsx) | 桌面端模板广场：分类浏览、官方实例化、`.tplpkg` 安全预览与向导导入、活体升级冲突解决、[templateHelpers.ts](../../apps/desktop/src/utils/templateHelpers.ts)、[templateTaxonomy.ts](../../apps/desktop/src/utils/templateTaxonomy.ts) |

---

## 3 功能清单

### 3.1 45 套内置官方免费模板（按 6 大 `ProjectProfile` 分布）

| `ProjectProfile` | 数量 | 内置模板 ID 列表（核验自 `official_templates*.rs`） |
|---|---|---|
| **Web** (`web`) | **10** | `official-web-vite-api`, `official-web-wordpress-cms`, `official-web-headless-cms`, `official-web-astro-docs`, `official-web-admin-saas`, `official-web-ghost-cms`, `official-web-drupal-cms`, `official-web-wikijs`, `official-web-bookstack`, `official-web-nocodb` |
| **Script** (`script`) | **7** | `official-script-python-uv`, `official-script-etl-batch`, `official-script-minio-objects`, `official-script-postgres-jobs`, `official-script-rabbitmq-worker`, `official-script-meilisearch-index`, `official-script-n8n-workflows` |
| **AiLlm** (`ai-llm`) | **7** | `official-ai-llm-rag`, `official-ai-mcp-agent`, `official-ai-chromadb`, `official-ai-weaviate`, `official-ai-typesense`, `official-ai-redis-stack`, `official-ai-flowise` |
| **Monorepo** (`monorepo`) | **7** | `official-monorepo-fullstack`, `official-monorepo-cms-store`, `official-monorepo-umami`, `official-monorepo-listmonk`, `official-monorepo-metabase`, `official-monorepo-appsmith`, `official-monorepo-grafana-loki` |
| **App** (`app`) | **7** | `official-app-flutter`, `official-app-tauri-desktop`, `official-app-pocketbase`, `official-app-supabase-lite`, `official-app-hasura`, `official-app-postgrest`, `official-app-surrealdb` |
| **Hardware** (`hardware`) | **7** | `official-hardware-pio`, `official-hardware-iot-telemetry`, `official-hardware-nodered`, `official-hardware-zigbee2mqtt`, `official-hardware-influx-telegraf`, `official-hardware-homeassistant`, `official-hardware-mosquitto-grafana` |

### 3.2 8 大一级分类 × 33 二级子类市场体系（`TEMPLATE_CATEGORY_TAXONOMY`）

一级主组包含：`web-content`、`app-backend`、`ai-agents`、`data-bi`、`automation-ops`、`client-apps`、`hardware-iot`、`general`（共 8 组、33 个合法叶子子类），由 `normalize_template_category_pair` 统一校验与标准化。

### 3.3 模板全生命周期指令清单

| 阶段 | 命令 ID | 权限级 | 核心能力 |
|---|---|---|---|
| **官方浏览与预览** | `template.catalog.official` | `L0Read` | 列出 45 套免登录内置模板元数据与分类标签 |
| | `template.preview` | `L0Read` | 零写入沙盒解包检查、校验 Ed25519/BLAKE3、扫描浮动镜像标签及脚本风险 |
| **验证与打包** | `template.validate` | `L2ControlledEnv` | 按 `static` / `instantiate` / `env_live` 三级生成 `ValidationBundle` 报告 |
| | `template.pack` | `L2ControlledEnv` | 从项目生成脱敏 `.tplpkg` 归档（支持可选 Ed25519 作者私钥签名） |
| | `template.smart_configure` | `L2ControlledEnv` | 根据向导与能力配置合成/校验模板项目配置 |
| **导入与实例化** | `template.instantiate.official` | `L3HumanOnly` | 从内置官方模板直接创建项目并生成 `.template-lock.json` 与治理骨架 |
| | `template.import` | `L3HumanOnly` | 导入第三方/本地 `.tplpkg` 并渲染 `wizard_fields` 占位符 |
| | `template.adopt` | `L3HumanOnly` | 仅针对**尚无** `.template-lock.json` 的存量项目建立模板血缘；已有锁文件则拒绝并引导改用 `template.upgrade` |
| **活体升级与信任** | `template.upgrade` / `template.upgrade_with_migrations` | `L3HumanOnly` | 执行非破坏性受管文件升级，支持 `migrations.renames[]` 与冲突 `.template-new` 共存 |
| | `template.trust.reset` | `L3HumanOnly` | 人工重置云端模板注册表公钥信任锚（自动备份并清除指定 `registry_url` 或全部 pinned 公钥） |
| **云端市场联动** | `cloud.templates.list` / `cloud.template.preview` | `L0Read` | 查询云端模板市场列表（公开免费 / 成员 / 指定授权）及预览摘要 |
| | `template.cloud_publish` / `cloud.template.install` | `L3HumanOnly` | 发布带验证报告的 `.tplpkg` 至云端（创作者付费）或下载安装云模板 |

---

## 4 业务流

### 4.1 `.tplpkg` 打包、三级验证与云发布流程

```mermaid
flowchart LR
    Pack["L2 template.pack\n脱敏+排除密钥/容器大文件\n计算 BLAKE3 + 可选 Ed25519"] --> LA["L-A static\npreview_template 安全扫描\n检查浮动 :latest 与配方语法"]
    LA --> LB["L-B instantiate\n临时沙盒解包实例化\n验证 .template-lock.json 生成"]
    LB --> LC{"WPMMCC_VALIDATE_LC_SMOKE=1\n或 CI=true 且本机 Docker 可用?"}
    LC -->|"是"| Smoke["L-C env_live\n真实 Compose pull/up/健康探测/down -v\n记录 container_id 与 image_digest"]
    LC -->|"否 (Fail-Closed)"| FailLC["返回 L-C 验证未通过"]
    Smoke --> Bundle["产出 ValidationBundle\n可选 wpmmcc-validation-ed25519-v1 签名"]
    Bundle --> Publish["L3 template.cloud_publish\n携带校验凭证上架云端市场"]
```

### 4.2 非破坏性活体升级（`upgrade_template_with_options`）决策流

```mermaid
flowchart TD
    Start["触发 L3 template.upgrade / upgrade_with_migrations"] --> CheckLock{"检查 .template-lock.json\n与 template_id 一致性"}
    CheckLock -->|"缺失或 template_id 不匹配"| Reject["拒绝升级 (NotFound / SecurityBlocked)"]
    CheckLock --> CheckSigner{"enforce_same_signer 且\n非 official_builtin?"}
    CheckSigner -->|"公钥变更且未授权换签"| Reject
    CheckSigner -->|"校验通过"| Diff["计算受管集变化:\nexisting / new / removed / migrations.renames"]
    Diff --> Overreach{"新包声明未授权的业务路径?"}
    Overreach -->|"有越权"| Protect["拦截并保留用户业务文件\n记录警告"]
    Diff --> AutoCp["自动创建影子检查点\ncheckpoint::create_checkpoint"]
    AutoCp --> ApplyLoop["逐项比对用户现行文件哈希与 lock.managed_files"]
    ApplyLoop -->|"未改动或已在 accept_conflicts"| Overwrite["安全原子覆盖受管文件\n清理旧 .template-new"]
    ApplyLoop -->|"用户已修改且未强制覆盖"| EmitNew["保留用户文件不动\n写出 {file}.template-new + unified diff"]
    ApplyLoop -->|"新增受管路径"| NewOpt{"是否包含在 accept_new_managed_paths?"}
    NewOpt -->|"否"| Pending["保留 pending_managed_paths 等待用户确认"]
    NewOpt -->|"是"| Overwrite
```

---

## 5 数据与存储

- **`.template-lock.json`（项目根血缘锁）**：记录 `schema_version`、`template_id`、`template_version`、`origin_kind`（如 `official_builtin`）、`signer_public_key_b64`、`wizard_answers` 及 `managed_files`（每个受管相对路径对应的 SHA-256 基准摘要），作为下次升级三路对比与换签校验的唯一依据。
- **`.tplpkg` 归档约束常量（`template.rs`）**：
  - 压缩归档上限：`MAX_TPLPKG_ARCHIVE_BYTES` = **64 MiB**
  - 单文件解压上限：`DEFAULT_MAX_TPLPKG_ENTRY_BYTES` = **16 MiB**
  - 解压总字节上限：`DEFAULT_MAX_TPLPKG_TOTAL_UNCOMPRESSED_BYTES` = **128 MiB**
  - 最大条目数：`DEFAULT_MAX_TPLPKG_ENTRIES` = **10,000**
- **升级冲突副产品 `<rel_posix>.template-new`**：仅写入用户改动冲突文件的旁路建议稿，支持用户在桌面端对比 `diff_preview` 后决定保留、手工合并或经 `accept_conflicts` 覆盖并自动清理。

---

## 6 安全与权限

- **防解压炸弹与路径穿越**：`inspect_archive_file` 全程使用 `BoundedRead` 限制解压流大小，结合 `normalize_safe_rel_path` 与 `resolve_sandbox_path_no_symlink` 拒绝绝对路径、`..` 穿越、符号链接、硬链接及特殊设备文件。
- **签名连续性与防供应链投毒**：非内置模板首次导入锁定 `signer_public_key_b64`；后续升级默认开启 `enforce_same_signer=true`，若公钥与锁不一致立即触发 `SecurityBlocked` 拦截，除非用户经 L3 `template.trust.reset` 或显式 `allow_signer_change` 放行。
- **零实密钥打包与禁用浮动镜像**：`pack_template_with_options` 自动排除 `.env` 实密钥、容器持久化卷大文件（`is_forbidden_container_blob_path`）并对文本配置执行 `redact_secrets`；`template.validate` 在 `EnvLive` 级别将 `:latest` 等浮动镜像标签判定为硬性错误。
- **L-C 验证防伪造签名**：`ValidationBundle` 采用规范化递归键值排序 JSON（`canonical_validation_json`）加固定域分离前缀 `wpmmcc-template-validation-ed25519-v1\npassed=true\n` 执行 Ed25519 签名（`VALIDATION_ATTESTATION_ALGORITHM`），确保真实容器 ID 与 `sha256:` `image_digest` 不可篡改。

---

## 7 测试与验证

| 验证层级 | 测试来源 / 脚本 | 覆盖内容（2026-12-07 实测基线） |
|---|---|---|
| **Rust 单元测试** | `cargo test -p wpmmcc-pm-engine` | **85 passed** + `template_lineage_tests` **1 passed**，覆盖 `.tplpkg` 解压炸弹拦截、Zip-Slip、签名篡改、`adopt` 与 `upgrade` 冲突 `.template-new`、`migrations.renames`、校验凭据规范签名 |
| **批量官方模板冒烟** | [../../scripts/test-official-templates-batch2-create-only.py](../../scripts/test-official-templates-batch2-create-only.py)<br/>[../../scripts/test-official-templates-batch2-env-serial.py](../../scripts/test-official-templates-batch2-env-serial.py) | 批量创建全量 Batch-2 官方模板并串行拉起 Compose 与健康端口检查 |
| **CI 流程与 L-C 验证** | [../../scripts/template-flow-validate.sh](../../scripts/template-flow-validate.sh)<br/>[../../scripts/template-lc-fixture.sh](../../scripts/template-lc-fixture.sh)<br/>[../../scripts/verify-template-runtime-e2e.py](../../scripts/verify-template-runtime-e2e.py) | 打包、L-B/L-C 真实容器健康验证与 `ValidationBundle` 生成 |
| **数据恢复与静态核对** | [../../scripts/verify-template-object-restore-e2e.py](../../scripts/verify-template-object-restore-e2e.py)<br/>[../../scripts/check-registry-and-images.py](../../scripts/check-registry-and-images.py) | PostgreSQL + S3 模板检查点恢复实测；45 套内置模板清单与镜像 tag 合规审计 |

---

## 8 相关文档

- 上游架构决策：[模板发布客户端验证门禁 04](../architecture/04-template-publish-client-validation-gate.md) · [模板仅配置分发 02](../architecture/02-template-config-distribution.md) · [../architecture/10-review-config-template-and-relationship.md](../architecture/10-review-config-template-and-relationship.md)
- 容器运行与能力合成：[./06-containers-and-environments.md](./06-containers-and-environments.md)
- 总体系统架构：[./01-system-architecture.md](./01-system-architecture.md) · 全景测试矩阵：[./11-test-matrix.md](./11-test-matrix.md)
