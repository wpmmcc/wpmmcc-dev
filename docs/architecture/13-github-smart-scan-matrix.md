# 13 · GitHub Soft Scan 对标矩阵（Coolify Smart Scan）

| 属性 | 内容 |
|---|---|
| **状态** | ✅ W3.1 |
| **关联** | [08](./08-business-flow-access-github-soft-bootstrap.md) · [11](./11-unified-execution-plan.md) W3 · Q13=B |
| **日期** | 2026-12-04 |
| **对标** | [Coolify Smart Scan](https://coolify.io/docs/applications/builds/smart-scan) |

---

## 1. Coolify 能力摘要

| Coolify 行为 | 说明 |
|---|---|
| 克隆后扫描 | 创建应用时 clone 仓库并探测构建物 |
| Compose 优先 | 基目录下有 Compose → 建议 Docker Compose，**优先于**同目录 Dockerfile |
| Dockerfile 次选 | 无 Compose 时建议 Dockerfile；识别 `Dockerfile*` 变体 |
| 子目录仅列表 | 仅出现在子目录的文件 → 列出供手选，不自动改 build pack |
| EXPOSE 端口 | 读 Dockerfile 首个数值 `EXPOSE` 作建议端口 |
| Env 模板 | 基目录 `.env.example` / `.env.sample` / `.env.template` / `.env.dist` / `.env.local.example` |
| 扫描失败 | **不阻止**继续手选 build pack / 路径 / 端口 |
| Base directory | 支持 monorepo 基路径；路径相对基目录 |

---

## 2. wpmmcc-dev 必达 / 可选

| # | 能力 | 优先级 | wpmmcc 落点 | 验收 |
|---|---|---|---|---|
| M1 | 公开仓 shallow clone | **必达** | `github.soft_scan` / init 可选 URL | clone 失败仍可建空项 |
| M2 | Compose > Dockerfile 优先级 | **必达** | `DetectionReport.suggested_pack` | 基目录 Compose 压过 Dockerfile |
| M3 | 识别 compose / Dockerfile 文件名 | **必达** | 探测器 | `compose.y{a,}ml`、`docker-compose.y{a,}ml`、`Dockerfile*` |
| M4 | 子目录候选列表 | **必达** | `candidates[]` | 不自动改建议 pack |
| M5 | 扫描失败不挡建项 | **必达** | 错误进 `errors[]` / `warnings[]` | Q13；项目仍创建 |
| M6 | `.env.example` 等探测 | **必达** | `env_templates[]` | 仅探测，不自动导入密钥 |
| M7 | Dockerfile `EXPOSE` 端口 | **必达** | `suggested_port` | 无则 None |
| M8 | 默认不 `env up` | **必达** | Q13=B | 「尝试启动」另入口（W3.4） |
| M9 | 缺失才写治理文件 | **必达** | W3.3 | 不覆盖已有 `AGENTS.md` |
| M10 | 私有仓 / Deploy Key | 可选 | 后续 | 本波次公开 HTTPS |
| M11 | Nixpacks / Railpack / Static | 可选 | 后续 | 本波次 Compose/Dockerfile |
| M12 | 子模块内 Compose | 可选 | 不对齐 Coolify 现状 | 文档注明不扫 submodule |
| M13 | Git remote 写入项目设置 | 必达（W3/W4.4） | remote URL | push=L3 |

---

## 3. DetectionReport（逻辑字段）

与 protocol `DetectionReport` 对齐：

- `repo_url` / `branch` / `base_dir`
- `suggested_pack`: `compose` \| `dockerfile` \| `none`
- `compose_file` / `dockerfile`（建议路径，相对 base）
- `candidates`: 子目录/多文件候选
- `env_templates`
- `suggested_port`
- `warnings` / `errors`
- `clone_ok` / `scan_ok`

---

## 4. 本波次非目标

- 不把本机冒烟当正式 L-C（仍归 W2.4 Runner）。
- 不自动 `env up`（W3.4 手动「尝试启动」）。
- 不在 pack 时打入项目级 Agent MCP（已由 W1 堵）。
