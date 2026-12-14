# 12 · 模板/项目流程命令规范（短文）

| 属性 | 内容 |
|---|---|
| **状态** | ✅ W1.6 完成；W2 validate 已接线 |
| **关联** | [11](./11-unified-execution-plan.md) · [01](./01-template-project-container-model.md) · Q5/Q7/Q9/Q19 |
| **日期** | 2026-12-04 |

---

## 1. 模板进入项目：三入口

| 命令 | 何时用 | 行为 | 权限 |
|---|---|---|---|
| `template.import` | **新建**目录从模板创建 | 写满 scaffold + lock；`overwrite` 为危险全覆盖 | L3 |
| `template.upgrade` | 已有 **`.template-lock.json`** 且同 `template_id` | 仅 `managed_paths` 三方合并 | L3 |
| `template.adopt` | 已有项目 **无 lock**（空白/GitHub/init） | 空基线合并 managed；已有文件冲突 → `.template-new` | L3 |

硬规则：

1. 有 lock → 禁止走 `adopt`（提示用 `upgrade`）。  
2. 无 lock → 禁止把 `import --overwrite` 当默认「合模板」。  
3. 创建/导入后 **不** 自动 `env up`。  
4. `code_baseline` 只在首次标记；pack 时剥离。

CLI：

```bash
wpmmcc-dev template import --file x.tplpkg --dir ~/p --name Demo
wpmmcc-dev template upgrade --file x.tplpkg [--accept-conflict PATH]
wpmmcc-dev template adopt   --file x.tplpkg [--accept-conflict PATH]
```

---

## 2. 删除项目

| 参数 | 默认 | 含义 |
|---|---|---|
| `purge_files` | `false` | 是否删除项目目录 |
| `delete_volumes` | `false` | 在确认停服后删除可确认归属的项目命名卷；不删外部卷或绑定目录 |

两者均 L3；UI 分开展示。删卷不等于删目录。

```bash
wpmmcc-dev projects delete --project-id proj_xxx
wpmmcc-dev projects delete --project-id proj_xxx --delete-volumes
wpmmcc-dev projects delete --project-id proj_xxx --purge-files --delete-volumes
```

---

## 3. 发布验证级别（W2）

| 级别 | 命令面 | 要求 |
|---|---|---|
| L-A | `template.validate --level static` | schema、无 blob、无项目级 MCP 配置 |
| L-B | `template.validate --level instantiate` | 临时实例化成功（社区最低） |
| L-C | `template.validate --level env_live` | up + pull + smoke；官方/付费必过；本机无完整 smoke 时 Fail-Closed |

```bash
wpmmcc-dev template validate --file x.tplpkg --level instantiate --bundle-out bundle.json
```

证据载荷：`ValidationBundle`（protocol）；云端 publish / upload 核验 `validation_bundle` 或 `X-Validation-Bundle`。

---

## 4. 错误码约定（落地时沿用）

| 场景 | 期望 |
|---|---|
| adopt 但已有 lock | `InvalidParam` + 提示 upgrade |
| upgrade 无 lock | `NotFound` |
| upgrade 不同 template_id | `SecurityBlocked` |
| pack 含 Agent MCP / OCI blob | `SecurityBlocked` / 云端 `BadRequest` |
| 无 Bundle 上架付费/官方 | 云端 4xx（W2） |
