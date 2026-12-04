# 04 · 模板发布：客户端验证通过后才能发布

| 属性 | 内容 |
|---|---|
| **状态** | **已确认**（**Q2=A**；**Q4=B**；**Q10=C** 无引擎 Fail-Closed + 平台审计后门默认关） |
| **关联基线** | [DOC-04](../04-template-standard-and-acl-ecosystem.md)、[DOC-09](../09-delivery-packaging-and-external-triggers.md) |
| **日期** | 2026-12-04 |

---

## 1. 硬规则

**模板发布（上架到商店 / 生成可分发签名包）必须先在本机客户端完成验证，且结果为「可用」；未通过不得发布。**

```text
作者本地：pack → 解析台校验 →（约定级别的）实例化/环境验证
                → 产出 Validation Bundle（签名证据）
                → 云端仅接受带有效证据的 publish
```

云端负责：身份、配额、ACL、存储、签名核验；**不负责代替作者机器证明「这套配方在真实引擎上能起来」**。

---

## 2. 验证分级（Q2=A 已锁定）

| 级别 | 内容 | 耗时/成本 | 用途（已锁定） |
|---|---|---|---|
| **L-A 静态** | 解析台：`template.json` schema、配方可解析、无镜像 blob、无静默钩子、路径白名单、向导 schema 合法 | 秒级 | 每次 pack 必过；单独不足以发布 |
| **L-B 实例化** | 临时目录 create-from-template → 文件树完整、`workspace.toml` 可加载、端口占位齐全 | 分钟级 | **社区公开模板最低上架门槛** |
| **L-C 环境可用** | 临时项目 `env prepare/up`（含 **真实 pull**，Q4=B）+ 健康/冒烟 → 再 `down` 清理 | 数分钟～更长 | **官方 / 付费指定模板必过**；社区鼓励 |

**门槛**（已锁）：**指定付费 = L-C**；**官方（免费+付费）一律 L-C**（Q12=A）；**社区公开免费 = 至少 L-B**。  
**官方通道**（Q16）：内嵌官方模板 **不经作者本机签字**；L-C 证据由 **GitHub 六平台 CI** 产出，与 Bundle schema 同源；缺证据则 release 失败。  
**产品含义**（见 [08](./08-business-flow-access-github-soft-bootstrap.md)）：付费/官方卖的是 **验证过的开箱可部署**（配置模板 + 证据），不是镜像包。模板架构本身**不再迭代**（见 [02](./02-template-config-distribution.md)、[10](./10-review-config-template-and-relationship.md)）。

---

## 3. Validation Bundle（发布凭证，逻辑字段）

发布请求应携带（或云端可核验的摘要）：

| 字段 | 说明 |
|---|---|
| `template_id` / `version` / `package_sha256` | 与包一致 |
| `parser_contract_version` | 解析台契约版本 |
| `level` | `static` / `instantiate` / `env_live` |
| `recipe_valid` | 必须为 true |
| `host` | OS/Arch、引擎种类（Docker/Podman/…）脱敏摘要 |
| `smoke_results[]`（L-C） | 服务 id → pass/fail；含镜像 pull 成功证据（Q4=B） |
| `client_attestation` | 客户端签名或登录态绑定的短时凭证，防伪造「我本地过了」 |

未带齐或核验失败 → API 拒绝 `publish`。

---

## 4. 与「创建 ≠ 自动 up」的关系

- **日常用户**从模板创建项目：仍可不自动 up（降低首次摩擦与磁盘压力）。
- **作者发布门禁**的 L-C：是作者机器上的 **临时验证项目**，验证完应可一键清理；不改变终端用户默认行为。

---

## 5. 失败与重试

- 静态失败：阻断 pack/publish，展示解析台错误列表。
- L-C 失败：允许本地修配方后重跑；不得「跳过验证强制发布」（管理员后门若存在须审计日志，默认关闭）。
- 引擎缺失（**Q10=C**）：对普通作者 **Fail-Closed**——明确「本机无容器引擎，无法完成 L-C」，引导安装/复用引擎，**禁止**静默降级发布。社区 L-B 不依赖引擎，仍可发布。**平台/官方流水线**可开审计后门（默认关，每次 bypass 记审计）；作者不可自助绕过。

---

## 6. 验收清单

- [x] CLI `template validate` / publish 路径无 Bundle 或级别不足 → Fail-Closed（W2.1/W2.3）。
- [x] 云端 publish 接口校验 Validation Bundle（社区 ≥ L-B；官方/付费 ≥ L-C）。
- [x] 六平台 workflow `template-flow-6platform` 已挂；完整 L-C smoke 证据由 Runner 产出（W2.4）。
- [x] L-B/L-C harness 使用临时项目并清理；L-C 本机无引擎 Fail-Closed。
