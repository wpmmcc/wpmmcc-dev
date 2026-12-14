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
| **L-C 环境可用** | 临时 Docker Compose 项目实际启动（本地缺镜像时拉取）→ 目标实际就绪与镜像身份 → 精确停服和清理核对 | 数分钟～更长 | **官方 / 付费指定模板必过**；社区可提交 |

**门槛**（已锁）：**指定付费 = L-C**；**官方（免费+付费）一律 L-C**（Q12=A）；**社区公开免费 = 至少 L-B**。  
**官方通道**（Q16）：内嵌官方模板 **不经作者本机签字**；L-C 证据由 **GitHub 六平台 CI** 产出，与 Bundle schema 同源；缺证据则 release 失败。  
**产品含义**（见 [08](./08-business-flow-access-github-soft-bootstrap.md)）：付费/官方卖的是 **验证过的开箱可部署**（配置模板 + 证据），不是镜像包。模板架构本身**不再迭代**（见 [02](./02-template-config-distribution.md)、[10](./10-review-config-template-and-relationship.md)）。

---

## 3. Validation Bundle（发布凭证，逻辑字段）

发布请求应携带（或云端可核验的摘要）：

| 字段 | 说明 |
|---|---|
| `template_id` / `version` / `package_sha256` | 与包一致 |
| `parser_contract_version` | L-C 要求 `1.1`；旧 L-C 需重新运行 |
| `level` | `static` / `instantiate` / `env_live` |
| `recipe_valid` | 必须为 true |
| `host` | 脱敏的 `os`、`arch`、`engine=docker`、`engine_version`；当前不为 Podman 出具 L-C |
| `smoke_results[]`（L-C） | 全部通过、与归档 Compose 配方一致并覆盖必需服务。`readiness` 为 `loopback_http+actual_publish` 或 `docker_container_healthy`；`containers` 记录实际项目中的容器 ID、Compose 服务名、镜像引用和镜像内容 ID |
| `client_attestation` | L-B 可用本地报告标记。任何 L-C 均要求 Cloud 钉扎的独立验证器签名 |

未带齐或核验失败 → API 拒绝 `publish`。

L-C 使用 `wpmmcc-validation-ed25519-v1;key_id=<原始公钥 SHA-256 十六进制>;signature=<标准 Base64>`。签名输入是 `wpmmcc-template-validation-ed25519-v1\npassed=true\n`（`\n` 为换行）加 UTF-8 紧凑 JSON。对象键递归按升序排序，数组顺序保留；按协议结构导出字段，排除 `client_attestation` 本身。

独立验证器仅在隔离 Owner 中注入 `WPMMCC_TEMPLATE_VALIDATION_SIGNING_KEY_PKCS8_B64`（含公钥的未加密 Ed25519 PKCS#8 v2 DER，再做标准 Base64），只用它验证经人批准的受控包；不要在普通作者 Profile、项目环境、容器或日志中放置密钥。Cloud 的 `WPMMCC_TEMPLATE_VALIDATION_PUBLIC_KEYS_B64` 接受最多 16 个逗号分隔的标准 Base64 原始 32 字节公钥。不配置则所有 L-C 发布拒绝；轮换时可并行信任新旧公钥，停用后旧证据需重新验证。这个信任列表不是下载包的 Registry 签名密钥。

离线 Compose 配置样例只将这份可选公钥列表传给 Cloud API，不传私钥。不配置公钥仍可运行 Cloud，社区 L-B 发布不变。

---

## 4. 与「创建 ≠ 自动 up」的关系

- **日常用户**从模板创建项目：仍可不自动 up（降低首次摩擦与磁盘压力）。
- **作者发布门禁**的 L-C：`WPMMCC_VALIDATE_LC_SMOKE=1` 仅在获准的本机验证器或受控 CI 中启用；普通作者本机通过但未签名的报告只用于排查。运行和清理在随机命名的临时 Compose 项目内，不改变终端用户默认行为。

---

## 5. 失败与重试

- 静态失败：阻断 pack/publish，展示解析台错误列表。
- L-C 失败：修配方后重跑。Cloud 的普通与管理员发布入口都不绕过验签。
- 本机 Docker 缺失、不就绪或清理未通过：不签发成功证据，不静默降级。社区 L-B 不依赖引擎，仍可发布。

---

## 6. 验收清单

- [x] CLI `template validate` / publish 路径无 Bundle 或级别不足 → Fail-Closed（W2.1/W2.3）。
- [x] 云端 publish 接口校验 Validation Bundle（社区 ≥ L-B；官方/付费 ≥ L-C）。
- [ ] 用受信验证器在六个平台验收正式 L-C，不能将本机 Docker 代表夹具的签名当作六平台证明。
- [x] L-B/L-C harness 使用临时项目并清理；L-C 本机无引擎 Fail-Closed。
