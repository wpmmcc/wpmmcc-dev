# 02 · 模板仅配置分发（禁止完整镜像包）

| 属性 | 内容 |
|---|---|
| **状态** | **现状已满足**（评审 [10](./10-review-config-template-and-relationship.md)；**模板架构不再迭代**） |
| **关联基线** | [DOC-04](../04-template-standard-and-acl-ecosystem.md)；限额见 `DEFAULT_MAX_TPLPKG_*` / cloud `template_scan` |
| **日期** | 2026-12-04 |

---

## 1. 产品硬约束（确认，非改造目标）

**模板必须以配置文件方式分发，不得以「完整容器镜像 / 镜像 tar」作为模板本体。**  
代码已按此实现（pack 仅 `template.json` + `wizard` + `scaffold/**`；官方模板仅 `image:` 引用）。后续只做 **显式黑名单 / pack 排除 Agent 配置** 等补强，**不重做模板体系**。

| 允许进入 `.tplpkg` | 禁止进入 `.tplpkg` |
|---|---|
| `template.json`、`wizard.schema.json` | `*.tar` / OCI 镜像层 / `docker save` 产物 |
| `workspace.toml(.tmpl)`、compose / delivery 配方 | 预拉好的镜像 blob、本地 image store dump |
| `scaffold/` 业务骨架源码 | `node_modules`、`.venv`、构建缓存 |
| governance / testing / skills | 模型权重、大体积数据集 |
| 对公共/私有 registry 的 **镜像引用**（如 `image: postgres:16`） | 「把镜像打进包再离线灌入」作为默认发布形态 |

镜像在 **项目 `env up` / `prepare`** 时由本机引擎按配方 **按需拉取**（可走镜像加速器）；模板只声明「需要什么」，不承运「已经长什么样的磁盘镜像」。

**Q4=B**：`image:` 引用合法。L-C 证明：**社区/付费上架**走客户端 Bundle；**官方内嵌**走 **GitHub 六平台 CI 证据**（Q16）——不以开发者本机一次通过代替矩阵验收。

---

## 2. 为什么必须配置化

1. **体积**：同类（Coolify one-click、Portainer App Templates、CasaOS）均分发 compose/元数据，镜像走 registry。
2. **安全**：配置可静态审计；完整镜像难审、易投毒、难签名到层粒度。
3. **版本**：配置可语义化升级；镜像包会导致「模板版本」与「镜像 digest」纠缠。
4. **多项目共享**：同一 `postgres:16` 层可被多项目复用；打进每个模板则磁盘爆炸。

---

## 3. 模板内「容器」指什么

模板中的「容器」= **声明式环境配方**，不是运行中的容器：

```text
workspace.toml / deploy/docker-compose.yml
  → services[].image / build 上下文路径（相对 scaffold）
  → 端口占位（WPMMCC_PORT_*），非本机实端口
  → volume 名相对 compose project（实例化后隔离）
```

实例化到项目后：

- 配方落入项目目录（可被活模板升级更新 managed 路径）；
- 真正的容器在该项目第一次成功 `env up` 后出现。

---

## 4. 离线/内网例外（若启用须显式产品开关）

若未来支持「离线运行时包」，必须满足：

1. **与模板包解耦**：运行时/镜像缓存是 **引擎侧资产**（如 `~/.wpmmcc-dev/runtimes` 或镜像缓存导入），不是 `.tplpkg` 内容。
2. 模板仍只含配置；离线包通过独立「导入本地离线运行时」通道安装。
3. 默认公网路径不依赖离线包。

> 是否做「模板附带可选镜像清单 + 一键预拉」可以，但预拉结果仍属本机缓存，**不算模板发布物**。

---

## 5. 验收标准（发布与 CI）

- [x] 打包器拒绝将镜像层 / `docker save` / 超大二进制列入 `.tplpkg`（体积与扩展名/魔数黑名单；W1.2）。
- [x] `template.json` / 配方中的 `image:` 仅为引用字符串；解析台可列出「将拉取的镜像列表」供安全预览。
- [x] 官方 / 付费发布（L-C）：客户端 Validation Bundle；云端无 Bundle 拒收；L-A 对官方/付费浮动 `latest` 警告/阻断（W2.x / W2.5）。
- [x] 官方与社区模板 CI：包内无镜像 blob；六平台 workflow 已挂（正式 L-C smoke 证据仍归 GitHub Runner）。
- [x] 本地/云端压缩包上限统一 **64 MiB**（W5.2 / C-11）。
