# 20 · 同一候选六平台签名矩阵（G3 / R04）

| 属性 | 内容 |
|---|---|
| **门禁** | G3 · 审计 **R04** |
| **状态** | 流程与清单就绪；**正式签名密钥暂缓**（对公下载前再配）。当前用 `workflow_dispatch` 在 Runner 上做**无 updater 签名**的六平台打包/安装生命周期验证；`v*` tag + Secrets 留给正式发布 |
| **工作流** | [`.github/workflows/release-6platform.yml`](../../.github/workflows/release-6platform.yml)（`push` tag `v*` 或 `workflow_dispatch`） |
| **上游看板** | [ARCH-19](./19-public-release-execution-plan.md) · 审计 [06-release-gates.md](../release-readiness-audit/06-release-gates.md) |

---

## 1. 门禁意图

以**锁定源码 SHA** 跑六平台 tag/dispatch 路径，产出：

1. 注入 updater 公钥后的六目标安装包 + 清单 + SHA-256  
2. 发布/draft 晋级：谁填充 `releases_data`、哪个公开 URL 对应哪个文件  
3. 每平台验收表签字（见下）  
4. 产物哈希回填 Portal 下载区（与 G2 同一候选）

**Nightly / Fast 绿不得替代本门禁。** Runner 编译成功 ≠ 同一候选的签名冷装/升级/卸载证据。  
**`scripts/verify-6platform-runner.py`（无 updater 签名）≠ T13 / ARCH-20 R4 签核**；T13 机器可读矩阵见 [`t13-platform-signoff-matrix.json`](../modular-workspace-evolution/t13/t13-platform-signoff-matrix.json)。

---

## 2. 平台矩阵与验收清单

对锁定候选的**每一个**目标，QA 在真实（或等价）宿主上勾选：

| 平台 ID | 预期产物形态（示例） | 冷装 | 双击/首次启动 | 旧版→本版升级 | 拒错误签名 | 卸载保留测试工程 |
|---|---|---|---|---|---|---|
| `win-x64` | NSIS `.exe` | ☐ | ☐ | ☐ | ☐ | ☐ |
| `win-arm64` | NSIS `.exe` | ☐ | ☐ | ☐ | ☐ | ☐ |
| `darwin-x64` | `.dmg`（公证） | ☐ | ☐ | ☐ | ☐ | ☐ |
| `darwin-arm64` | `.dmg`（公证） | ☐ | ☐ | ☐ | ☐ | ☐ |
| `linux-x64` | `.deb` | ☐ | ☐ | ☐ | ☐ | ☐ |
| `linux-arm64` | `.deb` | ☐ | ☐ | ☐ | ☐ | ☐ |

### 验收细则（各平台相同）

| 步骤 | 通过标准 |
|---|---|
| **冷装** | 从 R03 实际分发入口（Portal `/releases` 或等价 CDN）取得本候选包；干净机/干净 Profile 安装成功 |
| **首次启动** | 双击/启动器首启到主界面；无未说明的崩溃或签名拦截 |
| **升级** | 安装前一公开发布（或指定 N-1）后再装本候选；项目列表与测试工程仍在 |
| **拒错误签名** | 篡改包或错误公钥路径下安装/更新失败，且有可理解提示；不静默降级 |
| **卸载保工程** | 卸载客户端后磁盘上的测试项目目录与用户数据仍在（除非产品明确提供「一并删除」且默认关闭） |

签核记录：平台、操作者、日期、安装包 SHA-256、Git 候选 SHA、workflow run URL。**签名私钥不得进入报告或仓库。**

---

## 3. 谁填充 `releases_data` / URL 映射

| 角色 | 职责 |
|---|---|
| **发行工程** | 触发/监护 `release-6platform.yml`；保管密钥与公证凭据（CI secrets，不入库）；产出六包 + SHA 清单 |
| **Web / SRE** | 将签名包与 `manifest.json` 写入 Docker 卷 `releases_data`（见 `deploy/docker-compose.prod.yml` → Caddy `/srv/releases`）；核对公开 URL ↔ 文件名 ↔ SHA-256 |
| **官网产品** | 确认 Portal `DesktopDownloadPanel` / 构建注入的 `VITE_RELEASES_BASE_URL`、`VITE_DESKTOP_RELEASE_VERSION` 指向本候选；未发布平台保持 `available: false` |
| **六平台 QA** | 完成上表五步并附证据；驳回「仅 Nightly 绿」结案 |

建议目录约定（可按环境调整）：

```text
releases_data/
  <version>/
    wpmmcc-dev_win-x64.exe
    wpmmcc-dev_win-arm64.exe
    wpmmcc-dev_darwin-x64.dmg
    wpmmcc-dev_darwin-arm64.dmg
    wpmmcc-dev_linux-x64.deb
    wpmmcc-dev_linux-arm64.deb
    manifest.json          # 见 public/releases/manifest.example.json
```

公开基址示例：`https://<host>/releases/<version>/...`（须与 Portal 构建时的 `VITE_RELEASES_BASE_URL` 一致）。

---

## 4. 阻断项：密钥与公证

| 阻断 | 说明 |
|---|---|
| Windows 码签证书 | 未配置则 Win 包不得标 `available: true` 对公 |
| Apple Developer + 公证 | 未公证的 macOS 包不得对公宣称「可冷装」 |
| Updater 公钥注入 | tag 路径须注入与客户端一致的公钥；缺省公钥拒绝空签名属正常，不能当作本门禁通过 |
| 同一候选 SHA | 六包必须来自同一锁定源码；禁止拼凑不同 Nightly |

密钥未到位时：G3 **保持未关闭**；Portal 可保留下载 UI 与诚实占位（`available: false`），但发行文案不得写「已开放六平台签名下载」。

---

## 5. SHA / 清单回填占位（Portal）

G3 通过后，将真实值回填至：

1. **`apps/web-portal/public/releases/manifest.json`**（及生产 `releases_data` 卷上的同名文件）— 运行时由 `DesktopDownloadPanel` `fetch`；schema 见 [manifest.example.json](../../apps/web-portal/public/releases/manifest.example.json)。未签名前须保持 `available: false` / 空 `sha256`。  
2. **构建期注入** — `VITE_DESKTOP_RELEASE_VERSION` / `VITE_RELEASES_BASE_URL` / `VITE_DESKTOP_PUBLISHER`（面板内置 `DESKTOP_ARTIFACTS_FALLBACK` 仅在 manifest 不可达时兜底）  
3. **回填助手** — 六平台签名包齐套后执行：  
   `python3 scripts/fill-releases-manifest.py --artifacts-dir <signed-dir> --version <ver> --write`  
   再把同目录安装包装入 `releases_data` 卷；Portal 可用 `./scripts/build-portal-release.sh` 冷装。

### 回填占位表（发布时填写）

| Artifact `id` | filename | sha256 | sizeLabel | available |
|---|---|---|---|---|
| `win-x64` | `wpmmcc-dev_win-x64.exe` | _TBD_ | _TBD_ | false |
| `win-arm64` | `wpmmcc-dev_win-arm64.exe` | _TBD_ | _TBD_ | false |
| `darwin-x64` | `wpmmcc-dev_darwin-x64.dmg` | _TBD_ | _TBD_ | false |
| `darwin-arm64` | `wpmmcc-dev_darwin-arm64.dmg` | _TBD_ | _TBD_ | false |
| `linux-x64` | `wpmmcc-dev_linux-x64.deb` | _TBD_ | _TBD_ | false |
| `linux-arm64` | `wpmmcc-dev_linux-arm64.deb` | _TBD_ | _TBD_ | false |

候选 Git SHA：`_TBD_` · workflow run：`_TBD_` · 发布者显示名：`wpmmcc-dev`（或实际签名主体）

---

## 修订记录

| 日期 | 说明 |
|---|---|
| 2026-12-07 | 初稿：G3/R04 工作流、六平台验收、releases 职责、密钥阻断与 SHA 回填占位 |
| 2026-12-08 | 明确 `verify-6platform-runner` 无签名路径 ≠ T13/ARCH-20；链到 T13 矩阵 JSON |
