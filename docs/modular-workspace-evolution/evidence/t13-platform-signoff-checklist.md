# T13 · 六平台签核清单（脚手架 · 不伪造通过）

对照 [ARCH-20](../../architecture/20-signed-six-platform-matrix.md) 与候选 SHA `02da5fae51cf666284c8adef53ca4ae936200a8f`。  
本片只建立可追踪矩阵与诚实状态；**未**跑签名冷装/升级/卸载，**不得**标 R4 通过。

**机器可读源：** [`t13-platform-signoff-matrix.json`](../t13/t13-platform-signoff-matrix.json)（schema：[`t13-platform-signoff-matrix.schema.json`](../t13/t13-platform-signoff-matrix.schema.json)）。  
每平台 `cold_install` / `upgrade` / `uninstall` ∈ `deferred` | `pass` | `fail`；`deferred` 时 `evidence_paths.*` 必须为 `null`。  
校验：`python3 scripts/verify-t13-platform-signoff.py`。

关联：H01–H04 第三方一键跑仍关（见 `crates/pm-engine/src/third_party_one_click.rs`）；Q04/Q07 冒烟不顶替本表。

| 平台 ID | 产物形态 | 冷装 | 升级 | 卸载保工程 | 状态（矩阵） |
|---|---|---|---|---|---|
| `win-x64` | NSIS `.exe` | deferred | deferred | deferred | **deferred**（码签密钥未配） |
| `win-arm64` | NSIS `.exe` | deferred | deferred | deferred | **deferred**（码签密钥未配） |
| `darwin-x64` | `.dmg` | deferred | deferred | deferred | **deferred**（公证/密钥未配） |
| `darwin-arm64` | `.dmg` | deferred | deferred | deferred | **deferred**（公证/密钥未配） |
| `linux-x64` | `.deb` | deferred | deferred | deferred | **deferred**（同候选签名包未产） |
| `linux-arm64` | `.deb` | deferred | deferred | deferred | **deferred**（同候选签名包未产） |

## 本机已有但不计入六平台签核

| 项 | 级别 | 说明 |
|---|---|---|
| H01–H04 P0 单元证据 | R0 | 信任闸门；不证明安装包生命周期 |
| T10 MCP 11/0 | R0 | 协议面；非安装签核 |
| Q04 钥匙串冒烟 | R0/本机 | 非六平台矩阵 |
| `verify-6platform-runner.py` | 本机/Runner | **无 updater 签名**；**≠ T13 / ARCH-20 签核**（仅 PLAT-01..07 兼容冒烟） |

## 过关条件（尚未满足）

1. 同一候选 SHA 产出六包 + SHA-256，与 release tag / Portal manifest 一致。  
2. 矩阵每平台 `cold_install` / `upgrade` / `uninstall` 均为 `pass`，且 `evidence_paths` 指向真实操作者证据（R3/R4）。  
3. 密钥与公证到位、`public/releases/` 有对应包之前，Portal 保持 `available: false`（空 `sha256`）；文案不得宣称「已开放六平台签名下载」。  
4. **禁止**把 `verify-6platform-runner` 无签名路径或 Nightly 绿当成 T13 通过。
