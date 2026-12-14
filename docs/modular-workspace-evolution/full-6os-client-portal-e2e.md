# Full 6-OS Client + Portal Deep E2E（GitHub 原生 Runner）

| 属性 | 值 |
|---|---|
| Workflow | `.github/workflows/full-6os-client-portal-e2e.yml` |
| Orchestrator | `scripts/run-6os-client-portal-deep.py` |
| 触发 | `workflow_dispatch` + 每日 `30 4 * * *` UTC |
| 边界 | **不含**生产签名/真实支付/公网 NAT |

## 六个 Runner（与发包矩阵对齐）

| name | runs-on | 客户端打包 | 同机官网 | 客户端深入 |
|---|---|---|---|---|
| win-x64 | `windows-latest` | NSIS verify bundle | Chrome CDP + cloud-api + dist | smoke + Fit/Skills + beginner |
| win-arm64 | `windows-11-arm` | NSIS | 同上 | 同上 |
| darwin-x64 | `macos-15-intel` | macOS bundle | 同上 | + **native ui-e2e 窗口** |
| darwin-arm64 | `macos-latest` | macOS bundle | 同上 | + **native ui-e2e 窗口** |
| linux-x64 | `ubuntu-22.04` | `.deb` | Chromium CDP + Xvfb | smoke + Fit/Skills + beginner |
| linux-arm64 | `ubuntu-24.04-arm` | `.deb` | 同上 | 同上 |

## 同机「官网 ↔ 客户端」模型

每个 cell 本地完成：

1. `pnpm` 构建 `wpmmcc-desktop` + `wpmmcc-web-portal/dist`
2. `cargo build --release --target <triple>`：CLI / MCP / cloud-api / desktop
3. `stage-sidecars` + `tauri build`（`tauri.verify.conf.json`，无签名草稿包）
4. 本机起 cloud-api + 静态 portal，Chrome/Chromium CDP 全表面
5. 桌面 `--smoke-test` + gaps（Fit/Skills）+ beginner；macOS 另跑 `run-native-window-e2e.py`（`--features ui-e2e`）

未签名阶段 portal 下载区继续诚实 `available:false`；签名安装包 ↔ manifest 仍由 **Release 6-Platform（tag）** 负责。

## 派发

```bash
gh workflow run "Full 6-OS Client + Portal Deep E2E" --ref test/compose-inventory-runner
```
