# 菜单对照：演示壳 `ui-shell` ↔ 现有桌面端 `apps/desktop`

## 1. 导航结构对照

| 现有桌面端（`apps/desktop`：5 全局 + 8 项目视图） | 演示壳 `ui-shell` | 关系 |
|---|---|---|
| 全局 home / templates / machine / account / settings | **全局 · 大厅 / 模板 / 本机 / 账号 / 设置** | 已对齐（见 `shell/navigation.ts`） |
| 项目 overview | **项目 · 概览与规范** | 对应 |
| 项目 environment | **项目 · 项目环境** | 对应（已从 Preview 拆出） |
| 项目 board | **项目 · 任务看板**（含验收勾选 / 提缺陷） | 对应 |
| 项目 preview | **项目 · 测试与预览**（env/proxy/runner，非勾选结单） | 对应 |
| 项目 issues | **项目 · 问题与 Agent** | 对应 |
| 项目 safety | **项目 · 安全与密钥** | 对应（模板在全局） |
| 项目 collab | **项目 · 项目协同** | 对应（账号在全局） |
| 项目 delivery | **项目 · 交付导出**（含远程部署面板） | 对应 |

## 2. 现有有、演示曾缺/现已补

| 能力 | 现有位置 | 演示状态 |
|---|---|---|
| 项目环境（容器/配方/存储） | Preview 启停为主，无独立页 | **已补「项目环境」** |
| 跨项目 running services | 顶栏 | 本机环境页 |
| FTS 搜索 / 重建索引 | 顶栏 | 项目大厅 |
| 看板建卡 / 清单 / 外部同步 / worktree / 审计 | Board | 已补交互 |
| Agent 适配器 + runs | Issues | 已补 |
| 密钥写入 | Safety | 已补 |
| 串口扫描 | Testing | 本机环境 |
| L3 队列 | Safety | 项目 · 安全与密钥 |
| Prepare 环境 / 日志 / 存储清理 | Testing 部分 | 项目环境 |
| 交互提示 Tip | 弱 | TipBanner（可关闭，记 localStorage） |

## 3. 演示有意多出来的（IA 改进，不是多余功能）

- 独立全局五菜单：大厅 / 模板 / 本机 / 账号 / 设置  
- 独立「项目环境」菜单（现有能力被埋在 Preview）  
- 项目顶栏：模式胶囊、存储%、环境入口  

## 4. 仍可后续加细（非菜单缺口）

- 看板拖拽、卡片 lease / 归因文件细节  
- `.tplpkg` 打包升级完整表单  
- P2P pack/diff/apply 逐步面板  
- `workspace.toml` 源码编辑器  
- Owner 守护进程安全模式横幅  

这些不影响菜单对应关系，可在对接后端时逐项镶嵌。
