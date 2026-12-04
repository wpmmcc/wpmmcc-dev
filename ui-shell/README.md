# wpmmcc-dev · UI Shell（改造标准演示）

独立前端演示，**完整菜单 + 真实交互 + 本地假数据**，作为后续改造 `apps/desktop` 的信息架构与交互标准。  
不接入后端，也不修改现有桌面端业务代码。

## 启动

```bash
cd ui-shell
npm install
npm run dev
```

打开 <http://localhost:5174>

## 行业对齐布局（见 `INDUSTRY_UX.md`）

```
[Activity Bar] [Side Panel] [ TopBar + Main ]
               项目列表/菜单   工作区内容
[=========== Status Bar ===================]
```

- 最左图标栏：项目 / 模板 / 本机 / 账号 / 设置（对齐 VS Code / Cursor / 灵码）
- 侧栏：全局时项目列表；进项目后切换为该项目菜单 + 项目切换器
- 顶栏：上下文 + 主 CTA（预览/运行）+ ⌘K
- 底栏：服务数 / L3 / 存储 / 账号态

### 全局
项目大厅、模板市场、本机环境、账号与会员、系统设置

### 项目菜单
概览、项目环境、看板、预览、Issue/Agent、安全、协同、交付

## 技术说明

- Vite + React 19 + Tailwind
- 状态集中在 `src/store/ShellStore.tsx`
- 种子数据在 `src/data/seed.ts`
- 所有写操作只改内存状态并 Toast 反馈

确认本演示后，再按同一壳层结构把真实 `CommandBus` 能力迁入。
