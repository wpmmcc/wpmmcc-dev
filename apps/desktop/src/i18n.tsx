import { createContext, useContext, useState, type ReactNode } from "react";

export type Locale = "zh" | "en";

export const MESSAGES = {
  zh: {
    appSubtitle: "标准化环境与协同工作台",
    freeTierBadge: "免费版 · 免登录",
    navCharter: "概览与规范",
    navBoard: "任务看板",
    navPreview: "测试与预览",
    navIssues: "问题与 Agent",
    navSafety: "安全与模板",
    navCollab: "会员与协同",
    navDelivery: "交付与镜像",
    localProjectIndex: "本地项目索引",
    noIndexedProjects: "暂无索引项目",
    exportDiagnostics: "导出脱敏诊断包",
    exportingDiagnostics: "正在导出诊断包...",
    currentProjectDir: "当前项目目录:",
    projectDirPlaceholder: "/path/to/your-project (或在概览页一键新建)",
    browse: "浏览...",
    ftsPlaceholder: "FTS5 检索规格/任务/问题...",
    search: "检索",
    refreshDoctor: "刷新体检",
    ftsResultsTitle: "FTS5 全文检索结果",
    close: "关闭",
    ftsNoHits: "未命中相关条目。",
    onboardingTitle: "小白 3 步开箱指南（免费版永久免登录）",
    onboardingStep1: "1. 在下方或「安全与模板」从官方免费模板一键创建项目",
    onboardingStep2: "2. 按下方体检建议一键托管安装 uv / mise / caddy",
    onboardingStep3: "3. 到「问题与 Agent」一键接入你的 AI 编程工具",
    hwDoctorTitle: "本机硬件、GPU 显存与系统体检 (hw-advisor)",
    cpuLabel: "处理器",
    ramLabel: "可用内存",
    gpuLabel: "GPU 与显存能力",
    gpuNone: "未检测到独立 GPU（AI 推荐走云端密钥）",
    unifiedMem: "统一内存",
    hostToolsLabel: "宿主机已装工具",
    wsl2Title: "Windows WSL2 虚拟化协助",
    wsl2Preview: "检测 / 预检 WSL2 (L3)",
    wsl2Execute: "一键开启 WSL2 (L3)",
    storageMigrateTitle: "存储目录搬家（避免占满系统主盘 · L3）",
    storageMigrateBtn: "迁移 runtimes 至所选目录",
    managedRuntimesTitle: "零污染私有运行时一键安装 (runtime-mgr)",
    installedBadge: "已就绪",
    missingBadge: "未安装",
    installManaged: "一键托管安装 (L3)",
    reusedNotice: "已存在受管版本",
    quickInitTitle: "向导式初始化项目",
    officialTemplatesTitle: "官方免费起步模板库（免登录即用 · 自动创建 .template-lock.json）",
    useTemplateBtn: "一键基于此模板创建 (L3)",
    serviceTabsLabel: "多服务切换预览",
    defaultPreviewTab: "默认自定义预览",
    deeplinkPlaceholder: "粘贴官网登录后复制的 wpmmcc://auth/callback?... 快捷登录链接",
    deeplinkApplyBtn: "解析并一键登录 (L3)",
  },
  en: {
    appSubtitle: "Standardized Environment & Collab Workbench",
    freeTierBadge: "Free · No Login",
    navCharter: "Overview & Spec",
    navBoard: "Kanban Board",
    navPreview: "Test & Preview",
    navIssues: "Issues & Agents",
    navSafety: "Safety & Templates",
    navCollab: "Cloud & P2P",
    navDelivery: "Delivery & Mirrors",
    localProjectIndex: "Local Project Index",
    noIndexedProjects: "No indexed projects yet",
    exportDiagnostics: "Export Redacted Diagnostics",
    exportingDiagnostics: "Exporting diagnostics...",
    currentProjectDir: "Project Directory:",
    projectDirPlaceholder: "/path/to/your-project (or initialize below)",
    browse: "Browse...",
    ftsPlaceholder: "FTS5 search specs/cards/issues...",
    search: "Search",
    refreshDoctor: "Refresh Doctor",
    ftsResultsTitle: "FTS5 Full-Text Search Results",
    close: "Close",
    ftsNoHits: "No matching entries found.",
    onboardingTitle: "Beginner 3-Step Quickstart (Free Forever, Zero Login)",
    onboardingStep1: "1. Instantiate an official free starter template below or in Safety & Templates",
    onboardingStep2: "2. One-click install missing runtimes (uv / mise / caddy) cleanly inside profile",
    onboardingStep3: "3. Connect your favorite AI Agent via 1-click MCP setup in Issues & Agents",
    hwDoctorTitle: "Host Hardware, GPU VRAM & System Advisor (hw-advisor)",
    cpuLabel: "Processor",
    ramLabel: "Available Memory",
    gpuLabel: "GPU & VRAM",
    gpuNone: "No discrete GPU detected (Cloud API keys recommended for AI)",
    unifiedMem: "Unified Memory",
    hostToolsLabel: "Detected Host Tools",
    wsl2Title: "Windows WSL2 Setup Assistant",
    wsl2Preview: "Check WSL2 Status (L3)",
    wsl2Execute: "Enable WSL2 Now (L3)",
    storageMigrateTitle: "Relocate Storage Directory (Off System Drive · L3)",
    storageMigrateBtn: "Migrate Runtimes Here",
    managedRuntimesTitle: "Isolated Managed Runtime Installer (runtime-mgr)",
    installedBadge: "Ready",
    missingBadge: "Not Installed",
    installManaged: "Install Managed (L3)",
    reusedNotice: "Cached binary reused",
    quickInitTitle: "Guided Project Initialization",
    officialTemplatesTitle: "Official Free Starter Templates (No Login · Tracks .template-lock.json)",
    useTemplateBtn: "Create Project From Template (L3)",
    serviceTabsLabel: "Multi-Service Preview Switcher",
    defaultPreviewTab: "Custom Default Upstream",
    deeplinkPlaceholder: "Paste wpmmcc://auth/callback?... DeepLink URL from web portal",
    deeplinkApplyBtn: "Parse & Sign In (L3)",
  },
} as const;

export type MessageKey = keyof typeof MESSAGES.zh;

interface I18nCtx {
  locale: Locale;
  setLocale: (loc: Locale) => void;
  toggleLocale: () => void;
  t: (key: MessageKey) => string;
}

const I18nContext = createContext<I18nCtx | null>(null);

export function I18nProvider({ children }: { children: ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>(() => {
    try {
      const saved = window.localStorage.getItem("wpmmcc_locale");
      return saved === "en" ? "en" : "zh";
    } catch {
      return "zh";
    }
  });

  const setLocale = (loc: Locale) => {
    setLocaleState(loc);
    try {
      window.localStorage.setItem("wpmmcc_locale", loc);
    } catch {
      // ignore storage errors
    }
  };

  const toggleLocale = () => setLocale(locale === "zh" ? "en" : "zh");
  const t = (key: MessageKey): string => MESSAGES[locale][key];

  return (
    <I18nContext.Provider value={{ locale, setLocale, toggleLocale, t }}>
      {children}
    </I18nContext.Provider>
  );
}

export function useI18n(): I18nCtx {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    return {
      locale: "zh",
      setLocale: () => {},
      toggleLocale: () => {},
      t: (k) => MESSAGES.zh[k],
    };
  }
  return ctx;
}
