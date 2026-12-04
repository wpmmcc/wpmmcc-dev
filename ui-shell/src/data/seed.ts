import type {
  AccountState,
  AgentAdapter,
  AgentRun,
  AuditEntry,
  BoardCard,
  CheckpointItem,
  CollabMember,
  DecisionItem,
  DeltaItem,
  DeployHistoryItem,
  IssueItem,
  L3Request,
  MachineState,
  MirrorItem,
  ProjectEnvironment,
  ProjectItem,
  RuntimeItem,
  SecretItem,
  ServiceItem,
  SettingsState,
  TemplateItem,
  WorktreeItem,
} from "../types";

function env(
  partial: ProjectEnvironment
): ProjectEnvironment {
  return partial;
}

export const SEED_PROJECTS: ProjectItem[] = [
  {
    id: "p-localwp",
    name: "海岸咖啡官网",
    kind: "web",
    path: "~/Projects/coastal-cafe",
    runState: "running",
    shared: false,
    badges: { todoTest: 2, todoRetest: 1 },
    agent: "TRAE",
    updatedAt: "今天 10:24",
    trusted: true,
    brief: "品牌官网 + 预约表单，本地预览后离线交付到宝塔。",
    specFrozen: false,
    mode: "dev",
    env: env({
      engine: "podman",
      recipe: "web + postgres + caddy",
      nodeVersion: "22.11.0",
      composeFile: "workspace.toml → profile=web",
      storageUsedMb: 1840,
      storageBudgetMb: 4096,
      volumes: [
        { name: "cafe_pg_data", usedMb: 420 },
        { name: "cafe_caddy_data", usedMb: 12 },
      ],
      images: [
        { name: "postgres:16", sizeMb: 380 },
        { name: "caddy:2.8", sizeMb: 48 },
        { name: "node:22-alpine", sizeMb: 160 },
      ],
      advisories: ["postgres 健康检查正常", "预览端口 5173 已租约"],
    }),
  },
  {
    id: "p-scripts",
    name: "日报汇总脚本",
    kind: "script",
    path: "~/Projects/daily-digest",
    runState: "idle",
    shared: false,
    badges: {},
    agent: null,
    updatedAt: "昨天 18:02",
    trusted: true,
    brief: "每天汇总飞书表格并生成中文摘要邮件。",
    specFrozen: true,
    mode: "dev",
    env: env({
      engine: "native",
      recipe: "uv + python script runner",
      pythonVersion: "3.12.7",
      composeFile: "workspace.toml → profile=script",
      storageUsedMb: 96,
      storageBudgetMb: 1024,
      volumes: [],
      images: [],
      advisories: ["无容器依赖", "使用本机托管 uv 运行时"],
    }),
  },
  {
    id: "p-llm",
    name: "本地知识问答",
    kind: "ai-llm",
    path: "~/Projects/kb-qa-local",
    runState: "attention",
    shared: false,
    badges: { todoRetest: 3 },
    agent: "Claude Code",
    updatedAt: "今天 09:11",
    trusted: true,
    brief: "本地向量库 + 量化模型，回答公司制度问题。",
    specFrozen: false,
    mode: "accept",
    env: env({
      engine: "podman",
      recipe: "ollama + api + chroma",
      pythonVersion: "3.12.7",
      composeFile: "workspace.toml → profile=ai-llm",
      storageUsedMb: 6120,
      storageBudgetMb: 8192,
      volumes: [
        { name: "ollama_models", usedMb: 4800 },
        { name: "chroma_data", usedMb: 640 },
      ],
      images: [
        { name: "ollama/ollama", sizeMb: 2100 },
        { name: "chromadb/chroma", sizeMb: 420 },
      ],
      advisories: ["显存紧张：建议暂停其他重项目", "模型 qwen2.5:7b 已拉取"],
    }),
  },
  {
    id: "p-shared",
    name: "品牌活动页",
    kind: "web",
    path: "~/Projects/brand-campaign",
    runState: "idle",
    shared: true,
    members: 3,
    badges: { todoTest: 1 },
    agent: "Codex",
    updatedAt: "周一 14:40",
    trusted: false,
    brief: "春季活动落地页，三人协同改文案与验收。",
    specFrozen: false,
    mode: "dev",
    env: env({
      engine: "compose",
      recipe: "web only",
      nodeVersion: "20.18.0",
      composeFile: "workspace.toml → profile=web",
      storageUsedMb: 310,
      storageBudgetMb: 2048,
      volumes: [],
      images: [{ name: "node:20-alpine", sizeMb: 140 }],
      advisories: ["未信任：敏感启停需先确认", "共享项目镜像由成员共用配方"],
    }),
  },
  {
    id: "p-mono",
    name: "多服务演示仓",
    kind: "monorepo",
    path: "~/Projects/demo-mono",
    runState: "idle",
    shared: false,
    badges: {},
    agent: null,
    updatedAt: "上周五",
    trusted: true,
    brief: "API + Web + Worker 组合，验证多服务编排。",
    specFrozen: true,
    mode: "release",
    env: env({
      engine: "podman",
      recipe: "api + web + worker + redis",
      nodeVersion: "22.11.0",
      composeFile: "workspace.toml → profile=monorepo",
      storageUsedMb: 980,
      storageBudgetMb: 4096,
      volumes: [{ name: "mono_redis", usedMb: 64 }],
      images: [
        { name: "redis:7", sizeMb: 120 },
        { name: "node:22-alpine", sizeMb: 160 },
      ],
      advisories: ["端口段 3000-3002 已预留"],
    }),
  },
];

export const SEED_BOARD: BoardCard[] = [
  {
    id: "b1",
    projectId: "p-localwp",
    title: "首页英雄区文案定稿",
    column: "testing",
    assignee: "你",
    tags: ["文案"],
    checklist: [
      { id: "cl1", text: "桌面端文案", done: true },
      { id: "cl2", text: "移动端折行检查", done: false },
    ],
  },
  {
    id: "b2",
    projectId: "p-localwp",
    title: "预约表单校验",
    column: "doing",
    assignee: "TRAE",
    tags: ["表单"],
    checklist: [{ id: "cl3", text: "必填提示", done: true }],
  },
  {
    id: "b3",
    projectId: "p-localwp",
    title: "移动端菜单折叠",
    column: "todo",
    assignee: "未分配",
    tags: ["UI"],
  },
  {
    id: "b4",
    projectId: "p-localwp",
    title: "门店地图嵌入",
    column: "done",
    assignee: "你",
    tags: ["地图"],
  },
  {
    id: "b5",
    projectId: "p-scripts",
    title: "飞书表格读取",
    column: "done",
    assignee: "你",
    tags: ["集成"],
  },
  {
    id: "b6",
    projectId: "p-scripts",
    title: "摘要语气调整",
    column: "doing",
    assignee: "未分配",
    tags: ["文案"],
  },
  {
    id: "b7",
    projectId: "p-llm",
    title: "制度 PDF 切片",
    column: "testing",
    assignee: "Claude Code",
    tags: ["RAG"],
  },
  {
    id: "b8",
    projectId: "p-llm",
    title: "拒答敏感问题",
    column: "todo",
    assignee: "你",
    tags: ["安全"],
  },
  {
    id: "b9",
    projectId: "p-shared",
    title: "活动倒计时组件",
    column: "testing",
    assignee: "小陈",
    tags: ["前端"],
  },
  {
    id: "b10",
    projectId: "p-mono",
    title: "Worker 队列可视化",
    column: "todo",
    assignee: "未分配",
    tags: ["ops"],
  },
];

export const SEED_ISSUES: IssueItem[] = [
  {
    id: "ISS-101",
    projectId: "p-localwp",
    title: "预约成功后没有提示",
    plain: "我点提交后页面没反应，不知道有没有成功。",
    status: "retest",
    fromAgent: "TRAE",
    createdAt: "今天 09:40",
  },
  {
    id: "ISS-102",
    projectId: "p-localwp",
    title: "手机上看菜单挡住内容",
    plain: "竖屏打开时顶部菜单盖住了标题。",
    status: "open",
    createdAt: "昨天 16:12",
  },
  {
    id: "ISS-201",
    projectId: "p-llm",
    title: "回答里出现英文术语",
    plain: "希望全部用中文解释，不要突然冒出 embedding。",
    status: "retest",
    fromAgent: "Claude Code",
    createdAt: "今天 08:55",
  },
  {
    id: "ISS-202",
    projectId: "p-llm",
    title: "第一次提问很慢",
    plain: "打开对话台后等了大概半分钟才出字。",
    status: "open",
    createdAt: "今天 08:20",
  },
  {
    id: "ISS-301",
    projectId: "p-shared",
    title: "倒计时时区不对",
    plain: "显示的结束时间比海报晚了 8 小时。",
    status: "open",
    createdAt: "周一 15:01",
  },
];

export const SEED_DECISIONS: DecisionItem[] = [
  {
    id: "d1",
    projectId: "p-localwp",
    question: "预约成功后是否发送短信？",
    options: ["只站内提示", "邮件通知", "短信 + 邮件"],
  },
  {
    id: "d2",
    projectId: "p-llm",
    question: "默认使用本地模型还是云 API 兜底？",
    options: ["仅本地", "本地优先云兜底", "仅云 API"],
    resolved: "本地优先云兜底",
  },
];

export const SEED_DELTAS: DeltaItem[] = [
  { id: "delta1", projectId: "p-localwp", summary: "新增预约表单字段：人数、备注", at: "今天 10:02" },
  { id: "delta2", projectId: "p-localwp", summary: "导航增加「门店」入口", at: "昨天 20:18" },
  { id: "delta3", projectId: "p-llm", summary: "拒答策略增加人事薪酬类关键词", at: "今天 09:05" },
];

export const SEED_SERVICES: ServiceItem[] = [
  {
    id: "s1",
    projectId: "p-localwp",
    name: "web",
    port: 5173,
    state: "running",
    image: "node:22-alpine",
    health: "healthy",
    logTail: ["listening on 5173", "hmr ready"],
  },
  {
    id: "s2",
    projectId: "p-localwp",
    name: "postgres",
    port: 5432,
    state: "running",
    image: "postgres:16",
    health: "healthy",
    logTail: ["database system is ready"],
  },
  {
    id: "s3",
    projectId: "p-scripts",
    name: "runner",
    port: 0,
    state: "stopped",
    health: "unknown",
    logTail: [],
  },
  {
    id: "s4",
    projectId: "p-llm",
    name: "ollama",
    port: 11434,
    state: "running",
    image: "ollama/ollama",
    health: "healthy",
    logTail: ["model qwen2.5:7b loaded"],
  },
  {
    id: "s5",
    projectId: "p-llm",
    name: "api",
    port: 8080,
    state: "stopped",
    image: "python:3.12",
    health: "unknown",
    logTail: [],
  },
  {
    id: "s6",
    projectId: "p-shared",
    name: "web",
    port: 4173,
    state: "stopped",
    image: "node:20-alpine",
    health: "unknown",
  },
  {
    id: "s7",
    projectId: "p-mono",
    name: "api",
    port: 3000,
    state: "stopped",
    image: "node:22-alpine",
    health: "unknown",
  },
  {
    id: "s8",
    projectId: "p-mono",
    name: "web",
    port: 3001,
    state: "stopped",
    image: "node:22-alpine",
    health: "unknown",
  },
  {
    id: "s9",
    projectId: "p-mono",
    name: "worker",
    port: 0,
    state: "stopped",
    image: "node:22-alpine",
    health: "unknown",
  },
  {
    id: "s10",
    projectId: "p-mono",
    name: "redis",
    port: 6379,
    state: "stopped",
    image: "redis:7",
    health: "unknown",
  },
];

export const SEED_CHECKPOINTS: CheckpointItem[] = [
  { id: "c1", projectId: "p-localwp", label: "预约表单可提交", at: "今天 09:50" },
  { id: "c2", projectId: "p-localwp", label: "初始化完成", at: "周一 11:20" },
  { id: "c3", projectId: "p-llm", label: "首轮评测基线", at: "今天 08:40" },
  { id: "c4", projectId: "p-shared", label: "协同接入后快照", at: "周一 14:55" },
];

export const SEED_SECRETS: SecretItem[] = [
  { id: "sec1", projectId: "p-localwp", key: "DATABASE_URL", profile: "dev", masked: "postgres://••••@127.0.0.1:5432/cafe" },
  { id: "sec2", projectId: "p-localwp", key: "SMTP_TOKEN", profile: "staging", masked: "sg.••••••••" },
  { id: "sec3", projectId: "p-llm", key: "OPENAI_API_KEY", profile: "dev", masked: "sk-••••••••" },
  { id: "sec4", projectId: "p-shared", key: "CDN_TOKEN", profile: "prod", masked: "cdn_••••" },
];

export const SEED_TEMPLATES: TemplateItem[] = [
  { id: "t1", name: "品牌官网起步", kind: "web", source: "official", summary: "Hero + 预约表单 + 本地反代预览" },
  { id: "t2", name: "脚本自动化", kind: "script", source: "official", summary: "run.json 可视化参数台 + 结果卡片" },
  { id: "t3", name: "本地知识库问答", kind: "ai-llm", source: "official", summary: "Ollama + 向量库 + 评测台" },
  { id: "t4", name: "活动落地页 Pro", kind: "web", source: "cloud", summary: "倒计时、报名、分享海报", requiresLogin: true },
  { id: "t5", name: "多服务脚手架", kind: "monorepo", source: "cloud", summary: "API / Web / Worker 端口编排", requiresLogin: true },
  { id: "t6", name: "团队私有包示例", kind: "web", source: "local", summary: "本地 .tplpkg 预览导入" },
];

export const SEED_RUNTIMES: RuntimeItem[] = [
  { id: "rt1", name: "Node.js", version: "22.11.0", installed: true, size: "86 MB" },
  { id: "rt2", name: "Python (uv)", version: "3.12.7", installed: true, size: "42 MB" },
  { id: "rt3", name: "Podman", version: "5.3.0", installed: false, size: "120 MB" },
  { id: "rt4", name: "Caddy", version: "2.8.4", installed: false, size: "18 MB" },
  { id: "rt5", name: "Ollama", version: "0.5.4", installed: true, size: "210 MB" },
];

export const SEED_MIRRORS: MirrorItem[] = [
  { id: "m1", name: "官方源", region: "Global", latencyMs: null },
  { id: "m2", name: "清华 TUNA", region: "CN", latencyMs: null },
  { id: "m3", name: "阿里云", region: "CN", latencyMs: null },
  { id: "m4", name: "Cloudflare", region: "Global", latencyMs: null },
];

export const SEED_L3: L3Request[] = [
  {
    id: "l3-1",
    projectId: "p-localwp",
    title: "导出离线交付包",
    projectName: "海岸咖啡官网",
    command: "release.export",
    at: "今天 10:18",
  },
  {
    id: "l3-2",
    projectId: "p-shared",
    title: "写入生产密钥",
    projectName: "品牌活动页",
    command: "secret.set --profile prod",
    at: "昨天 19:02",
  },
];

export const SEED_MEMBERS: Record<string, CollabMember[]> = {
  "p-shared": [
    { id: "u1", name: "你", role: "owner", online: true },
    { id: "u2", name: "小陈", role: "editor", online: true },
    { id: "u3", name: "阿宁", role: "viewer", online: false },
  ],
};

export const SEED_DEPLOY: DeployHistoryItem[] = [
  { id: "dep1", projectId: "p-scripts", at: "昨天 17:40", size: "12.4 MB", status: "ok" },
  { id: "dep2", projectId: "p-mono", at: "上周五 21:10", size: "86.1 MB", status: "ok" },
  { id: "dep3", projectId: "p-localwp", at: "周一 22:03", size: "34.8 MB", status: "failed" },
];

export const SEED_ADAPTERS: AgentAdapter[] = [
  { id: "a1", name: "TRAE", status: "connected", scope: "project" },
  { id: "a2", name: "Claude Code", status: "installed", scope: "global" },
  { id: "a3", name: "Codex", status: "installed", scope: "global" },
  { id: "a4", name: "Cursor", status: "recommended", scope: "global" },
];

export const SEED_AGENT_RUNS: AgentRun[] = [
  {
    id: "ar1",
    projectId: "p-localwp",
    adapter: "TRAE",
    summary: "修复预约成功提示",
    at: "今天 09:38",
    linkedIssue: "ISS-101",
  },
  {
    id: "ar2",
    projectId: "p-llm",
    adapter: "Claude Code",
    summary: "改写回答为纯中文",
    at: "今天 08:52",
    linkedIssue: "ISS-201",
  },
];

export const SEED_WORKTREES: WorktreeItem[] = [
  {
    id: "wt1",
    projectId: "p-localwp",
    cardTitle: "预约表单校验",
    path: "../coastal-cafe-wt-form",
    port: 5181,
    dirty: true,
  },
];

export const SEED_AUDIT: AuditEntry[] = [
  {
    id: "au1",
    projectId: "p-localwp",
    at: "今天 10:20",
    source: "GUI",
    action: "env.services.start",
    result: "ok",
    summary: "启动 web + postgres",
  },
  {
    id: "au2",
    projectId: "p-localwp",
    at: "今天 09:50",
    source: "CLI",
    action: "vcs.checkpoint.create",
    result: "ok",
    summary: "预约表单可提交",
  },
  {
    id: "au3",
    projectId: "p-shared",
    at: "昨天 19:02",
    source: "CLI",
    action: "secret.set",
    result: "fail",
    summary: "缺少 L3 票据",
  },
];

export const SEED_ACCOUNT: AccountState = {
  loggedIn: false,
  email: null,
  plan: "free",
  relayUsedGb: 0,
  relayQuotaGb: 0,
};

export const SEED_MACHINE: MachineState = {
  doctorStatus: "done",
  cpu: "Apple M2 · 8 核",
  memory: "16 GB 统一内存",
  gpu: "Metal · 共享 GPU",
  score: "适合本地 Web / 轻量 LLM",
  notes: ["Podman 未安装", "磁盘可用 128 GB", "未检测到端口 80/443 冲突"],
  serialPorts: ["/dev/cu.usbserial-1420", "/dev/cu.Bluetooth-Incoming-Port"],
};

export const SEED_SETTINGS: SettingsState = {
  locale: "zh",
  autoUpdate: true,
  dataDir: "~/.wpmmcc-dev",
  lastUpdateCheck: "今天 08:00",
};

export const KIND_LABEL: Record<ProjectItem["kind"], string> = {
  web: "Web",
  script: "脚本",
  "ai-llm": "AI/LLM",
  monorepo: "Monorepo",
};

export const MODE_LABEL = {
  dev: "本地开发",
  accept: "内容验收",
  release: "发布交付",
} as const;

export const COLUMN_LABEL: Record<BoardCard["column"], string> = {
  todo: "待开发",
  doing: "开发中",
  testing: "待我测试",
  done: "已完成",
};

export const ISSUE_STATUS_LABEL: Record<IssueItem["status"], string> = {
  open: "待修复",
  retest: "待我复测",
  closed: "已关闭",
};

export const ENGINE_LABEL = {
  podman: "Podman 容器",
  native: "本机原生进程",
  compose: "Compose 编排",
} as const;
