export interface TemplateTaxonomySubItem {
  id: string;
  label: string;
}

export interface TemplateTaxonomyPrimaryGroup {
  id: string;
  label: string;
  subcategories: readonly TemplateTaxonomySubItem[];
}

export const TEMPLATE_CATEGORY_TAXONOMY: readonly TemplateTaxonomyPrimaryGroup[] = [
  {
    id: "web-content",
    label: "建站与内容管理",
    subcategories: [
      { id: "cms", label: "官网与 CMS 建站 (cms)" },
      { id: "commerce-cms", label: "电商与支付商城 (commerce-cms)" },
      { id: "docs-blog", label: "文档站与技术博客 (docs-blog)" },
      { id: "docs", label: "知识库与维基 (docs)" },
    ],
  },
  {
    id: "app-backend",
    label: "全栈应用与 API 服务",
    subcategories: [
      { id: "fullstack", label: "全栈 Web 应用 (fullstack)" },
      { id: "fullstack-monorepo", label: "Monorepo 多端工程 (fullstack-monorepo)" },
      { id: "admin-saas", label: "SaaS 与管理后台 (admin-saas)" },
      { id: "baas", label: "BaaS 与认证平台 (baas)" },
      { id: "api", label: "后端微服务 API (api)" },
      { id: "lowcode", label: "低代码与表单 (lowcode)" },
    ],
  },
  {
    id: "ai-agents",
    label: "AI 大模型、RAG 与智能体",
    subcategories: [
      { id: "rag", label: "RAG 知识库问答 (rag)" },
      { id: "search-rag", label: "混合检索与 GraphRAG (search-rag)" },
      { id: "mcp-agent", label: "MCP 与智能体工作流 (mcp-agent)" },
      { id: "vector-db", label: "向量数据库 (vector-db)" },
      { id: "llm-ops", label: "模型网关与 LLMOps (llm-ops)" },
    ],
  },
  {
    id: "data-bi",
    label: "数据管道、数据库与 BI",
    subcategories: [
      { id: "database", label: "数据库与缓存底座 (database)" },
      { id: "data-etl", label: "数据采集与 ETL (data-etl)" },
      { id: "bi", label: "BI 报表与看板 (bi)" },
      { id: "analytics", label: "埋点与流量分析 (analytics)" },
      { id: "data-app", label: "交互式数据应用 (data-app)" },
      { id: "storage", label: "对象存储与云盘 (storage)" },
    ],
  },
  {
    id: "automation-ops",
    label: "自动化、消息与运维监控",
    subcategories: [
      { id: "automation", label: "工作流自动化 (automation)" },
      { id: "messaging", label: "消息队列与客服 (messaging)" },
      { id: "observability", label: "日志监控与告警 (observability)" },
      { id: "search", label: "全文检索引擎 (search)" },
      { id: "growth", label: "增长短链与表单 (growth)" },
    ],
  },
  {
    id: "client-apps",
    label: "桌面端与跨平台客户端",
    subcategories: [
      { id: "desktop-app", label: "桌面端 GUI 应用 (desktop-app)" },
      { id: "mobile-cross", label: "跨平台移动应用 (mobile-cross)" },
    ],
  },
  {
    id: "hardware-iot",
    label: "硬件固件与物联网遥测",
    subcategories: [
      { id: "embedded-esp32", label: "ESP32 / MCU 固件 (embedded-esp32)" },
      { id: "iot", label: "物联网网关 (iot)" },
      { id: "telemetry", label: "工业遥测与时序 (telemetry)" },
      { id: "iot-logger", label: "串口日志采集 (iot-logger)" },
    ],
  },
  {
    id: "general",
    label: "通用脚本与自定义",
    subcategories: [{ id: "general", label: "通用工具与脚本 (general)" }],
  },
];

const LEAF_TO_PRIMARY: Readonly<Record<string, string>> = Object.fromEntries([
  ...TEMPLATE_CATEGORY_TAXONOMY.flatMap((g) => [
    [g.id, g.id],
    ...g.subcategories.map((s) => [s.id, g.id]),
  ]),
  ["frontend", "app-backend"],
  ["backend", "app-backend"],
  ["web", "app-backend"],
  ["starter", "app-backend"],
  ["saas", "app-backend"],
  ["monorepo", "app-backend"],
  ["site", "web-content"],
  ["blog", "web-content"],
  ["ecommerce", "web-content"],
  ["wiki", "web-content"],
  ["ai", "ai-agents"],
  ["llm", "ai-agents"],
  ["agent", "ai-agents"],
  ["agents", "ai-agents"],
  ["data", "data-bi"],
  ["etl", "data-bi"],
  ["db", "data-bi"],
  ["devops", "automation-ops"],
  ["ops", "automation-ops"],
  ["monitoring", "automation-ops"],
  ["workflow", "automation-ops"],
  ["desktop", "client-apps"],
  ["mobile", "client-apps"],
  ["app", "client-apps"],
  ["client", "client-apps"],
  ["hardware", "hardware-iot"],
  ["embedded", "hardware-iot"],
  ["firmware", "hardware-iot"],
  ["serial", "hardware-iot"],
]);

const SUB_LABEL_MAP: Readonly<Record<string, string>> = Object.fromEntries(
  TEMPLATE_CATEGORY_TAXONOMY.flatMap((g) => g.subcategories.map((s) => [s.id, s.label]))
);

const PRIMARY_LABEL_MAP: Readonly<Record<string, string>> = Object.fromEntries(
  TEMPLATE_CATEGORY_TAXONOMY.map((g) => [g.id, g.label])
);

export function inferPrimaryCategory(raw?: string | null): string {
  const clean = (raw ?? "").trim().toLowerCase();
  if (!clean) return "general";
  return LEAF_TO_PRIMARY[clean] ?? "general";
}

export function getPrimaryGroup(primaryId?: string | null): TemplateTaxonomyPrimaryGroup {
  const clean = (primaryId ?? "").trim().toLowerCase();
  return (
    TEMPLATE_CATEGORY_TAXONOMY.find((g) => g.id === clean) ??
    TEMPLATE_CATEGORY_TAXONOMY[TEMPLATE_CATEGORY_TAXONOMY.length - 1]
  );
}

export function formatCategoryDisplay(
  primaryCategory?: string | null,
  category?: string | null
): { primaryId: string; primaryLabel: string; subLabel: string } {
  const cleanSub = (category ?? "").trim().toLowerCase();
  const primaryId =
    primaryCategory && PRIMARY_LABEL_MAP[primaryCategory.trim().toLowerCase()]
      ? primaryCategory.trim().toLowerCase()
      : inferPrimaryCategory(cleanSub);
  return {
    primaryId,
    primaryLabel: PRIMARY_LABEL_MAP[primaryId] ?? primaryId,
    subLabel: SUB_LABEL_MAP[cleanSub] ?? (category || cleanSub || "general"),
  };
}
