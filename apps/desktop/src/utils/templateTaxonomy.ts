import type { MessageKey } from "../i18n";

export interface TemplateTaxonomySubItem {
  id: string;
  labelKey: MessageKey;
}

export interface TemplateTaxonomyPrimaryGroup {
  id: string;
  labelKey: MessageKey;
  subcategories: readonly TemplateTaxonomySubItem[];
}

export const TEMPLATE_CATEGORY_TAXONOMY: readonly TemplateTaxonomyPrimaryGroup[] = [
  {
    id: "web-content",
    labelKey: "tplCatPrimaryWebContent",
    subcategories: [
      { id: "cms", labelKey: "tplCatSubCms" },
      { id: "commerce-cms", labelKey: "tplCatSubCommerceCms" },
      { id: "docs-blog", labelKey: "tplCatSubDocsBlog" },
      { id: "docs", labelKey: "tplCatSubDocs" },
    ],
  },
  {
    id: "app-backend",
    labelKey: "tplCatPrimaryAppBackend",
    subcategories: [
      { id: "fullstack", labelKey: "tplCatSubFullstack" },
      { id: "fullstack-monorepo", labelKey: "tplCatSubFullstackMonorepo" },
      { id: "admin-saas", labelKey: "tplCatSubAdminSaas" },
      { id: "baas", labelKey: "tplCatSubBaas" },
      { id: "api", labelKey: "tplCatSubApi" },
      { id: "lowcode", labelKey: "tplCatSubLowcode" },
    ],
  },
  {
    id: "ai-agents",
    labelKey: "tplCatPrimaryAiAgents",
    subcategories: [
      { id: "rag", labelKey: "tplCatSubRag" },
      { id: "search-rag", labelKey: "tplCatSubSearchRag" },
      { id: "mcp-agent", labelKey: "tplCatSubMcpAgent" },
      { id: "vector-db", labelKey: "tplCatSubVectorDb" },
      { id: "llm-ops", labelKey: "tplCatSubLlmOps" },
    ],
  },
  {
    id: "data-bi",
    labelKey: "tplCatPrimaryDataBi",
    subcategories: [
      { id: "database", labelKey: "tplCatSubDatabase" },
      { id: "data-etl", labelKey: "tplCatSubDataEtl" },
      { id: "bi", labelKey: "tplCatSubBi" },
      { id: "analytics", labelKey: "tplCatSubAnalytics" },
      { id: "data-app", labelKey: "tplCatSubDataApp" },
      { id: "storage", labelKey: "tplCatSubStorage" },
    ],
  },
  {
    id: "automation-ops",
    labelKey: "tplCatPrimaryAutomationOps",
    subcategories: [
      { id: "automation", labelKey: "tplCatSubAutomation" },
      { id: "messaging", labelKey: "tplCatSubMessaging" },
      { id: "observability", labelKey: "tplCatSubObservability" },
      { id: "search", labelKey: "tplCatSubSearch" },
      { id: "growth", labelKey: "tplCatSubGrowth" },
    ],
  },
  {
    id: "client-apps",
    labelKey: "tplCatPrimaryClientApps",
    subcategories: [
      { id: "desktop-app", labelKey: "tplCatSubDesktopApp" },
      { id: "mobile-cross", labelKey: "tplCatSubMobileCross" },
    ],
  },
  {
    id: "hardware-iot",
    labelKey: "tplCatPrimaryHardwareIot",
    subcategories: [
      { id: "embedded-esp32", labelKey: "tplCatSubEmbeddedEsp32" },
      { id: "iot", labelKey: "tplCatSubIot" },
      { id: "telemetry", labelKey: "tplCatSubTelemetry" },
      { id: "iot-logger", labelKey: "tplCatSubIotLogger" },
    ],
  },
  {
    id: "general",
    labelKey: "tplCatPrimaryGeneral",
    subcategories: [{ id: "general", labelKey: "tplCatSubGeneral" }],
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

const SUB_BY_ID: Readonly<Record<string, TemplateTaxonomySubItem>> = Object.fromEntries(
  TEMPLATE_CATEGORY_TAXONOMY.flatMap((g) => g.subcategories.map((s) => [s.id, s]))
);

const PRIMARY_BY_ID: Readonly<Record<string, TemplateTaxonomyPrimaryGroup>> = Object.fromEntries(
  TEMPLATE_CATEGORY_TAXONOMY.map((g) => [g.id, g])
);

export function inferPrimaryCategory(raw?: string | null): string {
  const clean = (raw ?? "").trim().toLowerCase();
  if (!clean) return "general";
  return LEAF_TO_PRIMARY[clean] ?? "general";
}

export function getPrimaryCategoryGroup(primaryId?: string | null): TemplateTaxonomyPrimaryGroup {
  const clean = (primaryId ?? "").trim().toLowerCase();
  return PRIMARY_BY_ID[clean] ?? PRIMARY_BY_ID.general;
}

export function resolveCategoryLabelKeys(
  primaryCategory?: string | null,
  category?: string | null
): { primaryId: string; primaryKey: MessageKey; subId: string; subKey: MessageKey | null } {
  const subClean = (category ?? "").trim().toLowerCase();
  const primaryId =
    primaryCategory && PRIMARY_BY_ID[primaryCategory.trim().toLowerCase()]
      ? primaryCategory.trim().toLowerCase()
      : inferPrimaryCategory(subClean);
  const primaryGroup = PRIMARY_BY_ID[primaryId] ?? PRIMARY_BY_ID.general;
  const subItem = SUB_BY_ID[subClean];
  return {
    primaryId,
    primaryKey: primaryGroup.labelKey,
    subId: subClean || primaryGroup.subcategories[0]?.id || "general",
    subKey: subItem?.labelKey ?? null,
  };
}
