import {
  Bot,
  Boxes,
  Cloud,
  Container,
  Cpu,
  FileText,
  KanbanSquare,
  LayoutTemplate,
  Link2,
  PackageCheck,
  Server,
  Settings,
  Shield,
  Sparkles,
  Terminal,
  TestTube2,
  TriangleAlert,
  UserRound,
  type LucideIcon,
} from "lucide-react";
import type { MessageKey, TranslateFn } from "../i18n";

/**
 * Global workbench rails (T04).
 * Skills (official) + CLI directory sit with templates / machine / agents.
 */
export type GlobalViewId =
  | "home"
  | "templates"
  | "skills"
  | "machine"
  | "containers"
  | "servers"
  | "agents"
  | "cli"
  | "account"
  | "settings";

export type ProjectViewId =
  | "overview"
  | "environment"
  | "resources"
  | "board"
  | "preview"
  | "issues"
  | "safety"
  | "collab"
  | "delivery";

export type ShellLocation =
  | { kind: "global"; view: GlobalViewId }
  | { kind: "project"; view: ProjectViewId };

export interface GlobalViewDef {
  id: GlobalViewId;
  labelKey: MessageKey;
  descKey: MessageKey;
  icon: LucideIcon;
}

export interface ProjectViewDef {
  id: ProjectViewId;
  labelKey: MessageKey;
  icon: LucideIcon;
}

export const GLOBAL_VIEWS: readonly GlobalViewDef[] = [
  { id: "home", labelKey: "shellGlobalHome", descKey: "shellGlobalHomeDesc", icon: Boxes },
  { id: "templates", labelKey: "shellGlobalTemplates", descKey: "shellGlobalTemplatesDesc", icon: LayoutTemplate },
  { id: "skills", labelKey: "shellGlobalSkills", descKey: "shellGlobalSkillsDesc", icon: Sparkles },
  { id: "machine", labelKey: "shellGlobalMachine", descKey: "shellGlobalMachineDesc", icon: Cpu },
  { id: "containers", labelKey: "shellGlobalContainers", descKey: "shellGlobalContainersDesc", icon: Container },
  { id: "servers", labelKey: "shellGlobalServers", descKey: "shellGlobalServersDesc", icon: Server },
  { id: "agents", labelKey: "shellGlobalAgents", descKey: "shellGlobalAgentsDesc", icon: Bot },
  { id: "cli", labelKey: "shellGlobalCli", descKey: "shellGlobalCliDesc", icon: Terminal },
  { id: "account", labelKey: "shellGlobalAccount", descKey: "shellGlobalAccountDesc", icon: UserRound },
  { id: "settings", labelKey: "shellGlobalSettings", descKey: "shellGlobalSettingsDesc", icon: Settings },
];

export const PROJECT_VIEWS: readonly ProjectViewDef[] = [
  { id: "overview", labelKey: "navCharter", icon: FileText },
  { id: "environment", labelKey: "navEnvironment", icon: Container },
  { id: "resources", labelKey: "navResources", icon: Link2 },
  { id: "board", labelKey: "navBoard", icon: KanbanSquare },
  { id: "preview", labelKey: "navPreview", icon: TestTube2 },
  { id: "issues", labelKey: "navIssues", icon: TriangleAlert },
  { id: "safety", labelKey: "navSafety", icon: Shield },
  { id: "collab", labelKey: "navCollab", icon: Cloud },
  { id: "delivery", labelKey: "navDelivery", icon: PackageCheck },
];

export function projectProfileLabelKey(profile: string | null | undefined): MessageKey {
  switch (profile) {
    case "web":
      return "shellModeWeb";
    case "script":
      return "shellModeScript";
    case "ai-llm":
      return "shellModeAi";
    case "monorepo":
      return "shellModeMulti";
    case "app":
      return "shellModeApp";
    case "hardware":
      return "shellModeHardware";
    default:
      return "shellModeWeb";
  }
}

export function projectModeLabelKey(mode: string | null | undefined): MessageKey {
  switch (mode) {
    case "CONTENT_LOCAL":
      return "shellModeContentLocal";
    case "DEPLOY_PROD":
      return "shellModeDeployProd";
    case "DEV_LOCAL":
    default:
      return "shellModeDevLocal";
  }
}

export type PrimaryCtaSpec =
  | { kind: "goto_project_view"; view: ProjectViewId; labelKey: MessageKey }
  | { kind: "open_wizard"; labelKey: MessageKey }
  | { kind: "refresh_doctor"; labelKey: MessageKey };

export function primaryCtaFor(
  location: ShellLocation,
  profile: string | null | undefined
): PrimaryCtaSpec | null {
  if (location.kind === "project") {
    switch (profile) {
      case "web":
        return { kind: "goto_project_view", view: "preview", labelKey: "shellCtaOpenPreview" };
      case "script":
        return { kind: "goto_project_view", view: "preview", labelKey: "shellCtaRunTask" };
      case "ai-llm":
        return { kind: "goto_project_view", view: "preview", labelKey: "shellCtaOpenEval" };
      default:
        return { kind: "goto_project_view", view: "environment", labelKey: "shellCtaManageServices" };
    }
  }

  switch (location.view) {
    case "home":
      return { kind: "open_wizard", labelKey: "shellCtaNewProject" };
    case "templates":
      return { kind: "open_wizard", labelKey: "shellCtaOpenWizard" };
    case "machine":
      return { kind: "refresh_doctor", labelKey: "shellCtaRefreshDoctor" };
    default:
      return null;
  }
}

export interface PaletteProjectBrief {
  root_path: string;
  name: string;
}

export interface PaletteItem {
  id: string;
  groupKey: MessageKey;
  label: string;
  keywords: string;
  action:
    | { kind: "global"; view: GlobalViewId }
    | { kind: "project_view"; view: ProjectViewId }
    | { kind: "select_project"; projectDir: string }
    | { kind: "open_wizard" }
    | { kind: "refresh_doctor" }
    | { kind: "toggle_locale" };
}

export function buildPaletteItems(params: {
  t: TranslateFn;
  hasActiveProject: boolean;
  projects: readonly PaletteProjectBrief[];
}): PaletteItem[] {
  const { t, hasActiveProject, projects } = params;
  const items: PaletteItem[] = [];

  for (const g of GLOBAL_VIEWS) {
    items.push({
      id: `global:${g.id}`,
      groupKey: "shellCommandGroupGlobal",
      label: t(g.labelKey),
      keywords: `${g.id} ${t(g.labelKey)} ${t(g.descKey)}`,
      action: { kind: "global", view: g.id },
    });
  }

  if (hasActiveProject) {
    for (const p of PROJECT_VIEWS) {
      items.push({
        id: `proj-view:${p.id}`,
        groupKey: "shellCommandGroupProject",
        label: t(p.labelKey),
        keywords: `${p.id} ${t(p.labelKey)}`,
        action: { kind: "project_view", view: p.id },
      });
    }
  }

  for (const proj of projects) {
    items.push({
      id: `project:${proj.root_path}`,
      groupKey: "shellCommandGroupProjects",
      label: proj.name || proj.root_path,
      keywords: `${proj.name} ${proj.root_path}`,
      action: { kind: "select_project", projectDir: proj.root_path },
    });
  }

  items.push(
    {
      id: "action:wizard",
      groupKey: "shellCommandGroupActions",
      label: t("shellNewProjectBtn"),
      keywords: `wizard new create project ${t("shellNewProjectBtn")}`,
      action: { kind: "open_wizard" },
    },
    {
      id: "action:doctor",
      groupKey: "shellCommandGroupActions",
      label: t("shellCtaRefreshDoctor"),
      keywords: `doctor hardware refresh ${t("shellCtaRefreshDoctor")}`,
      action: { kind: "refresh_doctor" },
    },
    {
      id: "action:locale",
      groupKey: "shellCommandGroupActions",
      label: "Switch ZH / EN",
      keywords: "language locale switch zh en",
      action: { kind: "toggle_locale" },
    }
  );

  return items;
}

export function filterPaletteItems(items: readonly PaletteItem[], query: string): PaletteItem[] {
  const trimmed = query.trim().toLowerCase();
  if (!trimmed) return [...items];
  return items.filter(
    (item) =>
      item.label.toLowerCase().includes(trimmed) ||
      item.keywords.toLowerCase().includes(trimmed)
  );
}
