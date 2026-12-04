export type ProjectKind = "web" | "script" | "ai-llm" | "monorepo";
export type RunState = "running" | "idle" | "attention";
export type ProjectMode = "dev" | "accept" | "release";
export type Locale = "zh" | "en";

export type GlobalViewId =
  | "home"
  | "templates"
  | "machine"
  | "account"
  | "settings";

export type ProjectViewId =
  | "overview"
  | "environment"
  | "board"
  | "preview"
  | "issues"
  | "safety"
  | "collab"
  | "delivery";

export type BoardColumn = "todo" | "doing" | "testing" | "done";
export type IssueStatus = "open" | "retest" | "closed";
export type ServiceState = "stopped" | "starting" | "running" | "stopping";
export type EnvEngine = "podman" | "native" | "compose";

export interface ProjectItem {
  id: string;
  name: string;
  kind: ProjectKind;
  path: string;
  runState: RunState;
  shared: boolean;
  members?: number;
  badges: {
    todoTest?: number;
    todoRetest?: number;
  };
  agent?: string | null;
  updatedAt: string;
  trusted: boolean;
  brief: string;
  specFrozen: boolean;
  mode: ProjectMode;
  /** workspace.toml recipe summary */
  env: ProjectEnvironment;
}

export interface ProjectEnvironment {
  engine: EnvEngine;
  recipe: string;
  nodeVersion?: string;
  pythonVersion?: string;
  composeFile?: string;
  storageUsedMb: number;
  storageBudgetMb: number;
  volumes: Array<{ name: string; usedMb: number }>;
  images: Array<{ name: string; sizeMb: number }>;
  advisories: string[];
}

export interface BoardCard {
  id: string;
  projectId: string;
  title: string;
  column: BoardColumn;
  assignee: string;
  tags: string[];
  checklist?: Array<{ id: string; text: string; done: boolean }>;
}

export interface IssueItem {
  id: string;
  projectId: string;
  title: string;
  plain: string;
  status: IssueStatus;
  fromAgent?: string;
  createdAt: string;
}

export interface DecisionItem {
  id: string;
  projectId: string;
  question: string;
  options: string[];
  resolved?: string;
}

export interface DeltaItem {
  id: string;
  projectId: string;
  summary: string;
  at: string;
}

export interface ServiceItem {
  id: string;
  projectId: string;
  name: string;
  port: number;
  state: ServiceState;
  image?: string;
  health?: "unknown" | "healthy" | "unhealthy";
  logTail?: string[];
}

export interface CheckpointItem {
  id: string;
  projectId: string;
  label: string;
  at: string;
}

export interface SecretItem {
  id: string;
  projectId: string;
  key: string;
  profile: "dev" | "staging" | "prod";
  masked: string;
}

export interface TemplateItem {
  id: string;
  name: string;
  kind: ProjectKind;
  source: "official" | "cloud" | "local";
  summary: string;
  requiresLogin?: boolean;
}

export interface RuntimeItem {
  id: string;
  name: string;
  version: string;
  installed: boolean;
  size: string;
}

export interface MirrorItem {
  id: string;
  name: string;
  region: string;
  latencyMs: number | null;
}

export interface L3Request {
  id: string;
  projectId: string;
  title: string;
  projectName: string;
  command: string;
  at: string;
}

export interface CollabMember {
  id: string;
  name: string;
  role: "owner" | "editor" | "viewer";
  online: boolean;
}

export interface DeployHistoryItem {
  id: string;
  projectId: string;
  at: string;
  size: string;
  status: "ok" | "failed";
}

export interface AgentAdapter {
  id: string;
  name: string;
  status: "connected" | "installed" | "recommended";
  scope: "global" | "project";
}

export interface AgentRun {
  id: string;
  projectId: string;
  adapter: string;
  summary: string;
  at: string;
  linkedIssue?: string;
}

export interface WorktreeItem {
  id: string;
  projectId: string;
  cardTitle: string;
  path: string;
  port: number;
  dirty: boolean;
}

export interface AuditEntry {
  id: string;
  projectId: string;
  at: string;
  source: string;
  action: string;
  result: "ok" | "fail";
  summary: string;
}

export interface TipState {
  dismissed: string[];
}

export type ShellMode =
  | { kind: "global"; view: GlobalViewId }
  | { kind: "project"; projectId: string; view: ProjectViewId };

export interface AccountState {
  loggedIn: boolean;
  email: string | null;
  plan: "free" | "member";
  relayUsedGb: number;
  relayQuotaGb: number;
}

export interface MachineState {
  doctorStatus: "idle" | "running" | "done";
  cpu: string;
  memory: string;
  gpu: string;
  score: string;
  notes: string[];
  serialPorts: string[];
}

export interface SettingsState {
  locale: Locale;
  autoUpdate: boolean;
  dataDir: string;
  lastUpdateCheck: string | null;
}
