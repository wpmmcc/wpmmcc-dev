import {
  createContext,
  useCallback,
  useContext,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import {
  SEED_ACCOUNT,
  SEED_ADAPTERS,
  SEED_AGENT_RUNS,
  SEED_AUDIT,
  SEED_BOARD,
  SEED_CHECKPOINTS,
  SEED_DECISIONS,
  SEED_DELTAS,
  SEED_DEPLOY,
  SEED_ISSUES,
  SEED_L3,
  SEED_MACHINE,
  SEED_MEMBERS,
  SEED_MIRRORS,
  SEED_PROJECTS,
  SEED_RUNTIMES,
  SEED_SECRETS,
  SEED_SERVICES,
  SEED_SETTINGS,
  SEED_TEMPLATES,
  SEED_WORKTREES,
} from "../data/seed";
import type {
  AccountState,
  AgentAdapter,
  AgentRun,
  AuditEntry,
  BoardCard,
  BoardColumn,
  CheckpointItem,
  DecisionItem,
  DeltaItem,
  DeployHistoryItem,
  GlobalViewId,
  IssueItem,
  IssueStatus,
  L3Request,
  MachineState,
  MirrorItem,
  ProjectItem,
  ProjectKind,
  ProjectMode,
  ProjectViewId,
  RuntimeItem,
  SecretItem,
  ServiceItem,
  SettingsState,
  ShellMode,
  TemplateItem,
  WorktreeItem,
} from "../types";

interface ToastItem {
  id: number;
  message: string;
}

interface CreateProjectInput {
  name: string;
  kind: ProjectKind;
  templateId?: string;
  baseDir: string;
}

interface ShellStoreValue {
  shell: ShellMode;
  projects: ProjectItem[];
  board: BoardCard[];
  issues: IssueItem[];
  decisions: DecisionItem[];
  deltas: DeltaItem[];
  services: ServiceItem[];
  checkpoints: CheckpointItem[];
  secrets: SecretItem[];
  templates: TemplateItem[];
  runtimes: RuntimeItem[];
  mirrors: MirrorItem[];
  l3Queue: L3Request[];
  members: typeof SEED_MEMBERS;
  deployHistory: DeployHistoryItem[];
  adapters: AgentAdapter[];
  agentRuns: AgentRun[];
  worktrees: WorktreeItem[];
  audit: AuditEntry[];
  account: AccountState;
  machine: MachineState;
  settings: SettingsState;
  toasts: ToastItem[];
  wizardOpen: boolean;
  selectedTemplateId: string | null;
  activeProject: ProjectItem | null;
  searchQuery: string;
  searchHits: Array<{ projectId: string; title: string; kind: string }>;
  toast: (message: string) => void;
  dismissToast: (id: number) => void;
  goGlobal: (view?: GlobalViewId) => void;
  openProject: (projectId: string, view?: ProjectViewId) => void;
  setProjectView: (view: ProjectViewId) => void;
  setProjectMode: (mode: ProjectMode) => void;
  openWizard: (templateId?: string | null) => void;
  closeWizard: () => void;
  createProject: (input: CreateProjectInput) => void;
  removeProject: (projectId: string) => void;
  moveCard: (cardId: string, column: BoardColumn) => void;
  addCard: (projectId: string, title: string) => void;
  toggleChecklist: (cardId: string, itemId: string) => void;
  setIssueStatus: (issueId: string, status: IssueStatus) => void;
  addIssue: (projectId: string, title: string, plain: string) => void;
  connectAdapter: (adapterId: string) => void;
  resolveDecision: (decisionId: string, option: string) => void;
  freezeSpec: (projectId: string) => void;
  toggleService: (serviceId: string) => void;
  stopAllServices: (projectId: string) => void;
  prepareEnv: (projectId: string) => void;
  createCheckpoint: (projectId: string, label: string) => void;
  restoreCheckpoint: (checkpointId: string) => void;
  revealSecret: (secretId: string) => string;
  addSecret: (projectId: string, key: string, profile: SecretItem["profile"]) => void;
  trustProject: (projectId: string) => void;
  installRuntime: (runtimeId: string) => void;
  runDoctor: () => void;
  raceMirrors: () => void;
  scanSerial: () => void;
  approveL3: (id: string) => void;
  rejectL3: (id: string) => void;
  login: () => void;
  logout: () => void;
  updateSettings: (patch: Partial<SettingsState>) => void;
  runExport: (projectId: string) => void;
  runPreflight: (projectId: string) => Promise<"pass" | "fail">;
  syncCollab: (projectId: string) => void;
  setSearchQuery: (q: string) => void;
  reindexProjects: () => void;
  pruneProjectStorage: (projectId: string, freedMb: number) => void;
}

const ShellStoreContext = createContext<ShellStoreValue | null>(null);

function nowLabel() {
  const d = new Date();
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  return `今天 ${hh}:${mm}`;
}

export function ShellStoreProvider({ children }: { children: ReactNode }) {
  const [shell, setShell] = useState<ShellMode>({ kind: "global", view: "home" });
  const [projects, setProjects] = useState(SEED_PROJECTS);
  const [board, setBoard] = useState(SEED_BOARD);
  const [issues, setIssues] = useState(SEED_ISSUES);
  const [decisions, setDecisions] = useState(SEED_DECISIONS);
  const [deltas, setDeltas] = useState(SEED_DELTAS);
  const [services, setServices] = useState(SEED_SERVICES);
  const [checkpoints, setCheckpoints] = useState(SEED_CHECKPOINTS);
  const [templates] = useState(SEED_TEMPLATES);
  const [runtimes, setRuntimes] = useState(SEED_RUNTIMES);
  const [mirrors, setMirrors] = useState(SEED_MIRRORS);
  const [l3Queue, setL3Queue] = useState(SEED_L3);
  const [members] = useState(SEED_MEMBERS);
  const [deployHistory, setDeployHistory] = useState(SEED_DEPLOY);
  const [adapters, setAdapters] = useState(SEED_ADAPTERS);
  const [agentRuns] = useState(SEED_AGENT_RUNS);
  const [worktrees] = useState(SEED_WORKTREES);
  const [audit, setAudit] = useState(SEED_AUDIT);
  const [secrets, setSecrets] = useState(SEED_SECRETS);
  const [account, setAccount] = useState(SEED_ACCOUNT);
  const [machine, setMachine] = useState(SEED_MACHINE);
  const [settings, setSettings] = useState(SEED_SETTINGS);
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [wizardOpen, setWizardOpen] = useState(false);
  const [selectedTemplateId, setSelectedTemplateId] = useState<string | null>(null);
  const [searchQuery, setSearchQueryState] = useState("");
  const toastSeq = useRef(1);
  const timers = useRef<number[]>([]);

  const activeProject = useMemo(() => {
    if (shell.kind !== "project") return null;
    return projects.find((p) => p.id === shell.projectId) ?? null;
  }, [projects, shell]);

  const toast = useCallback((message: string) => {
    const id = toastSeq.current++;
    setToasts((prev) => [...prev, { id, message }]);
    const timer = window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 2600);
    timers.current.push(timer);
  }, []);

  const dismissToast = useCallback((id: number) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const goGlobal = useCallback((view: GlobalViewId = "home") => {
    setShell({ kind: "global", view });
  }, []);

  const openProject = useCallback((projectId: string, view: ProjectViewId = "overview") => {
    setShell({ kind: "project", projectId, view });
  }, []);

  const setProjectView = useCallback((view: ProjectViewId) => {
    setShell((prev) =>
      prev.kind === "project" ? { ...prev, view } : prev
    );
  }, []);

  const setProjectMode = useCallback((mode: ProjectMode) => {
    setProjects((prev) =>
      prev.map((p) =>
        shell.kind === "project" && p.id === shell.projectId
          ? { ...p, mode, updatedAt: nowLabel() }
          : p
      )
    );
  }, [shell]);

  const openWizard = useCallback((templateId: string | null = null) => {
    setSelectedTemplateId(templateId);
    setWizardOpen(true);
  }, []);

  const closeWizard = useCallback(() => {
    setWizardOpen(false);
    setSelectedTemplateId(null);
  }, []);

  const createProject = useCallback(
    (input: CreateProjectInput) => {
      const id = `p-${Date.now()}`;
      const path = `${input.baseDir.replace(/\/$/, "")}/${input.name
        .trim()
        .toLowerCase()
        .replace(/\s+/g, "-")}`;
      const project: ProjectItem = {
        id,
        name: input.name.trim(),
        kind: input.kind,
        path,
        runState: "idle",
        shared: false,
        badges: {},
        agent: null,
        updatedAt: nowLabel(),
        trusted: true,
        brief: "新建项目（演示数据，未对接后端）。",
        specFrozen: false,
        mode: "dev",
        env: {
          engine: input.kind === "script" ? "native" : "podman",
          recipe:
            input.kind === "web"
              ? "web"
              : input.kind === "script"
                ? "uv runner"
                : input.kind === "ai-llm"
                  ? "ollama + api"
                  : "api + web + worker",
          nodeVersion: input.kind === "script" ? undefined : "22.11.0",
          pythonVersion:
            input.kind === "script" || input.kind === "ai-llm" ? "3.12.7" : undefined,
          composeFile: `workspace.toml → profile=${input.kind}`,
          storageUsedMb: 48,
          storageBudgetMb: 2048,
          volumes: [],
          images:
            input.kind === "script"
              ? []
              : [{ name: "node:22-alpine", sizeMb: 160 }],
          advisories: ["新项目环境尚未 prepare", "可在「项目环境」查看占用与启停"],
        },
      };
      setProjects((prev) => [project, ...prev]);
      setServices((prev) => [
        {
          id: `s-${id}`,
          projectId: id,
          name: input.kind === "script" ? "runner" : "web",
          port: input.kind === "script" ? 0 : 5180,
          state: "stopped",
          image: input.kind === "script" ? undefined : "node:22-alpine",
          health: "unknown",
          logTail: [],
        },
        ...prev,
      ]);
      setAudit((prev) => [
        {
          id: `au-${id}`,
          projectId: id,
          at: nowLabel(),
          source: "GUI",
          action: "project.init",
          result: "ok",
          summary: `创建 ${project.name}`,
        },
        ...prev,
      ]);
      setDeltas((prev) => [
        {
          id: `delta-${id}`,
          projectId: id,
          summary: input.templateId
            ? `从模板 ${input.templateId} 初始化`
            : "空白项目初始化",
          at: nowLabel(),
        },
        ...prev,
      ]);
      setWizardOpen(false);
      setSelectedTemplateId(null);
      toast(`已创建「${project.name}」`);
      setShell({ kind: "project", projectId: id, view: "overview" });
    },
    [toast]
  );

  const removeProject = useCallback(
    (projectId: string) => {
      const target = projects.find((p) => p.id === projectId);
      setProjects((prev) => prev.filter((p) => p.id !== projectId));
      if (shell.kind === "project" && shell.projectId === projectId) {
        setShell({ kind: "global", view: "home" });
      }
      toast(target ? `已移除「${target.name}」（仅演示）` : "已移除项目");
    },
    [projects, shell, toast]
  );

  const moveCard = useCallback((cardId: string, column: BoardColumn) => {
    setBoard((prev) => prev.map((c) => (c.id === cardId ? { ...c, column } : c)));
  }, []);

  const addCard = useCallback(
    (projectId: string, title: string) => {
      if (!title.trim()) return;
      setBoard((prev) => [
        {
          id: `b-${Date.now()}`,
          projectId,
          title: title.trim(),
          column: "todo",
          assignee: "未分配",
          tags: ["新"],
          checklist: [],
        },
        ...prev,
      ]);
      toast("已创建看板卡片");
    },
    [toast]
  );

  const toggleChecklist = useCallback((cardId: string, itemId: string) => {
    setBoard((prev) =>
      prev.map((c) =>
        c.id !== cardId
          ? c
          : {
              ...c,
              checklist: (c.checklist ?? []).map((item) =>
                item.id === itemId ? { ...item, done: !item.done } : item
              ),
            }
      )
    );
  }, []);

  const setIssueStatus = useCallback((issueId: string, status: IssueStatus) => {
    setIssues((prev) => prev.map((i) => (i.id === issueId ? { ...i, status } : i)));
  }, []);

  const addIssue = useCallback((projectId: string, title: string, plain: string) => {
    const id = `ISS-${Math.floor(100 + Math.random() * 900)}`;
    setIssues((prev) => [
      {
        id,
        projectId,
        title: title.trim(),
        plain: plain.trim(),
        status: "open",
        createdAt: nowLabel(),
      },
      ...prev,
    ]);
    toast(`已登记 ${id}`);
  }, [toast]);

  const resolveDecision = useCallback((decisionId: string, option: string) => {
    setDecisions((prev) =>
      prev.map((d) => (d.id === decisionId ? { ...d, resolved: option } : d))
    );
    toast("已拍板该决策");
  }, [toast]);

  const freezeSpec = useCallback(
    (projectId: string) => {
      setProjects((prev) =>
        prev.map((p) =>
          p.id === projectId ? { ...p, specFrozen: true, updatedAt: nowLabel() } : p
        )
      );
      toast("规格已冻结为基线");
    },
    [toast]
  );

  const toggleService = useCallback((serviceId: string) => {
    setServices((prev) =>
      prev.map((s) => {
        if (s.id !== serviceId) return s;
        if (s.state === "running") return { ...s, state: "stopping" };
        if (s.state === "stopped") return { ...s, state: "starting" };
        return s;
      })
    );

    window.setTimeout(() => {
      setServices((prev) => {
        const next = prev.map((s) => {
          if (s.id !== serviceId) return s;
          if (s.state === "starting") return { ...s, state: "running" as const };
          if (s.state === "stopping") return { ...s, state: "stopped" as const };
          return s;
        });
        setProjects((projectsPrev) =>
          projectsPrev.map((p) => {
            const running = next.some(
              (s) => s.projectId === p.id && s.state === "running"
            );
            return {
              ...p,
              runState: running
                ? "running"
                : p.runState === "attention"
                  ? "attention"
                  : "idle",
              updatedAt: nowLabel(),
            };
          })
        );
        return next;
      });
    }, 900);
  }, []);

  const stopAllServices = useCallback(
    (projectId: string) => {
      setServices((prev) =>
        prev.map((s) =>
          s.projectId === projectId ? { ...s, state: "stopped" as const } : s
        )
      );
      setProjects((prev) =>
        prev.map((p) =>
          p.id === projectId ? { ...p, runState: "idle", updatedAt: nowLabel() } : p
        )
      );
      toast("已停止该项目全部服务");
    },
    [toast]
  );

  const prepareEnv = useCallback(
    (projectId: string) => {
      toast("正在 prepare 项目环境…");
      window.setTimeout(() => {
        setProjects((prev) =>
          prev.map((p) =>
            p.id !== projectId
              ? p
              : {
                  ...p,
                  updatedAt: nowLabel(),
                  env: {
                    ...p.env,
                    advisories: ["prepare 完成", ...p.env.advisories.filter((a) => !a.includes("尚未 prepare"))],
                    storageUsedMb: Math.min(
                      p.env.storageBudgetMb,
                      p.env.storageUsedMb + 80
                    ),
                  },
                }
          )
        );
        setAudit((prev) => [
          {
            id: `au-prep-${Date.now()}`,
            projectId,
            at: nowLabel(),
            source: "GUI",
            action: "env.prepare",
            result: "ok",
            summary: "依赖与镜像预拉取完成",
          },
          ...prev,
        ]);
        toast("项目环境 prepare 完成");
      }, 1000);
    },
    [toast]
  );

  const connectAdapter = useCallback(
    (adapterId: string) => {
      setAdapters((prev) =>
        prev.map((a) =>
          a.id === adapterId ? { ...a, status: "connected", scope: "project" } : a
        )
      );
      toast("已接入 Agent 适配器（演示写入项目规则）");
    },
    [toast]
  );

  const addSecret = useCallback(
    (projectId: string, key: string, profile: SecretItem["profile"]) => {
      if (!key.trim()) return;
      setSecrets((prev) => [
        {
          id: `sec-${Date.now()}`,
          projectId,
          key: key.trim().toUpperCase(),
          profile,
          masked: "••••••••",
        },
        ...prev,
      ]);
      toast(`已写入密钥 ${key.trim().toUpperCase()}（${profile}）`);
    },
    [toast]
  );

  const scanSerial = useCallback(() => {
    toast("正在扫描串口…");
    window.setTimeout(() => {
      setMachine((prev) => ({
        ...prev,
        serialPorts: [
          "/dev/cu.usbserial-1420",
          "/dev/cu.usbmodem-1101",
          "/dev/cu.Bluetooth-Incoming-Port",
        ],
      }));
      toast("串口扫描完成");
    }, 700);
  }, [toast]);

  const setSearchQuery = useCallback((q: string) => {
    setSearchQueryState(q);
  }, []);

  const reindexProjects = useCallback(() => {
    toast("已重建项目索引（演示）");
  }, [toast]);

  const pruneProjectStorage = useCallback(
    (projectId: string, freedMb: number) => {
      setProjects((prev) =>
        prev.map((p) =>
          p.id !== projectId
            ? p
            : {
                ...p,
                env: {
                  ...p.env,
                  storageUsedMb: Math.max(0, p.env.storageUsedMb - freedMb),
                },
              }
        )
      );
    },
    []
  );

  const searchHits = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return [];
    const hits: Array<{ projectId: string; title: string; kind: string }> = [];
    for (const p of projects) {
      if (p.name.toLowerCase().includes(q) || p.path.toLowerCase().includes(q)) {
        hits.push({ projectId: p.id, title: p.name, kind: "项目" });
      }
    }
    for (const i of issues) {
      if (i.title.toLowerCase().includes(q) || i.id.toLowerCase().includes(q)) {
        hits.push({ projectId: i.projectId, title: `${i.id} ${i.title}`, kind: "Issue" });
      }
    }
    for (const c of board) {
      if (c.title.toLowerCase().includes(q)) {
        hits.push({ projectId: c.projectId, title: c.title, kind: "看板" });
      }
    }
    return hits.slice(0, 8);
  }, [searchQuery, projects, issues, board]);

  const createCheckpoint = useCallback(
    (projectId: string, label: string) => {
      setCheckpoints((prev) => [
        {
          id: `c-${Date.now()}`,
          projectId,
          label: label.trim() || "手动快照",
          at: nowLabel(),
        },
        ...prev,
      ]);
      toast("已创建时光机快照");
    },
    [toast]
  );

  const restoreCheckpoint = useCallback(
    (checkpointId: string) => {
      const cp = checkpoints.find((c) => c.id === checkpointId);
      toast(cp ? `已预览恢复「${cp.label}」（演示不改文件）` : "已触发恢复预览");
    },
    [checkpoints, toast]
  );

  const revealSecret = useCallback((secretId: string) => {
    const map: Record<string, string> = {
      sec1: "postgres://cafe:demo@127.0.0.1:5432/cafe",
      sec2: "sg.demo_staging_token",
      sec3: "sk-demo-local-key",
      sec4: "cdn_demo_prod_token",
    };
    return map[secretId] ?? "demo-secret-value";
  }, []);

  const trustProject = useCallback(
    (projectId: string) => {
      setProjects((prev) =>
        prev.map((p) => (p.id === projectId ? { ...p, trusted: true } : p))
      );
      toast("已信任该项目的执行权限");
    },
    [toast]
  );

  const installRuntime = useCallback(
    (runtimeId: string) => {
      setRuntimes((prev) =>
        prev.map((r) => (r.id === runtimeId ? { ...r, installed: true } : r))
      );
      const rt = runtimes.find((r) => r.id === runtimeId);
      toast(rt ? `已安装 ${rt.name}（演示）` : "运行时已安装");
    },
    [runtimes, toast]
  );

  const runDoctor = useCallback(() => {
    setMachine((prev) => ({ ...prev, doctorStatus: "running" }));
    window.setTimeout(() => {
      setMachine((prev) => ({
        ...prev,
        doctorStatus: "done",
        cpu: "Apple M2 · 8 核",
        memory: "16 GB 统一内存",
        gpu: "Metal · 共享 GPU",
        score: "适合本地 Web / 轻量 LLM",
        notes: ["体检完成", "建议安装 Podman 以启用容器编排", "磁盘可用 128 GB"],
      }));
      toast("硬件体检完成");
    }, 1200);
  }, [toast]);

  const raceMirrors = useCallback(() => {
    setMirrors((prev) => prev.map((m) => ({ ...m, latencyMs: null })));
    toast("正在测速镜像…");
    window.setTimeout(() => {
      setMirrors([
        { id: "m1", name: "官方源", region: "Global", latencyMs: 286 },
        { id: "m2", name: "清华 TUNA", region: "CN", latencyMs: 42 },
        { id: "m3", name: "阿里云", region: "CN", latencyMs: 58 },
        { id: "m4", name: "Cloudflare", region: "Global", latencyMs: 121 },
      ]);
      toast("已选择最快源：清华 TUNA");
    }, 1100);
  }, [toast]);

  const approveL3 = useCallback(
    (id: string) => {
      setL3Queue((prev) => prev.filter((x) => x.id !== id));
      toast("已批准并签发一次性票据（演示）");
    },
    [toast]
  );

  const rejectL3 = useCallback(
    (id: string) => {
      setL3Queue((prev) => prev.filter((x) => x.id !== id));
      toast("已拒绝该敏感操作");
    },
    [toast]
  );

  const login = useCallback(() => {
    setAccount({
      loggedIn: true,
      email: "you@example.com",
      plan: "member",
      relayUsedGb: 126,
      relayQuotaGb: 1024,
    });
    toast("已登录会员账号（演示）");
  }, [toast]);

  const logout = useCallback(() => {
    setAccount(SEED_ACCOUNT);
    toast("已退出登录");
  }, [toast]);

  const updateSettings = useCallback((patch: Partial<SettingsState>) => {
    setSettings((prev) => ({ ...prev, ...patch }));
  }, []);

  const runExport = useCallback(
    (projectId: string) => {
      const project = projects.find((p) => p.id === projectId);
      setDeployHistory((prev) => [
        {
          id: `dep-${Date.now()}`,
          projectId,
          at: nowLabel(),
          size: "28.6 MB",
          status: "ok",
        },
        ...prev,
      ]);
      toast(project ? `已导出「${project.name}」离线包（演示）` : "导出完成");
    },
    [projects, toast]
  );

  const runPreflight = useCallback(async (projectId: string) => {
    await new Promise((r) => setTimeout(r, 800));
    const openIssues = issues.filter(
      (i) => i.projectId === projectId && i.status !== "closed"
    ).length;
    return openIssues > 2 ? "fail" : "pass";
  }, [issues]);

  const syncCollab = useCallback(
    (projectId: string) => {
      const project = projects.find((p) => p.id === projectId);
      toast(project ? `已同步「${project.name}」协同变更（演示）` : "同步完成");
    },
    [projects, toast]
  );

  const value: ShellStoreValue = {
    shell,
    projects,
    board,
    issues,
    decisions,
    deltas,
    services,
    checkpoints,
    secrets,
    templates,
    runtimes,
    mirrors,
    l3Queue,
    members,
    deployHistory,
    adapters,
    agentRuns,
    worktrees,
    audit,
    account,
    machine,
    settings,
    toasts,
    wizardOpen,
    selectedTemplateId,
    activeProject,
    searchQuery,
    searchHits,
    toast,
    dismissToast,
    goGlobal,
    openProject,
    setProjectView,
    setProjectMode,
    openWizard,
    closeWizard,
    createProject,
    removeProject,
    moveCard,
    addCard,
    toggleChecklist,
    setIssueStatus,
    addIssue,
    connectAdapter,
    resolveDecision,
    freezeSpec,
    toggleService,
    stopAllServices,
    prepareEnv,
    createCheckpoint,
    restoreCheckpoint,
    revealSecret,
    addSecret,
    trustProject,
    installRuntime,
    runDoctor,
    raceMirrors,
    scanSerial,
    approveL3,
    rejectL3,
    login,
    logout,
    updateSettings,
    runExport,
    runPreflight,
    syncCollab,
    setSearchQuery,
    reindexProjects,
    pruneProjectStorage,
  };

  return (
    <ShellStoreContext.Provider value={value}>{children}</ShellStoreContext.Provider>
  );
}

export function useShellStore() {
  const ctx = useContext(ShellStoreContext);
  if (!ctx) throw new Error("useShellStore must be used within ShellStoreProvider");
  return ctx;
}
