import { useEffect, useMemo, useRef, useState } from "react";
import {
  Archive,
  ArrowLeft,
  ArrowRight,
  Bot,
  CheckCircle2,
  Cloud,
  Cpu,
  Download,
  ExternalLink,
  FileDiff,
  FolderGit2,
  FolderInput,
  FolderOpen,
  FolderPlus,
  Globe,
  HardDrive,
  HelpCircle,
  MonitorCheck,
  PackagePlus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Sparkles,
  Terminal,
} from "lucide-react";
import type { HardwareReport_Serialize, ProjectProfile } from "../bindings";
import type { ViewId } from "../App";
import { useI18n, type MessageKey } from "../i18n";
import {
  dispatch,
  pickDirectory,
  type AgentAdapterDto,
  type BoardCardDto,
  type ChangeDeltaDto,
  type CloudTemplateItemDto,
  type DecisionCardDto,
  type OfficialTemplateSummaryDto,
  type ProfileRuntimeInfo,
  type ProjectBriefDto,
  type RuntimeCatalogItemDto,
  type RuntimeInstallReportDto,
  type StorageMigrationReportDto,
  type TemplatePreviewDto,
  type TemplateWizardFieldDto,
  type WslAssistReportDto,
} from "../services/bridge";
import { defaultBaseDir, joinOsPath } from "../utils/paths";
import {
  isNonEmptyDirError,
  isUnsignedTemplateError,
  signatureTrustBadge,
} from "../utils/templateHelpers";
import ConfirmL3Modal from "./ConfirmL3Modal";

export type OverviewSection =
  | "mainline"
  | "quickstart"
  | "hardware"
  | "runtimes"
  | "wizard"
  | "spec";

interface Props {
  projectDir: string;
  refreshToken: number;
  profileInfo: ProfileRuntimeInfo | null;
  onSelectProjectDir: (dir: string) => void;
  onProjectsChanged: () => void;
  onProfileChanged?: () => void;
  onNavigate?: (view: ViewId) => void;
  hwReport: HardwareReport_Serialize | null;
  sections?: readonly OverviewSection[];
  onOpenWizard?: () => void;
}

interface PendingL3Action {
  title: string;
  description: string;
  targetSummary?: string;
  confirmLabel?: string;
  danger?: boolean;
  onConfirm: () => Promise<void>;
}

type WizardStep = 1 | 2 | 3;
type TemplateMode = "none" | "official" | "cloud" | "local";

interface ProfileOption {
  id: ProjectProfile;
  titleKey: MessageKey;
  descKey: MessageKey;
  icon: typeof Globe;
}

const PROFILE_OPTIONS: ProfileOption[] = [
  { id: "web", titleKey: "profileWebTitle", descKey: "profileWebDesc", icon: Globe },
  { id: "script", titleKey: "profileScriptTitle", descKey: "profileScriptDesc", icon: Terminal },
  { id: "ai-llm", titleKey: "profileAiLlmTitle", descKey: "profileAiLlmDesc", icon: Bot },
  {
    id: "monorepo",
    titleKey: "profileMonorepoTitle",
    descKey: "profileMonorepoDesc",
    icon: FolderGit2,
  },
  { id: "app", titleKey: "profileAppTitle", descKey: "profileAppDesc", icon: Smartphone },
  { id: "hardware", titleKey: "profileHardwareTitle", descKey: "profileHardwareDesc", icon: Cpu },
];

function slugifyProjectName(name: string, fallbackProfile: ProjectProfile): string {
  const raw = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return raw || `${fallbackProfile}-app`;
}

export default function OverviewTab({
  projectDir,
  refreshToken,
  profileInfo,
  onSelectProjectDir,
  onProjectsChanged,
  onProfileChanged,
  onNavigate,
  hwReport,
  sections,
  onOpenWizard,
}: Props) {
  const { t } = useI18n();
  const show = (sec: OverviewSection) => !sections || sections.includes(sec);
  const showMainline = show("mainline");
  const showQuickstart = show("quickstart");
  const showHardware = show("hardware");
  const showRuntimes = show("runtimes");
  const showWizard = show("wizard");
  const showSpec = show("spec");
  const activeProjectRef = useRef(projectDir);
  const briefSeqRef = useRef(0);
  const specSyncedProjectRef = useRef<string | null>(null);
  const wizardSectionRef = useRef<HTMLElement | null>(null);
  const specSectionRef = useRef<HTMLElement | null>(null);

  // Mainline beginner guide live signals
  const [connectedAgentsCount, setConnectedAgentsCount] = useState(0);
  const [boardCards, setBoardCards] = useState<BoardCardDto[]>([]);

  // 3-Step Project Creation Wizard
  const [wizardStep, setWizardStep] = useState<WizardStep>(1);
  const [initProfile, setInitProfile] = useState<ProjectProfile>("web");
  const [initName, setInitName] = useState(() => t("wizardDefaultProjectName"));
  const [dirManuallyEdited, setDirManuallyEdited] = useState(false);
  const [initDir, setInitDir] = useState(() =>
    defaultBaseDir(profileInfo, slugifyProjectName(t("wizardDefaultProjectName"), "web"))
  );
  const [templateMode, setTemplateMode] = useState<TemplateMode>("official");
  const [officialTpls, setOfficialTpls] = useState<OfficialTemplateSummaryDto[]>([]);
  const [officialCategoryFilter, setOfficialCategoryFilter] = useState<string>("all");
  const [cloudApiUrl, setCloudApiUrl] = useState("https://api.wpmmcc.dev");
  const [cloudOfficialTpls, setCloudOfficialTpls] = useState<CloudTemplateItemDto[]>([]);
  const [cloudCommunityTpls, setCloudCommunityTpls] = useState<CloudTemplateItemDto[]>([]);
  const [cloudCategoryFilter, setCloudCategoryFilter] = useState("");
  const [cloudLoading, setCloudLoading] = useState(false);
  const [localTplPath, setLocalTplPath] = useState(() =>
    joinOsPath(defaultBaseDir(profileInfo), "my-starter.tplpkg")
  );
  const [localTplPreview, setLocalTplPreview] = useState<TemplatePreviewDto | null>(null);
  const [localWizardAnswers, setLocalWizardAnswers] = useState<Record<string, string>>({});
  const [wizardBusy, setWizardBusy] = useState(false);

  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [briefSummary, setBriefSummary] = useState<string | null>(null);
  const [briefData, setBriefData] = useState<ProjectBriefDto | null>(null);
  const [showRawBrief, setShowRawBrief] = useState(false);

  // Spec editor & Decision Inbox
  const [specTitle, setSpecTitle] = useState("");
  const [specSummary, setSpecSummary] = useState("");
  const [specCriteria, setSpecCriteria] = useState("");
  const [decisions, setDecisions] = useState<DecisionCardDto[]>([]);
  const [decisionFeedback, setDecisionFeedback] = useState<string | null>(null);

  const [deltas, setDeltas] = useState<ChangeDeltaDto[]>([]);
  const [deltaTitle, setDeltaTitle] = useState("");
  const [deltaSummary, setDeltaSummary] = useState("");

  // Managed runtimes & host hardware helpers
  const [runtimes, setRuntimes] = useState<RuntimeCatalogItemDto[]>([]);
  const [installingTool, setInstallingTool] = useState<string | null>(null);
  const [runtimeFeedback, setRuntimeFeedback] = useState<string | null>(null);
  const [migrateTarget, setMigrateTarget] = useState(() =>
    joinOsPath(profileInfo?.data_dir ?? "~/wpmmcc-dev", "runtimes-ext")
  );
  const [migrateMsg, setMigrateMsg] = useState<string | null>(null);
  const [migrateReport, setMigrateReport] = useState<StorageMigrationReportDto | null>(null);
  const [wslReport, setWslReport] = useState<WslAssistReportDto | null>(null);
  const [pendingL3, setPendingL3] = useState<PendingL3Action | null>(null);
  const [l3Busy, setL3Busy] = useState(false);

  const computedSlug = useMemo(
    () => slugifyProjectName(initName, initProfile),
    [initName, initProfile]
  );

  useEffect(() => {
    if (!dirManuallyEdited) {
      setInitDir(defaultBaseDir(profileInfo, computedSlug));
    }
  }, [profileInfo, computedSlug, dirManuallyEdited]);

  useEffect(() => {
    if (!profileInfo) return;
    setMigrateTarget((prev) =>
      prev.startsWith("~/wpmmcc-dev") ? joinOsPath(profileInfo.data_dir, "runtimes-ext") : prev
    );
    setLocalTplPath((prev) =>
      prev.startsWith("~/wpmmcc-projects")
        ? joinOsPath(defaultBaseDir(profileInfo), "my-starter.tplpkg")
        : prev
    );
  }, [profileInfo]);

  useEffect(() => {
    if (!showWizard) return;
    void dispatch(null, { command: "template_catalog_official" }).then((res) => {
      if (res.ok && res.data && typeof res.data === "object" && "templates" in res.data) {
        setOfficialTpls((res.data as { templates: OfficialTemplateSummaryDto[] }).templates);
      }
    });
  }, [showWizard]);

  useEffect(() => {
    setOfficialCategoryFilter("all");
  }, [initProfile]);

  const filteredBuiltinOfficial = useMemo(
    () => officialTpls.filter((tpl) => tpl.profile === initProfile),
    [officialTpls, initProfile]
  );

  const officialCategories = useMemo(() => {
    const cats = new Set<string>();
    for (const tpl of filteredBuiltinOfficial) {
      if (tpl.category?.trim()) cats.add(tpl.category.trim());
    }
    for (const tpl of cloudOfficialTpls) {
      if (tpl.profile === initProfile && tpl.category?.trim()) {
        cats.add(tpl.category.trim());
      }
    }
    return Array.from(cats);
  }, [filteredBuiltinOfficial, cloudOfficialTpls, initProfile]);

  const visibleBuiltinOfficial = useMemo(
    () =>
      filteredBuiltinOfficial.filter(
        (tpl) => officialCategoryFilter === "all" || tpl.category === officialCategoryFilter
      ),
    [filteredBuiltinOfficial, officialCategoryFilter]
  );

  const visibleCloudOfficial = useMemo(
    () =>
      cloudOfficialTpls.filter(
        (tpl) =>
          tpl.profile === initProfile &&
          (officialCategoryFilter === "all" || tpl.category === officialCategoryFilter)
      ),
    [cloudOfficialTpls, initProfile, officialCategoryFilter]
  );

  const visibleCloudCommunity = useMemo(
    () =>
      cloudCommunityTpls.filter((tpl) => {
        if (tpl.profile !== initProfile) return false;
        if (tpl.is_official) return false;
        const cat = cloudCategoryFilter.trim().toLowerCase();
        if (cat && !(tpl.category ?? "").toLowerCase().includes(cat)) return false;
        return true;
      }),
    [cloudCommunityTpls, initProfile, cloudCategoryFilter]
  );

  const loadRuntimes = async () => {
    const res = await dispatch(null, { command: "runtime_catalog_list" });
    if (res.ok && res.data && typeof res.data === "object" && "runtimes" in res.data) {
      setRuntimes((res.data as { runtimes: RuntimeCatalogItemDto[] }).runtimes);
    }
  };

  const handleLoadBrief = async (explicitDir?: string, forceSyncSpec = false) => {
    const targetDir = explicitDir ?? projectDir;
    const seq = ++briefSeqRef.current;
    if (!targetDir.trim()) {
      if (activeProjectRef.current !== targetDir) return;
      setBriefData(null);
      setBriefSummary(null);
      setSpecTitle("");
      setSpecSummary("");
      setSpecCriteria("");
      specSyncedProjectRef.current = null;
      setDeltas([]);
      setDecisions([]);
      setBoardCards([]);
      return;
    }
    const [briefRes, deltaRes, decRes, cardsRes] = await Promise.all([
      dispatch(targetDir, {
        command: "brief_get",
        params: { include_standards: true, include_open_issues: true },
      }),
      dispatch(targetDir, { command: "change_delta_list" }),
      dispatch(targetDir, { command: "decision_list" }),
      dispatch(targetDir, { command: "board_list" }),
    ]);

    if (seq !== briefSeqRef.current || activeProjectRef.current !== targetDir) {
      return;
    }

    if (briefRes.ok && briefRes.data && typeof briefRes.data === "object") {
      const dto = briefRes.data as ProjectBriefDto;
      setBriefData(dto);
      setBriefSummary(JSON.stringify(briefRes.data, null, 2));
      if (forceSyncSpec || specSyncedProjectRef.current !== targetDir) {
        if (dto.spec) {
          setSpecTitle(dto.spec.title);
          setSpecSummary(dto.spec.summary_plain);
          setSpecCriteria((dto.spec.acceptance_criteria ?? []).join("\n"));
        } else {
          setSpecTitle("");
          setSpecSummary("");
          setSpecCriteria("");
        }
        specSyncedProjectRef.current = targetDir;
      }
    } else {
      setBriefData(null);
      setBriefSummary(
        t("overviewBriefLoadFailed", {
          message: briefRes.error?.message ?? t("overviewBriefCheckPathHint"),
        })
      );
    }
    if (
      deltaRes.ok &&
      deltaRes.data &&
      typeof deltaRes.data === "object" &&
      "changes" in deltaRes.data
    ) {
      setDeltas((deltaRes.data as { changes: ChangeDeltaDto[] }).changes);
    }
    if (
      decRes.ok &&
      decRes.data &&
      typeof decRes.data === "object" &&
      "decisions" in decRes.data
    ) {
      setDecisions((decRes.data as { decisions: DecisionCardDto[] }).decisions);
    }
    if (
      cardsRes.ok &&
      cardsRes.data &&
      typeof cardsRes.data === "object" &&
      "cards" in cardsRes.data
    ) {
      setBoardCards((cardsRes.data as { cards: BoardCardDto[] }).cards);
    }
  };

  // N-09: Synchronously clear all project-scoped brief/spec/delta/decision/board state on project switch
  useEffect(() => {
    activeProjectRef.current = projectDir;
    briefSeqRef.current += 1;
    specSyncedProjectRef.current = null;
    setBriefData(null);
    setBriefSummary(null);
    setSpecTitle("");
    setSpecSummary("");
    setSpecCriteria("");
    setDeltas([]);
    setDeltaTitle("");
    setDeltaSummary("");
    setDecisions([]);
    setDecisionFeedback(null);
    setBoardCards([]);
  }, [projectDir]);

  useEffect(() => {
    const targetDir = projectDir;
    if (showRuntimes) {
      void loadRuntimes();
    }
    if (showMainline) {
      void dispatch(targetDir.trim() || null, { command: "agent_scan" }).then((res) => {
        if (activeProjectRef.current !== targetDir) return;
        if (res.ok && Array.isArray(res.data)) {
          const list = res.data as AgentAdapterDto[];
          setConnectedAgentsCount(list.filter((a) => a.status === "connected_healthy").length);
        }
      });
    }
  }, [projectDir, refreshToken, showRuntimes, showMainline]);

  useEffect(() => {
    activeProjectRef.current = projectDir;
    if (projectDir.trim() && (showSpec || showMainline)) {
      void handleLoadBrief(projectDir, false);
    }
  }, [projectDir, refreshToken, showSpec, showMainline]);

  const isGuidedSystemPkg = (rt: RuntimeCatalogItemDto): boolean =>
    rt.install_strategy === "guided_system_pkg" || rt.install_kind === "guided_system_pkg";

  const handleInstallRuntime = (rt: RuntimeCatalogItemDto) => {
    if (isGuidedSystemPkg(rt)) {
      setRuntimeFeedback(
        t("runtimeGuidedNotice", {
          name: rt.display_name,
          url: rt.download_url_official,
        })
      );
      return;
    }
    if (rt.platform_supported === false || !rt.expected_sha256) {
      setRuntimeFeedback(`${rt.tool_id}: ${t("runtimePlatformUnsupported")}`);
      return;
    }
    const verifiedSha256 = rt.expected_sha256;
    setPendingL3({
      title: t("runtimeConfirmTitle", { name: rt.display_name }),
      description: t("runtimeConfirmDesc"),
      targetSummary: `${rt.tool_id} ${rt.version} · SHA256 ${verifiedSha256.slice(0, 16)}...`,
      onConfirm: async () => {
        setInstallingTool(rt.tool_id);
        try {
          const res = await dispatch(null, {
            command: "runtime_install",
            params: {
              tool_id: rt.tool_id,
              preset: "auto",
              source_url: null,
              expected_sha256: verifiedSha256,
              offline_archive: null,
            },
          });
          if (res.ok && res.data) {
            const rep = res.data as RuntimeInstallReportDto;
            setRuntimeFeedback(
              `${rep.tool_id} (${rep.version}) -> ${rep.installed_path} (${rep.reused_existing ? t("reusedNotice") : "SHA256 OK"})`
            );
            await loadRuntimes();
          } else {
            setRuntimeFeedback(`${rt.tool_id}: ${res.error?.message ?? t("runtimeInstallFailed")}`);
          }
        } finally {
          setInstallingTool(null);
        }
      },
    });
  };

  const runL3Confirmed = async () => {
    const current = pendingL3;
    if (!current) return;
    setL3Busy(true);
    try {
      await current.onConfirm();
    } finally {
      setL3Busy(false);
      setPendingL3((prev) => (prev === current ? null : prev));
    }
  };

  const handleMigrateStorage = () => {
    const target = migrateTarget.trim();
    if (!target) return;
    setPendingL3({
      title: t("storageMigrateConfirmTitle"),
      description: t("storageMigrateConfirmDesc"),
      targetSummary: target,
      onConfirm: async () => {
        const res = await dispatch(null, {
          command: "hw_migrate_storage",
          params: { target_dir: target },
        });
        if (res.ok && res.data) {
          const rep = res.data as StorageMigrationReportDto;
          setMigrateReport(rep);
          setMigrateMsg(
            `OK -> ${rep.new_runtimes_dir} (${rep.migrated_files} files, ${rep.migrated_kb} KB)`
          );
          onProfileChanged?.();
        } else {
          setMigrateReport(null);
          setMigrateMsg(res.error?.message ?? t("storageMigrateFailed"));
        }
      },
    });
  };

  const executeWslAssist = async (execute: boolean) => {
    const res = await dispatch(null, {
      command: "hw_wsl_assist",
      params: { execute },
    });
    if (res.ok && res.data) {
      setWslReport(res.data as WslAssistReportDto);
    }
  };

  const handleWslAssist = (execute: boolean) => {
    if (!execute) {
      void executeWslAssist(false);
      return;
    }
    setPendingL3({
      title: t("wsl2ConfirmTitle"),
      description: t("wsl2ConfirmDesc"),
      targetSummary: "wsl --install / wsl --update",
      onConfirm: async () => {
        await executeWslAssist(true);
      },
    });
  };

  const handleProposeSpec = async () => {
    const targetDir = projectDir;
    if (!targetDir.trim() || !specTitle.trim()) return;
    const criteria = specCriteria
      .split("\n")
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    const res = await dispatch(targetDir, {
      command: "spec_propose",
      params: {
        title: specTitle.trim(),
        summary_plain: specSummary.trim(),
        acceptance_criteria: criteria,
      },
    });
    if (activeProjectRef.current !== targetDir) return;
    if (res.ok) {
      setStatusMsg(t("overviewSpecSaveOk"));
      await handleLoadBrief(targetDir, true);
    } else {
      setStatusMsg(t("overviewSpecSaveFail", { message: res.error?.message ?? "" }));
    }
  };

  const handleResolveDecision = (card: DecisionCardDto, optionId: string, optionLabel: string) => {
    const targetDir = projectDir;
    setPendingL3({
      title: t("overviewDecisionConfirmTitle", { id: card.decision_id }),
      description: t("overviewDecisionConfirmDesc", {
        question: card.question_plain,
        option: optionLabel,
        id: card.decision_id,
      }),
      targetSummary: `${card.decision_id} -> ${optionId} (${optionLabel})`,
      onConfirm: async () => {
        const res = await dispatch(targetDir, {
          command: "decision_resolve",
          params: { decision_id: card.decision_id, option_id: optionId },
        });
        if (activeProjectRef.current !== targetDir) return;
        if (res.ok) {
          setDecisionFeedback(
            t("overviewDecisionResolvedMsg", { id: card.decision_id, option: optionLabel })
          );
          await handleLoadBrief(targetDir, false);
        } else {
          setDecisionFeedback(
            t("overviewDecisionFailedMsg", { message: res.error?.message ?? "" })
          );
        }
      },
    });
  };

  const handleInitBlank = async () => {
    const dest = initDir.trim();
    const name = initName.trim();
    if (!dest || !name) return;
    setWizardBusy(true);
    try {
      const res = await dispatch(null, {
        command: "project_init",
        params: { dir: dest, name, profile: initProfile, overwrite: false },
      });
      if (res.ok) {
        onSelectProjectDir(dest);
        onProjectsChanged();
        setStatusMsg(t("wizardInitDone", { dest }));
      } else if (isNonEmptyDirError(res.error)) {
        setPendingL3({
          title: t("safetyCtrlOverwriteTitle"),
          description: t("safetyCtrlOverwriteOfficialDesc"),
          targetSummary: dest,
          confirmLabel: t("safetyCtrlOverwriteConfirmBtn"),
          danger: true,
          onConfirm: async () => {
            const retry = await dispatch(null, {
              command: "project_init",
              params: { dir: dest, name, profile: initProfile, overwrite: true },
            });
            if (retry.ok) {
              onSelectProjectDir(dest);
              onProjectsChanged();
              setStatusMsg(t("wizardInitOverwriteDone", { dest }));
            } else {
              setStatusMsg(
                t("wizardInitOverwriteFailed", {
                  message: retry.error?.message ?? t("issuesUnknownError"),
                })
              );
            }
          },
        });
      } else {
        setStatusMsg(
          t("wizardInitFailed", { message: res.error?.message ?? t("issuesUnknownError") })
        );
      }
    } finally {
      setWizardBusy(false);
    }
  };

  const handleUseBuiltinOfficial = async (tpl: OfficialTemplateSummaryDto) => {
    const dest = initDir.trim();
    const name = initName.trim() || tpl.name;
    if (!dest) return;
    setWizardBusy(true);
    try {
      const res = await dispatch(null, {
        command: "template_instantiate_official",
        params: {
          template_id: tpl.template_id,
          dest_dir: dest,
          project_name: name,
          overwrite: false,
        },
      });
      if (res.ok) {
        onSelectProjectDir(dest);
        onProjectsChanged();
        setStatusMsg(t("wizardOfficialCreated", { name: tpl.name, dest }));
      } else if (isNonEmptyDirError(res.error)) {
        setPendingL3({
          title: t("safetyCtrlOverwriteTitle"),
          description: t("safetyCtrlOverwriteOfficialDesc"),
          targetSummary: `${tpl.template_id} -> ${dest}`,
          confirmLabel: t("safetyCtrlOverwriteConfirmBtn"),
          danger: true,
          onConfirm: async () => {
            const retry = await dispatch(null, {
              command: "template_instantiate_official",
              params: {
                template_id: tpl.template_id,
                dest_dir: dest,
                project_name: name,
                overwrite: true,
              },
            });
            if (retry.ok) {
              onSelectProjectDir(dest);
              onProjectsChanged();
              setStatusMsg(t("wizardOfficialOverwriteCreated", { name: tpl.name, dest }));
            } else {
              setStatusMsg(
                t("wizardInitOverwriteFailed", { message: retry.error?.message ?? "" })
              );
            }
          },
        });
      } else {
        setStatusMsg(t("wizardOfficialFailed", { message: res.error?.message ?? "" }));
      }
    } finally {
      setWizardBusy(false);
    }
  };

  const handleLoadCloudTemplatesForWizard = async (sourceKind: "official" | "community") => {
    setCloudLoading(true);
    setStatusMsg(null);
    try {
      const categoryArg =
        sourceKind === "official"
          ? officialCategoryFilter === "all"
            ? null
            : officialCategoryFilter
          : cloudCategoryFilter.trim() || null;
      const res = await dispatch(null, {
        command: "cloud_templates_list",
        params: {
          api_base_url: cloudApiUrl.trim() || null,
          profile: initProfile,
          category: categoryArg,
          source: sourceKind,
        },
      });
      if (res.ok && res.data && typeof res.data === "object" && "templates" in res.data) {
        const list = (res.data as { templates: CloudTemplateItemDto[] }).templates;
        if (sourceKind === "official") {
          setCloudOfficialTpls(list.filter((item) => item.is_official || sourceKind === "official"));
          setStatusMsg(t("wizardCloudOfficialSynced", { count: list.length, profile: initProfile }));
        } else {
          setCloudCommunityTpls(list);
          setStatusMsg(
            t("wizardCloudCommunityLoaded", { count: list.length, profile: initProfile })
          );
        }
      } else {
        setStatusMsg(
          t("wizardCloudLoadFailed", {
            message: res.error?.message ?? t("wizardCloudLoadFallbackHint"),
          })
        );
      }
    } finally {
      setCloudLoading(false);
    }
  };

  const handleInstallCloudTemplate = (tpl: CloudTemplateItemDto) => {
    const dest = initDir.trim();
    const projName = initName.trim() || tpl.name;
    if (!dest) return;
    setPendingL3({
      title: t("wizardCloudInstallTitle", { name: tpl.name }),
      description: t("wizardCloudInstallDesc", { version: tpl.latest_version }),
      targetSummary: `${tpl.id} -> ${dest}`,
      onConfirm: async () => {
        const res = await dispatch(null, {
          command: "cloud_template_install",
          params: {
            api_base_url: cloudApiUrl.trim() || null,
            template_id: tpl.id,
            dest_dir: dest,
            project_name: projName,
            overwrite: false,
          },
        });
        if (res.ok) {
          setStatusMsg(t("wizardCloudInstalled", { dest }));
          onSelectProjectDir(dest);
          onProjectsChanged();
        } else if (isNonEmptyDirError(res.error)) {
          setPendingL3({
            title: t("safetyCtrlOverwriteTitle"),
            description: t("safetyCtrlOverwriteCloudDesc"),
            targetSummary: `${tpl.id} -> ${dest}`,
            confirmLabel: t("safetyCtrlOverwriteConfirmBtn"),
            danger: true,
            onConfirm: async () => {
              const retry = await dispatch(null, {
                command: "cloud_template_install",
                params: {
                  api_base_url: cloudApiUrl.trim() || null,
                  template_id: tpl.id,
                  dest_dir: dest,
                  project_name: projName,
                  overwrite: true,
                },
              });
              if (retry.ok) {
                setStatusMsg(t("wizardCloudOverwriteInstalled", { dest }));
                onSelectProjectDir(dest);
                onProjectsChanged();
              } else {
                setStatusMsg(
                  t("wizardInitOverwriteFailed", { message: retry.error?.message ?? "" })
                );
              }
            },
          });
        } else {
          setStatusMsg(t("wizardCloudInstallFailed", { message: res.error?.message ?? "" }));
        }
      },
    });
  };

  const handlePreviewLocalTemplate = async () => {
    const path = localTplPath.trim();
    if (!path) return;
    const res = await dispatch(null, {
      command: "template_preview",
      params: { template_path: path },
    });
    if (res.ok && res.data) {
      const preview = res.data as TemplatePreviewDto;
      setLocalTplPreview(preview);
      const initialAnswers: Record<string, string> = {};
      for (const field of (preview.wizard_fields ?? []) as TemplateWizardFieldDto[]) {
        if (field.default_value != null) {
          initialAnswers[field.key] = field.default_value;
        } else if (Array.isArray(field.options) && field.options.length > 0) {
          initialAnswers[field.key] = field.options[0];
        } else if (field.field_type === "boolean") {
          initialAnswers[field.key] = "false";
        } else {
          initialAnswers[field.key] = "";
        }
      }
      setLocalWizardAnswers(initialAnswers);
      setStatusMsg(null);
    } else {
      setLocalTplPreview(null);
      setLocalWizardAnswers({});
      setStatusMsg(t("safetyCtrlPreviewFail", { message: res.error?.message ?? "" }));
    }
  };

  const executeLocalTemplateImportAttempt = async (
    tplPath: string,
    dest: string,
    projName: string,
    opts: { overwrite: boolean; allowUnsigned: boolean; answers: Record<string, string> }
  ) => {
    const res = await dispatch(null, {
      command: "template_import",
      params: {
        template_path: tplPath,
        dest_dir: dest,
        project_name: projName,
        overwrite: opts.overwrite,
        allow_unsigned: opts.allowUnsigned,
        wizard_answers: opts.answers,
      },
    });
    if (res.ok) {
      setStatusMsg(
        opts.overwrite
          ? t("safetyCtrlImportOverwriteOk", { dest })
          : t("safetyCtrlImportOk", { dest })
      );
      onSelectProjectDir(dest);
      onProjectsChanged();
      return;
    }
    if (!opts.allowUnsigned && isUnsignedTemplateError(res.error)) {
      setPendingL3({
        title: t("safetyCtrlUnsignedTitle"),
        description: t("safetyCtrlUnsignedDesc"),
        targetSummary: t("safetyCtrlUnsignedTarget", { tplPath, dest }),
        confirmLabel: t("safetyCtrlUnsignedConfirmBtn"),
        danger: true,
        onConfirm: async () => {
          await executeLocalTemplateImportAttempt(tplPath, dest, projName, {
            overwrite: opts.overwrite,
            allowUnsigned: true,
            answers: opts.answers,
          });
        },
      });
      return;
    }
    if (!opts.overwrite && isNonEmptyDirError(res.error)) {
      setPendingL3({
        title: t("safetyCtrlOverwriteTitle"),
        description: t("safetyCtrlOverwriteLocalDesc"),
        targetSummary: `${tplPath} -> ${dest}`,
        confirmLabel: t("safetyCtrlOverwriteConfirmBtn"),
        danger: true,
        onConfirm: async () => {
          await executeLocalTemplateImportAttempt(tplPath, dest, projName, {
            overwrite: true,
            allowUnsigned: opts.allowUnsigned,
            answers: opts.answers,
          });
        },
      });
      return;
    }
    setStatusMsg(
      opts.overwrite
        ? t("safetyCtrlImportOverwriteFail", { message: res.error?.message ?? "" })
        : t("safetyCtrlImportFail", { message: res.error?.message ?? "" })
    );
  };

  const handleImportLocalTemplate = () => {
    const tplPath = localTplPath.trim();
    const dest = initDir.trim();
    const projName =
      initName.trim() || localTplPreview?.manifest.name || t("wizardLocalDefaultProjName");
    if (!tplPath || !dest) return;
    if (localTplPreview?.recipe_valid === false) {
      setStatusMsg(t("wizardRecipeInvalidBanner"));
      return;
    }
    const missingRequired = (localTplPreview?.wizard_fields ?? []).filter(
      (f) => f.required && !(localWizardAnswers[f.key] ?? "").trim()
    );
    if (missingRequired.length > 0) {
      setStatusMsg(
        t("wizardMissingRequiredParams", {
          fields: missingRequired.map((f) => f.title || f.key).join(", "),
        })
      );
      return;
    }
    const answersSnapshot = { ...localWizardAnswers };
    if (localTplPreview?.signature_trust_level === "unsigned") {
      setPendingL3({
        title: t("safetyCtrlUnsignedTitle"),
        description: t("safetyCtrlUnsignedDesc"),
        targetSummary: t("safetyCtrlUnsignedTarget", { tplPath, dest }),
        confirmLabel: t("safetyCtrlUnsignedConfirmBtn"),
        danger: true,
        onConfirm: async () => {
          await executeLocalTemplateImportAttempt(tplPath, dest, projName, {
            overwrite: false,
            allowUnsigned: true,
            answers: answersSnapshot,
          });
        },
      });
      return;
    }
    setPendingL3({
      title: t("wizardLocalConfirmTitle"),
      description: t("wizardLocalConfirmDesc"),
      targetSummary: `${tplPath} -> ${dest}`,
      onConfirm: async () => {
        await executeLocalTemplateImportAttempt(tplPath, dest, projName, {
          overwrite: false,
          allowUnsigned: false,
          answers: answersSnapshot,
        });
      },
    });
  };

  const handleFreezeSpec = () => {
    const targetDir = projectDir;
    setPendingL3({
      title: t("overviewFreezeConfirmTitle"),
      description: t("overviewFreezeConfirmDesc"),
      targetSummary: targetDir,
      onConfirm: async () => {
        const res = await dispatch(targetDir, { command: "spec_freeze" });
        if (activeProjectRef.current !== targetDir) return;
        setStatusMsg(
          res.ok
            ? t("overviewFreezeSuccess")
            : t("overviewFreezeNoticePrefix", { message: res.error?.message ?? "" })
        );
        await handleLoadBrief(targetDir, true);
      },
    });
  };

  const handleProposeDelta = async () => {
    const targetDir = projectDir;
    if (!targetDir.trim() || !deltaTitle.trim()) return;
    const res = await dispatch(targetDir, {
      command: "change_delta_create",
      params: {
        title: deltaTitle.trim(),
        summary_plain: deltaSummary.trim(),
        impacted_specs: ["specs/baseline.json"],
      },
    });
    if (activeProjectRef.current !== targetDir) return;
    if (res.ok) {
      setDeltaTitle("");
      setDeltaSummary("");
      setStatusMsg(t("overviewDeltaCreated"));
      await handleLoadBrief(targetDir, false);
    } else {
      setStatusMsg(t("overviewDeltaFailed", { message: res.error?.message ?? "" }));
    }
  };

  const selectedProfileOption =
    PROFILE_OPTIONS.find((opt) => opt.id === initProfile) ?? PROFILE_OPTIONS[0];

  const testingCardsCount = boardCards.filter((c) => c.column === "testing").length;
  const doneCardsCount = boardCards.filter((c) => c.column === "done").length;

  const mainlineSteps = [
    {
      num: "①",
      label: t("overviewStep1Label"),
      done: Boolean(projectDir.trim() && briefData),
      status: briefData ? briefData.project.name : t("overviewStep1Pending"),
      onClick: () => {
        if (onOpenWizard) {
          onOpenWizard();
          return;
        }
        wizardSectionRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
      },
    },
    {
      num: "②",
      label: t("overviewStep2Label"),
      done: connectedAgentsCount > 0,
      status:
        connectedAgentsCount > 0
          ? t("overviewStep2Done", { count: connectedAgentsCount })
          : t("overviewStep2Pending"),
      onClick: () => onNavigate?.("issues"),
    },
    {
      num: "③",
      label: t("overviewStep3Label"),
      done: Boolean(briefData?.spec),
      status: briefData?.project.spec_frozen
        ? t("overviewStep3Frozen")
        : briefData?.spec
          ? t("overviewStep3Draft")
          : t("overviewStep3Pending"),
      onClick: () => specSectionRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }),
    },
    {
      num: "④",
      label: t("overviewStep4Label"),
      done: testingCardsCount > 0 || doneCardsCount > 0,
      status:
        testingCardsCount > 0
          ? t("overviewStep4Testing", { count: testingCardsCount })
          : boardCards.length > 0
            ? t("overviewStep4Doing", { count: boardCards.length })
            : t("overviewStep4Pending"),
      onClick: () => onNavigate?.("board"),
    },
    {
      num: "⑤",
      label: t("overviewStep5Label"),
      done: doneCardsCount > 0,
      status:
        doneCardsCount > 0
          ? t("overviewStep5Done", { count: doneCardsCount })
          : t("overviewStep5Pending"),
      onClick: () => onNavigate?.(testingCardsCount > 0 ? "board" : "preview"),
    },
    {
      num: "⑥",
      label: t("overviewStep6Label"),
      done: false,
      status: t("overviewStep6Status"),
      onClick: () => onNavigate?.("delivery"),
    },
  ];

  return (
    <div className="space-y-6">
      {/* 6-Step Beginner Mainline Guide Bar */}
      {showMainline && (
      <section className="rounded-2xl border border-emerald-200 bg-gradient-to-r from-emerald-50 via-teal-50/70 to-sky-50/60 p-4 shadow-sm">
        <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-emerald-950">
            <Sparkles className="h-4 w-4 text-emerald-600" />
            <span>{t("overviewMainlineTitle")}</span>
            <span className="text-xs font-normal text-emerald-800">
              {t("overviewMainlineSubtitle")}
            </span>
          </div>
          {briefData && briefData.open_issues_count > 0 && (
            <button
              type="button"
              onClick={() => onNavigate?.("issues")}
              className="rounded-full bg-rose-100 px-2.5 py-0.5 text-[11px] font-medium text-rose-800 hover:bg-rose-200"
            >
              {t("overviewOpenIssuesBadge", { count: briefData.open_issues_count })}
            </button>
          )}
        </div>
        <div className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-3 lg:grid-cols-6">
          {mainlineSteps.map((step) => (
            <button
              key={step.num}
              type="button"
              onClick={step.onClick}
              className={`flex flex-col items-start rounded-xl border px-3 py-2 text-left transition ${
                step.done
                  ? "border-emerald-300 bg-white text-emerald-950 shadow-xs hover:border-emerald-400"
                  : "border-white/80 bg-white/80 text-slate-800 hover:border-emerald-200 hover:bg-white"
              }`}
            >
              <div className="flex w-full items-center justify-between gap-1 font-semibold">
                <span>
                  {step.num} {step.label}
                </span>
                {step.done && <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-600" />}
              </div>
              <span className="mt-0.5 w-full truncate text-[11px] text-slate-500">
                {step.status}
              </span>
            </button>
          ))}
        </div>
      </section>
      )}

      {/* Beginner 3-Step Quickstart Banner */}
      {showQuickstart && !projectDir.trim() && (
        <section className="rounded-2xl border border-emerald-200 bg-gradient-to-r from-emerald-50 to-teal-50 p-4 shadow-sm">
          <div className="mb-2 flex items-center gap-2 text-sm font-semibold text-emerald-950">
            <Sparkles className="h-4 w-4 text-emerald-600" />
            {t("onboardingTitle")}
          </div>
          <div className="grid grid-cols-1 gap-2 text-xs text-emerald-900 md:grid-cols-3">
            <div className="rounded-lg bg-white/80 px-3 py-2">{t("onboardingStep1")}</div>
            <div className="rounded-lg bg-white/80 px-3 py-2">{t("onboardingStep2")}</div>
            <div className="rounded-lg bg-white/80 px-3 py-2">{t("onboardingStep3")}</div>
          </div>
        </section>
      )}

      {/* Hardware Advisor */}
      {showHardware && (
      <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="mb-4 flex items-start justify-between gap-2">
          <div>
            <div className="flex items-center gap-2">
              <Cpu className="h-5 w-5 text-emerald-600" />
              <h2 className="text-base font-semibold">{t("hwDoctorTitle")}</h2>
            </div>
            <p className="mt-0.5 text-xs text-slate-500">{t("hwDoctorSubtitle")}</p>
          </div>
          {hwReport && (
            <span className="rounded-md bg-slate-100 px-2.5 py-1 text-xs font-medium text-slate-700">
              {hwReport.os} · {hwReport.arch}
            </span>
          )}
        </div>

        {hwReport ? (
          <div className="space-y-4">
            <div className="grid grid-cols-1 gap-4 md:grid-cols-4">
              <div className="rounded-xl bg-slate-50 p-3.5">
                <div className="text-xs text-slate-500">{t("cpuLabel")}</div>
                <div className="mt-1 truncate text-sm font-semibold">{hwReport.cpu_brand}</div>
                <div className="mt-0.5 text-xs text-slate-600">
                  {hwReport.cpu_physical_cores} / {hwReport.cpu_logical_cores} threads
                </div>
              </div>
              <div className="rounded-xl bg-slate-50 p-3.5">
                <div className="text-xs text-slate-500">{t("ramLabel")}</div>
                <div className="mt-1 text-sm font-semibold">
                  {(hwReport.ram_available_mb / 1024).toFixed(1)} GB /{" "}
                  {(hwReport.ram_total_mb / 1024).toFixed(1)} GB
                </div>
                <div className="mt-0.5 truncate text-xs text-slate-600">{hwReport.os_version}</div>
              </div>
              <div className="rounded-xl bg-slate-50 p-3.5">
                <div className="text-xs text-slate-500">{t("gpuLabel")}</div>
                {hwReport.gpus && hwReport.gpus.length > 0 ? (
                  <div className="mt-1 space-y-0.5">
                    <div className="truncate text-sm font-semibold">{hwReport.gpus[0].name}</div>
                    <div className="text-xs text-emerald-700">
                      {(hwReport.gpus[0].vram_mb / 1024).toFixed(1)} GB{" "}
                      {hwReport.gpus[0].unified_memory ? `(${t("unifiedMem")})` : "VRAM"}
                    </div>
                  </div>
                ) : (
                  <div className="mt-1 text-xs text-slate-500">{t("gpuNone")}</div>
                )}
              </div>
              <div className="rounded-xl bg-slate-50 p-3.5">
                <div className="flex items-center gap-1 text-xs text-slate-500">
                  <HardDrive className="h-3.5 w-3.5" /> {t("hostToolsLabel")}
                </div>
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {hwReport.tools.map((tool) => (
                    <span
                      key={tool.name}
                      className={`rounded px-1.5 py-0.5 text-[11px] font-medium ${
                        tool.installed
                          ? "bg-emerald-100 text-emerald-800"
                          : "bg-slate-200 text-slate-500"
                      }`}
                    >
                      {tool.name}
                    </span>
                  ))}
                </div>
              </div>
            </div>

            <div className="rounded-xl border border-emerald-100 bg-emerald-50/70 p-3.5 text-xs text-emerald-950">
              <ul className="list-disc space-y-1 pl-4">
                {hwReport.recommendations.map((rec, idx) => (
                  <li key={idx}>{rec}</li>
                ))}
              </ul>
            </div>

            {/* Storage Migration & WSL2 Assist */}
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <div className="space-y-2 rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-xs">
                <div className="flex items-center gap-1.5 font-semibold text-slate-800">
                  <FolderInput className="h-4 w-4 text-emerald-600" />
                  {t("storageMigrateTitle")}
                </div>
                {profileInfo?.runtimes_dir && (
                  <div
                    data-testid="storage-current-runtimes-dir"
                    className="truncate text-[11px] text-slate-500"
                    title={profileInfo.runtimes_dir}
                  >
                    {t("storageMigrateCurrentDir")}{" "}
                    <code className="font-mono text-slate-700">{profileInfo.runtimes_dir}</code>
                  </div>
                )}
                <div className="flex gap-2">
                  <input
                    value={migrateTarget}
                    onChange={(e) => setMigrateTarget(e.target.value)}
                    className="flex-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
                  />
                  <button
                    onClick={() =>
                      void pickDirectory().then((p) => {
                        if (p) setMigrateTarget(p);
                      })
                    }
                    className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 hover:bg-slate-100"
                  >
                    <FolderOpen className="h-3.5 w-3.5" />
                  </button>
                  <button
                    onClick={() => void handleMigrateStorage()}
                    className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
                  >
                    {t("storageMigrateBtn")}
                  </button>
                </div>
                {migrateMsg && <p className="text-[11px] text-emerald-800">{migrateMsg}</p>}
                {migrateReport?.cleanup_hint && (
                  <p
                    data-testid="storage-migrate-cleanup-hint"
                    className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-[11px] text-slate-700"
                  >
                    {t("storageMigrateCleanupHint", { hint: migrateReport.cleanup_hint })}
                  </p>
                )}
                {typeof migrateReport?.skipped_symlinks === "number" &&
                  migrateReport.skipped_symlinks > 0 && (
                    <p className="text-[11px] text-slate-600">
                      {t("storageMigrateSkippedSymlinks", {
                        count: migrateReport.skipped_symlinks,
                      })}
                    </p>
                  )}
                {migrateReport?.restart_recommended && (
                  <div
                    data-testid="storage-migrate-restart-notice"
                    className="rounded-lg border border-amber-300 bg-amber-50 px-2.5 py-1.5 text-[11px] font-medium text-amber-900"
                  >
                    {t("storageMigrateRestartNotice")}
                  </div>
                )}
              </div>

              <div className="space-y-2 rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-xs">
                <div className="flex items-center justify-between font-semibold text-slate-800">
                  <span className="flex items-center gap-1.5">
                    <MonitorCheck className="h-4 w-4 text-emerald-600" />
                    {t("wsl2Title")}
                  </span>
                  <span className="rounded bg-white px-2 py-0.5 text-[11px] text-slate-600">
                    {hwReport.wsl2_status ?? "macOS/Linux N/A"}
                  </span>
                </div>
                <div className="flex gap-2">
                  <button
                    onClick={() => void handleWslAssist(false)}
                    className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 font-medium hover:bg-slate-100"
                  >
                    {t("wsl2Preview")}
                  </button>
                  <button
                    onClick={() => void handleWslAssist(true)}
                    className="rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-700"
                  >
                    {t("wsl2Execute")}
                  </button>
                </div>
                {wslReport && (
                  <p className="text-[11px] text-slate-700">
                    [{wslReport.wsl_status}] {wslReport.output_summary}
                  </p>
                )}
              </div>
            </div>
          </div>
        ) : (
          <p className="text-sm text-slate-500">{t("hwDoctorProbing")}</p>
        )}
      </section>
      )}

      {/* Managed Runtimes 1-Click Installer */}
      {showRuntimes && (
      <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
          <div>
            <div className="flex items-center gap-2">
              <Download className="h-5 w-5 text-emerald-600" />
              <h2 className="text-base font-semibold">{t("managedRuntimesTitle")}</h2>
            </div>
            <p className="mt-0.5 text-xs text-slate-500">{t("managedRuntimesSubtitle")}</p>
          </div>
          {runtimeFeedback && (
            <span className="max-w-md truncate text-xs text-emerald-800">{runtimeFeedback}</span>
          )}
        </div>
        <div className="grid grid-cols-1 gap-2.5 md:grid-cols-3">
          {runtimes.map((rt) => {
            const guided = isGuidedSystemPkg(rt);
            const hasVerifiedSha = Boolean(rt.expected_sha256 && rt.expected_sha256.trim().length > 0);
            const canManagedInstall = !guided && rt.platform_supported !== false && hasVerifiedSha;
            const officialUrl = /^https?:\/\//i.test(rt.download_url_official)
              ? rt.download_url_official
              : "";
            return (
              <div
                key={rt.tool_id}
                className="flex flex-col justify-between rounded-xl border border-slate-200 bg-slate-50 p-3 text-xs"
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-900">{rt.display_name}</span>
                    <div className="flex shrink-0 items-center gap-1">
                      {!guided && hasVerifiedSha && (
                        <span
                          title={`SHA256: ${rt.expected_sha256}`}
                          className="rounded bg-sky-100 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-sky-800"
                        >
                          {t("runtimeShaVerified")}
                        </span>
                      )}
                      {guided && (
                        <span className="rounded bg-slate-200 px-1.5 py-0.5 text-[10px] font-medium text-slate-700">
                          {t("runtimeGuidedBadge")}
                        </span>
                      )}
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                          rt.installed
                            ? "bg-emerald-100 text-emerald-800"
                            : "bg-amber-100 text-amber-800"
                        }`}
                      >
                        {rt.installed ? t("installedBadge") : t("missingBadge")}
                      </span>
                    </div>
                  </div>
                  <div className="mt-1 truncate font-mono text-[11px] text-slate-500">
                    {rt.version} ·{" "}
                    {rt.managed_path ??
                      rt.system_path ??
                      (guided ? rt.download_url_official : rt.install_strategy)}
                  </div>
                  {guided && (
                    <p className="mt-1.5 text-[11px] leading-relaxed text-slate-600">
                      {t("runtimeGuidedHint")}
                    </p>
                  )}
                  {!guided && !canManagedInstall && (
                    <p className="mt-1.5 text-[11px] text-amber-700">
                      {t("runtimePlatformUnsupported")}
                    </p>
                  )}
                </div>

                {guided ? (
                  <div className="mt-2.5 space-y-1">
                    {officialUrl ? (
                      <a
                        href={officialUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        onClick={() =>
                          setRuntimeFeedback(
                            t("runtimeGuidedLinkFeedback", {
                              name: rt.display_name,
                              url: rt.download_url_official,
                            })
                          )
                        }
                        className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-medium text-slate-800 hover:bg-slate-100"
                      >
                        <ExternalLink className="h-3.5 w-3.5" />
                        <span>{t("runtimeOfficialGuideBtn")}</span>
                      </a>
                    ) : (
                      <button
                        type="button"
                        onClick={() => handleInstallRuntime(rt)}
                        className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-medium text-slate-800 hover:bg-slate-100"
                      >
                        <ExternalLink className="h-3.5 w-3.5" />
                        <span>{t("runtimeOfficialGuideBtn")}</span>
                      </button>
                    )}
                    <div className="truncate font-mono text-[10px] text-slate-500" title={rt.download_url_official}>
                      {rt.download_url_official}
                    </div>
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={() => handleInstallRuntime(rt)}
                    disabled={installingTool === rt.tool_id || !canManagedInstall}
                    title={canManagedInstall ? undefined : t("runtimePlatformUnsupported")}
                    className="mt-2.5 w-full rounded-lg bg-slate-900 px-2.5 py-1.5 font-medium text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    {installingTool === rt.tool_id ? "..." : t("installManaged")}
                  </button>
                )}
              </div>
            );
          })}
        </div>
      </section>
      )}

      {/* Unified 3-Step Project Creation Wizard & Charter/Spec Governance */}
      {(showWizard || showSpec) && (
      <div className={showWizard && showSpec ? "grid grid-cols-1 gap-6 lg:grid-cols-2" : "space-y-6"}>
        {showWizard && (
        <section
          ref={wizardSectionRef}
          className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <FolderPlus className="h-5 w-5 text-emerald-600" />
              <h2 className="text-base font-semibold">{t("quickInitTitle")}</h2>
            </div>
            <span className="rounded-full bg-emerald-50 px-2.5 py-0.5 text-[11px] font-medium text-emerald-800">
              {t(selectedProfileOption.titleKey)} ({initProfile})
            </span>
          </div>

          {/* Stepper Bar */}
          <div className="grid grid-cols-3 gap-2 text-xs">
            {(
              [
                { step: 1 as WizardStep, label: t("wizardStep1Label") },
                { step: 2 as WizardStep, label: t("wizardStep2Label") },
                { step: 3 as WizardStep, label: t("wizardStep3Label") },
              ] as const
            ).map((item) => {
              const active = wizardStep === item.step;
              const completed = wizardStep > item.step;
              return (
                <button
                  key={item.step}
                  type="button"
                  onClick={() => setWizardStep(item.step)}
                  className={`rounded-xl border px-2.5 py-2 text-left font-medium transition ${
                    active
                      ? "border-emerald-500 bg-emerald-50 text-emerald-900"
                      : completed
                        ? "border-emerald-200 bg-white text-emerald-700 hover:bg-emerald-50/50"
                        : "border-slate-200 bg-slate-50 text-slate-600 hover:bg-slate-100"
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </div>

          {/* Step 1: Select Project Profile */}
          {wizardStep === 1 && (
            <div className="space-y-3 text-xs">
              <p className="text-slate-600">{t("wizardStep1Hint")}</p>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                {PROFILE_OPTIONS.map((opt) => {
                  const Icon = opt.icon;
                  const selected = initProfile === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => setInitProfile(opt.id)}
                      className={`flex items-start gap-2.5 rounded-xl border p-3 text-left transition ${
                        selected
                          ? "border-emerald-500 bg-emerald-50/80 ring-1 ring-emerald-500"
                          : "border-slate-200 bg-slate-50 hover:bg-slate-100"
                      }`}
                    >
                      <Icon
                        className={`mt-0.5 h-4 w-4 shrink-0 ${
                          selected ? "text-emerald-600" : "text-slate-500"
                        }`}
                      />
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5 font-semibold text-slate-900">
                          <span>{t(opt.titleKey)}</span>
                          <code className="rounded bg-white px-1 py-0.5 text-[10px] text-slate-500">
                            {opt.id}
                          </code>
                        </div>
                        <p className="mt-1 text-[11px] leading-relaxed text-slate-600">
                          {t(opt.descKey)}
                        </p>
                      </div>
                    </button>
                  );
                })}
              </div>
              <div className="flex justify-end">
                <button
                  type="button"
                  onClick={() => setWizardStep(2)}
                  className="flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-2 font-medium text-white hover:bg-slate-800"
                >
                  <span>{t("wizardNextStep")}</span>
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          )}

          {/* Step 2: Project Name & Target Local Directory */}
          {wizardStep === 2 && (
            <div className="space-y-3 text-xs">
              <div>
                <label className="mb-1 block font-medium text-slate-700">
                  {t("wizardProjectNameLabel")}
                </label>
                <input
                  value={initName}
                  onChange={(e) => setInitName(e.target.value)}
                  className="w-full rounded-lg border border-slate-200 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <div className="mb-1 flex items-center justify-between">
                  <label className="font-medium text-slate-700">{t("wizardProjectDirLabel")}</label>
                  {dirManuallyEdited && (
                    <button
                      type="button"
                      onClick={() => {
                        setDirManuallyEdited(false);
                        setInitDir(defaultBaseDir(profileInfo, computedSlug));
                      }}
                      className="text-[11px] text-emerald-700 underline hover:text-emerald-900"
                    >
                      {t("wizardResetAutoPath")}
                    </button>
                  )}
                </div>
                <div className="flex gap-2">
                  <input
                    value={initDir}
                    onChange={(e) => {
                      const next = e.target.value;
                      setInitDir(next);
                      setDirManuallyEdited(next.trim().length > 0);
                    }}
                    className="flex-1 rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs"
                  />
                  <button
                    type="button"
                    onClick={() =>
                      void pickDirectory().then((p) => {
                        if (p) {
                          setDirManuallyEdited(true);
                          setInitDir(p);
                        }
                      })
                    }
                    className="rounded-lg border border-slate-200 px-2.5 py-2 hover:bg-slate-50"
                  >
                    <FolderOpen className="h-4 w-4" />
                  </button>
                </div>
              </div>
              <div className="flex items-center justify-between pt-1">
                <button
                  type="button"
                  onClick={() => setWizardStep(1)}
                  className="flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-2 font-medium text-slate-700 hover:bg-slate-50"
                >
                  <ArrowLeft className="h-3.5 w-3.5" />
                  <span>{t("wizardPrevStep")}</span>
                </button>
                <button
                  type="button"
                  onClick={() => setWizardStep(3)}
                  className="flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-2 font-medium text-white hover:bg-slate-800"
                >
                  <span>{t("wizardNextStep")}</span>
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          )}

          {/* Step 3: Select Template Mode */}
          {wizardStep === 3 && (
            <div className="space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl bg-slate-50 px-3 py-2 text-[11px] text-slate-600">
                <span className="truncate font-medium text-slate-800">
                  {initName || computedSlug} · <code className="text-emerald-700">{initProfile}</code>
                </span>
                <span className="truncate font-mono text-slate-500">{initDir}</span>
              </div>

              {/* Template Mode Selector */}
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                {(
                  [
                    { id: "none" as TemplateMode, label: t("wizardModeNone"), icon: FolderPlus },
                    {
                      id: "official" as TemplateMode,
                      label: t("wizardModeOfficial"),
                      icon: Sparkles,
                    },
                    { id: "cloud" as TemplateMode, label: t("wizardModeCloud"), icon: Cloud },
                    { id: "local" as TemplateMode, label: t("wizardModeLocal"), icon: Archive },
                  ] as const
                ).map((mode) => {
                  const Icon = mode.icon;
                  const active = templateMode === mode.id;
                  return (
                    <button
                      key={mode.id}
                      type="button"
                      onClick={() => setTemplateMode(mode.id)}
                      className={`flex items-center gap-1.5 rounded-xl border px-2.5 py-2 text-left font-medium transition ${
                        active
                          ? "border-emerald-500 bg-emerald-50 text-emerald-900"
                          : "border-slate-200 bg-white text-slate-700 hover:bg-slate-50"
                      }`}
                    >
                      <Icon className="h-3.5 w-3.5 shrink-0" />
                      <span className="truncate">{mode.label}</span>
                    </button>
                  );
                })}
              </div>

              {/* Mode: None */}
              {templateMode === "none" && (
                <div className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-3.5">
                  <p className="text-slate-600">{t("wizardModeNoneDesc")}</p>
                  <button
                    type="button"
                    disabled={wizardBusy}
                    onClick={() => void handleInitBlank()}
                    className="w-full rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50"
                  >
                    {wizardBusy ? "..." : t("wizardCreateBlankBtn")}
                  </button>
                </div>
              )}

              {/* Mode: Official Free Templates */}
              {templateMode === "official" && (
                <div className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-3.5">
                  <p className="text-slate-600">{t("wizardModeOfficialDesc")}</p>

                  {/* Category Filter Pills + Optional Cloud Official Refresh */}
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap gap-1.5">
                      <button
                        type="button"
                        onClick={() => setOfficialCategoryFilter("all")}
                        className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
                          officialCategoryFilter === "all"
                            ? "bg-emerald-600 text-white"
                            : "bg-white text-slate-600 hover:bg-slate-100"
                        }`}
                      >
                        {t("wizardCategoryAll")}
                      </button>
                      {officialCategories.map((cat) => (
                        <button
                          key={cat}
                          type="button"
                          onClick={() => setOfficialCategoryFilter(cat)}
                          className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
                            officialCategoryFilter === cat
                              ? "bg-emerald-600 text-white"
                              : "bg-white text-slate-600 hover:bg-slate-100"
                          }`}
                        >
                          {cat}
                        </button>
                      ))}
                    </div>
                    <button
                      type="button"
                      disabled={cloudLoading}
                      onClick={() => void handleLoadCloudTemplatesForWizard("official")}
                      className="flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
                    >
                      <RefreshCw className={`h-3 w-3 ${cloudLoading ? "animate-spin" : ""}`} />
                      <span>{t("wizardLoadCloudOfficialBtn")}</span>
                    </button>
                  </div>

                  {/* Built-in + Cloud Official Cards */}
                  {visibleBuiltinOfficial.length === 0 && visibleCloudOfficial.length === 0 ? (
                    <p className="text-slate-500">{t("wizardNoMatchingOfficial")}</p>
                  ) : (
                    <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
                      {visibleBuiltinOfficial.map((tpl) => (
                        <div
                          key={tpl.template_id}
                          className="flex flex-col justify-between gap-2 rounded-xl border border-slate-200 bg-white p-3 sm:flex-row sm:items-center"
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-semibold text-slate-900">{tpl.name}</span>
                              {tpl.category && (
                                <span className="rounded bg-emerald-100 px-1.5 py-0.5 text-[10px] font-medium text-emerald-800">
                                  {tpl.category}
                                </span>
                              )}
                              <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-600">
                                {t("wizardBuiltinBadge")} · v{tpl.version}
                              </span>
                            </div>
                            <p className="mt-1 text-[11px] text-slate-600">{tpl.description}</p>
                          </div>
                          <button
                            type="button"
                            disabled={wizardBusy}
                            onClick={() => void handleUseBuiltinOfficial(tpl)}
                            className="shrink-0 rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
                          >
                            {t("wizardUseOfficialBuiltinBtn")}
                          </button>
                        </div>
                      ))}

                      {visibleCloudOfficial.map((tpl) => (
                        <div
                          key={tpl.id}
                          className="flex flex-col justify-between gap-2 rounded-xl border border-indigo-200 bg-white p-3 sm:flex-row sm:items-center"
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-semibold text-slate-900">{tpl.name}</span>
                              {tpl.category && (
                                <span className="rounded bg-emerald-100 px-1.5 py-0.5 text-[10px] font-medium text-emerald-800">
                                  {tpl.category}
                                </span>
                              )}
                              <span className="rounded bg-indigo-100 px-1.5 py-0.5 text-[10px] font-medium text-indigo-800">
                                {t("wizardCloudOfficialBadge")} · v{tpl.latest_version}
                              </span>
                            </div>
                            <p className="mt-1 text-[11px] text-slate-600">{tpl.description}</p>
                          </div>
                          <button
                            type="button"
                            onClick={() => handleInstallCloudTemplate(tpl)}
                            className="shrink-0 rounded-lg bg-indigo-600 px-3 py-1.5 font-medium text-white hover:bg-indigo-700"
                          >
                            {t("wizardInstallCloudBtn")}
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* Mode: Cloud Community / Licensed Templates */}
              {templateMode === "cloud" && (
                <div className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-3.5">
                  <p className="text-slate-600">{t("wizardModeCloudDesc")}</p>
                  <div className="flex flex-wrap gap-2">
                    <input
                      value={cloudApiUrl}
                      onChange={(e) => setCloudApiUrl(e.target.value)}
                      placeholder={t("wizardCloudApiPlaceholder")}
                      className="min-w-0 flex-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
                    />
                    <input
                      value={cloudCategoryFilter}
                      onChange={(e) => setCloudCategoryFilter(e.target.value)}
                      placeholder={t("wizardCategoryFilterPlaceholder")}
                      className="w-40 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
                    />
                    <button
                      type="button"
                      disabled={cloudLoading}
                      onClick={() => void handleLoadCloudTemplatesForWizard("community")}
                      className="flex items-center gap-1 rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800 disabled:opacity-50"
                    >
                      <RefreshCw className={`h-3.5 w-3.5 ${cloudLoading ? "animate-spin" : ""}`} />
                      <span>{t("wizardLoadCloudCommunityBtn")}</span>
                    </button>
                  </div>

                  {visibleCloudCommunity.length === 0 ? (
                    <p className="text-slate-500">{t("wizardNoMatchingCloud")}</p>
                  ) : (
                    <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
                      {visibleCloudCommunity.map((tpl) => (
                        <div
                          key={tpl.id}
                          className="flex flex-col justify-between gap-2 rounded-xl border border-slate-200 bg-white p-3 sm:flex-row sm:items-center"
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-semibold text-slate-900">{tpl.name}</span>
                              {tpl.category && (
                                <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-700">
                                  {tpl.category}
                                </span>
                              )}
                              <span className="rounded bg-indigo-100 px-1.5 py-0.5 text-[10px] font-medium text-indigo-800">
                                {tpl.visibility === "free_public"
                                  ? t("wizardFreePublicBadge")
                                  : t("wizardPaidLicensedBadge")}{" "}
                                · v{tpl.latest_version}
                              </span>
                            </div>
                            <p className="mt-1 text-[11px] text-slate-600">
                              {tpl.description || tpl.slug}
                            </p>
                          </div>
                          <button
                            type="button"
                            onClick={() => handleInstallCloudTemplate(tpl)}
                            className="shrink-0 rounded-lg bg-indigo-600 px-3 py-1.5 font-medium text-white hover:bg-indigo-700"
                          >
                            {t("wizardInstallCloudBtn")}
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* Mode: Local .tplpkg */}
              {templateMode === "local" && (
                <div className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-3.5">
                  <p className="text-slate-600">{t("wizardModeLocalDesc")}</p>
                  <div>
                    <label className="mb-1 block font-medium text-slate-700">
                      {t("wizardLocalPathLabel")}
                    </label>
                    <div className="flex gap-2">
                      <input
                        value={localTplPath}
                        onChange={(e) => {
                          setLocalTplPath(e.target.value);
                          setLocalTplPreview(null);
                          setLocalWizardAnswers({});
                        }}
                        className="flex-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
                      />
                      <button
                        type="button"
                        onClick={() => void handlePreviewLocalTemplate()}
                        className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 font-medium hover:bg-slate-100"
                      >
                        {t("wizardPreviewBtn")}
                      </button>
                    </div>
                  </div>

                  {localTplPreview && (() => {
                    const trust = signatureTrustBadge(localTplPreview.signature_trust_level, t);
                    const wizardFields = Array.isArray(localTplPreview.wizard_fields)
                      ? localTplPreview.wizard_fields
                      : [];
                    const recipeInvalid = localTplPreview.recipe_valid === false;
                    return (
                      <div className="space-y-2.5 rounded-xl border border-slate-200 bg-white p-3">
                        <div className="flex flex-wrap items-center gap-2 font-semibold">
                          <ShieldAlert
                            className={`h-4 w-4 ${
                              recipeInvalid || !localTplPreview.safe_to_import
                                ? "text-rose-600"
                                : "text-emerald-600"
                            }`}
                          />
                          <span>
                            {localTplPreview.manifest.name} v{localTplPreview.manifest.version} ·{" "}
                            {localTplPreview.file_count} files
                          </span>
                          <span
                            className={`rounded px-1.5 py-0.5 text-[10px] ${
                              localTplPreview.safe_to_import && !recipeInvalid
                                ? "bg-emerald-100 text-emerald-800"
                                : "bg-rose-100 text-rose-800"
                            }`}
                          >
                            {localTplPreview.safe_to_import && !recipeInvalid
                              ? t("wizardSafePassBadge")
                              : t("wizardSafeBlockedBadge")}
                          </span>
                          <span className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${trust.className}`}>
                            {trust.label}
                          </span>
                          {recipeInvalid && (
                            <span className="rounded border border-rose-300 bg-rose-100 px-1.5 py-0.5 text-[10px] font-semibold text-rose-800">
                              {t("wizardRecipeInvalidBadge")}
                            </span>
                          )}
                        </div>
                        {recipeInvalid && (
                          <div className="rounded-lg border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-[11px] text-rose-800">
                            {t("wizardRecipeInvalidBanner")}
                          </div>
                        )}
                        {localTplPreview.safety_warnings.length > 0 && (
                          <ul className="list-disc pl-5 text-amber-800">
                            {localTplPreview.safety_warnings.map((w, i) => (
                              <li key={i}>{w}</li>
                            ))}
                          </ul>
                        )}
                        {wizardFields.length > 0 && (
                          <div className="space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-2.5">
                            <div className="font-semibold text-slate-700">
                              {t("wizardParamsHeading")}
                            </div>
                            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                              {wizardFields.map((field) => {
                                const val = localWizardAnswers[field.key] ?? "";
                                const hasOptions =
                                  Array.isArray(field.options) && field.options.length > 0;
                                const isBool = field.field_type === "boolean";
                                return (
                                  <div key={field.key} className="space-y-1">
                                    <label className="block text-[11px] font-medium text-slate-700">
                                      {field.title || field.key}
                                      {field.required && (
                                        <span className="ml-0.5 text-rose-600">*</span>
                                      )}
                                    </label>
                                    {hasOptions ? (
                                      <select
                                        value={val}
                                        onChange={(e) =>
                                          setLocalWizardAnswers((prev) => ({
                                            ...prev,
                                            [field.key]: e.target.value,
                                          }))
                                        }
                                        className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
                                      >
                                        {!field.required && (
                                          <option value="">{t("wizardSelectEmptyOption")}</option>
                                        )}
                                        {field.options.map((opt) => (
                                          <option key={opt} value={opt}>
                                            {opt}
                                          </option>
                                        ))}
                                      </select>
                                    ) : isBool ? (
                                      <select
                                        value={val || "false"}
                                        onChange={(e) =>
                                          setLocalWizardAnswers((prev) => ({
                                            ...prev,
                                            [field.key]: e.target.value,
                                          }))
                                        }
                                        className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
                                      >
                                        <option value="true">true</option>
                                        <option value="false">false</option>
                                      </select>
                                    ) : (
                                      <input
                                        type={
                                          field.field_type === "number" ||
                                          field.field_type === "integer"
                                            ? "number"
                                            : "text"
                                        }
                                        value={val}
                                        onChange={(e) =>
                                          setLocalWizardAnswers((prev) => ({
                                            ...prev,
                                            [field.key]: e.target.value,
                                          }))
                                        }
                                        placeholder={field.default_value ?? field.key}
                                        className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                                      />
                                    )}
                                  </div>
                                );
                              })}
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })()}

                  <button
                    type="button"
                    disabled={
                      localTplPreview !== null &&
                      (!localTplPreview.safe_to_import || localTplPreview.recipe_valid === false)
                    }
                    onClick={() => handleImportLocalTemplate()}
                    className="flex w-full items-center justify-center gap-1.5 rounded-lg bg-slate-900 px-3 py-2 font-medium text-white hover:bg-slate-800 disabled:opacity-50"
                  >
                    <PackagePlus className="h-3.5 w-3.5" />
                    <span>{t("wizardImportBtn")}</span>
                  </button>
                </div>
              )}

              <div className="flex justify-start">
                <button
                  type="button"
                  onClick={() => setWizardStep(2)}
                  className="flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 font-medium text-slate-700 hover:bg-slate-50"
                >
                  <ArrowLeft className="h-3.5 w-3.5" />
                  <span>{t("wizardPrevStep")}</span>
                </button>
              </div>
            </div>
          )}

          {statusMsg && (
            <div className="rounded-lg bg-slate-50 p-2.5 text-xs text-slate-700">{statusMsg}</div>
          )}
        </section>
        )}

        {showSpec && (
        <section
          ref={specSectionRef}
          className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm"
        >
          <div className="mb-4 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-5 w-5 text-emerald-600" />
              <h2 className="text-base font-semibold">{t("overviewSpecSectionTitle")}</h2>
            </div>
            <div className="flex gap-2">
              <button
                onClick={() => void handleLoadBrief(projectDir, true)}
                className="rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium hover:bg-slate-50"
              >
                {t("overviewReadBriefBtn")}
              </button>
              <button
                onClick={() => handleFreezeSpec()}
                className="rounded-lg bg-emerald-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-emerald-700"
              >
                {t("overviewFreezeSpecBtn")}
              </button>
            </div>
          </div>

          {briefData ? (
            <div className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                <div className="rounded-xl bg-slate-50 p-2.5">
                  <div className="text-[11px] text-slate-500">{t("overviewProfileStateLabel")}</div>
                  <div className="mt-0.5 font-semibold text-slate-800">
                    {briefData.project.profile} ·{" "}
                    {briefData.project.spec_frozen
                      ? t("overviewSpecFrozen")
                      : t("overviewSpecDrafting")}
                  </div>
                </div>
                <div className="rounded-xl bg-slate-50 p-2.5">
                  <div className="text-[11px] text-slate-500">{t("overviewCardsLabel")}</div>
                  <div className="mt-0.5 font-semibold text-slate-800">
                    {t("overviewCardsCount", { count: briefData.board_cards_count })}
                  </div>
                </div>
                <div className="rounded-xl bg-slate-50 p-2.5">
                  <div className="text-[11px] text-slate-500">{t("overviewDecisionsLabel")}</div>
                  <div className="mt-0.5 font-semibold text-amber-700">
                    {t("overviewCountItems", { count: briefData.pending_decisions_count })}
                  </div>
                </div>
                <div className="rounded-xl bg-slate-50 p-2.5">
                  <div className="text-[11px] text-slate-500">{t("overviewOpenIssuesLabel")}</div>
                  <div className="mt-0.5 font-semibold text-rose-700">
                    {t("overviewCountItems", { count: briefData.open_issues_count })}
                  </div>
                </div>
              </div>

              {briefData.port_leases.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {briefData.port_leases.map((pl) => (
                    <span
                      key={pl.service_id}
                      className="rounded-full bg-emerald-50 px-2 py-0.5 font-mono text-[11px] text-emerald-800"
                    >
                      {pl.service_id}: :{pl.port}
                    </span>
                  ))}
                </div>
              )}

              {/* Plain Spec Editor */}
              <div className="space-y-2 rounded-xl border border-slate-200 bg-slate-50 p-3">
                <div className="font-semibold text-slate-800">{t("overviewSpecEditorTitle")}</div>
                <input
                  value={specTitle}
                  onChange={(e) => setSpecTitle(e.target.value)}
                  placeholder={t("overviewSpecTitlePlaceholder")}
                  className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
                />
                <input
                  value={specSummary}
                  onChange={(e) => setSpecSummary(e.target.value)}
                  placeholder={t("overviewSpecSummaryPlaceholder")}
                  className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
                />
                <textarea
                  rows={2}
                  value={specCriteria}
                  onChange={(e) => setSpecCriteria(e.target.value)}
                  placeholder={t("overviewSpecCriteriaPlaceholder")}
                  className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
                />
                <div className="flex items-center justify-between">
                  <button
                    onClick={() => void handleProposeSpec()}
                    className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
                  >
                    {t("overviewSaveSpecBtn")}
                  </button>
                  <button
                    onClick={() => setShowRawBrief((v) => !v)}
                    className="text-[11px] text-slate-500 underline hover:text-slate-800"
                  >
                    {showRawBrief ? t("overviewHideRawBrief") : t("overviewShowRawBrief")}
                  </button>
                </div>
              </div>

              {showRawBrief && briefSummary && (
                <pre className="max-h-48 overflow-auto rounded-xl bg-slate-900 p-3 font-mono text-[11px] text-slate-100">
                  {briefSummary}
                </pre>
              )}
            </div>
          ) : briefSummary ? (
            <pre className="max-h-44 overflow-auto rounded-xl bg-slate-900 p-3 font-mono text-[11px] text-slate-100">
              {briefSummary}
            </pre>
          ) : (
            <p className="text-xs text-slate-500">
              {t("overviewBriefEmptyHint")}
            </p>
          )}

          {/* Decision Inbox (Agent -> Human Plain Choices) */}
          <div className="mt-4 space-y-2 border-t border-slate-100 pt-3">
            <div className="flex items-center justify-between text-xs font-semibold text-slate-700">
              <span className="flex items-center gap-1.5">
                <HelpCircle className="h-4 w-4 text-amber-600" />
                {t("decisionInboxTitle")} (decisions/ · {decisions.length})
              </span>
              {decisionFeedback && (
                <span className="font-normal text-emerald-700">{decisionFeedback}</span>
              )}
            </div>
            {decisions.length === 0 ? (
              <p className="text-[11px] text-slate-400">
                {t("overviewDecisionEmptyHint")}
              </p>
            ) : (
              <div className="max-h-48 space-y-2 overflow-y-auto pr-1 text-xs">
                {decisions.map((card) => (
                  <div
                    key={card.decision_id}
                    className="rounded-xl border border-slate-200 bg-slate-50 p-3"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-900">{card.question_plain}</span>
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                          card.status === "resolved"
                            ? "bg-emerald-100 text-emerald-800"
                            : "bg-amber-100 text-amber-800"
                        }`}
                      >
                        {card.status === "resolved"
                          ? t("overviewDecisionResolved")
                          : t("overviewDecisionPending")}
                      </span>
                    </div>
                    {card.context_plain && (
                      <p className="mt-1 text-[11px] text-slate-600">{card.context_plain}</p>
                    )}
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {card.options.map((opt) => {
                        const chosen = card.chosen_option_id === opt.id;
                        return (
                          <button
                            key={opt.id}
                            disabled={card.status === "resolved"}
                            onClick={() => handleResolveDecision(card, opt.id, opt.label)}
                            title={opt.tradeoff ?? opt.label}
                            className={`flex items-center gap-1 rounded-lg border px-2.5 py-1 text-[11px] transition ${
                              chosen
                                ? "border-emerald-500 bg-emerald-600 font-semibold text-white"
                                : "border-slate-200 bg-white text-slate-700 hover:bg-slate-100 disabled:opacity-60"
                            }`}
                          >
                            {chosen && <CheckCircle2 className="h-3 w-3" />}
                            <span>{opt.label}</span>
                            {opt.tradeoff && !chosen && (
                              <span className="text-[10px] text-slate-400">({opt.tradeoff})</span>
                            )}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* OpenSpec Change Deltas */}
          <div className="mt-4 space-y-2 border-t border-slate-100 pt-3">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-700">
              <FileDiff className="h-4 w-4 text-emerald-600" />
              {t("overviewDeltaTitle", { count: deltas.length })}
            </div>
            <div className="flex gap-2 text-xs">
              <input
                value={deltaTitle}
                onChange={(e) => setDeltaTitle(e.target.value)}
                placeholder={t("overviewDeltaTitlePlaceholder")}
                className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1"
              />
              <input
                value={deltaSummary}
                onChange={(e) => setDeltaSummary(e.target.value)}
                placeholder={t("overviewDeltaSummaryPlaceholder")}
                className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1"
              />
              <button
                onClick={() => void handleProposeDelta()}
                className="rounded-lg bg-slate-900 px-2.5 py-1 text-white hover:bg-slate-800"
              >
                {t("overviewDeltaSubmitBtn")}
              </button>
            </div>
            {deltas.length > 0 && (
              <div className="max-h-28 space-y-1 overflow-y-auto text-[11px]">
                {deltas.map((d) => (
                  <div
                    key={d.change_id}
                    className="flex items-center justify-between rounded-lg bg-slate-50 px-2.5 py-1.5"
                  >
                    <span className="font-medium text-slate-800">
                      <code className="mr-1.5 text-slate-500">{d.change_id}</code>
                      {d.title}
                    </span>
                    <span className="rounded bg-white px-1.5 py-0.5 text-slate-600">{d.status}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>
        )}
      </div>
      )}

      <ConfirmL3Modal
        open={pendingL3 !== null}
        title={pendingL3?.title ?? ""}
        description={pendingL3?.description ?? ""}
        targetSummary={pendingL3?.targetSummary}
        confirmLabel={pendingL3?.confirmLabel}
        danger={pendingL3?.danger}
        busy={l3Busy}
        onCancel={() => setPendingL3(null)}
        onConfirm={() => void runL3Confirmed()}
      />
    </div>
  );
}
