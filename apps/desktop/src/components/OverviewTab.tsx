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
  FileText,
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
  findNewerCloudOfficialTemplate,
  hasUiBridge,
  isTauriRuntime,
  MIRROR_PRESET_I18N_KEYS,
  persistMirrorPreset,
  pickDirectory,
  pickFile,
  readMirrorPreset,
  subscribeMirrorPreset,
  type AgentAdapterDto,
  type ArchetypePresetDto,
  type BoardCardDto,
  type CapabilityAtomDto,
  type CapabilityCatalogReportDto,
  type ChangeDeltaDto,
  type CloudTemplateItemDto,
  type ContainerSynthesisPlanDto,
  type DecisionCardDto,
  type DockerAssistReportDto,
  type GitDetectionDto,
  type MirrorPreset,
  type OfficialTemplateSummaryDto,
  type ProfileRuntimeInfo,
  type ProjectBriefDto,
  type RuntimeCatalogItemDto,
  type RuntimeInstallReportDto,
  type StorageMigrationReportDto,
  type TemplatePreviewDto,
  type TemplateWizardFieldDto,
  type WizardTemplatePrefill,
  type WslAssistReportDto,
} from "../services/bridge";
import { buildInitialWizardAnswers } from "../controllers/workspaceSafetyController";
import { defaultBaseDir, joinOsPath } from "../utils/paths";
import { checkCapabilityHostCompat } from "../utils/capabilityCompat";
import {
  isNonEmptyDirError,
  isUnsignedTemplateError,
  signatureTrustBadge,
} from "../utils/templateHelpers";
import { formatProjectOnePager } from "../utils/projectOnePager";
import {
  getPrimaryCategoryGroup,
  resolveCategoryLabelKeys,
  TEMPLATE_CATEGORY_TAXONOMY,
} from "../utils/templateTaxonomy";
import ConfirmL3Modal from "./ConfirmL3Modal";

export type OverviewSection =
  | "mainline"
  | "quickstart"
  | "hardware"
  | "docker"
  | "runtimes"
  | "wizard"
  | "spec";

interface CloudTemplateCardProps {
  tpl: CloudTemplateItemDto;
  isOfficial?: boolean;
  pinned?: boolean;
  preview: TemplatePreviewDto | null;
  previewLoading: boolean;
  answers: Record<string, string>;
  onChangeAnswer: (key: string, value: string) => void;
  onPreview: (tpl: CloudTemplateItemDto) => void;
  onInstall: (tpl: CloudTemplateItemDto) => void;
}

function CloudTemplateWizardCard({
  tpl,
  isOfficial,
  pinned,
  preview,
  previewLoading,
  answers,
  onChangeAnswer,
  onPreview,
  onInstall,
}: CloudTemplateCardProps) {
  const { t } = useI18n();
  const cat = resolveCategoryLabelKeys(tpl.primary_category, tpl.category);
  const fields = Array.isArray(preview?.wizard_fields) ? preview.wizard_fields : [];
  const blockedByRecipe = preview !== null && (preview.recipe_valid === false || !preview.safe_to_import);
  return (
    <div
      data-testid={pinned ? `wizard-pinned-card-${tpl.id}` : undefined}
      className={`space-y-2 rounded-xl border bg-white p-3 ${
        pinned
          ? "border-emerald-500 ring-2 ring-emerald-200"
          : isOfficial
            ? "border-indigo-200"
            : "border-slate-200"
      }`}
    >
      <div className="flex flex-col justify-between gap-2 sm:flex-row sm:items-center">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="font-semibold text-slate-900">{tpl.name}</span>
            {pinned && (
              <span className="rounded bg-emerald-600 px-1.5 py-0.5 text-[10px] font-semibold text-white">
                {t("wizardPinnedFromMarketBadge")}
              </span>
            )}
            <span className="rounded bg-emerald-100 px-1.5 py-0.5 text-[10px] font-medium text-emerald-800">
              {t(cat.primaryKey)}
              {cat.subKey ? ` · ${t(cat.subKey)}` : ` · ${cat.subId}`}
            </span>
            <span className="rounded bg-indigo-100 px-1.5 py-0.5 text-[10px] font-medium text-indigo-800">
              {isOfficial
                ? t("wizardCloudOfficialBadge")
                : tpl.visibility === "free_public"
                  ? t("wizardFreePublicBadge")
                  : t("wizardPaidLicensedBadge")}{" "}
              · v{tpl.latest_version}
            </span>
          </div>
          <p className="mt-1 text-[11px] text-slate-600">{tpl.description || tpl.slug}</p>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-1.5">
          <button
            type="button"
            disabled={previewLoading}
            onClick={() => onPreview(tpl)}
            data-testid={`wizard-cloud-preview-${tpl.id}`}
            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-[11px] font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            {previewLoading ? t("wizardCloudPreviewing") : t("wizardCloudPreviewBtn")}
          </button>
          <button
            type="button"
            disabled={blockedByRecipe}
            onClick={() => onInstall(tpl)}
            data-testid={`wizard-cloud-install-${tpl.id}`}
            className="rounded-lg bg-indigo-600 px-3 py-1.5 font-medium text-white hover:bg-indigo-700 disabled:opacity-50"
          >
            {t("wizardInstallCloudBtn")}
          </button>
        </div>
      </div>

      {preview && (
        <div className="space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-2.5 text-[11px]">
          <div className="font-medium text-slate-700">
            {t("wizardCloudPreviewReady", {
              count: fields.length,
              files: preview.file_count,
            })}
          </div>
          {blockedByRecipe && (
            <div className="rounded border border-rose-200 bg-rose-50 px-2 py-1 text-rose-800">
              {t("wizardRecipeInvalidBanner")}
            </div>
          )}
          {fields.length > 0 && (
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {fields.map((field) => {
                const value = answers[field.key] ?? "";
                const opts = Array.isArray(field.options) ? field.options : [];
                return (
                  <label key={field.key} className="block space-y-1">
                    <span className="font-medium text-slate-700">
                      {field.title || field.key}
                      {field.required ? <span className="ml-0.5 text-rose-600">*</span> : null}
                    </span>
                    {opts.length > 0 ? (
                      <select
                        value={value}
                        onChange={(e) => onChangeAnswer(field.key, e.target.value)}
                        className="w-full rounded border border-slate-200 bg-white px-2 py-1"
                      >
                        {!field.required && <option value="">{t("wizardSelectEmptyOption")}</option>}
                        {opts.map((opt) => (
                          <option key={opt} value={opt}>
                            {opt}
                          </option>
                        ))}
                      </select>
                    ) : (
                      <input
                        value={value}
                        onChange={(e) => onChangeAnswer(field.key, e.target.value)}
                        placeholder={field.default_value ?? field.key}
                        className="w-full rounded border border-slate-200 bg-white px-2 py-1"
                      />
                    )}
                  </label>
                );
              })}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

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
  wizardPrefill?: WizardTemplatePrefill | null;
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
type TemplateMode = "none" | "official" | "cloud" | "local" | "git";

function GitDetectionDetails({ report }: { report: GitDetectionDto }) {
  const { t } = useI18n();
  return (
    <div className="space-y-1 break-words rounded-lg border border-slate-200 bg-white p-3 text-xs" data-testid="git-detection">
      <p className="font-semibold">{t(report.clone_ok && report.scan_ok ? "wizardGitScanned" : "wizardGitNeedsAttention")}</p>
      {report.compose_file && <p>Compose: <code>{report.compose_file}</code></p>}
      {report.dockerfile && <p>Dockerfile: <code>{report.dockerfile}</code></p>}
      {report.suggested_port != null && <p>{t("wizardGitSuggestedPort", { port: report.suggested_port })}</p>}
      {report.candidates.map((candidate) => (
        <p key={`${candidate.kind}:${candidate.path}`}>{t("wizardGitCandidate")}: <code>{candidate.path}</code></p>
      ))}
      {report.env_templates.map((path) => <p key={path}>{t("wizardGitEnvExample")}: <code>{path}</code></p>)}
      {[...report.errors, ...report.warnings].map((message, index) => <p key={index}>{message}</p>)}
    </div>
  );
}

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
  wizardPrefill,
}: Props) {
  const { t } = useI18n();
  const show = (sec: OverviewSection) => !sections || sections.includes(sec);
  const showMainline = show("mainline");
  const showQuickstart = show("quickstart");
  const showHardware = show("hardware");
  const showDocker = show("docker");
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
  const [nameManuallyEdited, setNameManuallyEdited] = useState(false);
  const [dirManuallyEdited, setDirManuallyEdited] = useState(false);
  const [pinnedTemplateId, setPinnedTemplateId] = useState<string | null>(null);
  const skipProfileResetRef = useRef(false);
  const [initDir, setInitDir] = useState(() =>
    defaultBaseDir(profileInfo, slugifyProjectName(t("wizardDefaultProjectName"), "web"))
  );
  const [templateMode, setTemplateMode] = useState<TemplateMode>("official");
  const [officialTpls, setOfficialTpls] = useState<OfficialTemplateSummaryDto[]>([]);
  const [officialPrimaryFilter, setOfficialPrimaryFilter] = useState<string>("all");
  const [officialCategoryFilter, setOfficialCategoryFilter] = useState<string>("all");
  const [cloudApiUrl, setCloudApiUrl] = useState("https://api.wpmmcc.dev");
  const [cloudOfficialTpls, setCloudOfficialTpls] = useState<CloudTemplateItemDto[]>([]);
  const [cloudCommunityTpls, setCloudCommunityTpls] = useState<CloudTemplateItemDto[]>([]);
  const [cloudPrimaryFilter, setCloudPrimaryFilter] = useState<string>("all");
  const [cloudCategoryFilter, setCloudCategoryFilter] = useState<string>("all");
  const [cloudLoading, setCloudLoading] = useState(false);
  const [cloudPreviewById, setCloudPreviewById] = useState<Record<string, TemplatePreviewDto>>({});
  const [cloudPreviewLoadingId, setCloudPreviewLoadingId] = useState<string | null>(null);
  const [cloudWizardAnswersById, setCloudWizardAnswersById] = useState<
    Record<string, Record<string, string>>
  >({});
  const [localTplPath, setLocalTplPath] = useState(() =>
    joinOsPath(defaultBaseDir(profileInfo), "my-starter.tplpkg")
  );
  const [localTplPreview, setLocalTplPreview] = useState<TemplatePreviewDto | null>(null);
  const [localWizardAnswers, setLocalWizardAnswers] = useState<Record<string, string>>({});
  const [wizardBusy, setWizardBusy] = useState(false);
  const [gitUrl, setGitUrl] = useState("");
  const [gitBranch, setGitBranch] = useState("");
  const [gitBaseDir, setGitBaseDir] = useState("");
  const [gitPreview, setGitPreview] = useState<GitDetectionDto | null>(null);
  const [containerCatalog, setContainerCatalog] = useState<CapabilityCatalogReportDto | null>(null);
  const [selectedArchetype, setSelectedArchetype] = useState<string | null>(null);
  const [selectedCapabilities, setSelectedCapabilities] = useState<string[]>([]);
  const [showAllCapabilities, setShowAllCapabilities] = useState(false);
  const [smartScanDir, setSmartScanDir] = useState("");
  const [smartPlan, setSmartPlan] = useState<ContainerSynthesisPlanDto | null>(null);
  const [smartPlanBusy, setSmartPlanBusy] = useState(false);
  const [showSmartPreviewYaml, setShowSmartPreviewYaml] = useState(false);

  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [briefSummary, setBriefSummary] = useState<string | null>(null);
  const [briefRawJson, setBriefRawJson] = useState<string | null>(null);
  const [briefData, setBriefData] = useState<ProjectBriefDto | null>(null);
  const [showRawBrief, setShowRawBrief] = useState(false);

  // Spec editor & Decision Inbox
  const [specTitle, setSpecTitle] = useState("");
  const [specSummary, setSpecSummary] = useState("");
  const [specCriteria, setSpecCriteria] = useState("");
  const [decisions, setDecisions] = useState<DecisionCardDto[]>([]);
  const [decisionFeedback, setDecisionFeedback] = useState<string | null>(null);
  const [newDecisionQuestion, setNewDecisionQuestion] = useState("");
  const [newDecisionContext, setNewDecisionContext] = useState("");
  const [creatingDecision, setCreatingDecision] = useState(false);
  const [assetType, setAssetType] = useState<"doc" | "requirement" | "knowledge" | "run_manifest">(
    "doc"
  );
  const [assetId, setAssetId] = useState("");
  const [assetTitle, setAssetTitle] = useState("");
  const [assetContent, setAssetContent] = useState("");
  /** R11: last written content SHA for this editor session; omit on first create. */
  const [assetBaselineSha, setAssetBaselineSha] = useState<string | null>(null);
  const [assetFeedback, setAssetFeedback] = useState<string | null>(null);
  const [assetFeedbackTone, setAssetFeedbackTone] = useState<"ok" | "err" | "conflict">(
    "ok"
  );
  const [savingAsset, setSavingAsset] = useState(false);

  const [deltas, setDeltas] = useState<ChangeDeltaDto[]>([]);
  const [deltaTitle, setDeltaTitle] = useState("");
  const [deltaSummary, setDeltaSummary] = useState("");

  // Managed runtimes & host hardware helpers
  const [runtimes, setRuntimes] = useState<RuntimeCatalogItemDto[]>([]);
  const [customRuntimeVersions, setCustomRuntimeVersions] = useState<Record<string, string>>({});
  const [installingTool, setInstallingTool] = useState<string | null>(null);
  const [runtimeFeedback, setRuntimeFeedback] = useState<string | null>(null);
  const [migrateTarget, setMigrateTarget] = useState(() =>
    joinOsPath(profileInfo?.data_dir ?? "~/wpmmcc-dev", "runtimes-ext")
  );
  const [migrateMsg, setMigrateMsg] = useState<string | null>(null);
  const [migrateReport, setMigrateReport] = useState<StorageMigrationReportDto | null>(null);
  const [wslReport, setWslReport] = useState<WslAssistReportDto | null>(null);
  const [dockerReport, setDockerReport] = useState<DockerAssistReportDto | null>(null);
  const [dockerBusy, setDockerBusy] = useState(false);
  const [mirrorPreset, setMirrorPreset] = useState<MirrorPreset>(() => readMirrorPreset());
  const [offlineOpen, setOfflineOpen] = useState(false);
  const [offlineToolId, setOfflineToolId] = useState("uv");
  const [offlineArchivePath, setOfflineArchivePath] = useState("");
  const [offlineExpectedSha, setOfflineExpectedSha] = useState("");
  const [pendingL3, setPendingL3] = useState<PendingL3Action | null>(null);
  const [l3Busy, setL3Busy] = useState(false);

  useEffect(() => {
    return subscribeMirrorPreset(setMirrorPreset);
  }, []);

  const handleMirrorPresetSelect = (preset: MirrorPreset) => {
    setMirrorPreset(preset);
    void persistMirrorPreset(preset);
  };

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
    let cancelled = false;
    const loadOfficialCatalog = async () => {
      // Owner may still be Starting when the wizard first opens (slow CI / ui-e2e).
      for (let attempt = 0; attempt < 6; attempt++) {
        if (cancelled) return;
        const res = await dispatch(null, { command: "template_catalog_official" });
        if (res.ok && res.data && typeof res.data === "object" && "templates" in res.data) {
          const list = (res.data as { templates: OfficialTemplateSummaryDto[] }).templates;
          if (list.length > 0) {
            setOfficialTpls(list);
            return;
          }
        }
        await new Promise((r) => globalThis.setTimeout(r, 500 * (attempt + 1)));
      }
    };
    void loadOfficialCatalog();
    void dispatch(null, { command: "container_capabilities_list" }).then((res) => {
      if (cancelled) return;
      if (
        res.ok &&
        res.data &&
        typeof res.data === "object" &&
        "capabilities" in res.data &&
        "archetypes" in res.data
      ) {
        setContainerCatalog(res.data as CapabilityCatalogReportDto);
      }
    });
    if (isTauriRuntime() || hasUiBridge()) {
      void dispatch(null, {
        command: "cloud_templates_list",
        params: {
          api_base_url: cloudApiUrl.trim() || null,
          profile: null,
          primary_category: null,
          category: null,
          source: "official",
        },
      })
        .then((res) => {
          if (cancelled) return;
          if (res.ok && res.data && typeof res.data === "object" && "templates" in res.data) {
            const list = (res.data as { templates: CloudTemplateItemDto[] }).templates;
            setCloudOfficialTpls(list.filter((item) => item.is_official));
          }
        })
        .catch(() => {
          // Best-effort background official cloud catalog sync; offline catalog stays active.
        });
    }
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [showWizard]);

  useEffect(() => {
    if (skipProfileResetRef.current) {
      skipProfileResetRef.current = false;
      return;
    }
    setOfficialPrimaryFilter("all");
    setOfficialCategoryFilter("all");
    setPinnedTemplateId(null);
    setSelectedArchetype(null);
    setSelectedCapabilities([]);
    setSmartPlan(null);
  }, [initProfile]);

  const matchingArchetypes = useMemo(
    () => (containerCatalog?.archetypes ?? []).filter((a) => a.profile === initProfile),
    [containerCatalog, initProfile]
  );

  const selectedArchetypeMeta = useMemo(
    () => matchingArchetypes.find((a) => a.archetype_id === selectedArchetype) ?? null,
    [matchingArchetypes, selectedArchetype]
  );

  const hasSmartRules =
    selectedArchetype !== null ||
    selectedCapabilities.length > 0 ||
    smartScanDir.trim().length > 0;

  useEffect(() => {
    if (!showWizard || wizardStep !== 3 || templateMode !== "none" || !hasSmartRules) {
      if (!hasSmartRules) {
        setSmartPlan(null);
      }
      return;
    }
    let cancelled = false;
    const timer = globalThis.setTimeout(() => {
      setSmartPlanBusy(true);
      void dispatch(null, {
        command: "container_rules_synthesize",
        params: {
          input: {
            project_name: initName.trim() || computedSlug,
            profile: initProfile,
            archetype: selectedArchetype,
            capabilities: selectedCapabilities,
            scan_dir: smartScanDir.trim() || null,
          },
        },
      })
        .then((res) => {
          if (cancelled) return;
          if (res.ok && res.data && typeof res.data === "object" && "workspace_toml" in res.data) {
            setSmartPlan(res.data as ContainerSynthesisPlanDto);
          }
        })
        .finally(() => {
          if (!cancelled) setSmartPlanBusy(false);
        });
    }, 180);
    return () => {
      cancelled = true;
      globalThis.clearTimeout(timer);
    };
  }, [
    showWizard,
    wizardStep,
    templateMode,
    hasSmartRules,
    initName,
    computedSlug,
    initProfile,
    selectedArchetype,
    selectedCapabilities,
    smartScanDir,
  ]);

  const filteredBuiltinOfficial = useMemo(
    () => officialTpls.filter((tpl) => tpl.profile === initProfile),
    [officialTpls, initProfile]
  );

  const visibleBuiltinOfficial = useMemo(() => {
    const matched = filteredBuiltinOfficial.filter((tpl) => {
      const cat = resolveCategoryLabelKeys(tpl.primary_category, tpl.category);
      if (officialPrimaryFilter !== "all" && cat.primaryId !== officialPrimaryFilter) {
        return false;
      }
      if (officialCategoryFilter !== "all" && cat.subId !== officialCategoryFilter) {
        return false;
      }
      return true;
    });
    if (!pinnedTemplateId) return matched;
    return [...matched].sort((a, b) =>
      a.template_id === pinnedTemplateId ? -1 : b.template_id === pinnedTemplateId ? 1 : 0
    );
  }, [filteredBuiltinOfficial, officialPrimaryFilter, officialCategoryFilter, pinnedTemplateId]);

  const visibleCloudOfficial = useMemo(() => {
    const matched = cloudOfficialTpls.filter((tpl) => {
      if (tpl.profile !== initProfile) return false;
      const cat = resolveCategoryLabelKeys(tpl.primary_category, tpl.category);
      if (officialPrimaryFilter !== "all" && cat.primaryId !== officialPrimaryFilter) {
        return false;
      }
      if (officialCategoryFilter !== "all" && cat.subId !== officialCategoryFilter) {
        return false;
      }
      return true;
    });
    if (!pinnedTemplateId) return matched;
    return [...matched].sort((a, b) =>
      a.id === pinnedTemplateId ? -1 : b.id === pinnedTemplateId ? 1 : 0
    );
  }, [cloudOfficialTpls, initProfile, officialPrimaryFilter, officialCategoryFilter, pinnedTemplateId]);

  const visibleCloudCommunity = useMemo(() => {
    const matched = cloudCommunityTpls.filter((tpl) => {
      if (tpl.profile !== initProfile) return false;
      if (tpl.is_official) return false;
      const cat = resolveCategoryLabelKeys(tpl.primary_category, tpl.category);
      if (cloudPrimaryFilter !== "all" && cat.primaryId !== cloudPrimaryFilter) {
        return false;
      }
      if (cloudCategoryFilter !== "all" && cat.subId !== cloudCategoryFilter) {
        return false;
      }
      return true;
    });
    if (!pinnedTemplateId) return matched;
    return [...matched].sort((a, b) =>
      a.id === pinnedTemplateId ? -1 : b.id === pinnedTemplateId ? 1 : 0
    );
  }, [cloudCommunityTpls, initProfile, cloudPrimaryFilter, cloudCategoryFilter, pinnedTemplateId]);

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
      setBriefRawJson(null);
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
      setBriefSummary(formatProjectOnePager(dto));
      setBriefRawJson(JSON.stringify(briefRes.data, null, 2));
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
      setBriefRawJson(null);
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
    const requestedVer = (customRuntimeVersions[rt.tool_id] ?? "").trim();
    const useDynamicVer =
      Boolean(requestedVer) && (rt.tool_id === "node" || rt.tool_id === "go");
    const verifiedSha256 = useDynamicVer ? null : rt.expected_sha256;
    setPendingL3({
      title: t("runtimeConfirmTitle", { name: rt.display_name }),
      description: t("runtimeConfirmDesc"),
      targetSummary: useDynamicVer
        ? `${rt.tool_id} ${requestedVer} · SHASUMS256`
        : `${rt.tool_id} ${rt.version} · SHA256 ${(verifiedSha256 ?? "").slice(0, 16)}...`,
      onConfirm: async () => {
        setInstallingTool(rt.tool_id);
        try {
          const res = await dispatch(null, {
            command: "runtime_install",
            params: {
              tool_id: rt.tool_id,
              preset: mirrorPreset,
              source_url: null,
              expected_sha256: verifiedSha256,
              offline_archive: null,
              version: useDynamicVer ? requestedVer : null,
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

  const handleOfflineRuntimeImport = () => {
    const cleanPath = offlineArchivePath.trim();
    if (!cleanPath) {
      setRuntimeFeedback(t("runtimeOfflineNeedPath"));
      return;
    }
    const cleanSha = offlineExpectedSha.trim();
    const targetTool = offlineToolId.trim() || "uv";
    setPendingL3({
      title: t("runtimeOfflineConfirmTitle", { tool: targetTool }),
      description: t("runtimeOfflineConfirmDesc"),
      targetSummary: `${targetTool} <= ${cleanPath}`,
      onConfirm: async () => {
        setInstallingTool(targetTool);
        try {
          const res = await dispatch(null, {
            command: "runtime_install",
            params: {
              tool_id: targetTool,
              preset: mirrorPreset,
              source_url: null,
              expected_sha256: cleanSha || null,
              offline_archive: cleanPath,
              version: null,
            },
          });
          if (res.ok && res.data) {
            const rep = res.data as RuntimeInstallReportDto;
            setRuntimeFeedback(
              `${rep.tool_id} (${rep.version}) -> ${rep.installed_path} (SHA256: ${rep.sha256.slice(0, 12)}...)`
            );
            setOfflineArchivePath("");
            setOfflineExpectedSha("");
            await loadRuntimes();
          } else {
            setRuntimeFeedback(`${targetTool}: ${res.error?.message ?? t("runtimeInstallFailed")}`);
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

  const executeDockerAssist = async (
    execute: boolean,
    action: "oss_default" | "start_existing" | "configure_mirrors" | "external_guide"
  ) => {
    setDockerBusy(true);
    try {
      const res = await dispatch(null, {
        command: "hw_docker_assist",
        params: {
          execute,
          action,
          preset: mirrorPreset,
          memory_mb: hwReport?.docker_status?.recommended_vm_memory_mb ?? null,
          cpus: hwReport?.docker_status?.recommended_vm_cpus ?? null,
        },
      });
      if (res.ok && res.data) {
        setDockerReport(res.data as DockerAssistReportDto);
        if (execute) {
          onProfileChanged?.();
        }
      }
    } finally {
      setDockerBusy(false);
    }
  };

  const handleDockerAssist = (
    action: "oss_default" | "start_existing" | "configure_mirrors" | "external_guide"
  ) => {
    if (action === "external_guide") {
      void executeDockerAssist(false, "external_guide");
      return;
    }
    const vmQuota = hwReport?.docker_status
      ? `${hwReport.docker_status.recommended_vm_memory_mb} MiB / ${hwReport.docker_status.recommended_vm_cpus} vCPU`
      : "auto";
    if (action === "oss_default") {
      setPendingL3({
        title: t("dockerAssistConfirmOssTitle"),
        description: t("dockerAssistConfirmOssDesc"),
        targetSummary: `docker + docker-compose + OSS engine (${vmQuota})`,
        onConfirm: async () => {
          await executeDockerAssist(true, "oss_default");
        },
      });
      return;
    }
    if (action === "start_existing") {
      setPendingL3({
        title: t("dockerAssistConfirmWakeTitle"),
        description: t("dockerAssistConfirmWakeDesc"),
        targetSummary: `wake container engine (${vmQuota})`,
        onConfirm: async () => {
          await executeDockerAssist(true, "start_existing");
        },
      });
      return;
    }
    setPendingL3({
      title: t("dockerAssistConfirmMirrorsTitle"),
      description: t("dockerAssistConfirmMirrorsDesc"),
      targetSummary: "docker/daemon-mirrors.json",
      onConfirm: async () => {
        await executeDockerAssist(true, "configure_mirrors");
      },
    });
  };

  const handleSelectArchetype = (preset: ArchetypePresetDto | null) => {
    if (!preset) {
      setSelectedArchetype(null);
      setSelectedCapabilities([]);
      setSmartPlan(null);
      return;
    }
    setSelectedArchetype(preset.archetype_id);
    setSelectedCapabilities([...preset.default_capabilities]);
  };

  const handleToggleCapability = (capId: string) => {
    setSelectedCapabilities((prev) =>
      prev.includes(capId) ? prev.filter((id) => id !== capId) : [...prev, capId]
    );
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

  const handleCreateDecision = async () => {
    const targetDir = projectDir;
    const question = newDecisionQuestion.trim();
    if (!targetDir.trim() || !question) return;
    setCreatingDecision(true);
    try {
      const res = await dispatch(targetDir, {
        command: "decision_create",
        params: {
          question_plain: question,
          context_plain: newDecisionContext.trim(),
          options: [
            { id: "opt_a", label: t("overviewDecisionOptA"), tradeoff: null },
            { id: "opt_b", label: t("overviewDecisionOptB"), tradeoff: null },
          ],
        },
      });
      if (activeProjectRef.current !== targetDir) return;
      if (res.ok) {
        setDecisionFeedback(t("overviewDecisionCreateOk"));
        setNewDecisionQuestion("");
        setNewDecisionContext("");
        await handleLoadBrief(targetDir, false);
      } else {
        setDecisionFeedback(
          t("overviewDecisionCreateFail", { message: res.error?.message ?? "" })
        );
      }
    } finally {
      setCreatingDecision(false);
    }
  };

  const handleSaveAsset = async () => {
    const targetDir = projectDir;
    const id = assetId.trim();
    if (!targetDir.trim() || !id) return;
    setSavingAsset(true);
    setAssetFeedback(null);
    setAssetFeedbackTone("ok");
    try {
      const res = await dispatch(targetDir, {
        command: "asset_upsert",
        params: {
          asset_type: assetType,
          id,
          title: assetTitle.trim() || id,
          content: assetContent,
          expected_sha256: assetBaselineSha,
        },
      });
      if (activeProjectRef.current !== targetDir) return;
      if (res.ok) {
        const data =
          res.data && typeof res.data === "object"
            ? (res.data as { path?: string; content_sha256?: string })
            : {};
        const path = data.path ? String(data.path) : id;
        const nextSha =
          typeof data.content_sha256 === "string" && data.content_sha256.trim()
            ? data.content_sha256.trim()
            : null;
        setAssetBaselineSha(nextSha);
        setAssetFeedbackTone("ok");
        setAssetFeedback(t("overviewAssetSaveOk", { path }));
        await handleLoadBrief(targetDir, false);
      } else {
        const code = res.error?.code;
        const message = res.error?.message ?? "";
        if (code === "VERSION_CONFLICT") {
          // Keep session baseline so the user can re-read/merge without losing the prior SHA hint.
          setAssetFeedbackTone("conflict");
          setAssetFeedback(t("overviewAssetVersionConflict", { message }));
        } else {
          setAssetFeedbackTone("err");
          setAssetFeedback(t("overviewAssetSaveFail", { message }));
        }
      }
    } finally {
      setSavingAsset(false);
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
    const makeInitReq = (overwrite: boolean) =>
      hasSmartRules
        ? {
            command: "project_smart_init" as const,
            params: {
              dir: dest,
              input: {
                project_name: name,
                profile: initProfile,
                archetype: selectedArchetype,
                capabilities: selectedCapabilities,
                scan_dir: smartScanDir.trim() || null,
              },
              overwrite,
            },
          }
        : {
            command: "project_init" as const,
            params: { dir: dest, name, profile: initProfile, overwrite },
          };
    try {
      const res = await dispatch(null, makeInitReq(false));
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
            const retry = await dispatch(null, makeInitReq(true));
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

  const handleGitScan = async (createProject: boolean) => {
    const repoUrl = gitUrl.trim();
    const dest = initDir.trim();
    const name = initName.trim();
    if (!repoUrl || (createProject && (!dest || !name || !gitPreview))) return;
    setWizardBusy(true);
    setStatusMsg(null);
    try {
      const res = await dispatch(null, {
        command: "github_soft_scan",
        params: {
          repo_url: repoUrl,
          branch: gitBranch.trim() || null,
          base_dir: gitBaseDir.trim(),
          dest_dir: createProject ? dest : null,
          ensure_governance: createProject,
          project_name: createProject ? name : null,
          project_profile: createProject ? initProfile : null,
        },
      });
      const data = res.data as { detection?: GitDetectionDto; project_dir?: string } | null;
      if (!res.ok || !data?.detection || (createProject && !data.project_dir)) {
        setStatusMsg(t("wizardGitFailed", { message: res.error?.message ?? t("issuesUnknownError") }));
        return;
      }
      setGitPreview(data.detection);
      if (createProject && data.project_dir) {
        onSelectProjectDir(data.project_dir);
        onProjectsChanged();
      }
    } catch (error) {
      setStatusMsg(t("wizardGitFailed", { message: error instanceof Error ? error.message : String(error) }));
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
      const primaryArg =
        sourceKind === "official"
          ? officialPrimaryFilter === "all"
            ? null
            : officialPrimaryFilter
          : cloudPrimaryFilter === "all"
            ? null
            : cloudPrimaryFilter;
      const categoryArg =
        sourceKind === "official"
          ? officialCategoryFilter === "all"
            ? null
            : officialCategoryFilter
          : cloudCategoryFilter === "all"
            ? null
            : cloudCategoryFilter;
      const res = await dispatch(null, {
        command: "cloud_templates_list",
        params: {
          api_base_url: cloudApiUrl.trim() || null,
          profile: initProfile,
          primary_category: primaryArg,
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

  const handlePreviewCloudTemplate = async (tpl: CloudTemplateItemDto) => {
    setCloudPreviewLoadingId(tpl.id);
    setStatusMsg(null);
    try {
      const res = await dispatch(null, {
        command: "cloud_template_preview",
        params: {
          api_base_url: cloudApiUrl.trim() || null,
          template_id: tpl.id,
        },
      });
      if (res.ok && res.data) {
        const preview = res.data as TemplatePreviewDto;
        setCloudPreviewById((prev) => ({ ...prev, [tpl.id]: preview }));
        setCloudWizardAnswersById((prev) => ({
          ...prev,
          [tpl.id]: buildInitialWizardAnswers(preview.wizard_fields),
        }));
      } else {
        setStatusMsg(
          t("wizardCloudPreviewFailed", { message: res.error?.message ?? "" })
        );
      }
    } catch (err) {
      setStatusMsg(
        t("wizardCloudPreviewFailed", {
          message: err instanceof Error ? err.message : String(err),
        })
      );
    } finally {
      setCloudPreviewLoadingId(null);
    }
  };

  useEffect(() => {
    if (!wizardPrefill) return;
    if (
      wizardPrefill.profile === "web" ||
      wizardPrefill.profile === "script" ||
      wizardPrefill.profile === "ai-llm" ||
      wizardPrefill.profile === "monorepo" ||
      wizardPrefill.profile === "app" ||
      wizardPrefill.profile === "hardware"
    ) {
      if (wizardPrefill.profile !== initProfile) {
        skipProfileResetRef.current = true;
        setInitProfile(wizardPrefill.profile);
      }
    }
    setTemplateMode(wizardPrefill.mode);
    const nextPinnedId =
      wizardPrefill.mode === "official"
        ? (wizardPrefill.officialTemplateId ?? wizardPrefill.cloudTemplateId ?? null)
        : wizardPrefill.mode === "cloud"
          ? (wizardPrefill.cloudTemplateId ?? null)
          : null;
    setPinnedTemplateId(nextPinnedId);
    if (wizardPrefill.cloudApiUrl) {
      setCloudApiUrl(wizardPrefill.cloudApiUrl);
    }
    if (wizardPrefill.mode === "official") {
      setOfficialPrimaryFilter(wizardPrefill.primaryCategory ?? "all");
      setOfficialCategoryFilter(wizardPrefill.category ?? "all");
      if (!nameManuallyEdited && nextPinnedId && !wizardPrefill.cloudTemplateItem) {
        const matched = officialTpls.find((x) => x.template_id === nextPinnedId);
        if (matched?.name) {
          setInitName(matched.name);
        }
      }
    } else if (wizardPrefill.mode === "cloud") {
      setCloudPrimaryFilter(wizardPrefill.primaryCategory ?? "all");
      setCloudCategoryFilter(wizardPrefill.category ?? "all");
    }
    if (
      (wizardPrefill.mode === "official" || wizardPrefill.mode === "cloud") &&
      wizardPrefill.cloudTemplateItem
    ) {
      const item = wizardPrefill.cloudTemplateItem;
      if (!nameManuallyEdited && item.name) {
        setInitName(item.name);
      }
      if (item.is_official) {
        setCloudOfficialTpls((prev) =>
          prev.some((x) => x.id === item.id) ? prev : [item, ...prev]
        );
      } else {
        setCloudCommunityTpls((prev) =>
          prev.some((x) => x.id === item.id) ? prev : [item, ...prev]
        );
      }
      void handlePreviewCloudTemplate(item);
    }
    setWizardStep(wizardPrefill.mode === "none" ? 1 : 3);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [wizardPrefill]);

  const handleInstallCloudTemplate = (tpl: CloudTemplateItemDto) => {
    const dest = initDir.trim();
    const projName = initName.trim() || tpl.name;
    if (!dest) return;
    const preview = cloudPreviewById[tpl.id] ?? null;
    if (preview && (preview.recipe_valid === false || !preview.safe_to_import)) {
      setStatusMsg(t("wizardRecipeInvalidBanner"));
      return;
    }
    const answers = cloudWizardAnswersById[tpl.id] ?? {};
    const fields = Array.isArray(preview?.wizard_fields) ? preview.wizard_fields : [];
    const missingRequired = fields
      .filter((f) => f.required && !(answers[f.key] ?? "").trim())
      .map((f) => f.title || f.key);
    if (missingRequired.length > 0) {
      setStatusMsg(
        t("wizardMissingRequiredParams", { fields: missingRequired.join(", ") })
      );
      return;
    }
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
            wizard_answers: answers,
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
                  wizard_answers: answers,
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
      {showMainline && briefData?.github_detection && (
        <section className="space-y-2">
          <h2 className="text-sm font-semibold">{t("wizardGitTitle")}</h2>
          <GitDetectionDetails report={briefData.github_detection} />
          <p className="text-xs text-slate-600">{t("wizardGitReviewBeforeRun")}</p>
        </section>
      )}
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

      {/* Unified Docker Engine Detection & OSS Bootstrap */}
      {showDocker && (
      <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        {hwReport?.docker_status ? (
          <div
            data-testid="docker-engine-status-card"
            className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-xs"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold text-slate-900">
                <Sparkles className="h-4 w-4 text-emerald-600" />
                <span>{t("dockerEngineCardTitle")}</span>
              </div>
              <span
                className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
                  hwReport.docker_status.daemon_reachable
                    ? "bg-emerald-100 text-emerald-800"
                    : hwReport.docker_status.cli_available
                      ? "bg-amber-100 text-amber-900"
                      : "bg-rose-100 text-rose-800"
                }`}
              >
                {hwReport.docker_status.daemon_reachable
                  ? t("dockerStatusReadyBadge")
                  : hwReport.docker_status.cli_available
                    ? t("dockerStatusStoppedBadge")
                    : t("dockerStatusMissingBadge")}
              </span>
            </div>

            <p className="text-[11px] leading-relaxed text-slate-700">
              {hwReport.docker_status.summary}
            </p>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <div className="rounded-lg border border-slate-200 bg-white p-2.5">
                <div className="text-[11px] text-slate-500">
                  {t("dockerDetectedProvidersLabel")}
                </div>
                <div className="mt-1 flex flex-wrap gap-1">
                  {hwReport.docker_status.detected_providers.length > 0 ? (
                    hwReport.docker_status.detected_providers.map((p) => (
                      <span
                        key={p}
                        className="rounded bg-emerald-50 px-1.5 py-0.5 font-mono text-[11px] text-emerald-800"
                      >
                        {p}
                      </span>
                    ))
                  ) : (
                    <span className="text-[11px] text-slate-400">
                      {t("dockerNoneDetected")}
                    </span>
                  )}
                </div>
              </div>
              <div className="rounded-lg border border-slate-200 bg-white p-2.5">
                <div className="text-[11px] text-slate-500">
                  {t("dockerRecommendedPlanLabel")}
                </div>
                <div className="mt-1 font-mono text-[11px] font-semibold text-slate-800">
                  {hwReport.docker_status.recommended_oss_plan}
                </div>
              </div>
              <div className="rounded-lg border border-slate-200 bg-white p-2.5">
                <div className="text-[11px] text-slate-500">
                  {t("dockerRecommendedQuotaLabel")}
                </div>
                <div className="mt-1 font-mono text-[11px] font-semibold text-slate-800">
                  {hwReport.docker_status.recommended_vm_memory_mb} MiB /{" "}
                  {hwReport.docker_status.recommended_vm_cpus} vCPU
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white px-3 py-2">
              <div className="min-w-0 flex-1 space-y-1">
                <div className="text-[11px] font-medium text-slate-600">
                  {t("dockerMirrorsListLabel")}
                </div>
                <div className="flex flex-wrap gap-1 font-mono text-[10px] text-slate-700">
                  {hwReport.docker_status.cn_registry_mirrors.map((mirror) => (
                    <span key={mirror} className="rounded bg-slate-100 px-1.5 py-0.5">
                      {mirror}
                    </span>
                  ))}
                </div>
              </div>
              <div className="flex shrink-0 items-center gap-1.5">
                <span className="text-[11px] text-slate-500">{t("mirrorPresetLabel")}:</span>
                <select
                  aria-label={t("mirrorPresetLabel")}
                  value={mirrorPreset}
                  onChange={(e) => handleMirrorPresetSelect(e.target.value as MirrorPreset)}
                  className="rounded-lg border border-slate-200 bg-slate-50 px-2 py-1 text-[11px] font-medium text-slate-800"
                >
                  {MIRROR_PRESET_I18N_KEYS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {t(opt.key)}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                data-testid="docker-install-oss-btn"
                disabled={dockerBusy}
                onClick={() => handleDockerAssist("oss_default")}
                className="inline-flex items-center gap-1 rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800 disabled:opacity-50"
              >
                <Download className="h-3.5 w-3.5" />
                {t("dockerInstallOssBtn")}
              </button>
              <button
                type="button"
                disabled={dockerBusy}
                onClick={() => handleDockerAssist("start_existing")}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-3 py-1.5 font-medium text-slate-800 hover:bg-slate-100 disabled:opacity-50"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                {t("dockerStartExistingBtn")}
              </button>
              <button
                type="button"
                disabled={dockerBusy}
                onClick={() => handleDockerAssist("configure_mirrors")}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-3 py-1.5 font-medium text-slate-800 hover:bg-slate-100 disabled:opacity-50"
              >
                <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" />
                {t("dockerConfigureMirrorsBtn")}
              </button>
              <button
                type="button"
                disabled={dockerBusy}
                onClick={() => handleDockerAssist("external_guide")}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-3 py-1.5 font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
              >
                <ExternalLink className="h-3.5 w-3.5" />
                {t("dockerExternalGuideBtn")}
              </button>
            </div>

            {dockerReport && (
              <div className="space-y-1.5 rounded-lg border border-emerald-200 bg-white p-3 text-[11px] text-slate-800">
                <p className="font-medium">{dockerReport.summary}</p>
                {dockerReport.managed_tools_installed.length > 0 && (
                  <p>
                    {t("dockerInstalledToolsLabel")}:{" "}
                    <code className="font-mono text-emerald-800">
                      {dockerReport.managed_tools_installed.join(", ")}
                    </code>
                  </p>
                )}
                {dockerReport.mirror_config_path && (
                  <p className="break-all">
                    {t("dockerMirrorPathLabel")}:{" "}
                    <code className="font-mono text-slate-700">
                      {dockerReport.mirror_config_path}
                    </code>
                  </p>
                )}
                {dockerReport.commands_to_run.length > 0 && (
                  <div>
                    <div className="font-medium text-slate-600">
                      {t("dockerCommandsPreviewLabel")}:
                    </div>
                    <pre className="mt-1 overflow-x-auto rounded bg-slate-900 p-2 font-mono text-[10px] text-slate-100">
                      {dockerReport.commands_to_run.join("\n")}
                    </pre>
                  </div>
                )}
                {dockerReport.external_download_urls.length > 0 && (
                  <div>
                    <div className="font-medium text-slate-600">
                      {t("dockerExternalUrlsLabel")}:
                    </div>
                    <ul className="mt-1 list-disc space-y-0.5 pl-4 font-mono text-emerald-800">
                      {dockerReport.external_download_urls.map((u) => (
                        <li key={u} className="break-all">
                          {u}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}

            {hwReport.docker_status.native_os_boundaries.length > 0 && (
              <div className="rounded-lg border border-amber-200 bg-amber-50/70 p-2.5 text-[11px] text-amber-950">
                <div className="mb-1 font-semibold">{t("dockerBoundariesTitle")}</div>
                <ul className="list-disc space-y-0.5 pl-4">
                  {hwReport.docker_status.native_os_boundaries.map((b, idx) => (
                    <li key={idx}>{b}</li>
                  ))}
                </ul>
              </div>
            )}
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
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label={t("mirrorPresetLabel")}
              value={mirrorPreset}
              onChange={(e) => handleMirrorPresetSelect(e.target.value as MirrorPreset)}
              className="rounded-lg border border-slate-200 bg-slate-50 px-2 py-1 text-xs font-medium text-slate-800"
            >
              {MIRROR_PRESET_I18N_KEYS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {t(opt.key)}
                </option>
              ))}
            </select>
            <button
              type="button"
              data-testid="runtime-offline-toggle-btn"
              onClick={() => setOfflineOpen((v) => !v)}
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              {t("runtimeOfflineToggle")}
            </button>
          </div>
        </div>
        {runtimeFeedback && (
          <p className="mb-3 rounded-lg bg-emerald-50 px-3 py-2 text-xs text-emerald-900">
            {runtimeFeedback}
          </p>
        )}
        {offlineOpen && (
          <div
            data-testid="runtime-offline-panel"
            className="mb-4 space-y-2 rounded-xl border border-slate-200 bg-slate-50 p-3 text-xs"
          >
            <div className="flex flex-wrap items-center gap-2">
              <label className="text-[11px] font-medium text-slate-600">
                {t("runtimeOfflineToolLabel")}
              </label>
              <select
                value={offlineToolId}
                onChange={(e) => setOfflineToolId(e.target.value)}
                className="rounded-lg border border-slate-200 bg-white px-2 py-1 font-mono text-xs"
              >
                {(runtimes.length > 0
                  ? runtimes.map((r) => r.tool_id)
                  : ["uv", "mise", "pixi", "caddy", "docker", "docker-compose", "colima"]
                ).map((id) => (
                  <option key={id} value={id}>
                    {id}
                  </option>
                ))}
              </select>
              <input
                value={offlineArchivePath}
                onChange={(e) => setOfflineArchivePath(e.target.value)}
                placeholder={t("runtimeOfflinePathPlaceholder")}
                className="min-w-[220px] flex-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs"
              />
              <button
                type="button"
                onClick={() =>
                  void pickFile().then((p) => {
                    if (p) setOfflineArchivePath(p);
                  })
                }
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-medium hover:bg-slate-100"
              >
                <FolderOpen className="h-3.5 w-3.5" />
                {t("runtimeOfflinePickBtn")}
              </button>
            </div>
            <div className="flex flex-wrap gap-2">
              <input
                value={offlineExpectedSha}
                onChange={(e) => setOfflineExpectedSha(e.target.value)}
                placeholder={t("runtimeOfflineShaPlaceholder")}
                className="min-w-[220px] flex-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs"
              />
              <button
                type="button"
                data-testid="runtime-offline-import-btn"
                disabled={installingTool !== null}
                onClick={handleOfflineRuntimeImport}
                className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800 disabled:opacity-50"
              >
                {t("runtimeOfflineImportBtn")}
              </button>
            </div>
          </div>
        )}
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
                  <div className="mt-2.5 space-y-1.5">
                    {(rt.tool_id === "node" || rt.tool_id === "go") && canManagedInstall && (
                      <input
                        type="text"
                        data-testid={`runtime-version-input-${rt.tool_id}`}
                        value={customRuntimeVersions[rt.tool_id] ?? ""}
                        onChange={(e) =>
                          setCustomRuntimeVersions((prev) => ({
                            ...prev,
                            [rt.tool_id]: e.target.value,
                          }))
                        }
                        placeholder={t("runtimeCustomVerPlaceholder")}
                        className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1 font-mono text-[11px] text-slate-800"
                      />
                    )}
                    <button
                      type="button"
                      onClick={() => handleInstallRuntime(rt)}
                      disabled={installingTool === rt.tool_id || !canManagedInstall}
                      title={canManagedInstall ? undefined : t("runtimePlatformUnsupported")}
                      className="w-full rounded-lg bg-slate-900 px-2.5 py-1.5 font-medium text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      {installingTool === rt.tool_id ? "..." : t("installManaged")}
                    </button>
                  </div>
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
              {matchingArchetypes.length > 0 && (
                <div className="space-y-2 rounded-xl border border-slate-200 bg-slate-50 p-3">
                  <div className="font-semibold text-slate-800">
                    {t("wizardArchetypeLabel")}
                  </div>
                  <p className="text-[11px] text-slate-500">{t("wizardArchetypeBlankOnlyHint")}</p>
                  <div className="flex flex-wrap gap-1.5">
                    <button
                      type="button"
                      onClick={() => handleSelectArchetype(null)}
                      className={`rounded-lg border px-2.5 py-1 text-[11px] font-medium transition ${
                        selectedArchetype === null
                          ? "border-emerald-500 bg-emerald-50 text-emerald-900"
                          : "border-slate-200 bg-white text-slate-700 hover:bg-slate-100"
                      }`}
                    >
                      {t("wizardArchetypeAuto")}
                    </button>
                    {matchingArchetypes.map((arch) => {
                      const active = selectedArchetype === arch.archetype_id;
                      return (
                        <button
                          key={arch.archetype_id}
                          type="button"
                          title={arch.description}
                          onClick={() => handleSelectArchetype(arch)}
                          className={`rounded-lg border px-2.5 py-1 text-[11px] font-medium transition ${
                            active
                              ? "border-emerald-500 bg-emerald-50 text-emerald-900"
                              : "border-slate-200 bg-white text-slate-700 hover:bg-slate-100"
                          }`}
                        >
                          {arch.display_name}
                        </button>
                      );
                    })}
                  </div>
                  {selectedArchetypeMeta && (
                    <p className="text-[11px] text-slate-600">
                      {selectedArchetypeMeta.description}
                      {selectedArchetypeMeta.host_native_note
                        ? ` (${selectedArchetypeMeta.host_native_note})`
                        : ""}
                    </p>
                  )}
                </div>
              )}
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
                  onChange={(e) => {
                    setNameManuallyEdited(true);
                    setInitName(e.target.value);
                  }}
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
              <div
                data-testid="wizard-step3-project-target"
                className="space-y-2 rounded-xl border border-slate-200 bg-slate-50 p-3 text-[11px] text-slate-700"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-slate-800">
                    {t("wizardStep3TargetEditLabel")} ·{" "}
                    <code className="text-emerald-700">{initProfile}</code>
                  </span>
                  {pinnedTemplateId && (
                    <button
                      type="button"
                      onClick={() => {
                        setPinnedTemplateId(null);
                        setOfficialPrimaryFilter("all");
                        setOfficialCategoryFilter("all");
                        setCloudPrimaryFilter("all");
                        setCloudCategoryFilter("all");
                      }}
                      className="rounded border border-emerald-300 bg-emerald-50 px-2 py-0.5 text-[10px] font-medium text-emerald-800 hover:bg-emerald-100"
                    >
                      {t("wizardClearPinnedBtn")}
                    </button>
                  )}
                </div>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <input
                    data-testid="wizard-step3-name-input"
                    value={initName}
                    onChange={(e) => {
                      setNameManuallyEdited(true);
                      setInitName(e.target.value);
                    }}
                    placeholder={t("wizardProjectNameLabel")}
                    className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
                  />
                  <div className="flex gap-1.5">
                    <input
                      data-testid="wizard-step3-dir-input"
                      value={initDir}
                      onChange={(e) => {
                        const next = e.target.value;
                        setInitDir(next);
                        setDirManuallyEdited(next.trim().length > 0);
                      }}
                      placeholder={t("wizardProjectDirLabel")}
                      className="min-w-0 flex-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs"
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
                      className="rounded-lg border border-slate-200 bg-white px-2 py-1.5 hover:bg-slate-100"
                    >
                      <FolderOpen className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              </div>

              {/* Template Mode Selector */}
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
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
                    { id: "git" as TemplateMode, label: t("wizardGitTitle"), icon: FolderGit2 },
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

                  {containerCatalog && (
                    <div className="space-y-2.5 rounded-xl border border-emerald-200 bg-white p-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-1.5 font-semibold text-slate-900">
                          <Sparkles className="h-3.5 w-3.5 text-emerald-600" />
                          <span>{t("wizardSmartBlueprintTitle")}</span>
                        </div>
                        <span className="text-[11px] text-emerald-700">
                          {t("wizardCapsSelectedCount", {
                            count: selectedCapabilities.length,
                          })}
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-600">
                        {t("wizardSmartBlueprintDesc")}
                      </p>

                      {matchingArchetypes.length > 0 && (
                        <div className="flex flex-wrap gap-1.5">
                          {matchingArchetypes.map((arch) => {
                            const active = selectedArchetype === arch.archetype_id;
                            return (
                              <button
                                key={arch.archetype_id}
                                type="button"
                                onClick={() =>
                                  handleSelectArchetype(active ? null : arch)
                                }
                                className={`rounded-md border px-2 py-0.5 text-[11px] ${
                                  active
                                    ? "border-emerald-500 bg-emerald-50 font-medium text-emerald-900"
                                    : "border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100"
                                }`}
                              >
                                {arch.display_name}
                              </button>
                            );
                          })}
                        </div>
                      )}

                      <div>
                        <label className="mb-1 block text-[11px] font-medium text-slate-700">
                          {t("wizardScanDirLabel")}
                        </label>
                        <div className="flex gap-2">
                          <input
                            value={smartScanDir}
                            onChange={(e) => setSmartScanDir(e.target.value)}
                            placeholder={t("wizardScanDirPlaceholder")}
                            className="flex-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-[11px]"
                          />
                          <button
                            type="button"
                            onClick={() =>
                              void pickDirectory().then((p) => {
                                if (p) setSmartScanDir(p);
                              })
                            }
                            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 hover:bg-slate-100"
                          >
                            <FolderOpen className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </div>

                      <div className="space-y-1.5">
                        <div className="flex flex-wrap gap-1.5">
                          {(showAllCapabilities
                            ? containerCatalog.capabilities
                            : containerCatalog.capabilities.slice(0, 12)
                          ).map((cap: CapabilityAtomDto) => {
                            const checked = selectedCapabilities.includes(cap.capability_id);
                            const compat = checkCapabilityHostCompat(cap, hwReport);
                            const compatLabel =
                              compat.reason === "low_ram"
                                ? t("wizardCapCompatLowRam")
                                : compat.reason === "needs_docker"
                                  ? t("wizardCapCompatNoDocker")
                                  : compat.reason === "no_nvidia"
                                    ? t("wizardCapCompatNoGpu")
                                    : null;
                            const titleParts = [`${cap.image} (${cap.default_resources.mem_limit_mb} MiB)`];
                            if (cap.verified_digest) {
                              titleParts.push(t("wizardCapDigestPinnedTip"));
                            }
                            if (compat.reason === "low_ram" && cap.lightweight_alternative) {
                              titleParts.push(
                                t("wizardCapLowRamTip", { alt: cap.lightweight_alternative })
                              );
                            }
                            return (
                              <button
                                key={cap.capability_id}
                                type="button"
                                title={titleParts.join(" · ")}
                                onClick={() => handleToggleCapability(cap.capability_id)}
                                className={`inline-flex items-center gap-1 rounded-md border px-2 py-1 text-[11px] transition ${
                                  checked
                                    ? "border-emerald-500 bg-emerald-600 text-white"
                                    : "border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100"
                                }`}
                              >
                                <span>{cap.display_name}</span>
                                {cap.verified_digest && (
                                  <span
                                    aria-label={t("wizardCapDigestPinnedTip")}
                                    className={`inline-block h-1.5 w-1.5 rounded-full ${
                                      checked ? "bg-emerald-200" : "bg-emerald-500"
                                    }`}
                                  />
                                )}
                                {compatLabel && (
                                  <span
                                    className={`rounded px-1 py-0.2 text-[9px] font-medium ${
                                      checked
                                        ? "bg-white/20 text-white"
                                        : "bg-amber-100 text-amber-900"
                                    }`}
                                  >
                                    {compatLabel}
                                  </span>
                                )}
                              </button>
                            );
                          })}
                        </div>
                        {containerCatalog.capabilities.length > 12 && (
                          <button
                            type="button"
                            onClick={() => setShowAllCapabilities((prev) => !prev)}
                            className="text-[11px] font-medium text-emerald-700 underline hover:text-emerald-900"
                          >
                            {t("wizardShowAllCapsBtn", {
                              count: containerCatalog.capabilities.length,
                            })}
                          </button>
                        )}
                      </div>

                      {smartPlanBusy && (
                        <p className="text-[11px] text-slate-500">
                          {t("wizardSynthesizingLabel")}
                        </p>
                      )}

                      {smartPlan && (
                        <div className="space-y-1.5 rounded-lg border border-slate-200 bg-slate-50 p-2.5 text-[11px]">
                          <div className="flex flex-wrap items-center justify-between gap-2 font-medium text-slate-800">
                            <span>
                              {t("wizardEstimatedResources", {
                                mem: smartPlan.estimated_memory_mb,
                                cpu: (smartPlan.estimated_cpu_millis / 1000).toFixed(2),
                              })}
                            </span>
                            <button
                              type="button"
                              onClick={() => setShowSmartPreviewYaml((prev) => !prev)}
                              className="text-emerald-700 underline"
                            >
                              {t("wizardTogglePreviewYaml")}
                            </button>
                          </div>
                          {smartPlan.detected_frameworks.length > 0 && (
                            <p className="text-emerald-800">
                              {t("wizardDetectedFrameworks", {
                                frameworks: smartPlan.detected_frameworks.join(", "),
                              })}
                            </p>
                          )}
                          {smartPlan.advisories.map((adv, idx) => (
                            <div
                              key={`${adv.code}-${idx}`}
                              className={`rounded px-2 py-1 ${
                                adv.severity === "blocked_os"
                                  ? "border border-rose-200 bg-rose-50 text-rose-900"
                                  : adv.severity === "warn"
                                    ? "border border-amber-200 bg-amber-50 text-amber-900"
                                    : "border border-slate-200 bg-white text-slate-700"
                              }`}
                            >
                              <code className="mr-1 font-mono text-[10px]">{adv.code}</code>
                              {adv.message}
                            </div>
                          ))}
                          {showSmartPreviewYaml && (
                            <div className="space-y-1.5">
                              <pre className="max-h-36 overflow-auto rounded bg-slate-900 p-2 font-mono text-[10px] text-slate-100">
                                {smartPlan.workspace_toml}
                              </pre>
                              {smartPlan.compose_yml && (
                                <pre className="max-h-36 overflow-auto rounded bg-slate-900 p-2 font-mono text-[10px] text-emerald-200">
                                  {smartPlan.compose_yml}
                                </pre>
                              )}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  )}

                  <button
                    type="button"
                    disabled={wizardBusy}
                    onClick={() => void handleInitBlank()}
                    className="w-full rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50"
                  >
                    {wizardBusy
                      ? "..."
                      : hasSmartRules
                        ? t("wizardCreateSmartBtn")
                        : t("wizardCreateBlankBtn")}
                  </button>
                </div>
              )}

              {templateMode === "git" && (
                <div className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-3.5">
                  <p className="text-slate-600">{t("wizardGitHint")}</p>
                  <p className="rounded-lg border border-amber-200 bg-amber-50/70 px-2.5 py-1.5 text-[11px] text-amber-900">
                    {t("wizardSourceOverridesNote")}
                  </p>
                  {([
                    ["wizardGitUrl", gitUrl, setGitUrl],
                    ["wizardGitBranch", gitBranch, setGitBranch],
                    ["wizardGitBase", gitBaseDir, setGitBaseDir],
                  ] as const).map(([label, value, setValue]) => (
                    <label key={label} className="block space-y-1">
                      <span className="font-medium">{t(label)}</span>
                      <input
                        type={label === "wizardGitUrl" ? "url" : "text"}
                        value={value}
                        disabled={wizardBusy}
                        onChange={(event) => {
                          setValue(event.target.value);
                          setGitPreview(null);
                        }}
                        className="w-full rounded-lg border border-slate-200 bg-white p-2"
                      />
                    </label>
                  ))}
                  {gitPreview && <GitDetectionDetails report={gitPreview} />}
                  <div className="flex flex-wrap gap-2">
                    <button type="button" disabled={wizardBusy || !gitUrl.trim()}
                      onClick={() => void handleGitScan(false)}
                      className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-medium disabled:opacity-50">
                      {t("wizardGitScan")}
                    </button>
                    <button type="button" disabled={wizardBusy || !gitPreview}
                      onClick={() => void handleGitScan(true)}
                      className="rounded-lg bg-slate-900 px-3 py-2 font-medium text-white disabled:opacity-50">
                      {t(gitPreview && (!gitPreview.clone_ok || !gitPreview.scan_ok) ? "wizardGitRecover" : "wizardGitImport")}
                    </button>
                  </div>
                  {wizardBusy && <p role="status">{t("wizardGitBusy")}</p>}
                </div>
              )}

              {/* Mode: Official Free Templates */}
              {templateMode === "official" && (
                <div className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-3.5">
                  <p className="text-slate-600">{t("wizardModeOfficialDesc")}</p>

                  {/* Category Filter Pills + Optional Cloud Official Refresh */}
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="space-y-1.5">
                      <div className="flex flex-wrap gap-1.5">
                        <button
                          type="button"
                          onClick={() => {
                            setOfficialPrimaryFilter("all");
                            setOfficialCategoryFilter("all");
                          }}
                          className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
                            officialPrimaryFilter === "all"
                              ? "bg-emerald-600 text-white"
                              : "bg-white text-slate-600 hover:bg-slate-100"
                          }`}
                        >
                          {t("wizardCategoryAll")}
                        </button>
                        {TEMPLATE_CATEGORY_TAXONOMY.map((group) => (
                          <button
                            key={group.id}
                            type="button"
                            onClick={() => {
                              setOfficialPrimaryFilter(group.id);
                              setOfficialCategoryFilter("all");
                            }}
                            className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
                              officialPrimaryFilter === group.id
                                ? "bg-emerald-600 text-white"
                                : "bg-white text-slate-600 hover:bg-slate-100"
                            }`}
                          >
                            {t(group.labelKey)}
                          </button>
                        ))}
                      </div>
                      {officialPrimaryFilter !== "all" && (
                        <div className="flex flex-wrap gap-1">
                          <button
                            type="button"
                            onClick={() => setOfficialCategoryFilter("all")}
                            className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                              officialCategoryFilter === "all"
                                ? "bg-slate-900 text-white"
                                : "bg-white text-slate-600 hover:bg-slate-100"
                            }`}
                          >
                            {t("templatesSubCategoryAll")}
                          </button>
                          {getPrimaryCategoryGroup(officialPrimaryFilter).subcategories.map((sub) => (
                            <button
                              key={sub.id}
                              type="button"
                              onClick={() => setOfficialCategoryFilter(sub.id)}
                              className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                                officialCategoryFilter === sub.id
                                  ? "bg-slate-900 text-white"
                                  : "bg-white text-slate-600 hover:bg-slate-100"
                              }`}
                            >
                              {t(sub.labelKey)}
                            </button>
                          ))}
                        </div>
                      )}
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
                      {(() => {
                        const cloudCards = visibleCloudOfficial.map((tpl) => (
                          <CloudTemplateWizardCard
                            key={tpl.id}
                            tpl={tpl}
                            isOfficial
                            pinned={pinnedTemplateId === tpl.id}
                            preview={cloudPreviewById[tpl.id] ?? null}
                            previewLoading={cloudPreviewLoadingId === tpl.id}
                            answers={cloudWizardAnswersById[tpl.id] ?? {}}
                            onChangeAnswer={(k, v) =>
                              setCloudWizardAnswersById((prev) => ({
                                ...prev,
                                [tpl.id]: { ...(prev[tpl.id] ?? {}), [k]: v },
                              }))
                            }
                            onPreview={(item) => void handlePreviewCloudTemplate(item)}
                            onInstall={handleInstallCloudTemplate}
                          />
                        ));
                        const builtinCards = visibleBuiltinOfficial.map((tpl) => {
                          const cat = resolveCategoryLabelKeys(tpl.primary_category, tpl.category);
                          const isPinned = pinnedTemplateId === tpl.template_id;
                          const cloudNewer = findNewerCloudOfficialTemplate(tpl, cloudOfficialTpls);
                          return (
                            <div
                              key={tpl.template_id}
                              data-testid={
                                isPinned ? `wizard-pinned-card-${tpl.template_id}` : undefined
                              }
                              className={`flex flex-col justify-between gap-2 rounded-xl border bg-white p-3 sm:flex-row sm:items-center ${
                                isPinned
                                  ? "border-emerald-500 ring-2 ring-emerald-200"
                                  : "border-slate-200"
                              }`}
                            >
                              <div className="min-w-0 flex-1">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="font-semibold text-slate-900">{tpl.name}</span>
                                  {isPinned && (
                                    <span className="rounded bg-emerald-600 px-1.5 py-0.5 text-[10px] font-semibold text-white">
                                      {t("wizardPinnedFromMarketBadge")}
                                    </span>
                                  )}
                                  <span className="rounded bg-emerald-100 px-1.5 py-0.5 text-[10px] font-medium text-emerald-800">
                                    {t(cat.primaryKey)}
                                    {cat.subKey ? ` · ${t(cat.subKey)}` : ` · ${cat.subId}`}
                                  </span>
                                  <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-600">
                                    {t("wizardBuiltinBadge")} · v{tpl.version}
                                  </span>
                                  {cloudNewer && (
                                    <span className="rounded bg-sky-100 px-1.5 py-0.5 text-[10px] font-medium text-sky-800">
                                      {t("cloudOfficialNewerBadge", {
                                        version: cloudNewer.latest_version,
                                      })}
                                    </span>
                                  )}
                                </div>
                                <p className="mt-1 text-[11px] text-slate-600">{tpl.description}</p>
                              </div>
                              <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                                {cloudNewer && (
                                  <button
                                    type="button"
                                    disabled={wizardBusy}
                                    data-testid={`wizard-use-cloud-official-upgrade-${tpl.template_id}`}
                                    onClick={() => {
                                      setPinnedTemplateId(cloudNewer.id);
                                      if (cloudPreviewById[cloudNewer.id]) {
                                        handleInstallCloudTemplate(cloudNewer);
                                      } else {
                                        void handlePreviewCloudTemplate(cloudNewer);
                                      }
                                    }}
                                    className="rounded-lg bg-sky-700 px-2.5 py-1.5 font-medium text-white hover:bg-sky-800 disabled:opacity-50"
                                  >
                                    {t("cloudOfficialUseLatestBtn")}
                                  </button>
                                )}
                                <button
                                  type="button"
                                  disabled={wizardBusy}
                                  data-testid={`wizard-use-builtin-${tpl.template_id}`}
                                  onClick={() => void handleUseBuiltinOfficial(tpl)}
                                  className="rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
                                >
                                  {t("wizardUseOfficialBuiltinBtn")}
                                </button>
                              </div>
                            </div>
                          );
                        });
                        const cloudPinned = Boolean(
                          pinnedTemplateId &&
                            visibleCloudOfficial.some((item) => item.id === pinnedTemplateId)
                        );
                        return cloudPinned ? [...cloudCards, ...builtinCards] : [...builtinCards, ...cloudCards];
                      })()}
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
                    <select
                      value={cloudPrimaryFilter}
                      onChange={(e) => {
                        setCloudPrimaryFilter(e.target.value);
                        setCloudCategoryFilter("all");
                      }}
                      aria-label={t("templatesPrimaryFilterLabel")}
                      className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
                    >
                      <option value="all">{t("wizardCategoryAll")}</option>
                      {TEMPLATE_CATEGORY_TAXONOMY.map((g) => (
                        <option key={g.id} value={g.id}>
                          {t(g.labelKey)}
                        </option>
                      ))}
                    </select>
                    <select
                      value={cloudCategoryFilter}
                      onChange={(e) => setCloudCategoryFilter(e.target.value)}
                      aria-label={t("templatesSubFilterLabel")}
                      className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
                    >
                      <option value="all">{t("templatesSubCategoryAll")}</option>
                      {(cloudPrimaryFilter === "all"
                        ? TEMPLATE_CATEGORY_TAXONOMY.flatMap((g) => g.subcategories)
                        : getPrimaryCategoryGroup(cloudPrimaryFilter).subcategories
                      ).map((sub) => (
                        <option key={sub.id} value={sub.id}>
                          {t(sub.labelKey)}
                        </option>
                      ))}
                    </select>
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
                        <CloudTemplateWizardCard
                          key={tpl.id}
                          tpl={tpl}
                          pinned={pinnedTemplateId === tpl.id}
                          preview={cloudPreviewById[tpl.id] ?? null}
                          previewLoading={cloudPreviewLoadingId === tpl.id}
                          answers={cloudWizardAnswersById[tpl.id] ?? {}}
                          onChangeAnswer={(k, v) =>
                            setCloudWizardAnswersById((prev) => ({
                              ...prev,
                              [tpl.id]: { ...(prev[tpl.id] ?? {}), [k]: v },
                            }))
                          }
                          onPreview={(item) => void handlePreviewCloudTemplate(item)}
                          onInstall={handleInstallCloudTemplate}
                        />
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* Mode: Local .tplpkg */}
              {templateMode === "local" && (
                <div className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-3.5">
                  <p className="text-slate-600">{t("wizardModeLocalDesc")}</p>
                  <p className="rounded-lg border border-amber-200 bg-amber-50/70 px-2.5 py-1.5 text-[11px] text-amber-900">
                    {t("wizardSourceOverridesNote")}
                  </p>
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
                        data-testid="wizard-local-browse-btn"
                        onClick={async () => {
                          const picked = await pickFile();
                          if (picked) {
                            setLocalTplPath(picked);
                            setLocalTplPreview(null);
                            setLocalWizardAnswers({});
                          }
                        }}
                        className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-medium hover:bg-slate-100"
                      >
                        {t("wizardBrowseFileBtn")}
                      </button>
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

              {briefSummary && (
                <div
                  className="rounded-xl border border-emerald-200 bg-emerald-50/40 p-3"
                  data-testid="overview-one-pager"
                >
                  <div className="mb-1 text-[11px] font-semibold text-emerald-900">
                    {t("overviewOnePagerTitle")}
                  </div>
                  <pre className="whitespace-pre-wrap font-mono text-[11px] text-emerald-950">
                    {briefSummary}
                  </pre>
                </div>
              )}
              {showRawBrief && briefRawJson && (
                <pre className="max-h-48 overflow-auto rounded-xl bg-slate-900 p-3 font-mono text-[11px] text-slate-100">
                  {briefRawJson}
                </pre>
              )}
            </div>
          ) : briefSummary ? (
            <div
              className="rounded-xl border border-emerald-200 bg-emerald-50/40 p-3"
              data-testid="overview-one-pager"
            >
              <div className="mb-1 text-[11px] font-semibold text-emerald-900">
                {t("overviewOnePagerTitle")}
              </div>
              <pre className="whitespace-pre-wrap font-mono text-[11px] text-emerald-950">
                {briefSummary}
              </pre>
            </div>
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
            <div
              data-testid="overview-decision-create"
              className="space-y-1.5 rounded-xl border border-amber-100 bg-amber-50/40 p-2.5"
            >
              <div className="text-[11px] font-semibold text-amber-900">
                {t("overviewDecisionCreateTitle")}
              </div>
              <input
                value={newDecisionQuestion}
                onChange={(e) => setNewDecisionQuestion(e.target.value)}
                placeholder={t("overviewDecisionQuestionPlaceholder")}
                className="w-full rounded border border-amber-200 bg-white px-2 py-1 text-[11px]"
              />
              <input
                value={newDecisionContext}
                onChange={(e) => setNewDecisionContext(e.target.value)}
                placeholder={t("overviewDecisionContextPlaceholder")}
                className="w-full rounded border border-amber-200 bg-white px-2 py-1 text-[11px]"
              />
              <button
                type="button"
                disabled={creatingDecision || !newDecisionQuestion.trim()}
                onClick={() => void handleCreateDecision()}
                className="rounded bg-amber-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-amber-700 disabled:opacity-50"
              >
                {t("overviewDecisionCreateBtn")}
              </button>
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

          {/* Project docs / assets */}
          <div
            data-testid="overview-assets-panel"
            className="mt-4 space-y-2 border-t border-slate-100 pt-3"
          >
            <div className="flex items-center justify-between text-xs font-semibold text-slate-700">
              <span className="flex items-center gap-1.5">
                <FileText className="h-4 w-4 text-sky-600" />
                {t("overviewAssetsTitle")}
              </span>
              {assetFeedback && (
                <span
                  className={`font-normal ${
                    assetFeedbackTone === "ok"
                      ? "text-emerald-700"
                      : assetFeedbackTone === "conflict"
                        ? "text-amber-800"
                        : "text-rose-700"
                  }`}
                >
                  {assetFeedback}
                </span>
              )}
            </div>
            {(briefData?.project_asset_files?.length ?? 0) === 0 ? (
              <p className="text-[11px] text-slate-400">{t("overviewAssetsEmpty")}</p>
            ) : (
              <ul className="max-h-28 space-y-0.5 overflow-y-auto rounded-lg border border-slate-100 bg-slate-50 px-2.5 py-2 font-mono text-[10px] text-slate-700">
                {(briefData?.project_asset_files ?? []).map((path) => (
                  <li key={path}>{path}</li>
                ))}
              </ul>
            )}
            <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-4">
              <label className="text-[10px] text-slate-500 sm:col-span-1">
                {t("overviewAssetTypeLabel")}
                <select
                  value={assetType}
                  onChange={(e) => {
                    setAssetType(
                      e.target.value as "doc" | "requirement" | "knowledge" | "run_manifest"
                    );
                    setAssetBaselineSha(null);
                  }}
                  className="mt-0.5 w-full rounded border border-slate-200 bg-white px-2 py-1 text-[11px]"
                >
                  <option value="doc">doc</option>
                  <option value="requirement">requirement</option>
                  <option value="knowledge">knowledge</option>
                  <option value="run_manifest">run_manifest</option>
                </select>
              </label>
              <input
                value={assetId}
                onChange={(e) => {
                  setAssetId(e.target.value);
                  setAssetBaselineSha(null);
                }}
                placeholder={t("overviewAssetIdPlaceholder")}
                className="rounded border border-slate-200 px-2 py-1 font-mono text-[11px] sm:col-span-1"
              />
              <input
                value={assetTitle}
                onChange={(e) => setAssetTitle(e.target.value)}
                placeholder={t("overviewAssetTitlePlaceholder")}
                className="rounded border border-slate-200 px-2 py-1 text-[11px] sm:col-span-2"
              />
            </div>
            <textarea
              value={assetContent}
              onChange={(e) => setAssetContent(e.target.value)}
              placeholder={t("overviewAssetContentPlaceholder")}
              rows={3}
              className="w-full rounded border border-slate-200 px-2 py-1 text-[11px]"
            />
            <p
              data-testid="overview-asset-baseline-hint"
              className="text-[10px] leading-relaxed text-slate-500"
            >
              {t("overviewAssetBaselineHint")}
              {assetBaselineSha
                ? ` · baseline ${assetBaselineSha.slice(0, 12)}…`
                : ""}
            </p>
            <button
              type="button"
              disabled={savingAsset || !assetId.trim()}
              onClick={() => void handleSaveAsset()}
              className="rounded bg-sky-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-sky-700 disabled:opacity-50"
            >
              {t("overviewAssetSaveBtn")}
            </button>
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
