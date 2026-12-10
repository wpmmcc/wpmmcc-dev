import { useEffect, useMemo, useState } from "react";
import {
  Archive,
  Cloud,
  ExternalLink,
  FolderGit2,
  FolderPlus,
  PackageCheck,
  Play,
  RefreshCw,
  Sparkles,
  Square,
  Trash2,
} from "lucide-react";
import WorkspaceSafetyTab from "../components/WorkspaceSafetyTab";
import { useI18n } from "../i18n";
import {
  dispatch,
  findNewerCloudOfficialTemplate,
  hasUiBridge,
  isTauriRuntime,
  type CloudTemplateItemDto,
  type OfficialTemplateSummaryDto,
  type ProfileRuntimeInfo,
  type WizardTemplatePrefill,
} from "../services/bridge";
import TipBanner from "../shell/TipBanner";
import { Button } from "../shell/primitives";
import {
  classifyFailureDetail,
  isGoldenDemoTemplate,
} from "../utils/recoveryCta";
import {
  getPrimaryCategoryGroup,
  resolveCategoryLabelKeys,
  TEMPLATE_CATEGORY_TAXONOMY,
} from "../utils/templateTaxonomy";

interface ActiveDemoState {
  templateId: string;
  demoRunId: string;
  status: string;
  previewUrl: string | null;
  stageTimeline: string[];
  statusDetail: string | null;
  failureStage: string | null;
  recoveryAction: string | null;
  recoveryHint: string | null;
}

interface Props {
  projectDir: string;
  refreshToken: number;
  profileInfo: ProfileRuntimeInfo | null;
  onSelectProjectDir: (dir: string) => void;
  onProjectsChanged: () => void;
  onOpenWizard: () => void;
  onUseTemplateInWizard?: (prefill: WizardTemplatePrefill) => void;
  onNavigateToSafety?: () => void;
}

export default function TemplatesView({
  projectDir,
  refreshToken,
  profileInfo,
  onSelectProjectDir,
  onProjectsChanged,
  onOpenWizard,
  onUseTemplateInWizard,
  onNavigateToSafety,
}: Props) {
  const { t } = useI18n();
  const hasProjectDir = projectDir.trim().length > 0;

  const [primaryFilter, setPrimaryFilter] = useState<string>("all");
  const [subFilter, setSubFilter] = useState<string>("all");
  const [officialTpls, setOfficialTpls] = useState<OfficialTemplateSummaryDto[]>([]);
  const [cloudTpls, setCloudTpls] = useState<CloudTemplateItemDto[]>([]);
  const [cloudApiUrl, setCloudApiUrl] = useState("https://api.wpmmcc.dev");
  const [loadingCloud, setLoadingCloud] = useState(false);
  const [demoBusyId, setDemoBusyId] = useState<string | null>(null);
  const [demoNote, setDemoNote] = useState<string | null>(null);
  const [activeDemo, setActiveDemo] = useState<ActiveDemoState | null>(null);
  const [promoteDir, setPromoteDir] = useState("");
  const [promoteName, setPromoteName] = useState("");

  const isDemoTagged = (tpl: OfficialTemplateSummaryDto) =>
    Array.isArray(tpl.tags) && tpl.tags.some((tag) => tag.toLowerCase() === "demo");

  const applyDemoReport = (templateId: string, rec: Record<string, unknown>) => {
    const id = String(rec.demo_run_id ?? templateId);
    const status = String(rec.status ?? "");
    const detail = (rec.status_detail as string | null | undefined) ?? null;
    const previewUrl = (rec.preview_url as string | null | undefined) ?? null;
    const timeline = Array.isArray(rec.stage_timeline)
      ? (rec.stage_timeline as string[])
      : [];
    let failureStage = (rec.failure_stage as string | null | undefined) ?? null;
    let recoveryAction = (rec.recovery_action as string | null | undefined) ?? null;
    let recoveryHint = (rec.recovery_hint as string | null | undefined) ?? null;
    if ((!failureStage || !recoveryAction) && detail) {
      const cta = classifyFailureDetail(detail);
      failureStage = failureStage ?? cta.stage;
      recoveryAction = recoveryAction ?? cta.action;
      recoveryHint = recoveryHint ?? t(cta.hintKey);
    }
    setActiveDemo({
      templateId,
      demoRunId: id,
      status,
      previewUrl,
      stageTimeline: timeline,
      statusDetail: detail,
      failureStage,
      recoveryAction,
      recoveryHint,
    });
    if (status === "ready" && previewUrl) {
      setDemoNote(t("templatesRunDemoReadyWithPreview", { id, url: previewUrl }));
    } else if (status === "ready") {
      setDemoNote(t("templatesRunDemoReady", { id }));
    } else if (status === "blocked") {
      setDemoNote(
        t("templatesRunDemoBlocked", { id, detail: detail ?? "engine unavailable" }),
      );
    } else if (status === "failed") {
      setDemoNote(t("templatesRunDemoEnvFailed", { id, detail: detail ?? "unknown" }));
    } else {
      setDemoNote(t("templatesRunDemoReady", { id }));
    }
  };

  const handleRunDemo = async (templateId: string) => {
    setDemoBusyId(templateId);
    setDemoNote(t("templatesRunDemoStagePrepare"));
    setActiveDemo({
      templateId,
      demoRunId: "",
      status: "starting",
      previewUrl: null,
      stageTimeline: ["prepare"],
      statusDetail: null,
      failureStage: null,
      recoveryAction: null,
      recoveryHint: null,
    });
    try {
      const res = await dispatch(null, {
        command: "template_demo_run",
        params: { template_id: templateId },
      });
      if (res.ok && res.data && typeof res.data === "object") {
        applyDemoReport(templateId, res.data as Record<string, unknown>);
      } else {
        const message = res.error?.message ?? "unknown";
        const cta = classifyFailureDetail(message);
        setDemoNote(t("templatesRunDemoFailed", { message }));
        setActiveDemo({
          templateId,
          demoRunId: "",
          status: "failed",
          previewUrl: null,
          stageTimeline: ["prepare"],
          statusDetail: message,
          failureStage: cta.stage,
          recoveryAction: cta.action,
          recoveryHint: t(cta.hintKey),
        });
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const cta = classifyFailureDetail(message);
      setDemoNote(t("templatesRunDemoFailed", { message }));
      setActiveDemo({
        templateId,
        demoRunId: "",
        status: "failed",
        previewUrl: null,
        stageTimeline: ["prepare"],
        statusDetail: message,
        failureStage: cta.stage,
        recoveryAction: cta.action,
        recoveryHint: t(cta.hintKey),
      });
    } finally {
      setDemoBusyId(null);
    }
  };

  const handleStopDemo = async (purge: boolean) => {
    if (!activeDemo?.demoRunId) return;
    setDemoBusyId(activeDemo.templateId);
    try {
      const res = await dispatch(null, {
        command: "template_demo_stop",
        params: { demo_run_id: activeDemo.demoRunId, purge },
      });
      if (res.ok) {
        setDemoNote(
          purge
            ? t("templatesDemoPurged", { id: activeDemo.demoRunId })
            : t("templatesDemoStopped", { id: activeDemo.demoRunId }),
        );
        setActiveDemo(null);
      } else {
        setDemoNote(
          t("templatesRunDemoFailed", {
            message: res.error?.message ?? "stop failed",
          }),
        );
      }
    } catch (err) {
      setDemoNote(
        t("templatesRunDemoFailed", {
          message: err instanceof Error ? err.message : String(err),
        }),
      );
    } finally {
      setDemoBusyId(null);
    }
  };

  const handlePromoteDemo = async () => {
    if (!activeDemo?.demoRunId || !promoteDir.trim() || !promoteName.trim()) {
      setDemoNote(t("templatesDemoPromoteNeedFields"));
      return;
    }
    setDemoBusyId(activeDemo.templateId);
    try {
      const res = await dispatch(null, {
        command: "template_demo_promote",
        params: {
          demo_run_id: activeDemo.demoRunId,
          dest_dir: promoteDir.trim(),
          project_name: promoteName.trim(),
          overwrite: false,
        },
      });
      if (res.ok) {
        setDemoNote(
          t("templatesDemoPromoted", {
            id: activeDemo.demoRunId,
            name: promoteName.trim(),
          }),
        );
        onProjectsChanged();
        if (promoteDir.trim()) onSelectProjectDir(promoteDir.trim());
      } else {
        setDemoNote(
          t("templatesRunDemoFailed", {
            message: res.error?.message ?? "promote failed",
          }),
        );
      }
    } catch (err) {
      setDemoNote(
        t("templatesRunDemoFailed", {
          message: err instanceof Error ? err.message : String(err),
        }),
      );
    } finally {
      setDemoBusyId(null);
    }
  };

  const launchWizard = (prefill: WizardTemplatePrefill) => {
    if (onUseTemplateInWizard) {
      onUseTemplateInWizard(prefill);
    } else {
      onOpenWizard();
    }
  };

  useEffect(() => {
    let cancelled = false;
    void dispatch(null, {
      command: "template_catalog_official",
    })
      .then((res) => {
        if (cancelled) return;
        if (res.ok && res.data && typeof res.data === "object") {
          const rec = res.data as { templates?: OfficialTemplateSummaryDto[] };
          if (Array.isArray(rec.templates)) {
            setOfficialTpls(rec.templates);
          }
        }
      })
      .catch(() => {});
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
          if (res.ok && res.data && typeof res.data === "object") {
            const rec = res.data as { templates?: CloudTemplateItemDto[] };
            if (Array.isArray(rec.templates) && rec.templates.length > 0) {
              setCloudTpls(rec.templates);
            }
          }
        })
        .catch(() => {});
    }
    return () => {
      cancelled = true;
    };
  }, [refreshToken]);

  const handleLoadCloudMarket = async () => {
    setLoadingCloud(true);
    try {
      const res = await dispatch(null, {
        command: "cloud_templates_list",
        params: {
          api_base_url: cloudApiUrl.trim() || null,
          profile: null,
          primary_category: primaryFilter === "all" ? null : primaryFilter,
          category: subFilter === "all" ? null : subFilter,
          source: null,
        },
      });
      if (res.ok && res.data && typeof res.data === "object") {
        const rec = res.data as { templates?: CloudTemplateItemDto[] };
        setCloudTpls(Array.isArray(rec.templates) ? rec.templates : []);
      }
    } catch {
      // Ignore network/offline errors cleanly in marketplace preview.
    } finally {
      setLoadingCloud(false);
    }
  };

  const activeGroup = useMemo(
    () => (primaryFilter === "all" ? null : getPrimaryCategoryGroup(primaryFilter)),
    [primaryFilter]
  );

  const matchesCategory = (primaryCat?: string | null, leafCat?: string | null) => {
    const resolved = resolveCategoryLabelKeys(primaryCat, leafCat);
    if (primaryFilter !== "all" && resolved.primaryId !== primaryFilter) {
      return false;
    }
    if (subFilter !== "all" && resolved.subId !== subFilter) {
      return false;
    }
    return true;
  };

  const visibleOfficial = useMemo(
    () => officialTpls.filter((tpl) => matchesCategory(tpl.primary_category, tpl.category)),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [officialTpls, primaryFilter, subFilter]
  );

  const visibleCloud = useMemo(
    () => cloudTpls.filter((tpl) => matchesCategory(tpl.primary_category, tpl.category)),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [cloudTpls, primaryFilter, subFilter]
  );

  return (
    <div className="space-y-4">
      <p
        className="rounded-lg border border-amber-200 bg-amber-50/70 px-3 py-2 text-[11px] text-amber-950"
        data-testid="templates-author-mock-hint"
      >
        {t("templatesAuthorMockHint")}
      </p>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="min-w-0 flex-1">
          <h2 className="text-base font-semibold text-ink-900">{t("templatesMarketHeading")}</h2>
          <p className="text-xs text-ink-600">{t("templatesMarketDesc")}</p>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            onClick={() => launchWizard({ mode: "local" })}
            data-testid="templates-import-local-btn"
          >
            <Archive className="h-3.5 w-3.5" />
            <span>{t("templatesImportLocalInWizardBtn")}</span>
          </Button>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => launchWizard({ mode: "git" })}
            data-testid="templates-import-git-btn"
          >
            <FolderGit2 className="h-3.5 w-3.5" />
            <span>{t("templatesImportGitInWizardBtn")}</span>
          </Button>
          {hasProjectDir && onNavigateToSafety && (
            <Button variant="secondary" size="sm" onClick={onNavigateToSafety}>
              <PackageCheck className="h-3.5 w-3.5" />
              <span>{t("templatesPackCurrentBtn")}</span>
            </Button>
          )}
          <Button variant="primary" size="sm" onClick={onOpenWizard}>
            <FolderPlus className="h-3.5 w-3.5" />
            <span>{t("shellCtaOpenWizard")}</span>
          </Button>
        </div>
      </div>

      {/* Two-Tier Category Taxonomy Filter Bar */}
      <section className="space-y-2.5 rounded-2xl border border-slate-200 bg-white p-4 shadow-sm">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="mr-1 text-[11px] font-semibold text-slate-600">
            {t("templatesPrimaryFilterLabel")}:
          </span>
          <button
            type="button"
            data-testid="tpl-l1-filter-all"
            onClick={() => {
              setPrimaryFilter("all");
              setSubFilter("all");
            }}
            className={`rounded-full px-2.5 py-1 text-xs font-medium ${
              primaryFilter === "all"
                ? "bg-slate-900 text-white"
                : "border border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100"
            }`}
          >
            {t("wizardCategoryAll")}
          </button>
          {TEMPLATE_CATEGORY_TAXONOMY.map((group) => (
            <button
              key={group.id}
              type="button"
              data-testid={`tpl-l1-filter-${group.id}`}
              onClick={() => {
                setPrimaryFilter(group.id);
                setSubFilter("all");
              }}
              className={`rounded-full px-2.5 py-1 text-xs font-medium ${
                primaryFilter === group.id
                  ? "bg-slate-900 text-white"
                  : "border border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100"
              }`}
            >
              {t(group.labelKey)}
            </button>
          ))}
        </div>

        {activeGroup && (
          <div className="flex flex-wrap items-center gap-1.5 border-t border-slate-100 pt-2">
            <span className="mr-1 text-[11px] font-semibold text-slate-600">
              {t("templatesSubFilterLabel")}:
            </span>
            <button
              type="button"
              data-testid="tpl-l2-filter-all"
              onClick={() => setSubFilter("all")}
              className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                subFilter === "all"
                  ? "bg-indigo-600 text-white"
                  : "border border-slate-200 bg-white text-slate-600 hover:bg-slate-50"
              }`}
            >
              {t("templatesSubCategoryAll")}
            </button>
            {activeGroup.subcategories.map((sub) => (
              <button
                key={sub.id}
                type="button"
                data-testid={`tpl-l2-filter-${sub.id}`}
                onClick={() => setSubFilter(sub.id)}
                className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                  subFilter === sub.id
                    ? "bg-indigo-600 text-white"
                    : "border border-slate-200 bg-white text-slate-600 hover:bg-slate-50"
                }`}
              >
                {t(sub.labelKey)} ({sub.id})
              </button>
            ))}
          </div>
        )}

        {/* Official Marketplace Grid */}
        <div className="grid grid-cols-1 gap-2.5 pt-2 md:grid-cols-2 lg:grid-cols-3">
          {visibleOfficial.map((tpl) => {
            const cat = resolveCategoryLabelKeys(tpl.primary_category, tpl.category);
            const cloudNewer = findNewerCloudOfficialTemplate(tpl, cloudTpls);
            return (
              <div
                key={tpl.template_id}
                data-testid={`marketplace-official-card-${tpl.template_id}`}
                className="flex flex-col justify-between gap-2 rounded-xl border border-slate-200 bg-slate-50/70 p-3 text-xs"
              >
                <div className="space-y-1.5">
                  <div className="flex items-start justify-between gap-2">
                    <div className="font-semibold text-slate-900">{tpl.name}</div>
                    <span className="shrink-0 rounded-full bg-emerald-100 px-2 py-0.5 text-[10px] font-medium text-emerald-800">
                      <Sparkles className="mr-0.5 inline h-2.5 w-2.5" />
                      {t("wizardBuiltinBadge")}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-1 text-[10px]">
                    <span className="rounded bg-violet-100 px-1.5 py-0.5 font-medium text-violet-800">
                      {t(cat.primaryKey)}
                      {cat.subKey ? ` · ${t(cat.subKey)}` : ` · ${cat.subId}`}
                    </span>
                    <span className="rounded bg-slate-200 px-1.5 py-0.5 font-mono text-slate-700">
                      {tpl.profile} · v{tpl.version}
                    </span>
                    {isGoldenDemoTemplate(tpl.template_id) && (
                      <span
                        className="rounded bg-amber-100 px-1.5 py-0.5 font-medium text-amber-900"
                        data-testid={`golden-path-badge-${tpl.template_id}`}
                      >
                        {t("templatesGoldenPathBadge")}
                      </span>
                    )}
                    {cloudNewer && (
                      <span className="rounded bg-sky-100 px-1.5 py-0.5 font-medium text-sky-800">
                        {t("cloudOfficialNewerBadge", { version: cloudNewer.latest_version })}
                      </span>
                    )}
                  </div>
                  <p className="line-clamp-2 text-[11px] text-slate-600">{tpl.description}</p>
                  {isGoldenDemoTemplate(tpl.template_id) && (
                    <p className="text-[10px] text-amber-800">{t("templatesGoldenPathHint")}</p>
                  )}
                </div>
                <div className="flex flex-col gap-1.5">
                  {isDemoTagged(tpl) && (
                    <button
                      type="button"
                      data-testid={`run-demo-${tpl.template_id}`}
                      disabled={demoBusyId === tpl.template_id}
                      onClick={() => void handleRunDemo(tpl.template_id)}
                      className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-1.5 font-medium text-emerald-900 hover:bg-emerald-100 disabled:opacity-50"
                    >
                      <Play className="h-3.5 w-3.5" />
                      <span>
                        {demoBusyId === tpl.template_id
                          ? t("templatesRunDemoRunning")
                          : t("templatesRunDemoBtn")}
                      </span>
                    </button>
                  )}
                  {cloudNewer ? (
                    <button
                      type="button"
                      data-testid={`use-cloud-official-upgrade-${tpl.template_id}`}
                      onClick={() =>
                        launchWizard({
                          mode: "official",
                          profile: cloudNewer.profile,
                          primaryCategory: cloudNewer.primary_category ?? cat.primaryId,
                          category: cloudNewer.category ?? cat.subId,
                          cloudTemplateId: cloudNewer.id,
                          cloudApiUrl: cloudApiUrl.trim(),
                          cloudTemplateItem: cloudNewer,
                        })
                      }
                      className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-sky-700 px-3 py-1.5 font-medium text-white hover:bg-sky-800"
                    >
                      <Cloud className="h-3.5 w-3.5" />
                      <span>{t("cloudOfficialUseLatestBtn")} (v{cloudNewer.latest_version})</span>
                    </button>
                  ) : (
                    <button
                      type="button"
                      data-testid={`use-template-wizard-${tpl.template_id}`}
                      onClick={() =>
                        launchWizard({
                          mode: "official",
                          profile: tpl.profile,
                          primaryCategory: tpl.primary_category ?? cat.primaryId,
                          category: tpl.category ?? cat.subId,
                          officialTemplateId: tpl.template_id,
                        })
                      }
                      className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
                    >
                      <FolderPlus className="h-3.5 w-3.5" />
                      <span>{t("templatesUseInWizardBtn")}</span>
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
        {(demoNote || activeDemo) && (
          <div
            className="space-y-2 rounded-xl border border-slate-200 bg-white p-3 text-[11px] text-slate-700"
            data-testid="templates-demo-panel"
          >
            {demoNote && (
              <p data-testid="templates-demo-note">{demoNote}</p>
            )}
            {activeDemo && (
              <>
                <div
                  className="flex flex-wrap gap-1.5"
                  data-testid="templates-demo-stages"
                >
                  {["prepare", "up", "health", "preview"].map((stage) => {
                    const done = activeDemo.stageTimeline.includes(stage);
                    const current =
                      !done &&
                      activeDemo.status === "starting" &&
                      stage === "up";
                    return (
                      <span
                        key={stage}
                        data-testid={`templates-demo-stage-${stage}`}
                        className={`rounded-full px-2 py-0.5 font-medium ${
                          done
                            ? "bg-emerald-100 text-emerald-800"
                            : current
                              ? "bg-amber-100 text-amber-900"
                              : "bg-slate-100 text-slate-500"
                        }`}
                      >
                        {t(`templatesDemoStage_${stage}` as "templatesDemoStage_prepare")}
                      </span>
                    );
                  })}
                </div>
                {activeDemo.failureStage && (
                  <div
                    className="rounded-lg border border-amber-200 bg-amber-50 px-2.5 py-2 text-amber-950"
                    data-testid="templates-demo-recovery"
                  >
                    <div className="font-semibold">
                      {t("templatesDemoFailureStage")}: {activeDemo.failureStage}
                      {activeDemo.recoveryAction
                        ? ` · ${activeDemo.recoveryAction}`
                        : ""}
                    </div>
                    {activeDemo.recoveryHint && <p className="mt-1">{activeDemo.recoveryHint}</p>}
                    {activeDemo.statusDetail && (
                      <p className="mt-1 text-amber-800/80">{activeDemo.statusDetail}</p>
                    )}
                  </div>
                )}
                <div className="flex flex-wrap gap-2">
                  {activeDemo.previewUrl && (
                    <a
                      href={activeDemo.previewUrl}
                      target="_blank"
                      rel="noreferrer"
                      data-testid="templates-demo-open-preview"
                      className="inline-flex items-center gap-1 rounded-lg bg-emerald-700 px-2.5 py-1.5 font-medium text-white hover:bg-emerald-800"
                    >
                      <ExternalLink className="h-3.5 w-3.5" />
                      {t("templatesDemoOpenPreview")}
                    </a>
                  )}
                  {activeDemo.demoRunId && (
                    <>
                      <button
                        type="button"
                        data-testid="templates-demo-stop"
                        disabled={demoBusyId != null}
                        onClick={() => void handleStopDemo(false)}
                        className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-medium hover:bg-slate-50 disabled:opacity-50"
                      >
                        <Square className="h-3.5 w-3.5" />
                        {t("templatesDemoStopBtn")}
                      </button>
                      <button
                        type="button"
                        data-testid="templates-demo-purge"
                        disabled={demoBusyId != null}
                        onClick={() => {
                          if (window.confirm(t("templatesDemoPurgeConfirm"))) {
                            void handleStopDemo(true);
                          }
                        }}
                        className="inline-flex items-center gap-1 rounded-lg border border-rose-300 bg-rose-50 px-2.5 py-1.5 font-medium text-rose-900 hover:bg-rose-100 disabled:opacity-50"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        {t("templatesDemoPurgeBtn")}
                      </button>
                    </>
                  )}
                </div>
                {activeDemo.status === "ready" && activeDemo.demoRunId && (
                  <div
                    className="space-y-1.5 border-t border-slate-100 pt-2"
                    data-testid="templates-demo-promote"
                  >
                    <p className="font-medium text-slate-800">{t("templatesDemoPromoteTitle")}</p>
                    <p className="text-slate-500">{t("templatesDemoPromoteHint")}</p>
                    <div className="flex flex-wrap gap-2">
                      <input
                        value={promoteDir}
                        onChange={(e) => setPromoteDir(e.target.value)}
                        placeholder={t("templatesDemoPromoteDirPh")}
                        data-testid="templates-demo-promote-dir"
                        className="min-w-[200px] flex-1 rounded-lg border border-slate-200 px-2 py-1.5 font-mono"
                      />
                      <input
                        value={promoteName}
                        onChange={(e) => setPromoteName(e.target.value)}
                        placeholder={t("templatesDemoPromoteNamePh")}
                        data-testid="templates-demo-promote-name"
                        className="min-w-[140px] rounded-lg border border-slate-200 px-2 py-1.5"
                      />
                      <button
                        type="button"
                        data-testid="templates-demo-promote-btn"
                        disabled={demoBusyId != null}
                        onClick={() => void handlePromoteDemo()}
                        className="inline-flex items-center gap-1 rounded-lg bg-slate-900 px-2.5 py-1.5 font-medium text-white hover:bg-slate-800 disabled:opacity-50"
                      >
                        <FolderPlus className="h-3.5 w-3.5" />
                        {t("templatesDemoPromoteBtn")}
                      </button>
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {/* Cloud Marketplace Section */}
        <div className="space-y-2 border-t border-slate-200 pt-3">
          <div className="flex flex-wrap items-center gap-2">
            <Cloud className="h-4 w-4 text-sky-600" />
            <input
              value={cloudApiUrl}
              onChange={(e) => setCloudApiUrl(e.target.value)}
              placeholder={t("wizardCloudApiPlaceholder")}
              className="min-w-[220px] flex-1 rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-mono"
            />
            <button
              type="button"
              disabled={loadingCloud}
              onClick={() => void handleLoadCloudMarket()}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>{loadingCloud ? t("templatesLoadingBtn") : t("templatesCloudRefreshBtn")}</span>
            </button>
          </div>
          {visibleCloud.length > 0 && (
            <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2 lg:grid-cols-3">
              {visibleCloud.map((tpl) => {
                const cat = resolveCategoryLabelKeys(tpl.primary_category, tpl.category);
                return (
                  <div
                    key={tpl.id}
                    data-testid={`marketplace-cloud-card-${tpl.id}`}
                    className="flex flex-col justify-between gap-2 rounded-xl border border-sky-200 bg-sky-50/40 p-3 text-xs"
                  >
                    <div className="space-y-1">
                      <div className="flex items-start justify-between gap-2">
                        <div className="font-semibold text-slate-900">{tpl.name}</div>
                        <span className="shrink-0 rounded-full bg-sky-100 px-2 py-0.5 text-[10px] font-medium text-sky-800">
                          v{tpl.latest_version}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-1 text-[10px]">
                        <span className="rounded bg-violet-100 px-1.5 py-0.5 font-medium text-violet-800">
                          {t(cat.primaryKey)}
                          {cat.subKey ? ` · ${t(cat.subKey)}` : ` · ${cat.subId}`}
                        </span>
                        <span className="rounded bg-slate-200 px-1.5 py-0.5 font-mono text-slate-700">
                          {tpl.profile}
                        </span>
                      </div>
                      <p className="line-clamp-2 text-[11px] text-slate-600">{tpl.description}</p>
                    </div>
                    <button
                      type="button"
                      data-testid={`use-cloud-template-wizard-${tpl.id}`}
                      onClick={() =>
                        launchWizard({
                          mode: "cloud",
                          profile: tpl.profile,
                          primaryCategory: tpl.primary_category ?? cat.primaryId,
                          category: tpl.category ?? cat.subId,
                          cloudTemplateId: tpl.id,
                          cloudApiUrl: cloudApiUrl.trim(),
                          cloudTemplateItem: tpl,
                        })
                      }
                      className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-sky-700 px-3 py-1.5 font-medium text-white hover:bg-sky-800"
                    >
                      <FolderPlus className="h-3.5 w-3.5" />
                      <span>{t("templatesUseInWizardBtn")}</span>
                    </button>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </section>

      {hasProjectDir ? (
        <WorkspaceSafetyTab
          sections={["templates"]}
          projectDir={projectDir}
          refreshToken={refreshToken}
          profileInfo={profileInfo}
          onSelectProjectDir={onSelectProjectDir}
          onProjectsChanged={onProjectsChanged}
        />
      ) : (
        <TipBanner id="templates-project-hint">{t("templatesProjectHint")}</TipBanner>
      )}
    </div>
  );
}
