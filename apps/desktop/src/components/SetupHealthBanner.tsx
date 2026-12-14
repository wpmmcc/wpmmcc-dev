import { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  RefreshCw,
  Wifi,
  XCircle,
} from "lucide-react";
import { useI18n, type MessageKey } from "../i18n";

export interface SetupCheckItemLike {
  id: string;
  label: string;
  status: string;
  summary: string;
  target_action?: string | null;
}

export interface SetupCheckReportLike {
  overall_status: string;
  runtimes_dir: string;
  runtimes_disk_free_mb: number | null;
  disk_low_warning: boolean;
  storage_override_configured: boolean;
  daemon_mirrors_configured: boolean;
  mirror_probe_checked: boolean;
  mirror_reachable?: boolean | null;
  mirror_best_url?: string | null;
  installed_agents: string[];
  checks: SetupCheckItemLike[];
}

interface Props {
  report: SetupCheckReportLike | null;
  loading?: boolean;
  probingMirrors?: boolean;
  compact?: boolean;
  onRefresh?: () => void;
  onProbeMirrors?: () => void;
  onNavigateAction?: (action: string) => void;
}

const LIGHT_LABEL_KEY_BY_ID: Record<string, MessageKey> = {
  disk: "setupCheckLightDisk",
  virtualization: "setupCheckLightVirt",
  docker: "setupCheckLightDocker",
  mirrors: "setupCheckLightMirrors",
  agents: "setupCheckLightAgents",
};

export default function SetupHealthBanner({
  report,
  loading = false,
  probingMirrors = false,
  compact = false,
  onRefresh,
  onProbeMirrors,
  onNavigateAction,
}: Props) {
  const { t, locale } = useI18n();
  const [expanded, setExpanded] = useState(!compact);

  if (!report && !loading) {
    return null;
  }

  const checks = report?.checks ?? [];
  const attentionCount = checks.filter((c) => c.status !== "pass").length;
  const allReady = report?.overall_status === "ready" || attentionCount === 0;

  return (
    <section
      data-testid="setup-health-banner"
      className={`rounded-2xl border px-4 py-3 text-xs shadow-sm ${
        report?.disk_low_warning
          ? "border-amber-300 bg-amber-50/70 text-amber-950"
          : allReady
            ? "border-emerald-200 bg-emerald-50/50 text-slate-800"
            : "border-slate-200 bg-white text-slate-800"
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-semibold text-slate-900">{t("setupCheckTitle")}</span>
          {report ? (
            <span
              data-testid="setup-health-overall-badge"
              className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-medium ${
                allReady
                  ? "bg-emerald-100 text-emerald-800"
                  : "bg-amber-100 text-amber-900"
              }`}
            >
              {allReady ? (
                <>
                  <CheckCircle2 className="h-3 w-3" />
                  {t("setupCheckAllReady")}
                </>
              ) : (
                <>
                  <AlertTriangle className="h-3 w-3" />
                  {t("setupCheckNeedsAttention", { count: attentionCount })}
                </>
              )}
            </span>
          ) : (
            <span className="text-[11px] text-slate-500">{t("setupCheckLoading")}</span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {onProbeMirrors && (
            <button
              type="button"
              data-testid="setup-health-probe-mirrors-btn"
              disabled={probingMirrors || loading}
              onClick={onProbeMirrors}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
            >
              <Wifi className={`h-3 w-3 ${probingMirrors ? "animate-pulse text-emerald-600" : ""}`} />
              <span>{t("setupCheckProbeMirrorsBtn")}</span>
            </button>
          )}
          {onRefresh && (
            <button
              type="button"
              data-testid="setup-health-refresh-btn"
              disabled={loading || probingMirrors}
              onClick={onRefresh}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
            >
              <RefreshCw className={`h-3 w-3 ${loading ? "animate-spin" : ""}`} />
              <span>{t("setupCheckRefreshBtn")}</span>
            </button>
          )}
          <button
            type="button"
            data-testid="setup-health-toggle-btn"
            onClick={() => setExpanded((prev) => !prev)}
            className="inline-flex items-center gap-1 rounded-lg px-2 py-1 text-[11px] font-medium text-slate-600 hover:bg-slate-100"
          >
            {expanded ? (
              <>
                <ChevronUp className="h-3 w-3" />
                <span>{t("setupCheckCollapseBtn")}</span>
              </>
            ) : (
              <>
                <ChevronDown className="h-3 w-3" />
                <span>{t("setupCheckExpandBtn")}</span>
              </>
            )}
          </button>
        </div>
      </div>

      {/* Always-visible 5-light compact pill row */}
      {checks.length > 0 && (
        <div className="mt-2.5 flex flex-wrap gap-1.5">
          {checks.map((item) => {
            const labelKey = LIGHT_LABEL_KEY_BY_ID[item.id];
            const displayLabel =
              locale === "en" && labelKey
                ? t(labelKey)
                : labelKey
                  ? t(labelKey)
                  : item.label;
            const toneClass =
              item.status === "pass"
                ? "border-emerald-200 bg-emerald-50 text-emerald-900"
                : item.status === "warn"
                  ? "border-amber-200 bg-amber-50 text-amber-950"
                  : "border-rose-200 bg-rose-50 text-rose-900";
            return (
              <button
                key={item.id}
                type="button"
                data-testid={`setup-light-${item.id}`}
                title={item.summary}
                onClick={() => item.target_action && onNavigateAction?.(item.target_action)}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[11px] font-medium transition hover:opacity-90 ${toneClass}`}
              >
                {item.status === "pass" ? (
                  <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-600" />
                ) : item.status === "warn" ? (
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-600" />
                ) : (
                  <XCircle className="h-3.5 w-3.5 shrink-0 text-rose-600" />
                )}
                <span>{displayLabel}</span>
              </button>
            );
          })}
        </div>
      )}

      {/* Low disk headroom callout (< 20 GiB) */}
      {report?.disk_low_warning && (
        <div
          data-testid="setup-low-disk-warning"
          className="mt-2.5 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-300 bg-white/90 px-3 py-2 text-[11px] text-amber-950"
        >
          <span className="font-medium">
            {t("setupCheckLowDiskWarning")} ({((report.runtimes_disk_free_mb ?? 0) / 1024).toFixed(1)} GiB)
          </span>
          {onNavigateAction && (
            <button
              type="button"
              onClick={() => onNavigateAction("machine:hardware")}
              className="rounded-md bg-amber-600 px-2.5 py-1 font-medium text-white hover:bg-amber-700"
            >
              {t("setupCheckFixMachineBtn")}
            </button>
          )}
        </div>
      )}

      {/* Expanded summary rows */}
      {expanded && checks.length > 0 && (
        <div className="mt-2.5 grid grid-cols-1 gap-2 md:grid-cols-2">
          {checks
            .filter((item) => item.status !== "pass" || !compact)
            .map((item) => {
              const labelKey = LIGHT_LABEL_KEY_BY_ID[item.id];
              const displayLabel = labelKey ? t(labelKey) : item.label;
              const actionBtnLabel =
                item.target_action === "machine:docker"
                  ? t("setupCheckFixDockerBtn")
                  : item.target_action === "agents"
                    ? t("setupCheckFixAgentsBtn")
                    : t("setupCheckFixMachineBtn");
              return (
                <div
                  key={`detail-${item.id}`}
                  className="flex items-start justify-between gap-2 rounded-xl border border-slate-200/80 bg-white/80 px-3 py-2 text-[11px]"
                >
                  <div className="min-w-0 space-y-0.5">
                    <div className="font-semibold text-slate-900">{displayLabel}</div>
                    <div className="text-slate-600">{item.summary}</div>
                  </div>
                  {item.target_action && item.status !== "pass" && onNavigateAction && (
                    <button
                      type="button"
                      onClick={() => onNavigateAction(item.target_action!)}
                      className="shrink-0 rounded-md border border-slate-200 bg-slate-50 px-2 py-1 text-[10px] font-medium text-slate-700 hover:bg-slate-100"
                    >
                      {actionBtnLabel}
                    </button>
                  )}
                </div>
              );
            })}
        </div>
      )}
    </section>
  );
}
