import { useEffect, useState } from "react";
import { GitCompareArrows } from "lucide-react";
import { useI18n } from "../i18n";
import { dispatch } from "../services/bridge";
import {
  emptySideDraft,
  parseContrastReport,
  sideDraftToParams,
  type EnvContrastReportView,
  type EnvContrastSideDraft,
} from "../utils/envContrast";
import { Badge, Button, Panel, PanelHeader } from "../shell/primitives";

interface Props {
  projectDir: string;
  projectId: string | null | undefined;
  /** SSR / unit tests: seed left env id without waiting for projectId effect. */
  initialLeftEnvId?: string;
  /** SSR / unit tests: seed right env id. */
  initialRightEnvId?: string;
  /** SSR / unit tests: inject a pre-built report (skips Owner call). */
  reportOverride?: EnvContrastReportView | null;
}

/**
 * T14 thin Owner affordance: build a secret-safe side-by-side env contrast via Owner bridge.
 * Caller supplies status/preview/image snapshots; engine redacts. No dual-run orchestration.
 */
export default function EnvContrastPanel({
  projectDir,
  projectId,
  initialLeftEnvId,
  initialRightEnvId,
  reportOverride,
}: Props) {
  const { t } = useI18n();
  const pid = (projectId ?? "").trim();
  const [left, setLeft] = useState<EnvContrastSideDraft>(() =>
    emptySideDraft((initialLeftEnvId ?? pid).trim())
  );
  const [right, setRight] = useState<EnvContrastSideDraft>(() =>
    emptySideDraft((initialRightEnvId ?? "").trim())
  );
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [report, setReport] = useState<EnvContrastReportView | null>(
    () => reportOverride ?? null
  );

  useEffect(() => {
    if (initialLeftEnvId !== undefined) return;
    if (!pid) return;
    setLeft((prev) =>
      prev.env_id.trim() ? prev : { ...prev, env_id: pid }
    );
  }, [pid, initialLeftEnvId]);

  useEffect(() => {
    if (reportOverride !== undefined) {
      setReport(reportOverride);
    }
  }, [reportOverride]);

  const canCompare =
    Boolean(projectDir.trim()) &&
    Boolean(left.env_id.trim()) &&
    Boolean(right.env_id.trim()) &&
    left.env_id.trim() !== right.env_id.trim();

  const runContrast = async () => {
    if (!canCompare) return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await dispatch(projectDir, {
        command: "env_contrast_build",
        params: {
          left: sideDraftToParams(left),
          right: sideDraftToParams(right),
          task_label: null,
        },
      });
      if (res.ok) {
        const parsed = parseContrastReport(res.data);
        setReport(parsed);
        if (!parsed) {
          setFeedback(t("envContrastParseFail"));
        } else {
          setFeedback(
            parsed.has_material_diff
              ? t("envContrastHasDiff")
              : t("envContrastNoDiff")
          );
        }
      } else {
        setReport(null);
        setFeedback(
          t("envContrastActionFail", {
            message: res.error?.message ?? t("envContrastUnknownError"),
          })
        );
      }
    } catch (e) {
      setReport(null);
      setFeedback(
        t("envContrastActionFail", {
          message: e instanceof Error ? e.message : String(e),
        })
      );
    } finally {
      setBusy(false);
    }
  };

  const renderSide = (
    side: EnvContrastSideDraft,
    setSide: (next: EnvContrastSideDraft) => void,
    testPrefix: string,
    title: string
  ) => (
    <div
      data-testid={testPrefix}
      className="space-y-2 rounded-xl border border-slate-200 bg-slate-50 p-3"
    >
      <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
        {title}
      </div>
      <label className="block space-y-1">
        <span className="font-semibold text-slate-700">
          {t("envContrastEnvIdLabel")}
        </span>
        <input
          data-testid={`${testPrefix}-env-id`}
          value={side.env_id}
          onChange={(e) => setSide({ ...side, env_id: e.target.value })}
          placeholder={
            testPrefix === "env-contrast-left"
              ? pid || t("envContrastLeftPlaceholder")
              : t("envContrastRightPlaceholder")
          }
          className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 font-mono text-[11px]"
          disabled={busy}
        />
      </label>
      <label className="block space-y-1">
        <span className="font-semibold text-slate-700">
          {t("envContrastStatusLabel")}
        </span>
        <input
          data-testid={`${testPrefix}-status`}
          value={side.status}
          onChange={(e) => setSide({ ...side, status: e.target.value })}
          placeholder="ready | blocked | failed | unknown"
          className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 font-mono text-[11px]"
          disabled={busy}
        />
      </label>
      <label className="block space-y-1">
        <span className="font-semibold text-slate-700">
          {t("envContrastPreviewLabel")}
        </span>
        <input
          data-testid={`${testPrefix}-preview`}
          value={side.preview_url}
          onChange={(e) => setSide({ ...side, preview_url: e.target.value })}
          placeholder="http://127.0.0.1:…"
          className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 font-mono text-[11px]"
          disabled={busy}
        />
      </label>
      <label className="block space-y-1">
        <span className="font-semibold text-slate-700">
          {t("envContrastImagesLabel")}
        </span>
        <input
          data-testid={`${testPrefix}-images`}
          value={side.image_refs_raw}
          onChange={(e) =>
            setSide({ ...side, image_refs_raw: e.target.value })
          }
          placeholder="nginx@sha256:…, redis:7"
          className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 font-mono text-[11px]"
          disabled={busy}
        />
      </label>
    </div>
  );

  return (
    <Panel>
      <PanelHeader
        title={t("envContrastTitle")}
        desc={t("envContrastDesc")}
        action={<Badge>T14</Badge>}
      />
      <div data-testid="env-contrast-panel" className="space-y-3 p-4 text-xs">
        <p className="text-[11px] leading-relaxed text-slate-600">
          {t("envContrastReadOnlyHint")}
        </p>
        <div className="grid gap-3 md:grid-cols-2">
          {renderSide(
            left,
            setLeft,
            "env-contrast-left",
            t("envContrastLeftTitle")
          )}
          {renderSide(
            right,
            setRight,
            "env-contrast-right",
            t("envContrastRightTitle")
          )}
        </div>
        {feedback && (
          <div
            data-testid="env-contrast-feedback"
            className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-slate-800"
          >
            {feedback}
          </div>
        )}
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant="secondary"
            disabled={!canCompare || busy}
            onClick={() => void runContrast()}
            data-testid="env-contrast-build-btn"
          >
            <GitCompareArrows className="h-3 w-3" />
            <span>{t("envContrastBuildBtn")}</span>
          </Button>
        </div>
        {report && (
          <div
            data-testid="env-contrast-report"
            className="space-y-2 rounded-xl border border-slate-200 bg-white p-3"
          >
            <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-700">
              <span>
                {report.left_env_id} · {report.left_status}
              </span>
              <span className="text-slate-400">vs</span>
              <span>
                {report.right_env_id} · {report.right_status}
              </span>
              <Badge>
                {report.has_material_diff
                  ? t("envContrastBadgeDiff")
                  : t("envContrastBadgeMatch")}
              </Badge>
            </div>
            {report.diffs.length === 0 ? (
              <p className="text-[11px] text-slate-500">
                {t("envContrastEmptyDiffs")}
              </p>
            ) : (
              <table
                data-testid="env-contrast-diff-table"
                className="w-full border-collapse text-left text-[11px]"
              >
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500">
                    <th className="py-1 pr-2 font-semibold">
                      {t("envContrastColField")}
                    </th>
                    <th className="py-1 pr-2 font-semibold">
                      {t("envContrastColLeft")}
                    </th>
                    <th className="py-1 font-semibold">
                      {t("envContrastColRight")}
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {report.diffs.map((row) => (
                    <tr
                      key={row.field}
                      className="border-b border-slate-100 font-mono text-slate-800"
                    >
                      <td className="py-1 pr-2 align-top">{row.field}</td>
                      <td className="py-1 pr-2 align-top break-all">
                        {row.left || "—"}
                      </td>
                      <td className="py-1 align-top break-all">
                        {row.right || "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}
      </div>
    </Panel>
  );
}
