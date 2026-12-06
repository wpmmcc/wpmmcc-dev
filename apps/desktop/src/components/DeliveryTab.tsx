import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  BookOpen,
  Check,
  Copy,
  History,
  PackageCheck,
  ShieldAlert,
  ShieldCheck,
  Wifi,
} from "lucide-react";
import { useI18n } from "../i18n";
import {
  buildOfflineDeployCommands,
  resolveComposeProjectName,
} from "../controllers/deliveryController";
import {
  dispatch,
  readMirrorPreset,
  subscribeMirrorPreset,
  writeMirrorPreset,
  type DeployHistoryRecordDto,
  type DeployHistoryReportDto,
  type MirrorPreset,
  type MirrorRaceDto,
  type PreflightReportDto,
} from "../services/bridge";
import ConfirmL3Modal from "./ConfirmL3Modal";

interface RegistryRefreshReportDto {
  asset_kind: string;
  version: string;
  installed_path: string;
  sha256: string;
  verified_ed25519: boolean;
}

export type DeliverySection = "delivery" | "mirror" | "registry" | "guides";

interface Props {
  projectDir: string;
  refreshToken?: number;
  sections?: readonly DeliverySection[];
}

type OfflineGuideTab = "docker_compose" | "1panel" | "baota" | "coolify_dokploy";

function bumpPatchVersion(raw: string): string {
  const trimmed = raw.trim().replace(/^v/, "");
  const m = trimmed.match(/^(\d+)\.(\d+)\.(\d+)(.*)$/);
  if (!m) {
    return trimmed ? `${trimmed}-1` : "1.0.1";
  }
  const major = Number(m[1]);
  const minor = Number(m[2]);
  const patch = Number(m[3]) + 1;
  return `${major}.${minor}.${patch}${m[4] ?? ""}`;
}

function isPreflightReport(value: unknown): value is PreflightReportDto {
  if (!value || typeof value !== "object") return false;
  const rec = value as Record<string, unknown>;
  return (
    typeof rec.passed === "boolean" &&
    typeof rec.error_count === "number" &&
    typeof rec.warning_count === "number" &&
    Array.isArray(rec.findings)
  );
}

function formatHistoryTimestamp(ts: string): string {
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleString();
}

function fileBasename(rawPath: string): string {
  const normalized = rawPath.replace(/\\/g, "/");
  const idx = normalized.lastIndexOf("/");
  return idx >= 0 ? normalized.slice(idx + 1) : normalized;
}

export default function DeliveryTab({ projectDir, refreshToken, sections }: Props) {
  const { t, locale } = useI18n();
  const show = (sec: DeliverySection) => !sections || sections.includes(sec);
  const showDelivery = show("delivery");
  const showMirror = show("mirror");
  const showRegistry = show("registry");
  const showGuides = show("guides");
  const activeProjectRef = useRef(projectDir);
  const historySeqRef = useRef(0);

  const [preflight, setPreflight] = useState<PreflightReportDto | null>(null);
  const [version, setVersion] = useState("1.0.0");
  const [existingVersions, setExistingVersions] = useState<string[]>([]);
  const [suggestedNextVersion, setSuggestedNextVersion] = useState("1.0.0");
  const [lastExportedVersion, setLastExportedVersion] = useState<string | null>(null);
  const [preparedComposeProjectName, setPreparedComposeProjectName] = useState<string | null>(null);
  const [bundleOutput, setBundleOutput] = useState<string | null>(null);
  const [mirrorPreset, setMirrorPreset] = useState<MirrorPreset>(() => readMirrorPreset());
  const [mirrorRacing, setMirrorRacing] = useState(false);
  const [mirrorResult, setMirrorResult] = useState<MirrorRaceDto | null>(null);
  const [registryUrl, setRegistryUrl] = useState("");
  const [registryPubkey, setRegistryPubkey] = useState("");
  const [registryBusy, setRegistryBusy] = useState(false);
  const [registryResult, setRegistryResult] = useState<RegistryRefreshReportDto | null>(null);
  const [registryError, setRegistryError] = useState<string | null>(null);
  const [deployHistory, setDeployHistory] = useState<DeployHistoryRecordDto[]>([]);
  const [corruptHistoryWarning, setCorruptHistoryWarning] = useState<string | null>(null);
  const [guideTab, setGuideTab] = useState<OfflineGuideTab>("docker_compose");
  const [copiedGuideKey, setCopiedGuideKey] = useState<string | null>(null);
  const [confirmExportOpen, setConfirmExportOpen] = useState(false);
  const [exportBusy, setExportBusy] = useState(false);

  const loadDeployHistory = async (targetDir: string, syncSuggestedVersion = false) => {
    const seq = ++historySeqRef.current;
    if (!targetDir.trim()) {
      return;
    }
    const res = await dispatch(targetDir, { command: "deploy_history_list" });
    if (seq !== historySeqRef.current || activeProjectRef.current !== targetDir) {
      return;
    }
    if (res.ok && res.data && typeof res.data === "object") {
      const report = res.data as DeployHistoryReportDto;
      setDeployHistory(Array.isArray(report.history) ? report.history : []);
      setExistingVersions(Array.isArray(report.existing_versions) ? report.existing_versions : []);
      setCorruptHistoryWarning(
        typeof report.corrupt_backup_warning === "string" &&
          report.corrupt_backup_warning.trim().length > 0
          ? report.corrupt_backup_warning.trim()
          : null
      );
      const suggested =
        typeof report.suggested_next_version === "string" &&
        report.suggested_next_version.trim().length > 0
          ? report.suggested_next_version.trim()
          : "1.0.0";
      setSuggestedNextVersion(suggested);
      if (syncSuggestedVersion) {
        setVersion(suggested);
      }
    }
  };

  useEffect(() => {
    activeProjectRef.current = projectDir;
    historySeqRef.current += 1;
    setPreflight(null);
    setBundleOutput(null);
    setLastExportedVersion(null);
    setPreparedComposeProjectName(null);
    setDeployHistory([]);
    setCorruptHistoryWarning(null);
    setExistingVersions([]);
    setSuggestedNextVersion("1.0.0");
    setVersion("1.0.0");
    if (projectDir.trim()) {
      void loadDeployHistory(projectDir, true);
    }
  }, [projectDir]);

  useEffect(() => {
    if (refreshToken && projectDir.trim()) {
      void loadDeployHistory(projectDir, false);
    }
  }, [refreshToken]);

  const handlePreflight = async () => {
    const targetDir = projectDir;
    const res = await dispatch(targetDir, { command: "release_preflight" });
    if (activeProjectRef.current !== targetDir) return;
    if (res.ok && res.data) {
      setPreflight(res.data as PreflightReportDto);
    }
  };

  const handlePrepareBundle = async () => {
    const targetDir = projectDir;
    const res = await dispatch(targetDir, {
      command: "release_prepare",
      params: { version, strict: false },
    });
    if (activeProjectRef.current !== targetDir) return;
    if (res.ok && res.data && typeof res.data === "object") {
      const payload = res.data as Record<string, unknown>;
      if (isPreflightReport(payload.preflight)) {
        setPreflight(payload.preflight);
      }
      if (
        typeof payload.compose_project_name === "string" &&
        payload.compose_project_name.trim().length > 0
      ) {
        setPreparedComposeProjectName(payload.compose_project_name.trim());
      }
    }
    setBundleOutput(
      res.ok
        ? JSON.stringify(res.data, null, 2)
        : t("deliveryPrepareBlocked", {
            message: res.error?.message ?? t("issuesUnknownError"),
          })
    );
    if (res.ok) {
      await loadDeployHistory(targetDir, false);
    }
  };

  const executeExportBundle = async () => {
    const targetDir = projectDir;
    const targetVer = version.trim();
    setExportBusy(true);
    try {
      const res = await dispatch(targetDir, {
        command: "release_export",
        params: { version: targetVer, strict: false },
      });
      if (activeProjectRef.current !== targetDir) return;
      if (res.ok && res.data && typeof res.data === "object") {
        const payload = res.data as Record<string, unknown>;
        if (isPreflightReport(payload.preflight)) {
          setPreflight(payload.preflight);
        }
        if (
          typeof payload.compose_project_name === "string" &&
          payload.compose_project_name.trim().length > 0
        ) {
          setPreparedComposeProjectName(payload.compose_project_name.trim());
        }
        const archivePath =
          (typeof payload.archive_path === "string" && payload.archive_path) ||
          (typeof payload.output_path === "string" && payload.output_path) ||
          (typeof payload.tarball_path === "string" && payload.tarball_path) ||
          null;
        const sha256 =
          (typeof payload.sha256 === "string" && payload.sha256) ||
          (typeof payload.archive_sha256 === "string" && payload.archive_sha256) ||
          (typeof payload.manifest_sha256 === "string" && payload.manifest_sha256) ||
          null;
        const headerLines: string[] = [];
        if (archivePath) {
          headerLines.push(`${t("deliveryExportArchivePrefix")} ${archivePath}`);
        }
        if (sha256) {
          headerLines.push(`SHA256: ${sha256}`);
        }
        const jsonBody = JSON.stringify(res.data, null, 2);
        setBundleOutput(
          headerLines.length > 0 ? `${headerLines.join("\n")}\n\n${jsonBody}` : jsonBody
        );
        setLastExportedVersion(targetVer.replace(/^v/, ""));
        await loadDeployHistory(targetDir, true);
      } else if (res.ok) {
        setBundleOutput(JSON.stringify(res.data, null, 2));
        setLastExportedVersion(targetVer.replace(/^v/, ""));
        await loadDeployHistory(targetDir, true);
      } else {
        setBundleOutput(
          t("deliveryExportFailed", {
            message: res.error?.message ?? t("issuesUnknownError"),
          })
        );
      }
    } finally {
      setExportBusy(false);
      setConfirmExportOpen(false);
    }
  };

  useEffect(() => {
    return subscribeMirrorPreset(setMirrorPreset);
  }, []);

  const handleRaceMirrors = async () => {
    setMirrorRacing(true);
    try {
      const res = await dispatch(null, {
        command: "mirror_race",
        params: { preset: mirrorPreset },
      });
      if (res.ok && res.data) {
        setMirrorResult(res.data as MirrorRaceDto);
      }
    } finally {
      setMirrorRacing(false);
    }
  };

  const handleRegistryRefresh = async () => {
    const url = registryUrl.trim();
    const publicKeyB64 = registryPubkey.trim();
    if (!url || !publicKeyB64) {
      setRegistryResult(null);
      setRegistryError(t("registryRefreshMissingParams"));
      return;
    }
    setRegistryBusy(true);
    setRegistryError(null);
    try {
      const res = await dispatch(null, {
        command: "registry_refresh",
        params: {
          url,
          public_key_b64: publicKeyB64,
        },
      });
      if (res.ok && res.data && typeof res.data === "object") {
        setRegistryResult(res.data as RegistryRefreshReportDto);
      } else {
        setRegistryResult(null);
        setRegistryError(res.error?.message ?? t("registryRefreshFailed"));
      }
    } finally {
      setRegistryBusy(false);
    }
  };

  const handleCopyGuideCommand = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedGuideKey(key);
      window.setTimeout(() => {
        setCopiedGuideKey((prev) => (prev === key ? null : prev));
      }, 2000);
    } catch {
      // Clipboard API may be unavailable in restricted headless environments.
    }
  };

  const normalizedTypedVersion = version.trim().replace(/^v/, "");
  const isExistingVersion =
    normalizedTypedVersion.length > 0 && existingVersions.includes(normalizedTypedVersion);
  const isSameAsLastExported =
    lastExportedVersion !== null && lastExportedVersion === normalizedTypedVersion;
  const nextVersionTarget =
    suggestedNextVersion && suggestedNextVersion !== normalizedTypedVersion
      ? suggestedNextVersion
      : bumpPatchVersion(version);

  const guideVersion = normalizedTypedVersion || lastExportedVersion || "1.0.0";
  const matchedHistoryRecord =
    [...deployHistory]
      .reverse()
      .find((rec) => rec.version.replace(/^v/, "") === guideVersion) ??
    deployHistory[deployHistory.length - 1] ??
    null;
  const archiveName =
    matchedHistoryRecord?.archive_path
      ? fileBasename(matchedHistoryRecord.archive_path)
      : `release-v${guideVersion}.tar.gz`;
  const targetDirName = `release-v${guideVersion}`;
  const composeProjectName = resolveComposeProjectName({
    matchedHistoryComposeProjectName: matchedHistoryRecord?.compose_project_name,
    preparedComposeProjectName,
  });

  const {
    standardComposeCmd,
    onePanelCmd,
    baotaCmd,
    coolifyDokployCmd,
    rollbackCmd,
  } = buildOfflineDeployCommands({
    archiveName,
    targetDirName,
    composeProjectName,
    locale,
  });

  const guideTabs: Array<{
    id: OfflineGuideTab;
    label: string;
    steps: string[];
    command: string;
  }> = [
    {
      id: "docker_compose",
      label: t("deliveryGuideTabCompose"),
      steps: [
        t("deliveryGuideComposeStep1", { archive: archiveName }),
        t("deliveryGuideComposeStep2"),
        t("deliveryGuideComposeStep3"),
      ],
      command: standardComposeCmd,
    },
    {
      id: "1panel",
      label: t("deliveryGuideTab1Panel"),
      steps: [
        t("deliveryGuide1PanelStep1", { archive: archiveName }),
        t("deliveryGuide1PanelStep2"),
        t("deliveryGuide1PanelStep3"),
      ],
      command: onePanelCmd,
    },
    {
      id: "baota",
      label: t("deliveryGuideTabBaota"),
      steps: [
        t("deliveryGuideBaotaStep1", { archive: archiveName }),
        t("deliveryGuideBaotaStep2"),
        t("deliveryGuideBaotaStep3"),
      ],
      command: baotaCmd,
    },
    {
      id: "coolify_dokploy",
      label: t("deliveryGuideTabCoolify"),
      steps: [
        t("deliveryGuideCoolifyStep1"),
        t("deliveryGuideCoolifyStep2"),
        t("deliveryGuideCoolifyStep3"),
      ],
      command: coolifyDokployCmd,
    },
  ];

  const activeGuide = guideTabs.find((g) => g.id === guideTab) ?? guideTabs[0];

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      {/* Delivery Preflight & Bundler */}
      {showDelivery && (
      <section
        className={`space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm${
          showMirror ? "" : " lg:col-span-2"
        }`}
      >
        <div>
          <div className="flex items-center gap-2">
            <PackageCheck className="h-5 w-5 text-emerald-600" />
            <h2 className="text-base font-semibold">{t("deliveryTitle")}</h2>
          </div>
          <p className="mt-0.5 text-xs text-slate-500">{t("deliverySubtitle")}</p>
        </div>

        <div className="flex flex-wrap gap-2 text-xs">
          <input
            value={version}
            onChange={(e) => setVersion(e.target.value)}
            placeholder={t("deliveryVersionPlaceholder")}
            className="w-32 rounded-lg border border-slate-200 px-3 py-1.5 font-mono"
          />
          <button
            onClick={() => void handlePreflight()}
            className="rounded-lg border border-slate-200 px-3 py-1.5 font-medium hover:bg-slate-50"
          >
            {t("deliveryPreflightBtn")}
          </button>
          <button
            onClick={() => void handlePrepareBundle()}
            className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
          >
            {t("deliveryPrepareBtn")}
          </button>
          <button
            onClick={() => setConfirmExportOpen(true)}
            disabled={exportBusy}
            className="rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {t("deliveryExportBtn")}
          </button>
        </div>

        {(isExistingVersion || isSameAsLastExported) && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-200 bg-amber-50 px-3 py-1.5 text-[11px] text-amber-900">
            <span>
              {isExistingVersion
                ? t("deliveryExistingVerHint", { ver: normalizedTypedVersion })
                : t("deliverySameVerHint", { ver: normalizedTypedVersion })}
            </span>
            <button
              type="button"
              onClick={() => setVersion(nextVersionTarget)}
              className="rounded border border-amber-300 bg-white px-2 py-0.5 font-mono text-[11px] font-medium text-amber-900 hover:bg-amber-100"
            >
              {t("deliveryUseSuggestedVer", { ver: nextVersionTarget })}
            </button>
          </div>
        )}

        {preflight && (
          <div
            data-testid="delivery-preflight-summary"
            className={`space-y-2 rounded-xl border p-3 text-xs ${
              !preflight.passed
                ? "border-rose-200 bg-rose-50/70"
                : preflight.warning_count > 0
                  ? "border-amber-200 bg-amber-50/70"
                  : "border-emerald-200 bg-emerald-50/50"
            }`}
          >
            <div className="flex items-center gap-1.5 font-semibold text-slate-900">
              <ShieldAlert
                className={`h-4 w-4 ${
                  !preflight.passed
                    ? "text-rose-600"
                    : preflight.warning_count > 0
                      ? "text-amber-600"
                      : "text-emerald-600"
                }`}
              />
              {preflight.passed
                ? t("deliveryGatePassed")
                : t("deliveryGateBlocked", { count: preflight.error_count })}
              {t("deliveryGateWarnings", { count: preflight.warning_count })}
            </div>
            {preflight.findings.map((f, idx) => {
              const isErr = f.severity.toLowerCase() === "error";
              return (
                <div
                  key={idx}
                  className={`rounded-lg border p-2 text-[11px] ${
                    isErr
                      ? "border-rose-200 bg-white text-rose-900"
                      : "border-amber-200 bg-white text-amber-950"
                  }`}
                >
                  <span
                    className={`mr-1.5 inline-block rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                      isErr ? "bg-rose-100 text-rose-800" : "bg-amber-100 text-amber-900"
                    }`}
                  >
                    {f.rule}
                  </span>
                  <code className="text-slate-600">{f.file}</code>: {f.message}
                </div>
              );
            })}
          </div>
        )}

        {bundleOutput && (
          <pre
            data-testid="delivery-bundle-output"
            className="max-h-56 overflow-auto rounded-xl bg-slate-900 p-3 font-mono text-[11px] text-slate-100"
          >
            {bundleOutput}
          </pre>
        )}
      </section>
      )}

      {/* Concurrent Mirror Race */}
      {showMirror && (
      <section
        className={`space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm${
          showDelivery ? "" : " lg:col-span-2"
        }`}
      >
        <div className="flex items-start justify-between gap-2">
          <div>
            <div className="flex items-center gap-2">
              <Wifi className="h-5 w-5 text-slate-800" />
              <h2 className="text-base font-semibold">{t("deliveryMirrorTitle")}</h2>
            </div>
            <p className="mt-0.5 text-xs text-slate-500">{t("deliveryMirrorSubtitle")}</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label={t("mirrorPresetLabel")}
              value={mirrorPreset}
              onChange={(e) => {
                const next = e.target.value as MirrorPreset;
                setMirrorPreset(next);
                writeMirrorPreset(next);
              }}
              className="rounded-lg border border-slate-200 bg-slate-50 px-2 py-1.5 text-xs font-medium text-slate-800"
            >
              <option value="auto">{t("mirrorPresetAuto")}</option>
              <option value="china_mainland">{t("mirrorPresetCn")}</option>
              <option value="global">{t("mirrorPresetGlobal")}</option>
            </select>
            <button
              onClick={() => void handleRaceMirrors()}
              disabled={mirrorRacing}
              className="shrink-0 rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {mirrorRacing ? t("deliveryMirrorRacingBtn") : t("deliveryMirrorRaceBtn")}
            </button>
          </div>
        </div>
        {mirrorResult ? (
          <div className="space-y-2 text-xs">
            <div className="rounded-lg bg-emerald-50 p-2.5 text-emerald-900">
              {t("deliveryMirrorWinner")}{" "}
              <code>{mirrorResult.winner_url ?? t("deliveryMirrorNoCandidate")}</code> (
              {mirrorResult.latency_ms} ms)
            </div>
            {mirrorResult.layer_summary && Object.keys(mirrorResult.layer_summary).length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {Object.entries(mirrorResult.layer_summary).map(([layer, ok]) => {
                  const layerLabelKey =
                    layer === "binaries"
                      ? "deliveryMirrorLayerBinaries"
                      : layer === "containers"
                        ? "deliveryMirrorLayerContainers"
                        : layer === "package_managers"
                          ? "deliveryMirrorLayerPackageManagers"
                          : layer === "models"
                            ? "deliveryMirrorLayerModels"
                            : null;
                  return (
                    <span
                      key={layer}
                      className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
                        ok ? "bg-emerald-100 text-emerald-800" : "bg-amber-100 text-amber-800"
                      }`}
                    >
                      {layerLabelKey ? t(layerLabelKey) : layer}: {ok ? "✓" : "✗"}
                    </span>
                  );
                })}
              </div>
            )}
            {mirrorResult.tested.map((m) => {
              const rowLayerKey =
                m.layer === "binaries"
                  ? "deliveryMirrorLayerBinaries"
                  : m.layer === "containers"
                    ? "deliveryMirrorLayerContainers"
                    : m.layer === "package_managers"
                      ? "deliveryMirrorLayerPackageManagers"
                      : m.layer === "models"
                        ? "deliveryMirrorLayerModels"
                        : null;
              return (
                <div
                  key={`${m.layer ?? "all"}:${m.name}:${m.url}`}
                  className="flex items-center justify-between gap-2 rounded-lg bg-slate-50 px-3 py-2"
                >
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex items-center gap-2">
                      {m.layer && (
                        <span className="shrink-0 rounded bg-slate-200/80 px-1.5 py-0.5 text-[10px] font-medium text-slate-700">
                          {rowLayerKey ? t(rowLayerKey) : m.layer}
                        </span>
                      )}
                      <span className="truncate font-medium">{m.name}</span>
                    </div>
                    <div className="truncate font-mono text-[10px] text-slate-500" title={m.url}>
                      {m.url}
                    </div>
                  </div>
                  <span className={`shrink-0 ${m.ok ? "text-emerald-700" : "text-rose-600"}`}>
                    {m.ok ? `${m.latency_ms} ms` : m.error ?? t("deliveryMirrorFailed")}
                  </span>
                </div>
              );
            })}
          </div>
        ) : (
          <p className="text-xs text-slate-500">{t("deliveryMirrorIdleHint")}</p>
        )}
      </section>
      )}

      {/* Track-B Signed Registry Hot-Update (Ed25519) - MUST stay mounted & visible in DOM */}
      {showRegistry && (
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-5 w-5 text-emerald-600" />
            <h2 className="text-base font-semibold">{t("registryRefreshTitle")}</h2>
          </div>
          <button
            data-testid="registry-refresh-btn"
            onClick={() => void handleRegistryRefresh()}
            disabled={registryBusy}
            className="rounded-lg bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
          >
            {t("registryRefreshBtn")}
          </button>
        </div>

        <p className="text-xs text-slate-500">{t("registryRefreshDesc")}</p>

        <div className="grid grid-cols-1 gap-2 text-xs md:grid-cols-2">
          <input
            data-testid="registry-url-input"
            value={registryUrl}
            onChange={(e) => setRegistryUrl(e.target.value)}
            placeholder={t("registryRefreshUrlPlaceholder")}
            className="rounded-lg border border-slate-200 px-3 py-1.5 font-mono"
          />
          <input
            data-testid="registry-pubkey-input"
            value={registryPubkey}
            onChange={(e) => setRegistryPubkey(e.target.value)}
            placeholder={t("registryRefreshPubkeyPlaceholder")}
            className="rounded-lg border border-slate-200 px-3 py-1.5 font-mono"
          />
        </div>

        <div
          data-testid="registry-refresh-result"
          className={
            registryResult || registryError
              ? `rounded-xl p-3 text-xs ${
                  registryError
                    ? "border border-rose-200 bg-rose-50 text-rose-700"
                    : "border border-emerald-200 bg-emerald-50 text-emerald-950"
                }`
              : "text-[11px] text-slate-400"
          }
        >
          {registryError ? (
            <div>{registryError}</div>
          ) : registryResult ? (
            <div className="space-y-1 font-mono text-[11px]">
              <div className="font-sans text-xs font-semibold text-emerald-800">
                {t("registryRefreshSuccess")}
              </div>
              <div>
                asset_kind: <strong>{registryResult.asset_kind}</strong> · version:{" "}
                <strong>{registryResult.version}</strong> · verified_ed25519:{" "}
                <strong>{String(registryResult.verified_ed25519)}</strong>
              </div>
              <div className="break-all text-slate-700">sha256: {registryResult.sha256}</div>
              {registryResult.installed_path && (
                <div className="break-all text-slate-600">
                  installed_path: {registryResult.installed_path}
                </div>
              )}
            </div>
          ) : (
            <span>{t("registryRefreshIdleHint")}</span>
          )}
        </div>
      </section>
      )}

      {/* Pure Offline Export History & Deployment Guides (ZERO server connection / credential inputs) */}
      {showGuides && (
      <section
        data-testid="delivery-offline-guides"
        className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-2"
      >
        <div>
          <div className="flex items-center gap-2">
            <BookOpen className="h-5 w-5 text-emerald-600" />
            <h2 className="text-base font-semibold">{t("deliveryGuidesTitle")}</h2>
          </div>
          <div className="mt-2 flex items-start gap-2 rounded-xl border border-emerald-200 bg-emerald-50/70 px-3.5 py-2.5 text-xs text-emerald-950">
            <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
            <span>
              <strong>{t("deliveryBoundaryTitle")}</strong>
              {t("deliveryBoundaryBodyPrefix")}
              <code>deploy/docker-compose.prod.yml</code>, <code>deploy/init-env.sh</code>,{" "}
              <code>DEPLOY.md</code>
              {t("deliveryBoundaryBodyMid")}
              <strong>{t("deliveryBoundaryBodyStrong")}</strong>
            </span>
          </div>
        </div>

        {corruptHistoryWarning && (
          <div
            data-testid="delivery-corrupt-history-warning"
            className="flex items-start gap-2 rounded-xl border border-amber-300 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-950"
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" />
            <span>{corruptHistoryWarning}</span>
          </div>
        )}

        {/* Persisted Local Export History */}
        <div
          data-testid="delivery-deploy-history"
          className="space-y-2 rounded-xl border border-slate-200 bg-slate-50/70 p-3.5 text-xs"
        >
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 font-semibold text-slate-700">
              <History className="h-3.5 w-3.5 text-slate-500" />
              <span>{t("deliveryHistoryTitle", { count: deployHistory.length })}</span>
            </div>
            {existingVersions.length > 0 && (
              <span className="font-mono text-[11px] text-slate-500">
                {t("deliveryExistingVersionsPrefix", {
                  versions: existingVersions.map((v) => `v${v}`).join(", "),
                })}
              </span>
            )}
          </div>
          {deployHistory.length === 0 ? (
            <p className="text-[11px] text-slate-500">{t("deliveryHistoryEmpty")}</p>
          ) : (
            <div className="max-h-56 space-y-1.5 overflow-auto">
              {[...deployHistory].reverse().map((item, idx) => (
                <div
                  key={`${item.timestamp}-${item.version}-${idx}`}
                  className="space-y-1 rounded-lg border border-slate-200/70 bg-white px-3 py-2 text-[11px]"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5 font-mono">
                      <span className="rounded bg-emerald-100 px-1.5 py-0.5 font-semibold text-emerald-800">
                        v{item.version.replace(/^v/, "")}
                      </span>
                      {item.compose_project_name && (
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 text-slate-700">
                          {item.compose_project_name}
                        </span>
                      )}
                      <span className="text-slate-500">{formatHistoryTimestamp(item.timestamp)}</span>
                    </div>
                    <button
                      type="button"
                      onClick={() => setVersion(item.version.replace(/^v/, ""))}
                      className="rounded border border-slate-200 px-2 py-0.5 text-[10px] font-medium text-slate-600 hover:bg-slate-50"
                    >
                      {t("deliveryPreviewVersionBtn")}
                    </button>
                  </div>
                  {item.archive_path && (
                    <div className="break-all font-mono text-[10px] text-slate-700">
                      {t("deliveryHistoryArchiveLabel", { path: item.archive_path })}
                    </div>
                  )}
                  {item.bundle_dir && (
                    <div className="break-all font-mono text-[10px] text-slate-500">
                      {t("deliveryHistoryBundleLabel", { path: item.bundle_dir })}
                    </div>
                  )}
                  {item.sha256 && (
                    <div className="break-all font-mono text-[10px] text-slate-500">
                      SHA256: {item.sha256}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Interactive Offline Deployment Guide Tabs */}
        <div className="space-y-3 rounded-xl border border-slate-200 bg-slate-50/50 p-3.5 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap gap-1.5">
              {guideTabs.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setGuideTab(tab.id)}
                  className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                    guideTab === tab.id
                      ? "bg-slate-900 text-white"
                      : "border border-slate-200 bg-white text-slate-700 hover:bg-slate-100"
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
            <span className="font-mono text-[11px] text-slate-500">
              {t("deliveryGuideCurrentVer", { ver: guideVersion })}
            </span>
          </div>

          <ol className="space-y-1 text-[11px] leading-relaxed text-slate-700">
            {activeGuide.steps.map((step, i) => (
              <li key={i}>{step}</li>
            ))}
          </ol>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-medium text-slate-600">
                {t("deliveryGuideCmdCaptionPrefix")}
                <code>DEPLOY.md</code>
                {t("deliveryGuideCmdCaptionSuffix")}
              </span>
              <button
                type="button"
                onClick={() => void handleCopyGuideCommand(activeGuide.id, activeGuide.command)}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
              >
                {copiedGuideKey === activeGuide.id ? (
                  <>
                    <Check className="h-3 w-3 text-emerald-600" /> {t("deliveryCopiedCmdBtn")}
                  </>
                ) : (
                  <>
                    <Copy className="h-3 w-3" /> {t("deliveryCopyCmdBtn")}
                  </>
                )}
              </button>
            </div>
            <pre className="overflow-auto rounded-xl bg-slate-900 p-3 font-mono text-[11px] text-slate-100">
              {activeGuide.command}
            </pre>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-[11px] text-slate-600">
            <span className="font-semibold text-slate-700">{t("deliveryRollbackTitle")}</span>
            {t("deliveryRollbackPrefix")}
            <code>{rollbackCmd}</code>
            {t("deliveryRollbackSuffix")}
          </div>
        </div>
      </section>
      )}

      <ConfirmL3Modal
        open={confirmExportOpen}
        title={t("deliveryExportModalTitle")}
        description={t("deliveryExportModalDesc")}
        targetSummary={`release_export · v${version} (${projectDir.trim() || t("deliveryCurrentDirFallback")})`}
        busy={exportBusy}
        onCancel={() => setConfirmExportOpen(false)}
        onConfirm={() => void executeExportBundle()}
      />
    </div>
  );
}
