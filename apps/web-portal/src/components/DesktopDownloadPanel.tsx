import { useEffect, useMemo, useState } from "react";
import { Download, MonitorSmartphone } from "lucide-react";

export type DesktopTargetId =
  | "win-x64"
  | "win-arm64"
  | "darwin-x64"
  | "darwin-arm64"
  | "linux-x64"
  | "linux-arm64";

export interface DesktopReleaseArtifact {
  id: DesktopTargetId;
  label: string;
  filename: string;
  sha256: string;
  sizeLabel: string;
  available: boolean;
}

/** Build-time base for signed installers (empty → same-origin /releases/). */
export const RELEASES_BASE =
  (typeof import.meta !== "undefined" && import.meta.env?.VITE_RELEASES_BASE_URL) ||
  "/releases";

export const DESKTOP_RELEASE_VERSION =
  (typeof import.meta !== "undefined" && import.meta.env?.VITE_DESKTOP_RELEASE_VERSION) ||
  "pending";

export const DESKTOP_PUBLISHER =
  (typeof import.meta !== "undefined" && import.meta.env?.VITE_DESKTOP_PUBLISHER) ||
  "wpmmcc-dev";

/** Placeholder catalog until G3 signed artifacts are published; unavailable rows stay honest. */
export const DESKTOP_ARTIFACTS_FALLBACK: DesktopReleaseArtifact[] = [
  {
    id: "win-x64",
    label: "Windows x64 (NSIS)",
    filename: "wpmmcc-dev_win-x64.exe",
    sha256: "",
    sizeLabel: "—",
    available: false,
  },
  {
    id: "win-arm64",
    label: "Windows ARM64 (NSIS)",
    filename: "wpmmcc-dev_win-arm64.exe",
    sha256: "",
    sizeLabel: "—",
    available: false,
  },
  {
    id: "darwin-x64",
    label: "macOS Intel (DMG)",
    filename: "wpmmcc-dev_darwin-x64.dmg",
    sha256: "",
    sizeLabel: "—",
    available: false,
  },
  {
    id: "darwin-arm64",
    label: "macOS Apple Silicon (DMG)",
    filename: "wpmmcc-dev_darwin-arm64.dmg",
    sha256: "",
    sizeLabel: "—",
    available: false,
  },
  {
    id: "linux-x64",
    label: "Linux x64 (.deb)",
    filename: "wpmmcc-dev_linux-x64.deb",
    sha256: "",
    sizeLabel: "—",
    available: false,
  },
  {
    id: "linux-arm64",
    label: "Linux ARM64 (.deb)",
    filename: "wpmmcc-dev_linux-arm64.deb",
    sha256: "",
    sizeLabel: "—",
    available: false,
  },
];

function guessTarget(): DesktopTargetId | null {
  if (typeof navigator === "undefined") return null;
  const ua = navigator.userAgent.toLowerCase();
  const platform = (navigator.platform || "").toLowerCase();
  const isArm =
    ua.includes("arm64") ||
    ua.includes("aarch64") ||
    platform.includes("arm");
  if (ua.includes("win")) return isArm ? "win-arm64" : "win-x64";
  if (ua.includes("mac")) return isArm ? "darwin-arm64" : "darwin-x64";
  if (ua.includes("linux")) return isArm ? "linux-arm64" : "linux-x64";
  return null;
}

function mergeManifest(
  fallback: DesktopReleaseArtifact[],
  remote: Partial<DesktopReleaseArtifact>[] | undefined
): DesktopReleaseArtifact[] {
  if (!Array.isArray(remote) || remote.length === 0) return fallback;
  return fallback.map((row) => {
    const hit = remote.find((r) => r && r.id === row.id);
    if (!hit) return row;
    return {
      ...row,
      filename: hit.filename || row.filename,
      sha256: hit.sha256 || "",
      sizeLabel: hit.sizeLabel || row.sizeLabel,
      available: Boolean(hit.available && hit.sha256),
      label: hit.label || row.label,
    };
  });
}

export default function DesktopDownloadPanel() {
  const suggested = guessTarget();
  const base = RELEASES_BASE.replace(/\/$/, "");
  const [artifacts, setArtifacts] = useState(DESKTOP_ARTIFACTS_FALLBACK);
  const [manifestVersion, setManifestVersion] = useState(DESKTOP_RELEASE_VERSION);
  const [publisher, setPublisher] = useState(DESKTOP_PUBLISHER);
  const [manifestStatus, setManifestStatus] = useState<
    "loading" | "ok" | "missing"
  >("loading");

  useEffect(() => {
    let cancelled = false;
    const url = `${base}/manifest.json`;
    setManifestStatus("loading");
    void fetch(url, { cache: "no-store" })
      .then(async (resp) => {
        if (!resp.ok) return null;
        return (await resp.json()) as {
          version?: string;
          publisher?: string;
          artifacts?: Partial<DesktopReleaseArtifact>[];
        };
      })
      .then((body) => {
        if (cancelled) return;
        if (!body) {
          setManifestStatus("missing");
          return;
        }
        if (body.version) setManifestVersion(String(body.version));
        if (body.publisher) setPublisher(String(body.publisher));
        setArtifacts(mergeManifest(DESKTOP_ARTIFACTS_FALLBACK, body.artifacts));
        setManifestStatus("ok");
      })
      .catch(() => {
        if (!cancelled) setManifestStatus("missing");
      });
    return () => {
      cancelled = true;
    };
  }, [base]);

  const availableCount = useMemo(
    () => artifacts.filter((a) => a.available).length,
    [artifacts]
  );

  return (
    <section
      className="space-y-4 rounded-2xl border border-emerald-200 bg-white p-5 shadow-sm"
      data-testid="desktop-download-panel"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-600 text-white">
            <MonitorSmartphone className="h-5 w-5" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              下载桌面客户端（免登录）
            </h2>
            <div
              className="mt-2 grid gap-2 sm:grid-cols-3"
              data-testid="portal-honesty-triad"
            >
              <div className="rounded-lg border border-emerald-200 bg-emerald-50/70 p-2.5 text-[11px] text-emerald-950">
                <div className="font-semibold">本机免费可用</div>
                <p className="mt-0.5 text-emerald-900/80">
                  免登录：项目管理、容器环境、官方模板试用、CLI/MCP。不依赖本页下载包。
                </p>
              </div>
              <div className="rounded-lg border border-sky-200 bg-sky-50/70 p-2.5 text-[11px] text-sky-950">
                <div className="font-semibold">会员权益（Mock 可测）</div>
                <p className="mt-0.5 text-sky-900/80">
                  云模板 ACL、协作与流量包在账单区演练；第三方支付继续 Mock，不接真实商户。
                </p>
              </div>
              <div className="rounded-lg border border-amber-200 bg-amber-50/70 p-2.5 text-[11px] text-amber-950">
                <div className="font-semibold">签名安装包未开放</div>
                <p className="mt-0.5 text-amber-900/80">
                  六平台签名/公证属生产门禁；下方 <code>available:false</code>{" "}
                  表示尚未提供，不是本机功能不可用。
                </p>
              </div>
            </div>
            <p className="mt-2 text-xs text-slate-600">
              选择系统与 CPU 架构获取签名安装包。模板市场里的「立即下载」是{" "}
              <strong>.tplpkg 项目模板</strong>，不是本软件安装包。Cloud API
              离线时本区仍可阅读说明；已发布平台显示下载，未发布明确标注。
            </p>
            <p className="mt-1 text-[11px] text-slate-500">
              候选版本：{manifestVersion} · 发布者：{publisher}
              {suggested ? ` · 检测到可能适配 ${suggested}` : ""}
              {manifestStatus === "loading"
                ? " · 正在读取发布清单"
                : manifestStatus === "missing"
                  ? " · 清单不可达（仍可看说明；与本机代理无关）"
                  : availableCount === 0
                    ? " · 清单已加载，签名安装包尚未发布（G3）"
                    : ` · 已提供 ${availableCount}/6 平台`}
            </p>
          </div>
        </div>
      </div>

      <div className="grid gap-2 sm:grid-cols-2">
        {artifacts.map((art) => {
          const href = `${base}/${art.filename}`;
          const highlight = suggested === art.id;
          return (
            <div
              key={art.id}
              className={`rounded-xl border p-3 text-xs ${
                highlight
                  ? "border-emerald-300 bg-emerald-50/60"
                  : "border-slate-200 bg-slate-50/50"
              }`}
            >
              <div className="font-semibold text-slate-900">{art.label}</div>
              <div className="mt-1 font-mono text-[10px] text-slate-500">
                {art.filename}
              </div>
              {art.sha256 ? (
                <div className="mt-1 break-all font-mono text-[10px] text-slate-500">
                  SHA-256: {art.sha256}
                </div>
              ) : (
                <div className="mt-1 text-[11px] text-amber-700">
                  尚未提供该平台的签名发布包（G3 候选就绪后回填哈希）。
                </div>
              )}
              <div className="mt-2">
                {art.available ? (
                  <a
                    href={href}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3 py-1.5 font-semibold text-white hover:bg-slate-800"
                  >
                    <Download className="h-3.5 w-3.5" />
                    下载（{art.sizeLabel}）
                  </a>
                ) : (
                  <span className="inline-flex rounded-lg border border-slate-200 bg-white px-3 py-1.5 font-medium text-slate-500">
                    尚未提供
                  </span>
                )}
              </div>
            </div>
          );
        })}
      </div>

      <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 text-[11px] leading-relaxed text-slate-600">
        <strong className="text-slate-800">安装 / 升级 / 卸载：</strong>
        使用官网发布的签名安装器冷装；升级请走同一渠道的更新清单；卸载桌面应用默认保留本机项目目录与数据卷。遇到 Gatekeeper / SmartScreen
        提示时核对该行 SHA-256 与发布者证书，勿从非官方镜像站获取。
      </div>
    </section>
  );
}
