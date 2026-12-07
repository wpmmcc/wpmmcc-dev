import { useMemo, useState } from "react";
import {
  Boxes,
  Check,
  Copy,
  Cpu,
  Globe,
  HardDrive,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
} from "lucide-react";
import type {
  PortalEcosystemCatalogPayload,
  PortalEcosystemMirrorsPayload,
  PortalRegistryBundleResp,
  PortalTemplateItem,
} from "../api";

interface Props {
  bundle: PortalRegistryBundleResp | null;
  loading: boolean;
  officialTemplates: PortalTemplateItem[];
  onRefresh: () => void;
}

function safeParseJson<T>(raw?: string | null): T | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

export default function EcosystemCatalogPanel({
  bundle,
  loading,
  officialTemplates,
  onRefresh,
}: Props) {
  const [catFilter, setCatFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [copiedPubkey, setCopiedPubkey] = useState(false);

  const mirrorsPayload = useMemo(
    () =>
      safeParseJson<PortalEcosystemMirrorsPayload>(
        bundle?.envelopes?.["mirrors.json"]?.payload_json
      ),
    [bundle]
  );

  const catalogPayload = useMemo(
    () =>
      safeParseJson<PortalEcosystemCatalogPayload>(
        bundle?.envelopes?.["capability-catalog.json"]?.payload_json
      ),
    [bundle]
  );

  const capabilities = useMemo(
    () => catalogPayload?.capabilities ?? [],
    [catalogPayload]
  );

  const categories = useMemo(() => {
    const uniq = Array.from(new Set(capabilities.map((c) => c.category)));
    return uniq.sort();
  }, [capabilities]);

  const filteredCapabilities = useMemo(() => {
    const q = search.trim().toLowerCase();
    return capabilities.filter((cap) => {
      if (catFilter !== "all" && cap.category !== catFilter) return false;
      if (!q) return true;
      return (
        cap.capability_id.toLowerCase().includes(q) ||
        cap.display_name.toLowerCase().includes(q) ||
        cap.image.toLowerCase().includes(q) ||
        cap.description.toLowerCase().includes(q)
      );
    });
  }, [capabilities, catFilter, search]);

  const providerHubs = mirrorsPayload?.providers ?? {};
  const tools = useMemo(() => mirrorsPayload?.catalog ?? [], [mirrorsPayload]);
  const cnRegistries = mirrorsPayload?.layers?.containers?.registries_cn ?? [];
  const prefixMirrors = mirrorsPayload?.layers?.containers?.prefix_mirrors_cn ?? {};
  const prefixCandidateMap =
    mirrorsPayload?.layers?.containers?.prefix_mirror_candidates_cn ?? {};
  const aptMirrorCn = mirrorsPayload?.layers?.containers?.apt_mirror_cn;
  const ubuntuMirrorsCn = mirrorsPayload?.layers?.containers?.ubuntu_mirrors_cn ?? [];
  const alpineMirrorCn = mirrorsPayload?.layers?.containers?.alpine_mirror_cn;
  const pytorchCn = mirrorsPayload?.layers?.pytorch_wheels?.cn ?? {};
  const pmCn = mirrorsPayload?.layers?.package_managers?.cn ?? {};
  const pmCandidatePools = mirrorsPayload?.layers?.package_manager_candidates?.cn ?? {};
  const regionMatrix = mirrorsPayload?.regions ?? {};
  const modelsCn = mirrorsPayload?.layers?.models?.cn ?? {};
  const ollamaAliases = mirrorsPayload?.layers?.ollama_cn_aliases ?? {};

  const handleCopyPubkey = async () => {
    if (!bundle?.public_key_b64) return;
    try {
      await navigator.clipboard.writeText(bundle.public_key_b64);
      setCopiedPubkey(true);
      window.setTimeout(() => setCopiedPubkey(false), 2000);
    } catch {
      // Ignore clipboard failures in restricted headless browsers
    }
  };

  return (
    <section
      id="ecosystem-catalog"
      data-testid="ecosystem-catalog-panel"
      className="space-y-5 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <Globe className="h-5 w-5 text-emerald-600" />
            <h2 className="text-lg font-bold text-slate-900">
              官网实时镜像源 · 能力目录与镜像版本（Track-B Ed25519 签名同步）
            </h2>
          </div>
          <p className="mt-1 text-xs text-slate-500">
            免登录公开可读：客户端启动与手动刷新将自动核验以下 Ed25519 签名清单并同步到本地，实时覆盖镜像源、工具链 SHA256 与容器能力矩阵。
          </p>
        </div>
        <button
          type="button"
          disabled={loading}
          data-testid="ecosystem-refresh-btn"
          onClick={onRefresh}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          刷新实时清单
        </button>
      </div>

      {!bundle ? (
        <div className="rounded-xl border border-dashed border-slate-300 bg-slate-50 p-6 text-center text-xs text-slate-500">
          {loading ? "正在从 Cloud API 加载 Ed25519 签名清单..." : "暂未获取到官方注册表 Bundle。"}
        </div>
      ) : (
        <>
          {/* Cryptographic Summary + 3 Signed Assets */}
          <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
            <div className="rounded-xl border border-emerald-200 bg-emerald-50/50 p-3 text-xs">
              <div className="flex items-center justify-between">
                <span className="inline-flex items-center gap-1 font-semibold text-emerald-900">
                  <ShieldCheck className="h-4 w-4 text-emerald-600" />
                  Ed25519 官方公钥
                </span>
                <button
                  type="button"
                  onClick={() => void handleCopyPubkey()}
                  className="inline-flex items-center gap-1 rounded bg-white px-1.5 py-0.5 text-[10px] font-medium text-emerald-800 ring-1 ring-emerald-200 hover:bg-emerald-50"
                >
                  {copiedPubkey ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                  {copiedPubkey ? "已复制" : "复制"}
                </button>
              </div>
              <div
                data-testid="ecosystem-pubkey-b64"
                className="mt-1.5 break-all rounded bg-white/80 p-1.5 font-mono text-[10px] text-slate-700"
              >
                {bundle.public_key_b64}
              </div>
              <div className="mt-1 font-mono text-[10px] text-emerald-800">
                ETag: {bundle.etag} · 官方模板 {officialTemplates.length} 个
              </div>
            </div>

            {(["mirrors.json", "capability-catalog.json", "agent-adapters.json"] as const).map(
              (assetKey) => {
                const summary = bundle.summaries?.[assetKey];
                const env = bundle.envelopes?.[assetKey];
                return (
                  <div
                    key={assetKey}
                    data-testid={`ecosystem-asset-${assetKey}`}
                    className="rounded-xl border border-slate-200 bg-slate-50/70 p-3 text-xs"
                  >
                    <div className="font-mono text-[11px] font-bold text-slate-900">
                      {assetKey}
                    </div>
                    <div className="mt-1 text-[11px] text-slate-700">
                      版本：<strong className="font-mono">{summary?.version ?? env?.version ?? "-"}</strong>
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[10px] text-slate-500">
                      SHA256: {summary?.sha256?.slice(0, 16) ?? "-"}...
                    </div>
                    <div className="mt-1 inline-block rounded bg-white px-1.5 py-0.5 text-[10px] text-slate-600 ring-1 ring-slate-200">
                      来源：{summary?.source ?? "embedded"}
                    </div>
                  </div>
                );
              }
            )}
          </div>

          {/* Container & Mirror Matrix */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="space-y-2.5 rounded-xl border border-slate-200 bg-slate-50/60 p-4 text-xs">
              <div className="flex items-center gap-1.5 font-semibold text-slate-900">
                <Server className="h-4 w-4 text-sky-600" />
                容器镜像加速器与非 Hub 前缀重写规则 (mirrors.json v
                {mirrorsPayload?.schema_version ?? "2.0"})
              </div>
              <div>
                <div className="mb-1 text-[11px] font-medium text-slate-600">
                  中国大陆 Docker Hub 加速节点：
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {cnRegistries.map((host) => (
                    <span
                      key={host}
                      className="rounded-md bg-white px-2 py-0.5 font-mono text-[11px] text-slate-800 ring-1 ring-slate-200"
                    >
                      {host}
                    </span>
                  ))}
                </div>
              </div>
              <div>
                <div className="mb-1 text-[11px] font-medium text-slate-600">
                  非 Docker Hub 自动代理前缀重写 (Compose / Podman)：
                </div>
                <div className="grid grid-cols-1 gap-1 sm:grid-cols-2">
                  {Object.entries(prefixMirrors).map(([orig, proxy]) => {
                    const extraCount = prefixCandidateMap[orig]?.length ?? 1;
                    return (
                      <div
                        key={orig}
                        className="flex items-center justify-between rounded bg-white px-2 py-1 font-mono text-[10px] ring-1 ring-slate-200"
                      >
                        <span className="text-slate-600">{orig}</span>
                        <span className="text-emerald-700">
                          -&gt; {proxy}
                          {extraCount > 1 ? ` (+${extraCount - 1})` : ""}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>
              {Object.keys(providerHubs).length > 0 && (
                <div>
                  <div className="mb-1 text-[11px] font-medium text-slate-600">
                    智能 Provider 枢纽站模板与动态解析入口 ({Object.keys(providerHubs).length} 座核心枢纽)：
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {Object.entries(providerHubs).map(([pid, hub]) => (
                      <span
                        key={pid}
                        title={`${hub.base_url ?? ""} (${(hub.ecosystems ?? []).join(", ")})`}
                        className="rounded bg-white px-2 py-0.5 font-mono text-[10px] text-indigo-800 ring-1 ring-indigo-200"
                      >
                        {hub.display_name || pid} ({Object.keys(hub.paths ?? {}).length} 路径)
                      </span>
                    ))}
                  </div>
                </div>
              )}
              {Object.keys(regionMatrix).length > 0 && (
                <div>
                  <div className="mb-1 text-[11px] font-medium text-slate-600">
                    全球 4 区智能测速与 EWMA 自动路由矩阵 ({Object.keys(regionMatrix).length} 个大区 ·{" "}
                    {Object.keys(pmCandidatePools).length} 个多候选容灾池)：
                  </div>
                  <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                    {Object.entries(regionMatrix).map(([regKey, regProf]) => (
                      <div
                        key={regKey}
                        className="rounded bg-white px-2.5 py-1.5 text-[10px] ring-1 ring-slate-200"
                      >
                        <div className="flex items-center justify-between font-semibold text-slate-800">
                          <span className="font-mono">{regKey}</span>
                          <span className="text-slate-500">
                            {(regProf.apt_mirrors?.length ?? 0)} APT ·{" "}
                            {(regProf.alpine_mirrors?.length ?? 0)} Alpine ·{" "}
                            {(regProf.container_registries?.length ?? 0)} OCI
                          </span>
                        </div>
                        {regProf.display_name && (
                          <div className="mt-0.5 truncate text-slate-500">
                            {regProf.display_name}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}
              {(aptMirrorCn || alpineMirrorCn || ubuntuMirrorsCn.length > 0 || Object.keys(pytorchCn).length > 0) && (
                <div className="flex flex-wrap gap-1.5 text-[10px] text-slate-600">
                  {aptMirrorCn && (
                    <span className="rounded bg-white px-2 py-0.5 font-mono ring-1 ring-slate-200">
                      APT_MIRROR={aptMirrorCn}
                    </span>
                  )}
                  {ubuntuMirrorsCn[0] && (
                    <span className="rounded bg-white px-2 py-0.5 font-mono ring-1 ring-slate-200">
                      UBUNTU_MIRROR={ubuntuMirrorsCn[0]}
                    </span>
                  )}
                  {alpineMirrorCn && (
                    <span className="rounded bg-white px-2 py-0.5 font-mono ring-1 ring-slate-200">
                      ALPINE_MIRROR={alpineMirrorCn}
                    </span>
                  )}
                  {Object.keys(pytorchCn).length > 0 && (
                    <span className="rounded bg-white px-2 py-0.5 font-mono text-emerald-800 ring-1 ring-emerald-200">
                      PYTORCH_WHEELS={Object.keys(pytorchCn).join("/")}
                    </span>
                  )}
                </div>
              )}
              <div className="grid grid-cols-1 gap-1.5 pt-1 text-[10px] text-slate-600 sm:grid-cols-2">
                <div className="rounded bg-white p-2 ring-1 ring-slate-200">
                  <div className="font-semibold text-slate-800">
                    语言与前端工具镜像 (CN · {Object.keys(pmCn).length} 项)
                  </div>
                  <div className="mt-1 max-h-32 space-y-0.5 overflow-y-auto pr-1 font-mono">
                    {Object.entries(pmCn).map(([k, v]) => (
                      <div key={k} className="truncate" title={`${k}=${v}`}>
                        {k}={v}
                      </div>
                    ))}
                  </div>
                </div>
                <div className="rounded bg-white p-2 ring-1 ring-slate-200">
                  <div className="font-semibold text-slate-800">大模型推理加速 (CN)</div>
                  <div className="mt-1 space-y-0.5 font-mono">
                    {Object.entries(modelsCn).map(([k, v]) => (
                      <div key={k} className="truncate" title={`${k}=${v}`}>
                        {k}={v}
                      </div>
                    ))}
                    {Object.keys(ollamaAliases).length > 0 && (
                      <div className="pt-1 font-sans text-[10px] text-emerald-700">
                        Ollama ModelScope 自动映射：{Object.keys(ollamaAliases).length} 个常用模型别名
                      </div>
                    )}
                  </div>
                </div>
              </div>
            </div>

            {/* Managed Toolchains */}
            <div className="space-y-2.5 rounded-xl border border-slate-200 bg-slate-50/60 p-4 text-xs">
              <div className="flex items-center gap-1.5 font-semibold text-slate-900">
                <HardDrive className="h-4 w-4 text-indigo-600" />
                受管二进制与工具链目录（{tools.length} 项 · 多源容灾 + 6 平台 SHA256）
              </div>
              <div className="max-h-56 space-y-1.5 overflow-y-auto pr-1">
                {tools.map((tool) => {
                  const plats = Object.keys(tool.platforms ?? {});
                  const cnCount = Math.max(
                    tool.cn_mirrors?.length ?? 0,
                    tool.cn_mirror ? 1 : 0
                  );
                  return (
                    <div
                      key={tool.tool_id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-white px-3 py-2 ring-1 ring-slate-200"
                    >
                      <div className="min-w-0">
                        <div className="font-semibold text-slate-900">
                          {tool.display_name}{" "}
                          <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-700">
                            {tool.version}
                          </span>
                        </div>
                        <div className="mt-0.5 text-[10px] text-slate-500">
                          策略：{tool.install_strategy} · 国内镜像候选 {cnCount} 路
                          {plats.length > 0 ? ` · 平台 SHA256 (${plats.length})` : " · 系统安装引导"}
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>

          {/* 35+ Capability Catalog & Pinned Image Matrix */}
          <div className="space-y-3 border-t border-slate-200 pt-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-900">
                <Boxes className="h-4 w-4 text-emerald-600" />
                容器能力积木目录（共 {capabilities.length} 项 · 严禁 :latest 浮动 tag）
              </div>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <div className="relative">
                  <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-400" />
                  <input
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="搜索能力 / 镜像名"
                    className="rounded-lg border border-slate-200 py-1 pr-3 pl-8 text-xs"
                  />
                </div>
                <select
                  value={catFilter}
                  onChange={(e) => setCatFilter(e.target.value)}
                  className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs"
                >
                  <option value="all">全部分类 ({capabilities.length})</option>
                  {categories.map((cat) => (
                    <option key={cat} value={cat}>
                      {cat}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="grid max-h-96 grid-cols-1 gap-2.5 overflow-y-auto pr-1 md:grid-cols-2 lg:grid-cols-3">
              {filteredCapabilities.map((cap) => (
                <div
                  key={cap.capability_id}
                  data-testid={`ecosystem-cap-${cap.capability_id}`}
                  className="flex flex-col justify-between gap-1.5 rounded-xl border border-slate-200 bg-slate-50/50 p-3 text-xs"
                >
                  <div>
                    <div className="flex items-start justify-between gap-2">
                      <span className="font-semibold text-slate-900">{cap.display_name}</span>
                      <span className="shrink-0 rounded bg-slate-200 px-1.5 py-0.5 font-mono text-[10px] text-slate-700">
                        {cap.category}
                      </span>
                    </div>
                    <div className="mt-1 break-all rounded bg-white px-2 py-1 font-mono text-[10px] text-emerald-800 ring-1 ring-slate-200">
                      {cap.image}
                    </div>
                    <p className="mt-1 line-clamp-2 text-[11px] text-slate-600">{cap.description}</p>
                  </div>
                  <div className="space-y-1 border-t border-slate-200/70 pt-1.5 text-[10px] text-slate-500">
                    <div className="flex flex-wrap items-center justify-between gap-1">
                      <span className="inline-flex items-center gap-1">
                        <Cpu className="h-3 w-3" />
                        {cap.default_resources.mem_limit_mb} MiB / {cap.default_resources.cpus} vCPU
                      </span>
                      <span>
                        {cap.verified_digest ? "Digest 已锁" : "Minor/Patch Tag 已锁"}
                      </span>
                    </div>
                    {cap.profile_affinity && cap.profile_affinity.length > 0 && (
                      <div className="truncate font-mono text-slate-600">
                        适用领域: {cap.profile_affinity.join(", ")}
                      </div>
                    )}
                    {cap.lightweight_alternative && (
                      <div className="text-amber-800">低配建议：{cap.lightweight_alternative}</div>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </>
      )}
    </section>
  );
}
