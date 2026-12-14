import { type ChangeEvent, useMemo, useState } from "react";
import {
  ArrowUpCircle,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  FileArchive,
  Gift,
  Lock,
  Search,
  Sparkles,
  Ticket,
  UploadCloud,
  Users,
} from "lucide-react";
import {
  apiRequest,
  formatBytes,
  normalizeTemplateTags,
  publishTemplateVersion,
  readTemplateValidationBundle,
  resolveDownloadUrl,
  TEMPLATE_PACKAGE_MAX_BYTES,
  TEMPLATE_PACKAGE_MAX_MIB,
  TEMPLATE_PROFILES,
  uploadBinaryTemplate,
  type AcquireTemplateResp,
  type PortalTemplateItem,
  type PublishTemplateResp,
} from "../api";
import {
  formatCategoryDisplay,
  getPrimaryGroup,
  inferPrimaryCategory,
  TEMPLATE_CATEGORY_TAXONOMY,
} from "../templateTaxonomy";
import { TemplateValidationFile } from "./TemplateValidationFile";

interface Props {
  apiBase: string;
  token: string | null;
  currentUserId?: string;
  templates: PortalTemplateItem[];
  onRefreshTemplates: () => Promise<void>;
  onNotify: (message: string, tone?: "success" | "error" | "info") => void;
}

function isSafeHttpUrl(raw?: string): boolean {
  if (!raw) return false;
  return /^https?:\/\//i.test(raw.trim());
}

function renderReviewBadge(tpl: PortalTemplateItem) {
  const effective = (tpl.review_status || tpl.status || "active").toLowerCase();
  if (effective === "approved" || effective === "active") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-emerald-50 px-2 py-0.5 text-[10px] font-semibold text-emerald-700">
        <CheckCircle2 className="h-3 w-3" />
        {effective === "approved" ? "已审核通过" : "正常分发"}
      </span>
    );
  }
  if (effective === "pending" || effective === "pending_review") {
    return (
      <span className="rounded-full bg-amber-50 px-2 py-0.5 text-[10px] font-semibold text-amber-700">
        安全审核中
      </span>
    );
  }
  if (effective === "rejected") {
    return (
      <span className="rounded-full bg-rose-50 px-2 py-0.5 text-[10px] font-semibold text-rose-700">
        审核驳回
      </span>
    );
  }
  return (
    <span className="rounded-full bg-rose-100 px-2 py-0.5 text-[10px] font-semibold text-rose-800">
      已暂停/下架 ({effective})
    </span>
  );
}

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  const chunkSize = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

export default function TemplateMarketPanel({
  apiBase,
  token,
  currentUserId,
  templates,
  onRefreshTemplates,
  onNotify,
}: Props) {
  // Catalog filter & redeem
  const [query, setQuery] = useState("");
  const [sourceFilter, setSourceFilter] = useState<"all" | "official" | "community">(
    "all"
  );
  const [primaryCategoryFilter, setPrimaryCategoryFilter] = useState<string>("all");
  const [categoryFilter, setCategoryFilter] = useState<string>("all");
  const [visibilityFilter, setVisibilityFilter] = useState<string>("all");
  const [profileFilter, setProfileFilter] = useState<string>("all");
  const [redeemInput, setRedeemInput] = useState("");
  const [busyRedeem, setBusyRedeem] = useState(false);

  // Acquired download result
  const [acquiredDownload, setAcquiredDownload] = useState<{
    templateId: string;
    resolvedUrl: string;
    sha256: string;
    version: string;
    expiresAt: number;
  } | null>(null);
  const [acquiringId, setAcquiringId] = useState<string | null>(null);

  // Creator upload form
  const [uploadMode, setUploadMode] = useState<"binary" | "base64">("binary");
  const [tplSlug, setTplSlug] = useState("ai-rag-pro");
  const [tplName, setTplName] = useState("AI RAG Pro Starter");
  const [tplProfile, setTplProfile] = useState<string>("web");
  const [tplPrimaryCategory, setTplPrimaryCategory] = useState<string>("ai-agents");
  const [tplCategory, setTplCategory] = useState<string>("rag");
  const [tplVisibility, setTplVisibility] = useState("free_public");
  const [tplOrgId, setTplOrgId] = useState("");
  const [tplVersion, setTplVersion] = useState("1.0.0");
  const [tplTags, setTplTags] = useState("");
  const [tplLicense, setTplLicense] = useState("Apache-2.0");
  const [tplUpstreamUrl, setTplUpstreamUrl] = useState("");
  const [tplDescription, setTplDescription] = useState("Standardized .tplpkg template package");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [publishEvidence, setPublishEvidence] = useState<File | null>(null);
  const [tplB64, setTplB64] = useState("");
  const [busyPublish, setBusyPublish] = useState(false);

  // Living Upgrade (version publish) form
  const [upgradeTemplateId, setUpgradeTemplateId] = useState("");
  const [upgradeVersion, setUpgradeVersion] = useState("1.1.0");
  const [upgradeChangelog, setUpgradeChangelog] = useState("");
  const [upgradeFile, setUpgradeFile] = useState<File | null>(null);
  const [upgradeEvidence, setUpgradeEvidence] = useState<File | null>(null);
  const [upgradeFileKey, setUpgradeFileKey] = useState(0);
  const [busyUpgrade, setBusyUpgrade] = useState(false);

  // 10k+ CSV grant & invite code
  const [aclTemplateId, setAclTemplateId] = useState("");
  const [csvText, setCsvText] = useState("student1@example.com\nstudent2@example.com");
  const [maxUses, setMaxUses] = useState(10000);
  const [customInviteCode, setCustomInviteCode] = useState("");
  const [inviteCode, setInviteCode] = useState("");
  const [busyAcl, setBusyAcl] = useState(false);
  const [lastGrantSummary, setLastGrantSummary] = useState<{
    granted_count: number;
    skipped_unregistered: number;
    skipped_unpaid: number;
  } | null>(null);

  const strictlyOwnedTemplates = useMemo(() => {
    if (!currentUserId) return [];
    return templates.filter(
      (t) => t.owner_user_id === currentUserId && !t.is_official
    );
  }, [templates, currentUserId]);

  const ownedTemplates = useMemo(() => {
    if (!currentUserId) return templates;
    const mine = templates.filter((t) => t.owner_user_id === currentUserId);
    return mine.length > 0 ? mine : templates;
  }, [templates, currentUserId]);

  const effectiveAclTemplateId =
    aclTemplateId.trim() || ownedTemplates[0]?.id || templates[0]?.id || "";

  const effectiveUpgradeTemplateId = strictlyOwnedTemplates.some(
    (t) => t.id === upgradeTemplateId.trim()
  )
    ? upgradeTemplateId.trim()
    : strictlyOwnedTemplates[0]?.id || "";

  const filteredTemplates = useMemo(() => {
    const q = query.trim().toLowerCase();
    return templates.filter((tpl) => {
      if (sourceFilter === "official" && !tpl.is_official) {
        return false;
      }
      if (sourceFilter === "community" && tpl.is_official) {
        return false;
      }
      const effPrimary = tpl.primary_category || inferPrimaryCategory(tpl.category);
      if (primaryCategoryFilter !== "all" && effPrimary !== primaryCategoryFilter) {
        return false;
      }
      if (categoryFilter !== "all" && (tpl.category || "") !== categoryFilter) {
        return false;
      }
      if (visibilityFilter !== "all" && tpl.visibility !== visibilityFilter) {
        return false;
      }
      if (profileFilter !== "all" && tpl.profile !== profileFilter) {
        return false;
      }
      if (!q) return true;
      const tagsText = Array.isArray(tpl.tags) ? tpl.tags.join(" ") : "";
      return (
        tpl.name.toLowerCase().includes(q) ||
        tpl.slug.toLowerCase().includes(q) ||
        tpl.id.toLowerCase().includes(q) ||
        tpl.description.toLowerCase().includes(q) ||
        effPrimary.toLowerCase().includes(q) ||
        (tpl.category || "").toLowerCase().includes(q) ||
        tagsText.toLowerCase().includes(q)
      );
    });
  }, [
    templates,
    query,
    sourceFilter,
    primaryCategoryFilter,
    categoryFilter,
    visibilityFilter,
    profileFilter,
  ]);

  const csvRowCount = useMemo(() => {
    return csvText
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(
        (line) =>
          line.length > 0 &&
          line.toLowerCase() !== "email" &&
          line.toLowerCase() !== "user_id"
      ).length;
  }, [csvText]);

  const validatePackageFile = (file: File | null): File | null => {
    if (!file) return null;
    if (file.size > TEMPLATE_PACKAGE_MAX_BYTES) {
      onNotify(
        `文件 ${file.name} (${formatBytes(file.size)}) 超过 ${TEMPLATE_PACKAGE_MAX_MIB} MiB 模板包上限，请精简后再上传。`,
        "error"
      );
      return null;
    }
    return file;
  };

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const raw = e.target.files?.[0] ?? null;
    const valid = validatePackageFile(raw);
    setSelectedFile(valid);
    if (valid) {
      setUploadMode("binary");
    }
  };

  const handleUpgradeFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const raw = e.target.files?.[0] ?? null;
    const valid = validatePackageFile(raw);
    setUpgradeFile(valid);
    if (raw && !valid) {
      setUpgradeFileKey((k) => k + 1);
    }
  };

  const handleCsvFileUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const content = await file.text();
      setCsvText(content);
      onNotify(`已导入 CSV 名单 ${file.name}（${formatBytes(file.size)}）。`, "info");
    } catch {
      onNotify("读取 CSV 文件失败。", "error");
    }
  };

  const handlePublishTemplate = async () => {
    if (!token) {
      onNotify("请先登录有效付费席位后再发布云端模板。", "error");
      return;
    }
    if (!tplSlug.trim() || !tplName.trim() || !tplVersion.trim()) {
      onNotify("模板 Slug、名称和版本号不能为空。", "error");
      return;
    }
    if (uploadMode === "binary" ? !selectedFile : !tplB64.trim() && !selectedFile) {
      onNotify("请选择模板包或填写对应的 Base64 载荷。", "error");
      return;
    }

    const normalizedTagsStr = normalizeTemplateTags(tplTags);
    const parsedTags = normalizedTagsStr ? normalizedTagsStr.split(",") : undefined;

    setBusyPublish(true);
    try {
      const validationBundle = await readTemplateValidationBundle(
        publishEvidence, tplVersion, tplVisibility === "designated_paid" ? "env_live" : "instantiate"
      );
      let resp: PublishTemplateResp;
      if (uploadMode === "binary" && selectedFile) {
        resp = await uploadBinaryTemplate(apiBase, token, {
          slug: tplSlug.trim(),
          name: tplName.trim(),
          profile: tplProfile,
          visibility: tplVisibility,
          version: tplVersion.trim(),
          description: tplDescription.trim(),
          primary_category: tplPrimaryCategory || undefined,
          category: tplCategory || undefined,
          tags: parsedTags,
          license: tplLicense.trim() || undefined,
          upstream_url: tplUpstreamUrl.trim() || undefined,
          org_id: tplVisibility === "org" ? tplOrgId.trim() || undefined : undefined,
          validationBundle,
          data: selectedFile,
        });
      } else {
        let b64Payload = tplB64.trim();
        if (!b64Payload && selectedFile) {
          const buf = await selectedFile.arrayBuffer();
          b64Payload = arrayBufferToBase64(buf);
        }
        resp = await apiRequest<PublishTemplateResp>(
          apiBase,
          "/v1/templates",
          token,
          {
            method: "POST",
            body: JSON.stringify({
              slug: tplSlug.trim(),
              name: tplName.trim(),
              profile: tplProfile,
              visibility: tplVisibility,
              version: tplVersion.trim(),
              description: tplDescription.trim(),
              primary_category: tplPrimaryCategory || undefined,
              category: tplCategory || undefined,
              tags: parsedTags,
              license: tplLicense.trim() || undefined,
              upstream_url: tplUpstreamUrl.trim() || undefined,
              org_id: tplVisibility === "org" ? tplOrgId.trim() || undefined : undefined,
              tplpkg_b64: b64Payload,
              validation_bundle: validationBundle,
            }),
          }
        );
      }

      setAclTemplateId(resp.template_id);
      setUpgradeTemplateId(resp.template_id);
      const reviewNote = resp.review_status
        ? `（审核状态：${resp.review_status}）`
        : "";
      onNotify(`模板发布成功：${resp.template_id} ${reviewNote}`, "success");
      await onRefreshTemplates();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "发布模板失败", "error");
    } finally {
      setBusyPublish(false);
    }
  };

  const handlePublishVersion = async () => {
    if (!token) {
      onNotify("请先登录 $15/年 Pro 付费会员账号后再发布模板新版本。", "error");
      return;
    }
    if (!effectiveUpgradeTemplateId) {
      onNotify("请选择名下要升级的目标模板。", "error");
      return;
    }
    if (!upgradeVersion.trim()) {
      onNotify("请输入新版本号（如 1.1.0）。", "error");
      return;
    }
    if (!upgradeFile) {
      onNotify("请选择新版本的 .tplpkg / .tar.zst 模板包。", "error");
      return;
    }
    setBusyUpgrade(true);
    try {
      const current = strictlyOwnedTemplates.find((template) => template.id === effectiveUpgradeTemplateId);
      const validationBundle = await readTemplateValidationBundle(
        upgradeEvidence, upgradeVersion,
        current?.is_official || current?.visibility === "designated_paid" ? "env_live" : "instantiate"
      );
      const resp = await publishTemplateVersion(
        apiBase,
        token,
        effectiveUpgradeTemplateId,
        {
          version: upgradeVersion.trim(),
          changelog: upgradeChangelog.trim() || undefined,
          data: upgradeFile,
          validationBundle,
        }
      );
      setUpgradeFile(null);
      setUpgradeEvidence(null);
      setUpgradeFileKey((k) => k + 1);
      setUpgradeChangelog("");
      const publishedVersion =
        resp.version || resp.latest_version || upgradeVersion.trim();
      const reviewNote = resp.review_status
        ? `（审核状态：${resp.review_status}）`
        : "";
      onNotify(
        `模板 ${resp.template_id} 已发布新版本 v${publishedVersion}${reviewNote}`,
        "success"
      );
      await onRefreshTemplates();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "发布模板新版本失败", "error");
    } finally {
      setBusyUpgrade(false);
    }
  };

  const handleAcquire = async (tplId: string) => {
    setAcquiringId(tplId);
    try {
      const resp = await apiRequest<AcquireTemplateResp>(
        apiBase,
        `/v1/templates/${encodeURIComponent(tplId)}/acquire`,
        token,
        { method: "POST", body: "{}" }
      );
      const resolvedUrl = resolveDownloadUrl(apiBase, resp.download_url);
      setAcquiredDownload({
        templateId: tplId,
        resolvedUrl,
        sha256: resp.package_sha256,
        version: resp.version,
        expiresAt: resp.expires_at,
      });
      onNotify(`签发 5 分钟 CDN 下载链接成功：${resolvedUrl}`, "success");
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "获取下载链接失败", "error");
    } finally {
      setAcquiringId(null);
    }
  };

  const handleRedeem = async () => {
    if (!token) {
      onNotify("核销指定模板兑换码前，请先登录有效 Pro 付费会员账号。", "error");
      return;
    }
    if (!redeemInput.trim()) {
      onNotify("请输入邀请兑换码。", "error");
      return;
    }
    setBusyRedeem(true);
    try {
      const resp = await apiRequest<{ ok: boolean; template_id: string }>(
        apiBase,
        "/v1/templates/redeem",
        token,
        {
          method: "POST",
          body: JSON.stringify({ code: redeemInput.trim() }),
        }
      );
      setRedeemInput("");
      onNotify(`兑换成功！已获得模板 ${resp.template_id} 的永久下载授权。`, "success");
      await onRefreshTemplates();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "兑换码核销失败", "error");
    } finally {
      setBusyRedeem(false);
    }
  };

  const handleGrantCsv = async () => {
    if (!token || !effectiveAclTemplateId) {
      onNotify("请先登录并选择要授权的目标模板。", "error");
      return;
    }
    setBusyAcl(true);
    try {
      const resp = await apiRequest<{
        ok: boolean;
        granted_count: number;
        skipped_unregistered: number;
        skipped_unpaid: number;
      }>(
        apiBase,
        `/v1/templates/${encodeURIComponent(effectiveAclTemplateId)}/grants/csv`,
        token,
        {
          method: "POST",
          body: JSON.stringify({ csv_text: csvText }),
        }
      );
      setLastGrantSummary(resp);
      onNotify(
        `批量 CSV ACL 完成：成功授权 ${resp.granted_count} 人，未注册跳过 ${resp.skipped_unregistered} 人，未付费跳过 ${resp.skipped_unpaid} 人。`,
        "success"
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "批量 CSV 授权失败", "error");
    } finally {
      setBusyAcl(false);
    }
  };

  const handleCreateInvite = async () => {
    if (!token || !effectiveAclTemplateId) {
      onNotify("请先登录并选择目标模板。", "error");
      return;
    }
    setBusyAcl(true);
    try {
      const resp = await apiRequest<{
        ok: boolean;
        invite_code: string;
        max_uses: number;
      }>(
        apiBase,
        `/v1/templates/${encodeURIComponent(effectiveAclTemplateId)}/invite-codes`,
        token,
        {
          method: "POST",
          body: JSON.stringify({
            max_uses: Math.max(1, maxUses || 10000),
            code: customInviteCode.trim() || undefined,
          }),
        }
      );
      setInviteCode(resp.invite_code);
      onNotify(
        `已生成兑换码 ${resp.invite_code}（可核销上限 ${resp.max_uses} 人次）`,
        "success"
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "生成兑换码失败", "error");
    } finally {
      setBusyAcl(false);
    }
  };

  const copyText = async (val: string, label: string) => {
    try {
      await navigator.clipboard.writeText(val);
      onNotify(`已复制${label}到剪贴板。`, "info");
    } catch {
      onNotify("剪贴板写入受限，请手动复制。", "info");
    }
  };

  return (
    <section className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      {/* Left: Marketplace Catalog & Redeem */}
      <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              云端模板市场与指定授权目录
            </h2>
            <p className="text-[11px] text-slate-500">
              公开免费模板免登录即可签发 5 分钟 CDN 下载；指定付费模板须验证授权。
            </p>
          </div>
          <div className="flex items-center gap-1.5">
            <input
              value={redeemInput}
              onChange={(e) => setRedeemInput(e.target.value)}
              placeholder="输入模板兑换码 (INV-...)"
              className="w-40 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono focus:border-emerald-500 focus:outline-none"
            />
            <button
              type="button"
              disabled={busyRedeem}
              onClick={() => void handleRedeem()}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-medium hover:bg-slate-100 disabled:opacity-50"
            >
              <Ticket className="h-3.5 w-3.5 text-amber-600" />
              {busyRedeem ? "核销中" : "兑换"}
            </button>
          </div>
        </div>

        {/* Search & Filter */}
        <div className="space-y-2">
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="搜索模板名 / Slug / 标签"
                className="w-full rounded-lg border border-slate-200 py-1.5 pl-8 pr-2.5 focus:border-emerald-500 focus:outline-none"
              />
            </div>
            <select
              value={sourceFilter}
              onChange={(e) =>
                setSourceFilter(
                  e.target.value as "all" | "official" | "community"
                )
              }
              aria-label="模板来源筛选"
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
            >
              <option value="all">全部来源 (官方+社区)</option>
              <option value="official">官方免费系统模板</option>
              <option value="community">社区创作者模板</option>
            </select>
            <select
              value={primaryCategoryFilter}
              onChange={(e) => {
                const nextPrimary = e.target.value;
                setPrimaryCategoryFilter(nextPrimary);
                setCategoryFilter("all");
              }}
              aria-label="模板一级分类筛选"
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
            >
              <option value="all">全部一级分类</option>
              {TEMPLATE_CATEGORY_TAXONOMY.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.label}
                </option>
              ))}
            </select>
            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              aria-label="模板二级子类筛选"
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
            >
              <option value="all">全部二级子类</option>
              {(primaryCategoryFilter === "all"
                ? TEMPLATE_CATEGORY_TAXONOMY.flatMap((g) => g.subcategories)
                : getPrimaryGroup(primaryCategoryFilter).subcategories
              ).map((c) => (
                <option key={c.id} value={c.id}>
                  {c.label}
                </option>
              ))}
            </select>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <select
              value={visibilityFilter}
              onChange={(e) => setVisibilityFilter(e.target.value)}
              aria-label="模板可见性筛选"
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
            >
              <option value="all">全部可见性</option>
              <option value="free_public">公开免费 (free_public)</option>
              <option value="designated_paid">指定付费 (designated_paid)</option>
              <option value="org">组织私有 (org)</option>
            </select>
            <select
              value={profileFilter}
              onChange={(e) => setProfileFilter(e.target.value)}
              aria-label="模板项目类型筛选"
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
            >
              <option value="all">全部项目类型 (Profile)</option>
              {TEMPLATE_PROFILES.map((p) => (
                <option key={p} value={p}>
                  {p}
                </option>
              ))}
            </select>
          </div>
        </div>

        {/* Acquired Download Link Banner */}
        {acquiredDownload && (
          <div className="space-y-1.5 rounded-xl border border-emerald-200 bg-emerald-50 p-3 text-emerald-950">
            <div className="flex flex-wrap items-center justify-between gap-2 font-semibold">
              <span>
                已签发 CDN 下载链接：{acquiredDownload.templateId} (v
                {acquiredDownload.version})
              </span>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() =>
                    void copyText(acquiredDownload.resolvedUrl, "下载链接")
                  }
                  className="inline-flex items-center gap-1 rounded-md border border-emerald-300 bg-white px-2 py-0.5 text-[11px] hover:bg-emerald-100"
                >
                  <Copy className="h-3 w-3" /> 复制地址
                </button>
                <a
                  href={acquiredDownload.resolvedUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 rounded-md bg-emerald-700 px-2.5 py-0.5 text-[11px] font-semibold text-white hover:bg-emerald-800"
                >
                  <ExternalLink className="h-3 w-3" /> 立即下载
                </a>
              </div>
            </div>
            <div className="break-all font-mono text-[11px] text-emerald-800">
              {acquiredDownload.resolvedUrl}
            </div>
            <div className="font-mono text-[10px] text-emerald-700">
              BLAKE3/SHA256: {acquiredDownload.sha256} · 有效期至{" "}
              {new Date(acquiredDownload.expiresAt * 1000).toLocaleTimeString()}
            </div>
          </div>
        )}

        {/* Catalog List */}
        <div className="max-h-[34rem] space-y-2.5 overflow-y-auto pr-1">
          {filteredTemplates.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-200 bg-slate-50 p-6 text-center text-slate-500">
              暂无符合条件的云端模板。付费会员可在右侧上传 .tplpkg 包一键上架。
            </div>
          ) : (
            filteredTemplates.map((tpl) => {
              const isFree = tpl.visibility === "free_public";
              return (
                <div
                  key={tpl.id}
                  className="flex flex-col justify-between gap-3 rounded-xl border border-slate-100 bg-slate-50/80 p-3.5 sm:flex-row sm:items-center"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-semibold text-slate-900">{tpl.name}</span>
                      {tpl.is_official && (
                        <span className="inline-flex items-center gap-1 rounded-full bg-sky-100 px-2 py-0.5 text-[10px] font-semibold text-sky-800">
                          <Sparkles className="h-2.5 w-2.5" /> 官方免费
                        </span>
                      )}
                      {(tpl.primary_category || tpl.category) && (() => {
                        const catMeta = formatCategoryDisplay(tpl.primary_category, tpl.category);
                        return (
                          <span className="rounded-full bg-violet-100 px-2 py-0.5 text-[10px] font-medium text-violet-800">
                            {catMeta.primaryLabel} · {catMeta.subLabel}
                          </span>
                        );
                      })()}
                      {isFree ? (
                        <span className="inline-flex items-center gap-1 rounded-full bg-emerald-100 px-2 py-0.5 text-[10px] font-semibold text-emerald-800">
                          公开免费 · 免登录
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded-full bg-indigo-100 px-2 py-0.5 text-[10px] font-semibold text-indigo-800">
                          <Lock className="h-2.5 w-2.5" /> 指定付费授权
                        </span>
                      )}
                      {renderReviewBadge(tpl)}
                    </div>
                    <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-500">
                      <span>{tpl.id}</span>
                      <span>·</span>
                      <span>{tpl.slug}</span>
                      <span>·</span>
                      <span>v{tpl.latest_version}</span>
                      <span>·</span>
                      <span className="rounded bg-white px-1.5 py-0.5 text-slate-700">
                        {tpl.profile}
                      </span>
                      {tpl.license && (
                        <span className="rounded bg-white px-1.5 py-0.5 text-slate-600">
                          {tpl.license}
                        </span>
                      )}
                      {tpl.package_size_bytes !== undefined && (
                        <span>· {formatBytes(tpl.package_size_bytes)}</span>
                      )}
                      {isSafeHttpUrl(tpl.upstream_url) && (
                        <a
                          href={tpl.upstream_url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-0.5 text-sky-700 hover:underline"
                        >
                          <ExternalLink className="h-2.5 w-2.5" /> 上游源码
                        </a>
                      )}
                    </div>
                    {tpl.description && (
                      <p className="truncate text-[11px] text-slate-600">
                        {tpl.description}
                      </p>
                    )}
                    {Array.isArray(tpl.tags) && tpl.tags.length > 0 && (
                      <div className="flex flex-wrap gap-1 pt-0.5">
                        {tpl.tags.map((tag) => (
                          <span
                            key={tag}
                            className="rounded bg-slate-200/70 px-1.5 py-0.5 font-mono text-[10px] text-slate-700"
                          >
                            #{tag}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                  <button
                    type="button"
                    disabled={acquiringId === tpl.id}
                    onClick={() => void handleAcquire(tpl.id)}
                    className="inline-flex shrink-0 items-center justify-center gap-1 rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800 disabled:opacity-50"
                  >
                    <Download className="h-3.5 w-3.5" />
                    {acquiringId === tpl.id ? "签发中..." : "CDN 获取"}
                  </button>
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* Right: Creator Upload (.tplpkg + Base64 Fallback) & 10k+ ACL */}
      <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <UploadCloud className="h-4 w-4 text-emerald-600" />
            <span>创作者发布（.tplpkg 直传）与万级+ 指定 ACL</span>
          </div>
          <div className="inline-flex rounded-lg border border-slate-200 bg-slate-50 p-0.5 text-[11px]">
            <button
              type="button"
              onClick={() => setUploadMode("binary")}
              className={`rounded-md px-2.5 py-1 font-medium ${
                uploadMode === "binary"
                  ? "bg-white text-slate-900 shadow-sm"
                  : "text-slate-600"
              }`}
            >
              .tplpkg 二进制直传
            </button>
            <button
              type="button"
              onClick={() => setUploadMode("base64")}
              className={`rounded-md px-2.5 py-1 font-medium ${
                uploadMode === "base64"
                  ? "bg-white text-slate-900 shadow-sm"
                  : "text-slate-600"
              }`}
            >
              Base64 JSON 回退
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
          <input
            value={tplSlug}
            onChange={(e) => setTplSlug(e.target.value)}
            placeholder="模板 Slug (如 ai-rag-pro)"
            className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
          />
          <input
            value={tplName}
            onChange={(e) => setTplName(e.target.value)}
            placeholder="模板展示名称"
            className="rounded-lg border border-slate-200 px-2.5 py-1.5"
          />
          <input
            value={tplVersion}
            onChange={(e) => setTplVersion(e.target.value)}
            placeholder="版本号 (1.0.0)"
            className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
          />
        </div>

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
          <select
            value={tplProfile}
            onChange={(e) => setTplProfile(e.target.value)}
            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
          >
            {TEMPLATE_PROFILES.map((p) => (
              <option key={p} value={p}>
                领域：{p}
              </option>
            ))}
          </select>
          <select
            value={tplPrimaryCategory}
            onChange={(e) => {
              const nextPrimary = e.target.value;
              setTplPrimaryCategory(nextPrimary);
              const subs = getPrimaryGroup(nextPrimary).subcategories;
              if (!subs.some((s) => s.id === tplCategory)) {
                setTplCategory(subs[0]?.id ?? "general");
              }
            }}
            aria-label="创作者模板一级分类"
            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
          >
            {TEMPLATE_CATEGORY_TAXONOMY.map((g) => (
              <option key={g.id} value={g.id}>
                一级：{g.label}
              </option>
            ))}
          </select>
          <select
            value={tplCategory}
            onChange={(e) => setTplCategory(e.target.value)}
            aria-label="创作者模板分类 Category"
            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
          >
            {getPrimaryGroup(tplPrimaryCategory).subcategories.map((c) => (
              <option key={c.id} value={c.id}>
                子类：{c.label}
              </option>
            ))}
          </select>
          <select
            value={tplVisibility}
            onChange={(e) => setTplVisibility(e.target.value)}
            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
          >
            <option value="free_public">公开免费 (free_public)</option>
            <option value="designated_paid">指定付费 (designated_paid)</option>
            <option value="org">组织私有 (org)</option>
          </select>
        </div>
        {tplVisibility === "org" && (
          <input
            value={tplOrgId}
            onChange={(e) => setTplOrgId(e.target.value)}
            placeholder="org_id（发布到组织私有库，必填）"
            className="mt-2 w-full rounded-lg border border-slate-200 px-2.5 py-1.5"
          />
        )}

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
          <input
            value={tplTags}
            onChange={(e) => setTplTags(e.target.value)}
            placeholder="标签（逗号分隔，如 rag,llm）"
            className="rounded-lg border border-slate-200 px-2.5 py-1.5"
          />
          <input
            value={tplLicense}
            onChange={(e) => setTplLicense(e.target.value)}
            placeholder="开源协议 (如 Apache-2.0 / MIT)"
            className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
          />
          <input
            value={tplUpstreamUrl}
            onChange={(e) => setTplUpstreamUrl(e.target.value)}
            placeholder="上游参考仓库 URL (可选)"
            className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
          />
        </div>

        <input
          value={tplDescription}
          onChange={(e) => setTplDescription(e.target.value)}
          placeholder="模板简介"
          className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5"
        />

        <TemplateValidationFile
          label={`首发验证 JSON（${tplVisibility === "designated_paid" ? "L-C" : "L-B+"}）`}
          onChange={setPublishEvidence}
        />
        {uploadMode === "binary" ? (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-dashed border-slate-300 bg-slate-50 p-3">
            <label className="flex cursor-pointer items-center gap-2 font-medium text-slate-700">
              <FileArchive className="h-4 w-4 text-emerald-600" />
              <span>
                {selectedFile
                  ? `${selectedFile.name} (${formatBytes(selectedFile.size)})`
                  : `选择 .tplpkg / .tar.zst 模板包（≤ ${TEMPLATE_PACKAGE_MAX_MIB} MiB）`}
              </span>
              <input
                type="file"
                accept=".tplpkg,.tar.zst"
                onChange={handleFileChange}
                className="sr-only"
              />
              <span className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] hover:bg-slate-100">
                浏览文件
              </span>
            </label>
            <button
              type="button"
              disabled={busyPublish}
              onClick={() => void handlePublishTemplate()}
              className="rounded-lg bg-slate-900 px-3.5 py-1.5 font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {busyPublish
                ? "上传发布中..."
                : "上传 .tplpkg 并发布"}
            </button>
          </div>
        ) : (
          <div className="flex flex-wrap gap-2">
            <input
              value={tplB64}
              onChange={(e) => setTplB64(e.target.value)}
              placeholder="Base64 载荷（可使用先前已选模板包）"
              className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
            />
            <button
              type="button"
              disabled={busyPublish}
              onClick={() => void handlePublishTemplate()}
              className="rounded-lg bg-slate-900 px-3.5 py-1.5 font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {busyPublish ? "发布中..." : "Base64 发布模板"}
            </button>
          </div>
        )}

        {/* Living Upgrade: Publish New Version for Owned Templates */}
        <div className="space-y-2.5 border-t border-slate-100 pt-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 font-semibold text-slate-800">
              <ArrowUpCircle className="h-4 w-4 text-emerald-600" />
              <span>发布模板新版本 (Living Upgrade)</span>
            </div>
            <span className="text-[11px] text-slate-500">
              为名下已发布模板推送迭代 .tplpkg 并同步更新最新版本号
            </span>
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            <select
              value={effectiveUpgradeTemplateId}
              onChange={(e) => setUpgradeTemplateId(e.target.value)}
              aria-label="选择要升级的自有模板"
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
            >
              {strictlyOwnedTemplates.length === 0 ? (
                <option value="">暂无名下可升级模板</option>
              ) : (
                strictlyOwnedTemplates.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.slug} (当前 v{t.latest_version})
                  </option>
                ))
              )}
            </select>
            <input
              value={upgradeVersion}
              onChange={(e) => setUpgradeVersion(e.target.value)}
              placeholder="新版本号 (如 1.1.0)"
              className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
            />
            <input
              value={upgradeChangelog}
              onChange={(e) => setUpgradeChangelog(e.target.value)}
              placeholder="更新日志 Changelog (可选)"
              className="rounded-lg border border-slate-200 px-2.5 py-1.5"
            />
          </div>

          <TemplateValidationFile
            key={upgradeFileKey}
            label="新版验证 JSON（社区 L-B+，付费 L-C）"
            onChange={setUpgradeEvidence}
          />
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-dashed border-emerald-200 bg-emerald-50/40 p-3">
            <label className="flex cursor-pointer items-center gap-2 font-medium text-slate-700">
              <FileArchive className="h-4 w-4 text-emerald-600" />
              <span>
                {upgradeFile
                  ? `${upgradeFile.name} (${formatBytes(upgradeFile.size)})`
                  : `选择新版本 .tplpkg / .tar.zst 模板包（≤ ${TEMPLATE_PACKAGE_MAX_MIB} MiB）`}
              </span>
              <input
                key={upgradeFileKey}
                type="file"
                aria-label="选择新版本模板包"
                accept=".tplpkg,.tar.zst"
                onChange={handleUpgradeFileChange}
                className="sr-only"
              />
              <span className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] hover:bg-slate-100">
                浏览新版本包
              </span>
            </label>
            <button
              type="button"
              disabled={busyUpgrade || strictlyOwnedTemplates.length === 0}
              onClick={() => void handlePublishVersion()}
              className="inline-flex items-center gap-1 rounded-lg bg-emerald-700 px-3.5 py-1.5 font-semibold text-white hover:bg-emerald-800 disabled:opacity-50"
            >
              <ArrowUpCircle className="h-3.5 w-3.5" />
              {busyUpgrade ? "发布升级中..." : "发布新版本"}
            </button>
          </div>
        </div>

        {/* 10k+ ACL Section */}
        <div className="space-y-3 border-t border-slate-100 pt-3">
          <div className="flex items-center gap-1.5 font-semibold text-slate-800">
            <Users className="h-4 w-4 text-emerald-600" />
            <span>万级+ 指定付费用户 ACL 批量授权与兑换码签发</span>
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <select
              value={effectiveAclTemplateId}
              onChange={(e) => setAclTemplateId(e.target.value)}
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
            >
              {ownedTemplates.length === 0 ? (
                <option value="">请先发布或输入模板 ID</option>
              ) : (
                ownedTemplates.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.id} · {t.name}
                  </option>
                ))
              )}
            </select>
            <input
              value={aclTemplateId}
              onChange={(e) => setAclTemplateId(e.target.value)}
              placeholder="或手动输入模板 ID (tpl_...)"
              className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
            />
          </div>

          {/* Invite code generator */}
          <div className="flex flex-wrap items-center gap-2 rounded-xl bg-slate-50 p-2.5">
            <Gift className="h-4 w-4 shrink-0 text-amber-600" />
            <input
              type="number"
              min={1}
              max={1000000}
              value={maxUses}
              onChange={(e) => setMaxUses(Number(e.target.value) || 10000)}
              className="w-24 rounded-lg border border-slate-200 bg-white px-2 py-1 font-mono"
              title="最大可兑换次数"
            />
            <input
              value={customInviteCode}
              onChange={(e) => setCustomInviteCode(e.target.value)}
              placeholder="可选自定义前缀兑换码"
              className="min-w-32 flex-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 font-mono"
            />
            <button
              type="button"
              disabled={busyAcl}
              onClick={() => void handleCreateInvite()}
              className="rounded-lg border border-slate-300 bg-white px-3 py-1 font-medium hover:bg-slate-100 disabled:opacity-50"
            >
              生成万次兑换码
            </button>
          </div>

          {inviteCode && (
            <div className="flex items-center justify-between rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 font-mono text-amber-900">
              <span>最新兑换码：{inviteCode}</span>
              <button
                type="button"
                onClick={() => void copyText(inviteCode, "兑换码")}
                className="inline-flex items-center gap-1 rounded border border-amber-300 bg-white px-2 py-0.5 text-[11px]"
              >
                <Copy className="h-3 w-3" /> 复制
              </button>
            </div>
          )}

          {/* CSV Bulk Grant */}
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] text-slate-600">
                支持单次提交 10,000+ 行付费会员邮箱或 usr_ ID（当前有效行数：{csvRowCount}）
              </span>
              <label className="cursor-pointer rounded-md border border-slate-200 px-2.5 py-1 text-[11px] font-medium hover:bg-slate-50">
                导入 .csv / .txt
                <input
                  type="file"
                  accept=".csv,.txt"
                  onChange={(e) => void handleCsvFileUpload(e)}
                  className="sr-only"
                />
              </label>
            </div>
            <textarea
              rows={3}
              value={csvText}
              onChange={(e) => setCsvText(e.target.value)}
              placeholder="每行一个付费会员邮箱或 usr_ ID（支持一次性 10,000+ 行 CSV 批量授权）"
              className="w-full rounded-lg border border-slate-200 p-2 font-mono focus:border-emerald-500 focus:outline-none"
            />
            <div className="flex flex-wrap items-center justify-between gap-2">
              <button
                type="button"
                disabled={busyAcl}
                onClick={() => void handleGrantCsv()}
                className="rounded-lg bg-emerald-600 px-3.5 py-1.5 font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
              >
                {busyAcl ? "批量处理中..." : "执行批量 CSV 授权 (10,000+ ACL)"}
              </button>
              {lastGrantSummary && (
                <span className="text-[11px] text-slate-600">
                  成功 {lastGrantSummary.granted_count} · 未注册{" "}
                  {lastGrantSummary.skipped_unregistered} · 未付费{" "}
                  {lastGrantSummary.skipped_unpaid}
                </span>
              )}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
