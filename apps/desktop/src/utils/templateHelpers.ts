export function isNonEmptyDirError(err?: { message?: string } | null): boolean {
  const msg = err?.message ?? "";
  return (
    msg.includes("目标目录非空") ||
    msg.includes("目标目录已存在项目或文件") ||
    msg.includes("--overwrite") ||
    msg.includes("确认备份") ||
    msg.toLowerCase().includes("not empty")
  );
}

export function isUnsignedTemplateError(
  err?: { message?: string } | string | null
): boolean {
  const msg = typeof err === "string" ? err : (err?.message ?? "");
  const lower = msg.toLowerCase();
  return (
    msg.includes("未签名") ||
    lower.includes("unsigned") ||
    lower.includes("allow_unsigned")
  );
}

export function signatureTrustBadge(level?: string): { label: string; className: string } {
  switch (level) {
    case "official_verified":
      return {
        label: "官方签名已验证",
        className: "border border-emerald-200 bg-emerald-100 text-emerald-800",
      };
    case "third_party_signed":
      return {
        label: "第三方自签名（请核实作者来源）",
        className: "border border-amber-200 bg-amber-100 text-amber-900",
      };
    case "tampered":
      return {
        label: "签名校验失败（疑似篡改）",
        className: "border border-rose-300 bg-rose-100 text-rose-800",
      };
    default:
      return {
        label: "未签名本地包（无作者签名，仅导入可信来源）",
        className: "border border-amber-300 bg-amber-50 text-rose-900",
      };
  }
}
