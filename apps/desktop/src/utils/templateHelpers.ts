import {
  BACKEND_NON_EMPTY_DIR_MARKERS,
  BACKEND_UNSIGNED_TEMPLATE_MARKERS,
  translate,
  type TranslateFn,
} from "../i18n";

export function isNonEmptyDirError(err?: { message?: string } | null): boolean {
  const msg = err?.message ?? "";
  return (
    BACKEND_NON_EMPTY_DIR_MARKERS.some((marker) => msg.includes(marker)) ||
    msg.includes("--overwrite") ||
    msg.toLowerCase().includes("not empty")
  );
}

export function isUnsignedTemplateError(
  err?: { message?: string } | string | null
): boolean {
  const msg = typeof err === "string" ? err : (err?.message ?? "");
  const lower = msg.toLowerCase();
  return (
    BACKEND_UNSIGNED_TEMPLATE_MARKERS.some((marker) => msg.includes(marker)) ||
    lower.includes("unsigned") ||
    lower.includes("allow_unsigned")
  );
}

export function signatureTrustBadge(
  level?: string,
  t: TranslateFn = (key, vars) => translate("zh", key, vars)
): { label: string; className: string } {
  switch (level) {
    case "official_verified":
      return {
        label: t("tplTrustOfficial"),
        className: "border border-emerald-200 bg-emerald-100 text-emerald-800",
      };
    case "third_party_signed":
      return {
        label: t("tplTrustThirdParty"),
        className: "border border-amber-200 bg-amber-100 text-amber-900",
      };
    case "tampered":
      return {
        label: t("tplTrustTampered"),
        className: "border border-rose-300 bg-rose-100 text-rose-800",
      };
    default:
      return {
        label: t("tplTrustUnsigned"),
        className: "border border-amber-300 bg-amber-50 text-rose-900",
      };
  }
}
