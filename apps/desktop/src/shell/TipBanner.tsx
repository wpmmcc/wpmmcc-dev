import { useState, type ReactNode } from "react";
import { Lightbulb, X } from "lucide-react";
import { useI18n } from "../i18n";

const STORAGE_KEY = "wpmmcc_dismissed_tips";

function loadDismissedTips(): Set<string> {
  try {
    if (typeof window === "undefined" || !window.localStorage) {
      return new Set();
    }
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return new Set();
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed)
      ? new Set(parsed.filter((v): v is string => typeof v === "string"))
      : new Set();
  } catch {
    return new Set();
  }
}

function saveDismissedTip(id: string): void {
  try {
    if (typeof window === "undefined" || !window.localStorage) return;
    const current = loadDismissedTips();
    current.add(id);
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify([...current]));
  } catch {
    // ignore storage failures
  }
}

export default function TipBanner({
  id,
  children,
}: {
  id: string;
  children: ReactNode;
}) {
  const { t } = useI18n();
  const [dismissed, setDismissed] = useState<boolean>(() => loadDismissedTips().has(id));

  if (dismissed) return null;

  return (
    <div
      data-testid={`tip-banner-${id}`}
      className="flex items-start gap-2.5 rounded-xl border border-blue-200/80 bg-blue-50/70 px-3.5 py-2.5 text-xs text-blue-950"
    >
      <Lightbulb className="mt-0.5 h-4 w-4 shrink-0 text-blue-600" />
      <div className="min-w-0 flex-1 leading-relaxed">{children}</div>
      <button
        type="button"
        onClick={() => {
          saveDismissedTip(id);
          setDismissed(true);
        }}
        aria-label={t("shellDismissTip")}
        title={t("shellDismissTip")}
        className="inline-flex shrink-0 items-center gap-1 rounded-md px-1.5 py-0.5 text-[11px] font-medium text-blue-700 hover:bg-blue-100"
      >
        <span>{t("shellDismissTip")}</span>
        <X className="h-3 w-3" />
      </button>
    </div>
  );
}
