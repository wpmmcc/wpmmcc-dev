import type { ReactNode } from "react";
import { ShieldAlert, X } from "lucide-react";
import { useI18n } from "../i18n";

export interface ConfirmL3ModalProps {
  open: boolean;
  title: string;
  description: string;
  targetSummary?: string;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  busy?: boolean;
  confirmDisabled?: boolean;
  children?: ReactNode;
  onCancel: () => void;
  onConfirm: () => void;
}

export default function ConfirmL3Modal({
  open,
  title,
  description,
  targetSummary,
  confirmLabel,
  cancelLabel,
  danger = false,
  busy = false,
  confirmDisabled = false,
  children,
  onCancel,
  onConfirm,
}: ConfirmL3ModalProps) {
  const { t } = useI18n();
  if (!open) return null;
  const resolvedConfirmLabel = confirmLabel ?? t("confirmActionBtn");
  const resolvedCancelLabel = cancelLabel ?? t("cancelBtn");

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/55 p-4 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
    >
      <div className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-5 shadow-2xl">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div
              className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-xl ${
                danger ? "bg-rose-100 text-rose-700" : "bg-amber-100 text-amber-700"
              }`}
            >
              <ShieldAlert className="h-5 w-5" />
            </div>
            <div>
              <div className="text-[11px] font-semibold uppercase tracking-wide text-amber-700">
                {t("confirmL3GateBadge")}
              </div>
              <h3 className="text-base font-bold text-slate-900">{title}</h3>
            </div>
          </div>
          <button
            onClick={onCancel}
            disabled={busy}
            className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
            aria-label={resolvedCancelLabel}
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <p className="mt-3 text-xs leading-relaxed text-slate-600">{description}</p>

        {targetSummary && (
          <div className="mt-3 rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-[11px] break-all text-slate-800">
            {targetSummary}
          </div>
        )}

        {children && <div className="mt-3">{children}</div>}

        <div className="mt-5 flex items-center justify-end gap-2 text-xs">
          <button
            onClick={onCancel}
            disabled={busy}
            className="rounded-lg border border-slate-200 bg-white px-3.5 py-2 font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            {resolvedCancelLabel}
          </button>
          <button
            onClick={onConfirm}
            disabled={busy || confirmDisabled}
            className={`rounded-lg px-4 py-2 font-semibold text-white disabled:opacity-50 ${
              danger
                ? "bg-rose-600 hover:bg-rose-700"
                : "bg-slate-900 hover:bg-slate-800"
            }`}
          >
            {busy ? t("executingEllipsis") : resolvedConfirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
