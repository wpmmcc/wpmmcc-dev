import { Lightbulb, X } from "lucide-react";
import { useEffect, useState } from "react";

const dismissed = new Set<string>(
  (() => {
    try {
      return JSON.parse(localStorage.getItem("ui-shell-tips") ?? "[]") as string[];
    } catch {
      return [];
    }
  })()
);

export default function TipBanner({
  id,
  children,
}: {
  id: string;
  children: React.ReactNode;
}) {
  const [open, setOpen] = useState(!dismissed.has(id));

  useEffect(() => {
    setOpen(!dismissed.has(id));
  }, [id]);

  if (!open) return null;

  return (
    <div className="mb-4 flex items-start gap-3 rounded-lg border border-teal-200/80 bg-accent-soft/50 px-3 py-2.5 text-[12px] text-accent-muted animate-fade-up">
      <Lightbulb className="mt-0.5 h-4 w-4 shrink-0" />
      <div className="min-w-0 flex-1 leading-relaxed">{children}</div>
      <button
        type="button"
        className="rounded-md p-1 text-accent-muted/70 hover:bg-white/70 hover:text-accent-muted"
        aria-label="关闭提示"
        onClick={() => {
          dismissed.add(id);
          localStorage.setItem("ui-shell-tips", JSON.stringify([...dismissed]));
          setOpen(false);
        }}
      >
        <X className="h-4 w-4" />
      </button>
    </div>
  );
}
