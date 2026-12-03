import { useEffect, useMemo, useRef, useState } from "react";
import { CornerDownLeft, Search, X } from "lucide-react";
import { useI18n, type MessageKey } from "../i18n";
import {
  buildPaletteItems,
  filterPaletteItems,
  type PaletteItem,
  type PaletteProjectBrief,
} from "./navigation";

interface Props {
  open: boolean;
  hasActiveProject: boolean;
  projects: readonly PaletteProjectBrief[];
  onClose: () => void;
  onExecute: (item: PaletteItem) => void;
}

export default function CommandPalette({
  open,
  hasActiveProject,
  projects,
  onClose,
  onExecute,
}: Props) {
  const { t } = useI18n();
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const allItems = useMemo(
    () => buildPaletteItems({ t, hasActiveProject, projects }),
    [t, hasActiveProject, projects]
  );

  const filtered = useMemo(
    () => filterPaletteItems(allItems, query),
    [allItems, query]
  );

  useEffect(() => {
    if (!open) return;
    setQuery("");
    setActiveIndex(0);
    const timer = window.setTimeout(() => inputRef.current?.focus(), 20);
    return () => window.clearTimeout(timer);
  }, [open]);

  useEffect(() => {
    if (activeIndex >= filtered.length) {
      setActiveIndex(Math.max(0, filtered.length - 1));
    }
  }, [filtered.length, activeIndex]);

  if (!open) return null;

  const grouped: Array<{ groupKey: MessageKey; items: Array<{ item: PaletteItem; flatIdx: number }> }> = [];
  const groupIndexMap = new Map<MessageKey, number>();

  filtered.forEach((item, flatIdx) => {
    let idx = groupIndexMap.get(item.groupKey);
    if (idx === undefined) {
      idx = grouped.length;
      groupIndexMap.set(item.groupKey, idx);
      grouped.push({ groupKey: item.groupKey, items: [] });
    }
    grouped[idx].items.push({ item, flatIdx });
  });

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") {
      e.preventDefault();
      onClose();
      return;
    }
    if (e.key === "ArrowDown") {
      e.preventDefault();
      if (filtered.length > 0) {
        setActiveIndex((prev) => (prev + 1) % filtered.length);
      }
      return;
    }
    if (e.key === "ArrowUp") {
      e.preventDefault();
      if (filtered.length > 0) {
        setActiveIndex((prev) => (prev - 1 + filtered.length) % filtered.length);
      }
      return;
    }
    if (e.key === "Enter") {
      e.preventDefault();
      const target = filtered[activeIndex];
      if (target) {
        onExecute(target);
        onClose();
      }
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-ink-950/45 pt-20 p-4 backdrop-blur-[1px]"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={t("shellCommandPaletteTitle")}
        onKeyDown={handleKeyDown}
        className="w-full max-w-xl overflow-hidden rounded-2xl border border-ink-200 bg-white shadow-2xl animate-soft-in"
      >
        <div className="flex items-center gap-2.5 border-b border-ink-100 px-4 py-3">
          <Search className="h-4 w-4 shrink-0 text-ink-400" />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIndex(0);
            }}
            placeholder={t("shellCommandPalettePlaceholder")}
            className="min-w-0 flex-1 text-sm text-ink-900 placeholder:text-ink-400 focus:outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label={t("close")}
            className="rounded-md p-1 text-ink-400 hover:bg-ink-100 hover:text-ink-700"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="max-h-80 overflow-y-auto p-2 space-y-2">
          {filtered.length === 0 ? (
            <div className="py-8 text-center text-xs text-ink-400">
              {t("shellCommandPaletteEmpty")}
            </div>
          ) : (
            grouped.map((g) => (
              <div key={g.groupKey} className="space-y-0.5">
                <div className="px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-ink-400">
                  {t(g.groupKey)}
                </div>
                {g.items.map(({ item, flatIdx }) => {
                  const selected = flatIdx === activeIndex;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onMouseEnter={() => setActiveIndex(flatIdx)}
                      onClick={() => {
                        onExecute(item);
                        onClose();
                      }}
                      className={`w-full flex items-center justify-between gap-2 rounded-lg px-3 py-2 text-left text-xs transition ${
                        selected
                          ? "bg-accent-soft text-accent-strong font-medium"
                          : "text-ink-700 hover:bg-ink-50"
                      }`}
                    >
                      <span className="truncate">{item.label}</span>
                      {selected && <CornerDownLeft className="h-3.5 w-3.5 shrink-0 text-accent" />}
                    </button>
                  );
                })}
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
