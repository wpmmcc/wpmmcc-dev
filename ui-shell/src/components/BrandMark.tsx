export default function BrandMark({ compact = false }: { compact?: boolean }) {
  if (compact) {
    return (
      <div
        className="grid h-8 w-8 place-items-center rounded-md bg-white/10 text-[10px] font-bold tracking-wide text-accent-soft"
        aria-hidden
      >
        wm
      </div>
    );
  }

  return (
    <div className="flex items-center gap-2.5 px-1">
      <div
        className="grid h-8 w-8 place-items-center rounded-md bg-ink-900 text-[11px] font-bold tracking-wide text-accent-soft"
        aria-hidden
      >
        wm
      </div>
      <div className="min-w-0 leading-tight">
        <div className="font-display text-[15px] font-semibold tracking-tight text-ink-950">
          wpmmcc-dev
        </div>
        <div className="text-[11px] text-ink-400">本地开发与交付工作台</div>
      </div>
    </div>
  );
}
