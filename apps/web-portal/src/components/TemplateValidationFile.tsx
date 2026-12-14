export function TemplateValidationFile({
  label,
  onChange,
}: {
  label: string;
  onChange: (file: File | null) => void;
}) {
  return (
    <label className="grid gap-1 text-xs text-slate-700">
      <span>{label}</span>
      <input
        type="file"
        aria-label={label}
        accept=".json,application/json"
        onChange={(event) => onChange(event.currentTarget.files?.[0] ?? null)}
        className="w-full rounded-lg border border-slate-200 bg-white px-2 py-1"
      />
      <span className="text-slate-500">
        请选择 <code>template validate --bundle-out</code> 为同一个模板包和版本生成的文件。
      </span>
    </label>
  );
}
