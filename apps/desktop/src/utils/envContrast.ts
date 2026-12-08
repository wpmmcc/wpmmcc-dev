/** T14: helpers for thin Owner env-contrast panel (caller-supplied sides; engine scrubs). */

export type EnvContrastSideDraft = {
  env_id: string;
  label: string;
  status: string;
  preview_url: string;
  image_refs_raw: string;
};

export type EnvContrastFieldDiff = {
  field: string;
  left: string;
  right: string;
};

export type EnvContrastReportView = {
  task_label?: string | null;
  left_env_id: string;
  right_env_id: string;
  left_status: string;
  right_status: string;
  diffs: EnvContrastFieldDiff[];
  has_material_diff: boolean;
};

export function parseImageRefs(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function emptySideDraft(envId = ""): EnvContrastSideDraft {
  return {
    env_id: envId,
    label: "",
    status: "unknown",
    preview_url: "",
    image_refs_raw: "",
  };
}

export function sideDraftToParams(draft: EnvContrastSideDraft) {
  const preview = draft.preview_url.trim();
  return {
    env_id: draft.env_id.trim(),
    label: draft.label.trim(),
    status: draft.status.trim() || "unknown",
    preview_url: preview ? preview : null,
    image_refs: parseImageRefs(draft.image_refs_raw),
    notes_excerpt: null as string | null,
  };
}

export function parseContrastReport(data: unknown): EnvContrastReportView | null {
  if (!data || typeof data !== "object") return null;
  const d = data as Record<string, unknown>;
  if (typeof d.left_env_id !== "string" || typeof d.right_env_id !== "string") {
    return null;
  }
  const diffsRaw = Array.isArray(d.diffs) ? d.diffs : [];
  const diffs: EnvContrastFieldDiff[] = [];
  for (const row of diffsRaw) {
    if (!row || typeof row !== "object") continue;
    const r = row as Record<string, unknown>;
    if (
      typeof r.field === "string" &&
      typeof r.left === "string" &&
      typeof r.right === "string"
    ) {
      diffs.push({ field: r.field, left: r.left, right: r.right });
    }
  }
  return {
    task_label: typeof d.task_label === "string" ? d.task_label : null,
    left_env_id: d.left_env_id,
    right_env_id: d.right_env_id,
    left_status: typeof d.left_status === "string" ? d.left_status : "",
    right_status: typeof d.right_status === "string" ? d.right_status : "",
    diffs,
    has_material_diff: Boolean(d.has_material_diff),
  };
}
