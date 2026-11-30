/**
 * Cross-platform path helpers avoiding Unix-only `/tmp` defaults on Windows/macOS.
 */

export function detectPathSeparator(samplePath?: string | null): "\\" | "/" {
  if (samplePath && (samplePath.includes("\\") || /^[A-Za-z]:/.test(samplePath))) {
    return "\\";
  }
  return "/";
}

export function joinOsPath(base: string, ...segments: string[]): string {
  const sep = detectPathSeparator(base);
  const cleanedBase = base.replace(/[\\/]+$/, "");
  const cleanedSegs = segments
    .map((s) => s.replace(/^[\\/]+|[\\/]+$/g, ""))
    .filter((s) => s.length > 0);
  if (!cleanedBase) {
    return cleanedSegs.join(sep);
  }
  if (cleanedSegs.length === 0) {
    return cleanedBase;
  }
  return [cleanedBase, ...cleanedSegs].join(sep);
}

export function defaultBaseDir(
  profileInfo: { default_projects_dir?: string | null; data_dir?: string | null } | null | undefined,
  subdir?: string
): string {
  const projectsBase =
    profileInfo?.default_projects_dir?.trim() ||
    joinOsPath(profileInfo?.data_dir?.trim() || "~/wpmmcc-dev", "projects");
  return subdir ? joinOsPath(projectsBase, subdir) : projectsBase;
}
