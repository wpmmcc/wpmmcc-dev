import { useCallback, useEffect, useState } from "react";
import { Sparkles } from "lucide-react";
import { useI18n } from "../i18n";
import TipBanner from "../shell/TipBanner";
import { Panel, PanelHeader } from "../shell/primitives";
import { dispatch } from "../services/bridge";

interface SkillItem {
  id: string;
  name: string;
  version: string;
  category: string;
  description: string;
  compatibility?: string;
  platforms?: string[];
  min_ram_mb?: number;
  when_to_use?: string;
  mcp_tools?: string[];
  verify_checklist?: string[];
}

interface Props {
  projectDir: string;
  refreshToken: number;
}

/** Official Skill market — vendor curated, no user upload. */
export default function SkillsView({ projectDir, refreshToken }: Props) {
  const { t } = useI18n();
  const [skills, setSkills] = useState<SkillItem[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [lastPath, setLastPath] = useState<string | null>(null);
  const hasProject = Boolean(projectDir.trim());

  const load = useCallback(async () => {
    setError(null);
    try {
      const env = await dispatch(null, { command: "skill_catalog" }, null);
      if (!env.ok) {
        setError(env.error?.message ?? t("skillsLoadFailed"));
        return;
      }
      const data = env.data as { skills?: SkillItem[] } | null;
      setSkills(data?.skills ?? []);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [t]);

  useEffect(() => {
    void load();
  }, [load, refreshToken]);

  const importSkill = async (skillId: string, scope: "user" | "project") => {
    setBusyId(skillId);
    setError(null);
    setLastPath(null);
    try {
      const env = await dispatch(
        scope === "project" ? projectDir : null,
        {
          command: "skill_import",
          params: {
            skill_id: skillId,
            scope,
            project_dir: scope === "project" ? projectDir : null,
            force: false,
          },
        },
        null,
      );
      if (!env.ok) {
        setError(env.error?.message ?? t("skillsImportFailed"));
        return;
      }
      const data = env.data as { target_path?: string } | null;
      setLastPath(data?.target_path ?? null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="mx-auto max-w-6xl space-y-4" data-testid="skills-workbench">
      <TipBanner id="skills-workbench">{t("tipSkillsWorkbench")}</TipBanner>
      <Panel>
        <PanelHeader
          title={
            <span className="inline-flex items-center gap-1.5">
              <Sparkles className="h-3.5 w-3.5" />
              {t("shellGlobalSkills")}
            </span>
          }
          desc={t("shellGlobalSkillsDesc")}
        />
        <div className="space-y-2 px-4 py-3 text-xs text-ink-600">
          <p>{t("skillsOfficialOnlyNote")}</p>
          <p data-testid="skills-verify-note">{t("skillsVerifyNote")}</p>
          {lastPath && (
            <p className="text-emerald-700" data-testid="skills-import-path">
              {t("skillsImportedTo")}: {lastPath}
            </p>
          )}
          {error && (
            <p className="text-rose-700" data-testid="skills-error">
              {error}
            </p>
          )}
        </div>
      </Panel>

      <div className="space-y-3" data-testid="skills-list">
        {skills.map((sk) => (
          <Panel key={sk.id}>
            <div className="flex flex-col gap-3 px-4 py-3 sm:flex-row sm:items-start sm:justify-between">
              <div className="min-w-0 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium text-ink-900">{sk.name}</span>
                  <span className="rounded bg-ink-100 px-1.5 py-0.5 text-[10px] uppercase tracking-wide text-ink-500">
                    {sk.category}
                  </span>
                  <span className="text-[10px] text-ink-400">v{sk.version}</span>
                </div>
                <p className="text-xs text-ink-600">{sk.description}</p>
                {sk.when_to_use && (
                  <p className="text-[11px] text-ink-500" data-testid={`skill-when-${sk.id}`}>
                    <span className="font-semibold text-ink-700">{t("skillsWhenToUse")}: </span>
                    {sk.when_to_use}
                  </p>
                )}
                {Array.isArray(sk.mcp_tools) && sk.mcp_tools.length > 0 && (
                  <p className="text-[11px] text-ink-500" data-testid={`skill-mcp-${sk.id}`}>
                    <span className="font-semibold text-ink-700">{t("skillsMcpTools")}: </span>
                    {sk.mcp_tools.join(", ")}
                  </p>
                )}
                {Array.isArray(sk.verify_checklist) && sk.verify_checklist.length > 0 && (
                  <ul
                    className="list-disc pl-4 text-[11px] text-ink-500"
                    data-testid={`skill-checklist-${sk.id}`}
                  >
                    <li className="list-none font-semibold text-ink-700">
                      {t("skillsVerifyChecklist")}
                    </li>
                    {sk.verify_checklist.map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>
                )}
              </div>
              <div className="flex shrink-0 flex-wrap gap-2">
                <button
                  type="button"
                  className="rounded border border-ink-200 px-2.5 py-1 text-xs hover:bg-ink-50 disabled:opacity-50"
                  disabled={busyId === sk.id}
                  data-testid={`skill-import-user-${sk.id}`}
                  onClick={() => void importSkill(sk.id, "user")}
                >
                  {t("skillsImportUser")}
                </button>
                <button
                  type="button"
                  className="rounded border border-ink-200 px-2.5 py-1 text-xs hover:bg-ink-50 disabled:opacity-50"
                  disabled={!hasProject || busyId === sk.id}
                  title={!hasProject ? t("skillsNeedProject") : undefined}
                  data-testid={`skill-import-project-${sk.id}`}
                  onClick={() => void importSkill(sk.id, "project")}
                >
                  {t("skillsImportProject")}
                </button>
              </div>
            </div>
          </Panel>
        ))}
        {skills.length === 0 && !error && (
          <p className="px-1 text-xs text-ink-500">{t("skillsEmpty")}</p>
        )}
      </div>
    </div>
  );
}
