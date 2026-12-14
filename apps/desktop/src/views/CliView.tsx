import { useMemo, useState } from "react";
import { Terminal } from "lucide-react";
import { useI18n } from "../i18n";
import TipBanner from "../shell/TipBanner";
import { Panel, PanelHeader } from "../shell/primitives";

interface CliEntry {
  id: string;
  group: string;
  command: string;
  summaryKey: "cliCmdDoctor" | "cliCmdHwProfile" | "cliCmdFitPolicy" | "cliCmdFitEval" | "cliCmdSkillCatalog" | "cliCmdSkillImport" | "cliCmdAgents" | "cliCmdTemplate" | "cliCmdEnv" | "cliCmdRuntime";
  level: "L0" | "L1" | "L2" | "L3";
}

const ENTRIES: CliEntry[] = [
  { id: "doctor", group: "host", command: "wpmmcc-dev doctor", summaryKey: "cliCmdDoctor", level: "L0" },
  { id: "hw-profile", group: "host", command: "wpmmcc-dev hw profile", summaryKey: "cliCmdHwProfile", level: "L0" },
  { id: "fit-get", group: "host", command: "wpmmcc-dev hw fit-policy-get", summaryKey: "cliCmdFitPolicy", level: "L0" },
  { id: "fit-eval", group: "host", command: "wpmmcc-dev hw fit-evaluate --intent env_up", summaryKey: "cliCmdFitEval", level: "L0" },
  { id: "skill-cat", group: "skill", command: "wpmmcc-dev skill catalog", summaryKey: "cliCmdSkillCatalog", level: "L0" },
  { id: "skill-imp", group: "skill", command: "wpmmcc-dev skill import --skill-id wpmmcc-workflow --scope user", summaryKey: "cliCmdSkillImport", level: "L1" },
  { id: "agents", group: "agent", command: "wpmmcc-dev agents scan", summaryKey: "cliCmdAgents", level: "L0" },
  { id: "template", group: "template", command: "wpmmcc-dev template official-list", summaryKey: "cliCmdTemplate", level: "L0" },
  { id: "env", group: "env", command: "wpmmcc-dev env status", summaryKey: "cliCmdEnv", level: "L0" },
  { id: "runtime", group: "runtime", command: "wpmmcc-dev runtime catalog", summaryKey: "cliCmdRuntime", level: "L0" },
];

/** First-class CLI command directory for humans and agents. */
export default function CliView() {
  const { t } = useI18n();
  const [q, setQ] = useState("");
  const [copied, setCopied] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase();
    if (!needle) return ENTRIES;
    return ENTRIES.filter(
      (e) =>
        e.command.toLowerCase().includes(needle) ||
        e.group.includes(needle) ||
        e.id.includes(needle),
    );
  }, [q]);

  const copy = async (cmd: string) => {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopied(cmd);
      window.setTimeout(() => setCopied(null), 1500);
    } catch {
      /* ignore */
    }
  };

  return (
    <div className="mx-auto max-w-6xl space-y-4" data-testid="cli-workbench">
      <TipBanner id="cli-workbench">{t("tipCliWorkbench")}</TipBanner>
      <Panel>
        <PanelHeader
          title={
            <span className="inline-flex items-center gap-1.5">
              <Terminal className="h-3.5 w-3.5" />
              {t("shellGlobalCli")}
            </span>
          }
          desc={t("shellGlobalCliDesc")}
        />
        <div className="space-y-3 px-4 py-3">
          <p className="text-xs text-ink-600">{t("cliWorkbenchIntro")}</p>
          <input
            data-testid="cli-search"
            className="w-full rounded border border-ink-200 bg-white px-3 py-2 text-sm"
            placeholder={t("cliSearchPlaceholder")}
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
        </div>
      </Panel>

      <div className="space-y-2" data-testid="cli-command-list">
        {filtered.map((entry) => (
          <Panel key={entry.id}>
            <div className="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="min-w-0 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <code className="truncate text-xs text-ink-900">{entry.command}</code>
                  <span className="rounded bg-ink-100 px-1.5 py-0.5 text-[10px] text-ink-500">
                    {entry.level}
                  </span>
                </div>
                <p className="text-xs text-ink-600">{t(entry.summaryKey)}</p>
              </div>
              <button
                type="button"
                className="shrink-0 rounded border border-ink-200 px-2.5 py-1 text-xs hover:bg-ink-50"
                data-testid={`cli-copy-${entry.id}`}
                onClick={() => void copy(entry.command)}
              >
                {copied === entry.command ? t("cliCopied") : t("cliCopy")}
              </button>
            </div>
          </Panel>
        ))}
      </div>
    </div>
  );
}
