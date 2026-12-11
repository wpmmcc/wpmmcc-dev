import { useCallback, useEffect, useState } from "react";
import { Building2, RefreshCw } from "lucide-react";
import { Panel, PanelHeader } from "../shell/primitives";
import type { CommandRequest_Deserialize } from "../bindings";
import { useI18n } from "../i18n";
import { dispatch } from "../services/bridge";

const ORG_STORAGE_KEY = "wpmmcc.current_org_id";

export function readCurrentOrgId(): string {
  try {
    return window.localStorage.getItem(ORG_STORAGE_KEY)?.trim() ?? "";
  } catch {
    return "";
  }
}

export function writeCurrentOrgId(orgId: string) {
  try {
    if (!orgId.trim()) window.localStorage.removeItem(ORG_STORAGE_KEY);
    else window.localStorage.setItem(ORG_STORAGE_KEY, orgId.trim());
  } catch {
    // ignore
  }
}

interface OrgItem {
  org_id: string;
  slug?: string;
  name: string;
  my_role?: string;
  member_count?: number;
}

interface Props {
  refreshToken?: number;
  /** When true, also show create-org mini form. */
  allowCreate?: boolean;
}

/** Seat/org switcher — uses cloud.org.* when available; otherwise portal hint. */
export default function OrgSeatPanel({ refreshToken = 0, allowCreate = true }: Props) {
  const { t } = useI18n();
  const [orgs, setOrgs] = useState<OrgItem[]>([]);
  const [currentOrgId, setCurrentOrgId] = useState(readCurrentOrgId);
  const [newName, setNewName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [unsupported, setUnsupported] = useState(false);

  const load = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      const env = await dispatch(
        null,
        { command: "cloud_org_list" } as CommandRequest_Deserialize,
        null,
      );
      if (!env.ok) {
        const msg = env.error?.message ?? "cloud.org.list failed";
        if (/unknown|unsupported|not\s*implemented|INVALID/i.test(msg)) {
          setUnsupported(true);
        }
        setError(msg);
        setOrgs([]);
        return;
      }
      setUnsupported(false);
      const data = env.data as { organizations?: OrgItem[] } | null;
      setOrgs(data?.organizations ?? []);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load, refreshToken]);

  const selectOrg = (id: string) => {
    setCurrentOrgId(id);
    writeCurrentOrgId(id);
  };

  const createOrg = async () => {
    const name = newName.trim();
    if (!name) return;
    setBusy(true);
    setError(null);
    try {
      const env = await dispatch(
        null,
        { command: "cloud_org_create", params: { name } } as CommandRequest_Deserialize,
        null,
      );
      if (!env.ok) {
        setError(env.error?.message ?? "create org failed");
        return;
      }
      const data = env.data as { org_id?: string } | null;
      if (data?.org_id) selectOrg(data.org_id);
      setNewName("");
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Panel data-testid="org-seat-panel">
      <PanelHeader
        title={
          <span className="inline-flex items-center gap-1.5">
            <Building2 className="h-3.5 w-3.5" />
            {t("orgSeatTitle")}
          </span>
        }
        desc={t("orgSeatDesc")}
      />
      <div className="space-y-3 px-4 py-3 text-xs text-ink-700">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            className="inline-flex items-center gap-1 rounded border border-ink-200 px-2 py-1 hover:bg-ink-50"
            disabled={busy}
            onClick={() => void load()}
          >
            <RefreshCw className={`h-3 w-3 ${busy ? "animate-spin" : ""}`} />
            {t("orgSeatRefresh")}
          </button>
          <span className="text-ink-500">
            {t("orgSeatCurrentLabel")}
            {currentOrgId || t("orgSeatNoneSelected")}
          </span>
        </div>
        {unsupported && (
          <p className="text-amber-800">{t("orgSeatUnsupportedHint")}</p>
        )}
        {error && !unsupported && <p className="text-rose-700">{error}</p>}
        <div className="flex flex-wrap gap-2">
          {orgs.map((o) => (
            <button
              key={o.org_id}
              type="button"
              onClick={() => selectOrg(o.org_id)}
              className={`rounded-lg border px-2.5 py-1.5 text-left ${
                currentOrgId === o.org_id
                  ? "border-ink-900 bg-ink-900 text-white"
                  : "border-ink-200 hover:bg-ink-50"
              }`}
            >
              <div className="font-medium">{o.name}</div>
              <div className="text-[10px] opacity-80">
                {o.org_id}
                {o.my_role ? ` · ${o.my_role}` : ""}
              </div>
            </button>
          ))}
        </div>
        <div className="flex flex-wrap gap-2 border-t border-ink-100 pt-3">
          <input
            value={currentOrgId}
            onChange={(e) => selectOrg(e.target.value)}
            placeholder={t("orgSeatIdPlaceholder")}
            className="min-w-[14rem] flex-1 rounded border border-ink-200 px-2 py-1.5 font-mono"
            data-testid="org-current-id-input"
          />
          {allowCreate && (
            <>
              <input
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder={t("orgSeatNewNamePlaceholder")}
                className="rounded border border-ink-200 px-2 py-1.5"
              />
              <button
                type="button"
                disabled={busy || !newName.trim()}
                onClick={() => void createOrg()}
                className="rounded bg-ink-900 px-3 py-1.5 font-semibold text-white disabled:opacity-50"
              >
                {t("orgSeatCreate")}
              </button>
            </>
          )}
        </div>
      </div>
    </Panel>
  );
}
