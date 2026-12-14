import { useEffect, useState } from "react";
import { Link2, Unlink } from "lucide-react";
import { useI18n } from "../i18n";
import { dispatch } from "../services/bridge";
import {
  defaultComposeProjectName,
  defaultLeaseNamespace,
  MANAGED_ENV_UNBIND_DELETE_VOLUMES,
  MANAGED_ENV_UNBIND_REQUIRE_STOPPED,
  MANAGED_ENV_UNBIND_RETAIN_RUNNING,
} from "../utils/managedEnv";
import { Badge, Button, Panel, PanelHeader } from "../shell/primitives";
import ConfirmL3Modal from "./ConfirmL3Modal";

interface Props {
  projectDir: string;
  projectId: string | null | undefined;
  /** SSR / unit tests: seed env id without waiting for projectId effect. */
  initialEnvProjectId?: string;
  /** SSR / unit tests: force the unbind review dialog open. */
  unbindConfirmOpen?: boolean;
}

/**
 * T15 thin Owner affordance: bind/unbind managed-env association via Owner bridge.
 * Unbind always goes through a review confirm (no volume delete / no ownership transfer).
 */
export default function ManagedEnvPanel({
  projectDir,
  projectId,
  initialEnvProjectId,
  unbindConfirmOpen,
}: Props) {
  const { t } = useI18n();
  const pid = (projectId ?? "").trim();
  const [envProjectId, setEnvProjectId] = useState(
    () => (initialEnvProjectId ?? pid).trim()
  );
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [unbindOpen, setUnbindOpen] = useState(() => Boolean(unbindConfirmOpen));

  useEffect(() => {
    if (initialEnvProjectId !== undefined) return;
    if (!pid) return;
    setEnvProjectId((prev) => (prev.trim() ? prev : pid));
  }, [pid, initialEnvProjectId]);

  const envId = envProjectId.trim();
  const canAct = Boolean(projectDir.trim() && pid && envId);

  const runBind = async () => {
    if (!canAct) return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await dispatch(projectDir, {
        command: "env_managed_bind",
        params: {
          env_project_id: envId,
          project_id: pid,
          worktree_id: null,
          canonical_root_path: projectDir.trim(),
          compose_project_name: defaultComposeProjectName(envId),
          lease_namespace: defaultLeaseNamespace(envId),
        },
      });
      if (res.ok) {
        setFeedback(t("managedEnvBindOk", { env: envId, project: pid }));
      } else {
        setFeedback(
          t("managedEnvActionFail", {
            message: res.error?.message ?? t("managedEnvUnknownError"),
          })
        );
      }
    } catch (e) {
      setFeedback(
        t("managedEnvActionFail", {
          message: e instanceof Error ? e.message : String(e),
        })
      );
    } finally {
      setBusy(false);
    }
  };

  const runUnbind = async () => {
    if (!canAct) return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await dispatch(projectDir, {
        command: "env_managed_unbind",
        params: {
          env_project_id: envId,
          require_stopped: MANAGED_ENV_UNBIND_REQUIRE_STOPPED,
          retain_running: MANAGED_ENV_UNBIND_RETAIN_RUNNING,
          delete_volumes: MANAGED_ENV_UNBIND_DELETE_VOLUMES,
        },
      });
      setUnbindOpen(false);
      if (res.ok) {
        const removed =
          res.data &&
          typeof res.data === "object" &&
          "removed" in res.data &&
          Boolean((res.data as { removed?: boolean }).removed);
        setFeedback(
          removed
            ? t("managedEnvUnbindOk", { env: envId })
            : t("managedEnvUnbindMissing", { env: envId })
        );
      } else {
        setFeedback(
          t("managedEnvActionFail", {
            message: res.error?.message ?? t("managedEnvUnknownError"),
          })
        );
      }
    } catch (e) {
      setUnbindOpen(false);
      setFeedback(
        t("managedEnvActionFail", {
          message: e instanceof Error ? e.message : String(e),
        })
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Panel>
        <PanelHeader
          title={t("managedEnvTitle")}
          desc={t("managedEnvDesc")}
          action={<Badge>T15</Badge>}
        />
        <div data-testid="managed-env-panel" className="space-y-3 p-4 text-xs">
          <p className="text-[11px] leading-relaxed text-slate-600">
            {t("managedEnvReviewHint")}
          </p>
          <label className="block space-y-1">
            <span className="font-semibold text-slate-700">
              {t("managedEnvEnvIdLabel")}
            </span>
            <input
              data-testid="managed-env-id-input"
              value={envProjectId}
              onChange={(e) => setEnvProjectId(e.target.value)}
              placeholder={pid || t("managedEnvEnvIdPlaceholder")}
              className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 font-mono text-[11px]"
              disabled={busy}
            />
          </label>
          <div className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-[11px] text-slate-700">
            <div>
              {t("managedEnvProjectLabel")}: {pid || "—"}
            </div>
            <div>
              {t("managedEnvComposeLabel")}:{" "}
              {defaultComposeProjectName(envId) || "—"}
            </div>
          </div>
          {feedback && (
            <div
              data-testid="managed-env-feedback"
              className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-slate-800"
            >
              {feedback}
            </div>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant="secondary"
              disabled={!canAct || busy}
              onClick={() => void runBind()}
              data-testid="managed-env-bind-btn"
            >
              <Link2 className="h-3 w-3" />
              <span>{t("managedEnvBindBtn")}</span>
            </Button>
            <Button
              size="sm"
              variant="secondary"
              disabled={!canAct || busy}
              onClick={() => setUnbindOpen(true)}
              data-testid="managed-env-unbind-btn"
            >
              <Unlink className="h-3 w-3" />
              <span>{t("managedEnvUnbindBtn")}</span>
            </Button>
          </div>
        </div>
      </Panel>

      <ConfirmL3Modal
        open={unbindOpen}
        title={t("managedEnvUnbindModalTitle")}
        description={t("managedEnvUnbindModalDesc")}
        targetSummary={envId || undefined}
        confirmLabel={t("managedEnvUnbindModalConfirm")}
        danger
        busy={busy}
        onCancel={() => setUnbindOpen(false)}
        onConfirm={() => void runUnbind()}
      >
        <ul
          data-testid="managed-env-unbind-review"
          className="space-y-1 rounded-xl border border-amber-200 bg-amber-50 px-3 py-2 text-[11px] text-amber-950"
        >
          <li>{t("managedEnvReviewAssociationOnly")}</li>
          <li>{t("managedEnvReviewRetainRunning")}</li>
          <li>{t("managedEnvReviewNoVolumes")}</li>
          <li>{t("managedEnvReviewNoOwnership")}</li>
        </ul>
      </ConfirmL3Modal>
    </>
  );
}
