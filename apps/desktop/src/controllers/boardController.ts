import type { CommandError } from "../bindings";
import type { MessageKey, TranslateFn } from "../i18n";

export type BoardErrorLike = Partial<Pick<CommandError, "code" | "message" | "hint">> | null | undefined;

export function isStaleRevisionError(err?: BoardErrorLike): boolean {
  return err?.code === "VERSION_CONFLICT";
}

export function isLeaseConflictError(err?: BoardErrorLike): boolean {
  return err?.code === "LEASE_CONFLICT";
}

export function isResourceBusyError(err?: BoardErrorLike): boolean {
  return err?.code === "RESOURCE_BUSY";
}

export type BoardErrorClassification =
  | "version_conflict"
  | "lease_conflict"
  | "resource_busy"
  | "other";

export function classifyBoardError(err?: BoardErrorLike): BoardErrorClassification {
  if (isStaleRevisionError(err)) return "version_conflict";
  if (isLeaseConflictError(err)) return "lease_conflict";
  if (isResourceBusyError(err)) return "resource_busy";
  return "other";
}

export function formatBoardErrorMessage(
  err: BoardErrorLike,
  fallbackMessage: string,
  t: TranslateFn | ((key: MessageKey) => string)
): {
  classification: BoardErrorClassification;
  closeCompleteModal: boolean;
  message: string;
} {
  const classification = classifyBoardError(err);
  const rawDetail = err?.message?.trim() ?? "";
  switch (classification) {
    case "version_conflict": {
      const base = t("boardErrVersionConflict");
      return {
        classification,
        closeCompleteModal: true,
        message: rawDetail ? `${base} (${rawDetail})` : base,
      };
    }
    case "lease_conflict": {
      const base = t("boardErrLeaseConflict");
      return {
        classification,
        closeCompleteModal: false,
        message: rawDetail ? `${base} (${rawDetail})` : base,
      };
    }
    case "resource_busy": {
      const base = t("boardErrResourceBusy");
      return {
        classification,
        closeCompleteModal: false,
        message: rawDetail ? `${base} (${rawDetail})` : base,
      };
    }
    default:
      return {
        classification,
        closeCompleteModal: false,
        message: rawDetail || fallbackMessage,
      };
  }
}
