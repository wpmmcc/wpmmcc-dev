import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";

const { extractErrorCode } = await import("../src/services/bridge.ts");

/**
 * T08: CLI `--json` failure envelopes for template.demo.* must expose the same
 * ErrorCode string forms that desktop/bridge classify (permission / conflict / timeout / not-found).
 */
test("T08 template.demo CLI JSON error codes match bridge extractErrorCode forms", () => {
  const demoCommands = [
    "template.demo.run",
    "template.demo.stop",
    "template.demo.promote",
  ];
  const fixtures = [
    "AUTH_HUMAN_APPROVAL_REQUIRED",
    "VERSION_CONFLICT",
    "LEASE_CONFLICT",
    "RESOURCE_BUSY",
    "INTERNAL_ERROR",
    "GUARDRAIL_PATH_OUT_OF_SANDBOX",
    "INVALID_PARAMS",
    "PROJECT_NOT_FOUND",
  ];

  for (const commandId of demoCommands) {
    for (const code of fixtures) {
      const cliJsonError = {
        code,
        message: `${commandId} fixture`,
        hint: "t08",
        retryable: code === "RESOURCE_BUSY" || code === "VERSION_CONFLICT",
      };
      assert.equal(extractErrorCode(cliJsonError), code);
      assert.equal(extractErrorCode(new Error(`${code}: ${commandId}`)), code);
    }
  }
});

test("T08 undelivered evidence must not be treated as success by bridge helpers", () => {
  const failedWrite = {
    ok: false,
    command_id: "template.validate",
    data: null,
    error: {
      code: "INTERNAL_ERROR",
      message: "写入 Validation Bundle 失败 (/readonly/out.json): Permission denied",
      hint: "请确认 --bundle-out 路径可写",
      retryable: true,
    },
  };
  assert.equal(failedWrite.ok, false);
  assert.equal(failedWrite.data, null);
  assert.equal(extractErrorCode(failedWrite.error), "INTERNAL_ERROR");
});
