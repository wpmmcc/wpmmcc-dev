import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";

const {
  classifyBoardError,
  formatBoardErrorMessage,
  isLeaseConflictError,
  isResourceBusyError,
  isStaleRevisionError,
} = await import("../src/controllers/boardController.ts");
const { MESSAGES } = await import("../src/i18n.tsx");

const tZh = (key) => MESSAGES.zh[key];
const tEn = (key) => MESSAGES.en[key];

test("VERSION_CONFLICT drives stale revision handling while non-matching codes ignore Chinese substrings", () => {
  const versionErr = {
    code: "VERSION_CONFLICT",
    message: "expected revision 3, current revision 4",
    hint: "refresh board",
  };
  assert.equal(isStaleRevisionError(versionErr), true);
  assert.equal(isLeaseConflictError(versionErr), false);
  assert.equal(isResourceBusyError(versionErr), false);
  assert.equal(classifyBoardError(versionErr), "version_conflict");

  const zhOut = formatBoardErrorMessage(versionErr, "fallback", tZh);
  assert.equal(zhOut.closeCompleteModal, true);
  assert.ok(zhOut.message.includes(MESSAGES.zh.boardErrVersionConflict));

  const enOut = formatBoardErrorMessage(versionErr, "fallback", tEn);
  assert.equal(enOut.closeCompleteModal, true);
  assert.ok(enOut.message.includes(MESSAGES.en.boardErrVersionConflict));

  // Regression guard: legacy Chinese substrings without VERSION_CONFLICT must NOT trigger stale-revision modal close
  const spoofedTextErr = {
    code: "INVALID_PARAMS",
    message: "卡片已在后台更新，当前版本不一致",
    hint: "",
  };
  assert.equal(isStaleRevisionError(spoofedTextErr), false);
  assert.equal(classifyBoardError(spoofedTextErr), "other");
  const textOut = formatBoardErrorMessage(spoofedTextErr, "fallback", tZh);
  assert.equal(textOut.closeCompleteModal, false);
  assert.equal(textOut.message, spoofedTextErr.message);
});

test("LEASE_CONFLICT and RESOURCE_BUSY map to structured localized messages", () => {
  const leaseErr = {
    code: "LEASE_CONFLICT",
    message: "card is leased by agent-b",
    hint: "",
  };
  assert.equal(isLeaseConflictError(leaseErr), true);
  assert.equal(classifyBoardError(leaseErr), "lease_conflict");
  const leaseRes = formatBoardErrorMessage(leaseErr, "fallback", tEn);
  assert.equal(leaseRes.closeCompleteModal, false);
  assert.ok(leaseRes.message.includes(MESSAGES.en.boardErrLeaseConflict));

  const busyErr = {
    code: "RESOURCE_BUSY",
    message: "write lock busy",
    hint: "",
  };
  assert.equal(isResourceBusyError(busyErr), true);
  assert.equal(classifyBoardError(busyErr), "resource_busy");
  const busyRes = formatBoardErrorMessage(busyErr, "fallback", tZh);
  assert.equal(busyRes.closeCompleteModal, false);
  assert.ok(busyRes.message.includes(MESSAGES.zh.boardErrResourceBusy));
});

test("i18n zh and en dictionaries maintain exact key parity", () => {
  const zhKeys = Object.keys(MESSAGES.zh).sort();
  const enKeys = Object.keys(MESSAGES.en).sort();
  assert.deepEqual(zhKeys, enKeys);
});
