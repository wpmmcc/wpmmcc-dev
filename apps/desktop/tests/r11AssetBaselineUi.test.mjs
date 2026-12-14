import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";

const { MESSAGES } = await import("../src/i18n.tsx");

test("zh/en overview asset R11 i18n keys stay symmetric", () => {
  const keys = [
    "overviewAssetSaveOk",
    "overviewAssetSaveFail",
    "overviewAssetVersionConflict",
    "overviewAssetBaselineHint",
  ];
  for (const k of keys) {
    assert.equal(typeof MESSAGES.zh[k], "string", `zh missing ${k}`);
    assert.equal(typeof MESSAGES.en[k], "string", `en missing ${k}`);
  }
  assert.ok(MESSAGES.zh.overviewAssetVersionConflict.includes("版本冲突"));
  assert.ok(MESSAGES.en.overviewAssetVersionConflict.includes("version conflict"));
});
