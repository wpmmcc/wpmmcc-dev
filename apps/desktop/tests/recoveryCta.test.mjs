import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";

const {
  classifyFailureDetail,
  GOLDEN_DEMO_TEMPLATE_IDS,
  isGoldenDemoTemplate,
} = await import("../src/utils/recoveryCta.ts");

test("classifyFailureDetail maps engine/port/fit/mirror/health ASCII cues", () => {
  assert.deepEqual(classifyFailureDetail("Docker daemon unavailable"), {
    stage: "engine",
    action: "open_docker",
    hintKey: "recoveryHintOpenDocker",
  });
  assert.deepEqual(classifyFailureDetail("port 8080 address already in use"), {
    stage: "port",
    action: "free_port",
    hintKey: "recoveryHintFreePort",
  });
  assert.deepEqual(classifyFailureDetail("Fit capacity concurrent deny"), {
    stage: "fit",
    action: "reduce_load",
    hintKey: "recoveryHintReduceLoad",
  });
  assert.deepEqual(classifyFailureDetail("registry mirror pull failed timeout"), {
    stage: "mirror",
    action: "switch_mirror",
    hintKey: "recoveryHintSwitchMirror",
  });
  assert.deepEqual(classifyFailureDetail("preview health timeout"), {
    stage: "health",
    action: "check_health",
    hintKey: "recoveryHintCheckHealth",
  });
});

test("golden demo template whitelist matches T05 ids", () => {
  assert.deepEqual([...GOLDEN_DEMO_TEMPLATE_IDS], [
    "official-web-vite-api",
    "official-web-wordpress-cms",
  ]);
  assert.equal(isGoldenDemoTemplate("official-web-vite-api"), true);
  assert.equal(isGoldenDemoTemplate("official-web-astro-docs"), false);
});
