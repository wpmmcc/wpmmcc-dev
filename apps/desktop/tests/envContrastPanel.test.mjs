import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";

const { createElement } = await import("react");
const { renderToStaticMarkup } = await import("react-dom/server");
const { I18nProvider, MESSAGES } = await import("../src/i18n.tsx");
const {
  emptySideDraft,
  parseContrastReport,
  parseImageRefs,
  sideDraftToParams,
} = await import("../src/utils/envContrast.ts");
const { default: EnvContrastPanel } = await import(
  "../src/components/EnvContrastPanel.tsx"
);

function renderWithLocale(locale, element) {
  return renderToStaticMarkup(
    createElement(I18nProvider, { initialLocale: locale }, element)
  );
}

test("zh/en envContrast i18n keys stay symmetric", () => {
  const zhKeys = Object.keys(MESSAGES.zh).filter((k) =>
    k.startsWith("envContrast")
  );
  const enKeys = Object.keys(MESSAGES.en).filter((k) =>
    k.startsWith("envContrast")
  );
  assert.deepEqual(zhKeys.sort(), enKeys.sort());
  assert.ok(zhKeys.length >= 20);
});

test("envContrast helpers parse images and side params", () => {
  assert.deepEqual(parseImageRefs("nginx@sha256:abc, redis:7"), [
    "nginx@sha256:abc",
    "redis:7",
  ]);
  const draft = emptySideDraft("env_a");
  draft.status = "ready";
  draft.preview_url = "http://127.0.0.1:8080/";
  draft.image_refs_raw = "nginx:1.27";
  const params = sideDraftToParams(draft);
  assert.equal(params.env_id, "env_a");
  assert.equal(params.status, "ready");
  assert.equal(params.preview_url, "http://127.0.0.1:8080/");
  assert.deepEqual(params.image_refs, ["nginx:1.27"]);
  assert.equal(params.notes_excerpt, null);
});

test("parseContrastReport accepts Owner-shaped payload", () => {
  const report = parseContrastReport({
    left_env_id: "env_a",
    right_env_id: "env_b",
    left_status: "ready",
    right_status: "blocked",
    has_material_diff: true,
    diffs: [
      { field: "status", left: "ready", right: "blocked" },
      { field: "preview_url", left: "http://127.0.0.1:1/", right: "" },
    ],
  });
  assert.ok(report);
  assert.equal(report.has_material_diff, true);
  assert.equal(report.diffs.length, 2);
  assert.equal(parseContrastReport(null), null);
  assert.equal(parseContrastReport({ left_env_id: "only" }), null);
});

test("EnvContrastPanel SSR renders contrast affordances and diff table", () => {
  const html = renderWithLocale(
    "en",
    createElement(EnvContrastPanel, {
      projectDir: "/tmp/proj",
      projectId: "proj_ssr",
      initialLeftEnvId: "env_left",
      initialRightEnvId: "env_right",
      reportOverride: {
        left_env_id: "env_left",
        right_env_id: "env_right",
        left_status: "ready",
        right_status: "blocked",
        has_material_diff: true,
        diffs: [
          { field: "status", left: "ready", right: "blocked" },
          {
            field: "image_refs",
            left: "nginx@sha256:aaa",
            right: "nginx:1.27",
          },
        ],
      },
    })
  );
  assert.ok(html.includes('data-testid="env-contrast-panel"'));
  assert.ok(html.includes('data-testid="env-contrast-build-btn"'));
  assert.ok(html.includes('data-testid="env-contrast-diff-table"'));
  assert.ok(html.includes("Environment contrast (read-only)"));
  assert.ok(html.includes("status"));
  assert.ok(html.includes("image_refs"));
  assert.equal(/[\u4E00-\u9FFF]/.test(html), false, `EN panel leaked CJK: ${html}`);

  const zhHtml = renderWithLocale(
    "zh",
    createElement(EnvContrastPanel, {
      projectDir: "/tmp/proj",
      projectId: "proj_ssr",
      initialLeftEnvId: "env_left",
      initialRightEnvId: "env_right",
    })
  );
  assert.ok(zhHtml.includes("环境对照（只读）"));
});
