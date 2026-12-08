import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";

const { createElement } = await import("react");
const { renderToStaticMarkup } = await import("react-dom/server");
const { I18nProvider, MESSAGES } = await import("../src/i18n.tsx");
const {
  defaultComposeProjectName,
  defaultLeaseNamespace,
  MANAGED_ENV_UNBIND_DELETE_VOLUMES,
  MANAGED_ENV_UNBIND_REQUIRE_STOPPED,
  MANAGED_ENV_UNBIND_RETAIN_RUNNING,
} = await import("../src/utils/managedEnv.ts");
const { default: ManagedEnvPanel } = await import(
  "../src/components/ManagedEnvPanel.tsx"
);

function renderWithLocale(locale, element) {
  return renderToStaticMarkup(
    createElement(I18nProvider, { initialLocale: locale }, element)
  );
}

test("zh/en managedEnv i18n keys stay symmetric", () => {
  const zhKeys = Object.keys(MESSAGES.zh).filter((k) => k.startsWith("managedEnv"));
  const enKeys = Object.keys(MESSAGES.en).filter((k) => k.startsWith("managedEnv"));
  assert.deepEqual(zhKeys.sort(), enKeys.sort());
  assert.ok(zhKeys.length >= 16);
});

test("managedEnv defaults never enable volume delete and retain running explicitly", () => {
  assert.equal(MANAGED_ENV_UNBIND_DELETE_VOLUMES, false);
  assert.equal(MANAGED_ENV_UNBIND_REQUIRE_STOPPED, false);
  assert.equal(MANAGED_ENV_UNBIND_RETAIN_RUNNING, true);
  assert.equal(defaultComposeProjectName("env_a"), "wpmmcc-env_a");
  assert.equal(defaultLeaseNamespace("env_a"), "env_a");
  assert.equal(defaultComposeProjectName("  "), "");
});

test("ManagedEnvPanel SSR renders bind/unbind affordances", () => {
  const html = renderWithLocale(
    "en",
    createElement(ManagedEnvPanel, {
      projectDir: "/tmp/proj",
      projectId: "proj_ssr",
      initialEnvProjectId: "env_ssr",
    })
  );
  assert.ok(html.includes('data-testid="managed-env-panel"'));
  assert.ok(html.includes('data-testid="managed-env-bind-btn"'));
  assert.ok(html.includes('data-testid="managed-env-unbind-btn"'));
  assert.ok(html.includes("Managed environment binding"));
  assert.ok(html.includes("wpmmcc-env_ssr"));
  assert.equal(/[\u4E00-\u9FFF]/.test(html), false, `EN panel leaked CJK: ${html}`);

  const zhHtml = renderWithLocale(
    "zh",
    createElement(ManagedEnvPanel, {
      projectDir: "/tmp/proj",
      projectId: "proj_ssr",
      initialEnvProjectId: "env_ssr",
    })
  );
  assert.ok(zhHtml.includes("受管环境绑定"));
});

test("ManagedEnvPanel unbind review checklist is shown in confirm dialog", () => {
  const html = renderWithLocale(
    "en",
    createElement(ManagedEnvPanel, {
      projectDir: "/tmp/proj",
      projectId: "proj_ssr",
      initialEnvProjectId: "env_review",
      unbindConfirmOpen: true,
    })
  );
  assert.ok(html.includes('data-testid="managed-env-unbind-review"'));
  assert.ok(html.includes("delete_volumes=false"));
  assert.ok(html.includes("retain_running=true"));
  assert.ok(html.includes("Does not transfer project ownership"));
  assert.ok(html.includes("env_review"));
});
