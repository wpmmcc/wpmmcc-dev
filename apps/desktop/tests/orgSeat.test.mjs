import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

const { readCurrentOrgId, writeCurrentOrgId, default: OrgSeatPanel } = await import(
  "../src/components/OrgSeatPanel.tsx"
);
const { default: SkillsView } = await import("../src/views/SkillsView.tsx");
const { default: AccountView } = await import("../src/views/AccountView.tsx");
const { I18nProvider } = await import("../src/i18n.tsx");
const bridge = await import("../src/services/bridge.ts");

function withLocalStorage(store, fn) {
  const prevWindow = globalThis.window;
  globalThis.window = {
    localStorage: {
      getItem(key) {
        return Object.prototype.hasOwnProperty.call(store, key) ? store[key] : null;
      },
      setItem(key, value) {
        store[key] = String(value);
      },
      removeItem(key) {
        delete store[key];
      },
    },
  };
  try {
    return fn();
  } finally {
    if (prevWindow === undefined) delete globalThis.window;
    else globalThis.window = prevWindow;
  }
}

test("readCurrentOrgId / writeCurrentOrgId persist wpmmcc.current_org_id", () => {
  const store = {};
  withLocalStorage(store, () => {
    assert.equal(readCurrentOrgId(), "");
    writeCurrentOrgId("org_acme");
    assert.equal(store["wpmmcc.current_org_id"], "org_acme");
    assert.equal(readCurrentOrgId(), "org_acme");
    writeCurrentOrgId("  ");
    assert.equal(store["wpmmcc.current_org_id"], undefined);
    assert.equal(readCurrentOrgId(), "");
  });
});

test("OrgSeatPanel SSR exposes seat/org switcher chrome", () => {
  const html = withLocalStorage({}, () =>
    renderToStaticMarkup(
      createElement(
        I18nProvider,
        { initialLocale: "zh" },
        createElement(OrgSeatPanel, { allowCreate: true })
      )
    )
  );
  assert.ok(html.includes('data-testid="org-seat-panel"'));
  assert.ok(html.includes('data-testid="org-current-id-input"'));
  assert.ok(html.includes("组织 / 席位"));
  assert.ok(html.includes("创建组织"));
  assert.ok(html.includes("$15") || html.includes("席位"));
});

test("AccountView mounts OrgSeatPanel", () => {
  const src = readFileSync(new URL("../src/views/AccountView.tsx", import.meta.url), "utf8");
  assert.match(src, /import OrgSeatPanel from "\.\.\/components\/OrgSeatPanel"/);
  assert.match(src, /<OrgSeatPanel/);
});

test("OrgSeatPanel dispatches cloud_org_list / cloud_org_create", () => {
  const src = readFileSync(
    new URL("../src/components/OrgSeatPanel.tsx", import.meta.url),
    "utf8"
  );
  assert.match(src, /command:\s*"cloud_org_list"/);
  assert.match(src, /command:\s*"cloud_org_create"/);
  assert.match(src, /wpmmcc\.current_org_id/);
});

test("SkillsView org catalog/import commands and panel testids", () => {
  const src = readFileSync(new URL("../src/views/SkillsView.tsx", import.meta.url), "utf8");
  assert.match(src, /readCurrentOrgId/);
  assert.match(src, /command:\s*"cloud_org_skill_catalog"/);
  assert.match(src, /command:\s*"cloud_org_skill_import"/);
  assert.match(src, /data-testid="org-skills-panel"/);
  assert.match(src, /data-testid="org-skills-org-id"/);

  const html = withLocalStorage({ "wpmmcc.current_org_id": "org_demo" }, () =>
    renderToStaticMarkup(
      createElement(I18nProvider, { initialLocale: "zh" }, createElement(SkillsView, {
        projectDir: "/tmp/p",
        refreshToken: 0,
      }))
    )
  );
  assert.ok(html.includes('data-testid="org-skills-panel"'));
  assert.ok(html.includes('data-testid="org-skills-org-id"'));
});

test("RemoteDeployPanel org Staging/P2P block uses cloud_org_p2p_expose", () => {
  const src = readFileSync(
    new URL("../src/components/RemoteDeployPanel.tsx", import.meta.url),
    "utf8"
  );
  assert.match(src, /data-testid="org-staging-p2p-block"/);
  assert.match(src, /command:\s*"cloud_org_p2p_expose"/);
  assert.match(src, /expires_in_hours:\s*2/);
  assert.match(src, /wpmmcc\.current_org_id/);
});

test("WorkspaceSafetyTab publish-org-id field exists for visibility=org", () => {
  const src = readFileSync(
    new URL("../src/components/WorkspaceSafetyTab.tsx", import.meta.url),
    "utf8"
  );
  assert.match(src, /data-testid="publish-org-id"/);
  assert.match(src, /safetyTplPublishOrgIdPlaceholder|publish-org-id/);
  assert.match(src, /safetyTplPublishVisibilityOrg|"org"/);
});

test("bridge PURE_READ allowlist includes cloud.org list/catalog (not create/import/expose)", () => {
  const bridgeSrc = readFileSync(new URL("../src/services/bridge.ts", import.meta.url), "utf8");
  const listMatch = bridgeSrc.match(
    /PURE_READ_REQUEST_COMMANDS\s*=\s*new Set<string>\(\[([\s\S]*?)\]\)/
  );
  assert.ok(listMatch, "expected PURE_READ_REQUEST_COMMANDS set");
  const body = listMatch[1];
  assert.match(body, /"cloud_org_list"/);
  assert.match(body, /"cloud_org_skill_catalog"/);
  assert.doesNotMatch(body, /"cloud_org_create"/);
  assert.doesNotMatch(body, /"cloud_org_skill_import"/);
  assert.doesNotMatch(body, /"cloud_org_p2p_expose"/);
  assert.ok(typeof bridge.dispatch === "function");
});

test("bindings expose cloud_org_* command shapes", () => {
  const src = readFileSync(new URL("../src/bindings.ts", import.meta.url), "utf8");
  for (const cmd of [
    "cloud_org_list",
    "cloud_org_create",
    "cloud_org_skill_catalog",
    "cloud_org_skill_import",
    "cloud_org_p2p_expose",
  ]) {
    assert.match(src, new RegExp(`command:\\s*"${cmd}"`));
  }
});

test("AccountView SSR still renders with OrgSeatPanel present", () => {
  const html = withLocalStorage({}, () =>
    renderToStaticMarkup(
      createElement(
        I18nProvider,
        { initialLocale: "zh" },
        createElement(AccountView, {
          refreshToken: 0,
          profileInfo: null,
          onProjectsChanged: () => {},
        })
      )
    )
  );
  assert.ok(html.includes('data-testid="org-seat-panel"'));
});
