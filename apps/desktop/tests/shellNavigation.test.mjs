import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";

const { createElement } = await import("react");
const { renderToStaticMarkup } = await import("react-dom/server");
const { I18nProvider, translate } = await import("../src/i18n.tsx");
const {
  GLOBAL_VIEWS,
  PROJECT_VIEWS,
  buildPaletteItems,
  filterPaletteItems,
  primaryCtaFor,
  projectModeLabelKey,
  projectProfileLabelKey,
} = await import("../src/shell/navigation.ts");
const { default: ProjectMenuRail } = await import("../src/shell/ProjectMenuRail.tsx");
const { default: AppChrome } = await import("../src/shell/AppChrome.tsx");

function renderWithLocale(locale, element) {
  return renderToStaticMarkup(
    createElement(I18nProvider, { initialLocale: locale }, element)
  );
}

test("GLOBAL_VIEWS has 5 items and PROJECT_VIEWS has 8 items in exact canonical order", () => {
  assert.deepEqual(
    GLOBAL_VIEWS.map((v) => v.id),
    ["home", "templates", "machine", "account", "settings"]
  );
  assert.deepEqual(
    PROJECT_VIEWS.map((v) => v.id),
    ["overview", "environment", "board", "preview", "issues", "safety", "collab", "delivery"]
  );
});

test("projectProfileLabelKey, projectModeLabelKey, and primaryCtaFor map profiles/modes/views cleanly", () => {
  assert.equal(projectProfileLabelKey("ai-llm"), "shellModeAi");
  assert.equal(projectProfileLabelKey("monorepo"), "shellModeMulti");
  assert.equal(projectProfileLabelKey("web"), "shellModeWeb");

  assert.equal(projectModeLabelKey("DEPLOY_PROD"), "shellModeDeployProd");
  assert.equal(projectModeLabelKey("CONTENT_LOCAL"), "shellModeContentLocal");
  assert.equal(projectModeLabelKey(undefined), "shellModeDevLocal");

  assert.deepEqual(
    primaryCtaFor({ kind: "project", view: "overview" }, "web"),
    { kind: "goto_project_view", view: "preview", labelKey: "shellCtaOpenPreview" }
  );
  assert.deepEqual(
    primaryCtaFor({ kind: "global", view: "home" }, null),
    { kind: "open_wizard", labelKey: "shellCtaNewProject" }
  );
  assert.equal(primaryCtaFor({ kind: "global", view: "settings" }, null), null);
});

test("buildPaletteItems and filterPaletteItems support project menus and direct path lookup", () => {
  const t = (key, vars) => translate("en", key, vars);
  const items = buildPaletteItems({
    t,
    hasActiveProject: true,
    projects: [{ root_path: "/p/a", name: "Alpha" }],
  });

  const projViewItems = items.filter((item) => item.id.startsWith("proj-view:"));
  assert.equal(projViewItems.length, 8);
  assert.ok(items.some((item) => item.id === "project:/p/a"));

  const matched = filterPaletteItems(items, "/p/a");
  assert.equal(matched.length, 1);
  assert.equal(matched[0].id, "project:/p/a");
});

test("SSR ProjectMenuRail renders all 8 project-nav-* items and active reindex button", () => {
  const proj = {
    project_id: "proj_1",
    slug: "alpha",
    name: "Alpha",
    profile: "web",
    mode: "DEV_LOCAL",
    root_path: "/tmp/alpha",
    spec_frozen: false,
    exists_on_disk: true,
    updated_at: "2026-12-03T00:00:00Z",
    origin: "created",
    exec_trusted_by_human: true,
  };

  const zhHtml = renderWithLocale(
    "zh",
    createElement(ProjectMenuRail, {
      activeProject: proj,
      projectDir: "/tmp/alpha",
      projects: [proj],
      activeView: "overview",
      openIssuesCount: 2,
      l3PendingCount: 1,
      onBackToHome: () => {},
      onSelectProject: () => {},
      onSelectView: () => {},
      onReindexProject: () => {},
      onDeleteProject: () => {},
    })
  );

  for (const id of PROJECT_VIEWS.map((v) => v.id)) {
    assert.ok(
      zhHtml.includes(`data-testid="project-nav-${id}"`),
      `Missing project-nav-${id}`
    );
  }
  assert.ok(zhHtml.includes('data-testid="project-reindex-btn"'));
  assert.ok(zhHtml.includes('data-testid="project-delete-btn"'));
});

test("SSR AppChrome renders 5 activity buttons, Switch ZH / EN button, and zero extra CJK in EN mode", () => {
  const props = {
    activeGlobal: "home",
    l3PendingCount: 1,
    cloudLoggedIn: true,
    runningServicesCount: 2,
    ownerDegraded: false,
    ownerStatusReason: null,
    profileLabel: "default",
    lastBusEvent: "e2e.native.ping: native-window-ok",
    onSelectGlobal: () => {},
    onToggleRunningServices: () => {},
    onToggleLocale: () => {},
    sidePanel: createElement("div", null, "SidePanel"),
    topBar: createElement("header", null, "TopBar"),
    children: createElement("div", null, "Body"),
  };

  const zhHtml = renderWithLocale("zh", createElement(AppChrome, props));
  for (const id of GLOBAL_VIEWS.map((v) => v.id)) {
    assert.ok(
      zhHtml.includes(`data-testid="activity-btn-${id}"`),
      `Missing activity-btn-${id}`
    );
  }
  assert.ok(zhHtml.includes('title="Switch ZH / EN"'));
  assert.ok(zhHtml.includes(">EN<"));
  assert.ok(zhHtml.includes('data-testid="status-last-bus-event"'));

  const enHtml = renderWithLocale("en", createElement(AppChrome, props));
  assert.ok(enHtml.includes(">中文<"));
  const enWithoutToggleLabel = enHtml.replace(">中文<", "><");
  assert.equal(/[\u4E00-\u9FFF]/.test(enWithoutToggleLabel), false);
});
