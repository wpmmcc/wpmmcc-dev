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
const { default: EnvironmentView } = await import("../src/views/EnvironmentView.tsx");

function renderWithLocale(locale, element) {
  return renderToStaticMarkup(
    createElement(I18nProvider, { initialLocale: locale }, element)
  );
}

test("GLOBAL_VIEWS has 10 items and PROJECT_VIEWS has 9 items in exact canonical order", () => {
  assert.deepEqual(
    GLOBAL_VIEWS.map((v) => v.id),
    [
      "home",
      "templates",
      "skills",
      "machine",
      "containers",
      "servers",
      "agents",
      "cli",
      "account",
      "settings",
    ]
  );
  assert.deepEqual(
    PROJECT_VIEWS.map((v) => v.id),
    [
      "overview",
      "environment",
      "resources",
      "board",
      "preview",
      "issues",
      "safety",
      "collab",
      "delivery",
    ]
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
  assert.equal(projViewItems.length, 9);
  assert.ok(items.some((item) => item.id === "global:containers"));
  assert.ok(items.some((item) => item.id === "global:servers"));
  assert.ok(items.some((item) => item.id === "global:agents"));
  assert.ok(items.some((item) => item.id === "proj-view:resources"));
  assert.ok(items.some((item) => item.id === "project:/p/a"));

  const matched = filterPaletteItems(items, "/p/a");
  assert.equal(matched.length, 1);
  assert.equal(matched[0].id, "project:/p/a");
});

test("SSR ProjectMenuRail renders all 9 project-nav-* items and active reindex button", () => {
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
      runningServicesCount: 3,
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
  // safety shows project-scoped L3; environment/preview show running count
  assert.ok(zhHtml.includes(">1<") || zhHtml.includes(">1</span>"));
});

test("SSR AppChrome puts L3 badge on home (not machine), shows short labels, highlights home in project mode", () => {
  const baseProps = {
    activeGlobal: "home",
    l3PendingCount: 2,
    openIssuesCount: 0,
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

  const zhHtml = renderWithLocale("zh", createElement(AppChrome, baseProps));
  for (const id of GLOBAL_VIEWS.map((v) => v.id)) {
    assert.ok(
      zhHtml.includes(`data-testid="activity-btn-${id}"`),
      `Missing activity-btn-${id}`
    );
    assert.ok(
      zhHtml.includes(`data-testid="activity-label-${id}"`),
      `Missing activity-label-${id}`
    );
  }
  assert.ok(zhHtml.includes('data-testid="activity-l3-badge"'));
  // L3 badge must not be attached only via machine — home button contains it.
  const homeIdx = zhHtml.indexOf('data-testid="activity-btn-home"');
  const machineIdx = zhHtml.indexOf('data-testid="activity-btn-machine"');
  const l3Idx = zhHtml.indexOf('data-testid="activity-l3-badge"');
  assert.ok(homeIdx >= 0 && machineIdx >= 0 && l3Idx >= 0);
  assert.ok(l3Idx > homeIdx && l3Idx < machineIdx, "L3 badge should sit inside home activity button");

  assert.ok(zhHtml.includes('title="Switch ZH / EN"'));
  assert.ok(zhHtml.includes(">EN<"));
  assert.ok(zhHtml.includes('data-testid="status-last-bus-event"'));
  assert.ok(zhHtml.includes('data-testid="status-l3-pending"'));

  const projectModeHtml = renderWithLocale(
    "zh",
    createElement(AppChrome, {
      ...baseProps,
      activeGlobal: null,
      inProjectWorkspace: true,
      openIssuesCount: 4,
      l3PendingCount: 0,
    })
  );
  assert.ok(projectModeHtml.includes('data-testid="activity-btn-home"'));
  assert.ok(projectModeHtml.includes('aria-current="page"'));
  assert.ok(projectModeHtml.includes('data-testid="status-open-issues"'));

  const enHtml = renderWithLocale("en", createElement(AppChrome, baseProps));
  assert.ok(enHtml.includes(">中文<"));
  const enWithoutToggleLabel = enHtml.replace(">中文<", "><");
  // Short EN activity labels are ASCII; strip status/bus noise that may include CJK from zh leftovers — EN locale should not emit CJK strings except locale toggle.
  assert.equal(/[\u4E00-\u9FFF]/.test(enWithoutToggleLabel), false);
});

test("SSR EnvironmentView mounts summary + services catalog and wires existing TestingTab env section", () => {
  const proj = {
    project_id: "proj_env",
    slug: "env-demo",
    name: "Env Demo",
    profile: "web",
    mode: "DEV_LOCAL",
    root_path: "/tmp/env-demo",
    spec_frozen: false,
    exists_on_disk: true,
    updated_at: "2026-12-03T00:00:00Z",
    origin: "created",
    exec_trusted_by_human: true,
  };

  const zhHtml = renderWithLocale(
    "zh",
    createElement(EnvironmentView, {
      projectDir: "/tmp/env-demo",
      activeProject: proj,
      refreshToken: 0,
      runningServices: [
        {
          project_id: "proj_env",
          project_name: "Env Demo",
          service_id: "web",
          pid: 4242,
          port: 3000,
          preview_proxy_url: null,
        },
      ],
      onNavigateView: () => {},
      onGoMachine: () => {},
    })
  );

  assert.ok(zhHtml.includes('data-testid="environment-view"'));
  assert.ok(zhHtml.includes("项目环境") || zhHtml.includes("服务") || zhHtml.includes("运行"));
  // TestingTab env controls remain available via existing bridge surface
  assert.ok(
    zhHtml.includes('data-testid="env-start-all-btn"') ||
      zhHtml.includes("启动") ||
      zhHtml.includes("环境")
  );
});
