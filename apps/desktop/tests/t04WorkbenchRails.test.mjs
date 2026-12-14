import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";

const { createElement } = await import("react");
const { renderToStaticMarkup } = await import("react-dom/server");
const { I18nProvider, MESSAGES } = await import("../src/i18n.tsx");
const { GLOBAL_VIEWS, PROJECT_VIEWS } = await import("../src/shell/navigation.ts");
const { default: ContainersView } = await import("../src/views/ContainersView.tsx");
const { default: ServersView } = await import("../src/views/ServersView.tsx");
const { default: AgentsView } = await import("../src/views/AgentsView.tsx");
const { default: AppChrome } = await import("../src/shell/AppChrome.tsx");

function renderWithLocale(locale, element) {
  return renderToStaticMarkup(
    createElement(I18nProvider, { initialLocale: locale }, element)
  );
}

test("zh/en T04 workbench i18n keys stay symmetric", () => {
  const keys = [
    "shellGlobalContainers",
    "shellGlobalServers",
    "shellGlobalAgents",
    "shellActivityShortContainers",
    "shellActivityShortServers",
    "shellActivityShortAgents",
    "navResources",
    "tipResources",
    "tipContainers",
    "tipServers",
    "tipAgentsWorkbench",
  ];
  for (const key of keys) {
    assert.equal(typeof MESSAGES.zh[key], "string", `zh missing ${key}`);
    assert.equal(typeof MESSAGES.en[key], "string", `en missing ${key}`);
  }
});

test("GLOBAL_VIEWS / PROJECT_VIEWS expose T04 rails and T11 resources", () => {
  assert.ok(GLOBAL_VIEWS.some((v) => v.id === "containers"));
  assert.ok(GLOBAL_VIEWS.some((v) => v.id === "servers"));
  assert.ok(GLOBAL_VIEWS.some((v) => v.id === "agents"));
  assert.ok(PROJECT_VIEWS.some((v) => v.id === "resources"));
});

test("SSR ContainersView / ServersView / AgentsView mount chrome + focused panels", () => {
  const containersHtml = renderWithLocale(
    "en",
    createElement(ContainersView, {
      runningServices: [
        {
          project_id: "p1",
          project_name: "Demo",
          service_id: "web",
          pid: 9,
          port: 3000,
          preview_proxy_url: null,
        },
      ],
      stoppingServices: false,
      servicesNotice: null,
      servicesError: null,
      onStopAllServices: () => {},
      onSelectProjectDir: () => {},
    })
  );
  assert.ok(containersHtml.includes('data-testid="containers-workbench"'));
  assert.ok(containersHtml.includes('data-testid="containers-svc-web"'));

  const serversHtml = renderWithLocale(
    "en",
    createElement(ServersView, { projectDir: "", refreshToken: 0 })
  );
  assert.ok(serversHtml.includes('data-testid="servers-workbench"'));
  assert.ok(serversHtml.includes('data-testid="remote-deploy-panel"'));

  const agentsHtml = renderWithLocale(
    "en",
    createElement(AgentsView, { projectDir: "", refreshToken: 0 })
  );
  assert.ok(agentsHtml.includes('data-testid="agents-workbench"'));
  assert.ok(agentsHtml.includes('data-testid="agent-adapters-section"'));
});

test("SSR AppChrome exposes activity buttons for containers/servers/agents", () => {
  const html = renderWithLocale(
    "zh",
    createElement(AppChrome, {
      activeGlobal: "containers",
      l3PendingCount: 0,
      openIssuesCount: 0,
      cloudLoggedIn: false,
      runningServicesCount: 1,
      ownerDegraded: false,
      ownerStatusReason: null,
      profileLabel: "default",
      lastBusEvent: null,
      onSelectGlobal: () => {},
      onToggleRunningServices: () => {},
      onToggleLocale: () => {},
      sidePanel: createElement("div", null, "side"),
      topBar: createElement("header", null, "top"),
      children: createElement("div", null, "body"),
    })
  );
  for (const id of ["containers", "servers", "agents"]) {
    assert.ok(html.includes(`data-testid="activity-btn-${id}"`), `missing ${id}`);
  }
});
