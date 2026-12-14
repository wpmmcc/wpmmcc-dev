import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";

const { createElement } = await import("react");
const { renderToStaticMarkup } = await import("react-dom/server");
const { I18nProvider, MESSAGES } = await import("../src/i18n.tsx");
const {
  WORKBENCH_ENTRIES,
  WORKBENCH_ENTRY_STUBS,
  projectAssociatedResources,
} = await import("../src/utils/associatedResources.ts");
const { default: AssociatedResourcesPanel } = await import(
  "../src/components/AssociatedResourcesPanel.tsx"
);

function renderWithLocale(locale, element) {
  return renderToStaticMarkup(
    createElement(I18nProvider, { initialLocale: locale }, element)
  );
}

test("zh/en assocRes i18n keys stay symmetric", () => {
  const zhKeys = Object.keys(MESSAGES.zh).filter((k) => k.startsWith("assocRes"));
  const enKeys = Object.keys(MESSAGES.en).filter((k) => k.startsWith("assocRes"));
  assert.deepEqual(zhKeys.sort(), enKeys.sort());
  assert.ok(zhKeys.length >= 20);
});

test("WORKBENCH_ENTRIES cover projects/containers/servers/agents/settings on first-class rails", () => {
  assert.deepEqual(
    WORKBENCH_ENTRIES.map((s) => s.id),
    ["projects", "containers", "servers", "agents", "settings"]
  );
  assert.equal(WORKBENCH_ENTRIES.find((s) => s.id === "containers")?.route.view, "containers");
  assert.equal(WORKBENCH_ENTRIES.find((s) => s.id === "servers")?.route.view, "servers");
  assert.equal(WORKBENCH_ENTRIES.find((s) => s.id === "agents")?.route.view, "agents");
  assert.equal(WORKBENCH_ENTRY_STUBS, WORKBENCH_ENTRIES);
});

test("projectAssociatedResources projects stable IDs and missing/present presence", () => {
  const projection = projectAssociatedResources({
    projectId: "proj_demo",
    templateLock: {
      template_id: "official/web-lite",
      template_version: "1.2.0",
      source_path: "/templates/web-lite",
      managed_files_count: 4,
      origin_kind: "official_builtin",
    },
    portLeases: [
      {
        project_id: "proj_demo",
        service_id: "web",
        port: 18080,
        updated_at: "2026-05-01T00:00:00Z",
      },
      {
        project_id: "other",
        service_id: "noise",
        port: 1,
        updated_at: "2026-05-01T00:00:00Z",
      },
    ],
    runningServices: [
      {
        project_id: "proj_demo",
        project_name: "Demo",
        service_id: "web",
        pid: 42,
        port: 18080,
        preview_proxy_url: null,
        compose: { engine: "docker", state: "ready", published_ports: [] },
      },
      {
        project_id: "proj_other",
        project_name: "Other",
        service_id: "db",
        pid: 1,
        port: 5432,
        preview_proxy_url: null,
      },
    ],
    remotePlan: {
      project_id: "proj_demo",
      revision: 1,
      active_profile: "staging",
      profiles: [
        {
          profile_name: "staging",
          env_tier: "staging",
          strategy: "compose_ssh",
          domain: null,
          tls_mode: "off",
          preserve_volumes: true,
          preserve_remote_env: true,
          interconnect: "none",
          mirror_preset_override: null,
          bindings: [
            {
              service_id: "web",
              target_id: "tgt_ok",
              runtime_mode: "compose",
              panel_driver: null,
              domain: null,
              public_route: null,
              tls_mode: null,
              expose_policy: "loopback",
              depends_on: [],
              cross_node_env_map: {},
            },
            {
              service_id: "worker",
              target_id: "tgt_missing",
              runtime_mode: "compose",
              panel_driver: null,
              domain: null,
              public_route: null,
              tls_mode: null,
              expose_policy: "loopback",
              depends_on: [],
              cross_node_env_map: {},
            },
          ],
          cluster_spec: null,
        },
      ],
      pending_proposals: [],
      active_staging_lease: null,
    },
    remoteTargets: [
      {
        target_id: "tgt_ok",
        display_name: "Lab A",
        env_tier: "staging",
        connection_kind: "ssh",
        host: "lab-a.internal",
        mesh_ip: null,
        port: 22,
        os: null,
        arch: null,
        capabilities: [],
        labels: [],
        ssh: null,
        panel: null,
      },
    ],
    agents: [{ id: "claude-code", name: "Claude Code", status: "recommended" }],
  });

  assert.ok(projection);
  assert.equal(projection.projectId, "proj_demo");

  const byKind = Object.fromEntries(
    projection.rows.map((r) => [`${r.kind}:${r.id}`, r.presence])
  );
  assert.equal(byKind["project:proj_demo"], "present");
  assert.equal(byKind["template:official/web-lite"], "present");
  assert.equal(byKind["runtime_service:web"], "present");
  assert.equal(byKind["port_lease:web:18080"], "present");
  assert.equal(byKind["remote_target:tgt_ok"], "present");
  assert.equal(byKind["remote_target:tgt_missing"], "missing");
  assert.equal(byKind["agent:claude-code"], "present");
  assert.equal(Object.keys(byKind).some((k) => k.includes("noise")), false);
  assert.equal(Object.keys(byKind).some((k) => k.endsWith(":db")), false);

  const jumps = Object.fromEntries(
    projection.rows.map((r) => [`${r.kind}:${r.id}`, r.jump])
  );
  assert.deepEqual(jumps["runtime_service:web"], { kind: "global", view: "containers" });
  assert.deepEqual(jumps["remote_target:tgt_ok"], { kind: "project_view", view: "resources" });
  assert.deepEqual(jumps["agent:claude-code"], { kind: "global", view: "agents" });
});

test("projectAssociatedResources marks unbound template and unauthorized remotes", () => {
  const unbound = projectAssociatedResources({ projectId: "p1" });
  assert.equal(
    unbound.rows.find((r) => r.kind === "template")?.presence,
    "missing"
  );
  assert.equal(
    unbound.rows.find((r) => r.kind === "runtime_service")?.id,
    "(none)"
  );
  assert.equal(unbound.rows.find((r) => r.kind === "agent")?.id, "(none)");

  const denied = projectAssociatedResources({
    projectId: "p1",
    remotePlanFault: "unauthorized",
  });
  assert.equal(
    denied.rows.find((r) => r.kind === "remote_target")?.presence,
    "unauthorized"
  );
  assert.equal(
    denied.rows.find((r) => r.kind === "remote_target")?.id,
    "(unauthorized)"
  );
});

test("AssociatedResourcesPanel SSR renders stable IDs from projectionOverride", () => {
  const projection = projectAssociatedResources({
    projectId: "proj_ssr",
    templateLock: {
      template_id: "tpl_a",
      template_version: "0.1.0",
      source_path: "/x",
      managed_files_count: 1,
    },
  });

  const html = renderWithLocale(
    "en",
    createElement(AssociatedResourcesPanel, {
      projectDir: "/tmp/proj",
      projectId: "proj_ssr",
      refreshToken: 0,
      runningServices: [],
      onNavigateView: () => {},
      onGoMachine: () => {},
      projectionOverride: projection,
    })
  );

  assert.ok(html.includes('data-testid="associated-resources-panel"'));
  assert.ok(html.includes('data-resource-id="proj_ssr"'));
  assert.ok(html.includes('data-resource-id="tpl_a"'));
  assert.ok(html.includes("Associated resources"));
  assert.ok(html.includes("Independent workbench rails are live"));
  assert.equal(/[\u4E00-\u9FFF]/.test(html), false, `EN panel leaked CJK: ${html}`);

  const zhHtml = renderWithLocale(
    "zh",
    createElement(AssociatedResourcesPanel, {
      projectDir: "/tmp/proj",
      projectId: "proj_ssr",
      refreshToken: 0,
      runningServices: [],
      onNavigateView: () => {},
      onGoMachine: () => {},
      projectionOverride: projection,
    })
  );
  assert.ok(zhHtml.includes("关联资源"));
});
