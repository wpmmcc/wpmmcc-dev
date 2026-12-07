import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

const { buildOfflineDeployCommands, resolveComposeProjectName } = await import(
  "../src/controllers/deliveryController.ts"
);
const {
  checkMirrorCompat,
  compareDottedVersions,
  extractErrorCode,
  fetchMirrorRouteStatus,
  findNewerCloudOfficialTemplate,
  getRemotePlan,
  isMirrorPreset,
  listRemoteTargets,
  MIRROR_PRESET_OPTIONS,
  parsePendingRemoteL3Summary,
  persistMirrorPreset,
  readMirrorPreset,
  resolveMirrorResource,
} = await import("../src/services/bridge.ts");
const { default: RemoteDeployPanel } = await import("../src/components/RemoteDeployPanel.tsx");

test("resolveComposeProjectName prefers matched deploy history, falls back to release_prepare, then placeholder", () => {
  assert.equal(
    resolveComposeProjectName({
      matchedHistoryComposeProjectName: "wpmmcc_hist_app",
      preparedComposeProjectName: "wpmmcc_prep_app",
    }),
    "wpmmcc_hist_app"
  );

  assert.equal(
    resolveComposeProjectName({
      matchedHistoryComposeProjectName: "   ",
      preparedComposeProjectName: "wpmmcc_prep_app",
    }),
    "wpmmcc_prep_app"
  );

  assert.equal(
    resolveComposeProjectName({
      matchedHistoryComposeProjectName: null,
      preparedComposeProjectName: null,
    }),
    "<compose_project_name>"
  );
});

test("buildOfflineDeployCommands includes -p <composeProjectName> in standard Compose, Baota, and rollback commands", () => {
  const cmds = buildOfflineDeployCommands({
    archiveName: "demo-1.0.0.tar.gz",
    targetDirName: "demo-1.0.0",
    composeProjectName: "wpmmcc_demo_proj",
  });

  assert.ok(
    cmds.standardComposeCmd.includes(
      "docker compose -p wpmmcc_demo_proj -f deploy/docker-compose.prod.yml --env-file .env up -d --build"
    )
  );
  assert.ok(
    cmds.baotaCmd.includes(
      "docker compose -p wpmmcc_demo_proj -f deploy/docker-compose.prod.yml --env-file .env up -d --build"
    )
  );
  assert.equal(
    cmds.rollbackCmd,
    "docker compose -p wpmmcc_demo_proj -f deploy/docker-compose.prod.yml --env-file .env up -d"
  );
});

test("compareDottedVersions and findNewerCloudOfficialTemplate detect newer official cloud revisions", () => {
  assert.ok(compareDottedVersions("1.1.0", "1.0.0") > 0);
  assert.ok(compareDottedVersions("v2.0.1", "2.0.0") > 0);
  assert.equal(compareDottedVersions("1.0.0", "1.0.0"), 0);
  assert.ok(compareDottedVersions("1.0.0", "1.2.0") < 0);

  const cloudList = [
    {
      id: "tpl-community",
      slug: "next-pg-starter",
      name: "Community Fork",
      description: "",
      profile: "web",
      visibility: "free_public",
      price_cents: 0,
      tags: [],
      latest_version: "9.9.9",
      author_display: "comm",
      is_official: false,
      downloads: 0,
      created_at: "",
    },
    {
      id: "tpl-official-next",
      slug: "next-pg-starter",
      name: "Official Next.js + PG",
      description: "",
      profile: "web",
      visibility: "free_public",
      price_cents: 0,
      tags: [],
      latest_version: "1.2.0",
      author_display: "official",
      is_official: true,
      downloads: 100,
      created_at: "",
    },
  ];

  const found = findNewerCloudOfficialTemplate(
    { template_id: "official-next-pg-starter", version: "1.0.0" },
    cloudList
  );
  assert.equal(found?.id, "tpl-official-next");
  assert.equal(
    findNewerCloudOfficialTemplate(
      { template_id: "official-next-pg-starter", version: "1.2.0" },
      cloudList
    ),
    undefined
  );
});

test("persistMirrorPreset and readMirrorPreset stay safe outside browser DOM", async () => {
  assert.equal(readMirrorPreset(), "auto");
  for (const preset of MIRROR_PRESET_OPTIONS) {
    assert.equal(isMirrorPreset(preset), true);
  }
  assert.equal(isMirrorPreset("ap_east"), true);
  assert.equal(isMirrorPreset("eu_west"), true);
  assert.equal(isMirrorPreset("na_global"), true);
  assert.equal(isMirrorPreset("invalid_region"), false);
  await persistMirrorPreset("eu_west");
  assert.equal(readMirrorPreset(), "auto");
});

test("resolveMirrorResource, checkMirrorCompat, and fetchMirrorRouteStatus stay safe outside Tauri", async () => {
  const route = await fetchMirrorRouteStatus(false);
  assert.equal(route, null);
  const res = await resolveMirrorResource({ kind: "pytorch", query: "torch", cuda: "cu124" });
  assert.deepEqual(res, { report: null, error: null });
  const compat = await checkMirrorCompat(null, { checkRemote: false });
  assert.equal(compat, null);
  assert.deepEqual(await listRemoteTargets(), []);
  assert.equal(await getRemotePlan("/tmp/nonexistent-proj"), null);
  assert.equal(extractErrorCode("PANEL_IP_WHITELIST_BLOCKED: blocked"), "PANEL_IP_WHITELIST_BLOCKED");
  assert.equal(extractErrorCode("REMOTE_HOST_KEY_MISMATCH: mismatch"), "REMOTE_HOST_KEY_MISMATCH");

  const parsedL3 = parsePendingRemoteL3Summary(
    "remote.plan.apply",
    JSON.stringify({
      command: "remote_plan_apply",
      params: { proposal_id: "rdelta_123", activate_profile: "staging" },
    })
  );
  assert.deepEqual(parsedL3, {
    kind: "remote.plan.apply",
    profileName: "staging",
    targetId: null,
    proposalId: "rdelta_123",
    summaryPlain: null,
  });

  const html = renderToStaticMarkup(createElement(RemoteDeployPanel, { projectDir: "/tmp/demo" }));
  assert.ok(html.includes('data-testid="remote-deploy-panel"'));
});
