import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";

const { buildOfflineDeployCommands, resolveComposeProjectName } = await import(
  "../src/controllers/deliveryController.ts"
);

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
