import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";

const { createElement } = await import("react");
const { renderToStaticMarkup } = await import("react-dom/server");
const { createWorkspaceSafetyController } = await import(
  "../src/controllers/workspaceSafetyController.ts"
);
const { default: ConfirmL3Modal } = await import("../src/components/ConfirmL3Modal.tsx");
const { default: WorkspaceSafetyTab } = await import(
  "../src/components/WorkspaceSafetyTab.tsx"
);

function createDeferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function okResponse(command, data) {
  return {
    protocol_version: "1.0",
    ok: true,
    command_id: command,
    project_id: null,
    advisory_warnings: [],
    data,
    error: null,
    meta: {
      duration_ms: 1,
      truncated: false,
      untrusted_log_excerpt: null,
      full_log_path: null,
    },
  };
}

function errResponse(command, message) {
  return {
    protocol_version: "1.0",
    ok: false,
    command_id: command,
    project_id: null,
    advisory_warnings: [],
    data: null,
    error: {
      code: "COMMAND_FAILED",
      message,
      hint: "",
      retryable: false,
    },
    meta: {
      duration_ms: 1,
      truncated: false,
      untrusted_log_excerpt: null,
      full_log_path: null,
    },
  };
}

function createFakeBridge() {
  const calls = [];
  const handlers = {
    dispatch: async (_dir, req) => {
      if (req.command === "vcs_checkpoint_status") {
        return okResponse("vcs_checkpoint_status", { checkpoints: [] });
      }
      if (req.command === "secret_list_keys") {
        return okResponse("secret_list_keys", { keys: [] });
      }
      if (req.command === "template_catalog_official") {
        return okResponse("template_catalog_official", { templates: [] });
      }
      return okResponse(req.command, {});
    },
    listPendingL3CliRequests: async () => [],
    approvePendingL3CliRequest: async (requestId) => ({
      request_id: requestId,
      ticket: "tkt-123",
      ttl_secs: 60,
    }),
    checkDesktopUpdate: async () => ({
      current_version: "0.1.0",
      update_available: false,
      latest_version: null,
      detail: "up to date",
    }),
    installDesktopUpdate: async () => ({
      installed: true,
      version: "0.2.0",
      detail: "installed",
    }),
    pickDirectory: async () => null,
    copyToClipboard: async () => {},
  };

  return {
    calls,
    handlers,
    dispatch(projectDir, request) {
      calls.push({ method: "dispatch", projectDir, request });
      return handlers.dispatch(projectDir, request);
    },
    listPendingL3CliRequests() {
      calls.push({ method: "listPendingL3CliRequests" });
      return handlers.listPendingL3CliRequests();
    },
    approvePendingL3CliRequest(requestId, ttlSecs) {
      calls.push({ method: "approvePendingL3CliRequest", requestId, ttlSecs });
      return handlers.approvePendingL3CliRequest(requestId, ttlSecs);
    },
    checkDesktopUpdate() {
      calls.push({ method: "checkDesktopUpdate" });
      return handlers.checkDesktopUpdate();
    },
    installDesktopUpdate() {
      calls.push({ method: "installDesktopUpdate" });
      return handlers.installDesktopUpdate();
    },
    pickDirectory() {
      calls.push({ method: "pickDirectory" });
      return handlers.pickDirectory();
    },
    copyToClipboard(text) {
      calls.push({ method: "copyToClipboard", text });
      return handlers.copyToClipboard(text);
    },
  };
}

const flushMicrotasks = async () => {
  await Promise.resolve();
  await Promise.resolve();
  await Promise.resolve();
};

test("M-13: loadSafetyData A->B and A->B->A out-of-order guards preserve active project state", async () => {
  const bridge = createFakeBridge();
  const slowCpA1 = createDeferred();
  const slowSecA1 = createDeferred();
  let cpCallsA = 0;
  let secCallsA = 0;

  bridge.handlers.dispatch = async (dir, req) => {
    if (dir === "/proj/a" && req.command === "vcs_checkpoint_status") {
      cpCallsA += 1;
      if (cpCallsA === 1) return slowCpA1.promise;
      return okResponse("vcs_checkpoint_status", {
        checkpoints: [{ checkpoint_id: "cp-A-fresh", note: "fresh", file_count: 2 }],
      });
    }
    if (dir === "/proj/a" && req.command === "secret_list_keys") {
      secCallsA += 1;
      if (secCallsA === 1) return slowSecA1.promise;
      return okResponse("secret_list_keys", {
        keys: [{ env_profile: "dev", key: "KEY_A_FRESH", configured: true, revision: 2 }],
      });
    }
    if (dir === "/proj/b" && req.command === "vcs_checkpoint_status") {
      return okResponse("vcs_checkpoint_status", {
        checkpoints: [{ checkpoint_id: "cp-B", note: "b", file_count: 1 }],
      });
    }
    if (dir === "/proj/b" && req.command === "secret_list_keys") {
      return okResponse("secret_list_keys", {
        keys: [{ env_profile: "dev", key: "KEY_B", configured: true, revision: 1 }],
      });
    }
    return okResponse(req.command, {});
  };

  const ctrl = createWorkspaceSafetyController(bridge);
  ctrl.mount();

  // Start slow load #1 on A
  ctrl.syncProps("/proj/a", 0);

  // Switch A -> B (fast B resolves)
  ctrl.syncProps("/proj/b", 0);
  await flushMicrotasks();
  assert.equal(ctrl.getSnapshot().checkpoints[0]?.checkpoint_id, "cp-B");
  assert.equal(ctrl.getSnapshot().secretKeys[0]?.key, "KEY_B");

  // Resolve slow A #1 while still on B -> must NOT overwrite B!
  slowCpA1.resolve(
    okResponse("vcs_checkpoint_status", {
      checkpoints: [{ checkpoint_id: "cp-A-stale", note: "stale", file_count: 1 }],
    })
  );
  slowSecA1.resolve(
    okResponse("secret_list_keys", {
      keys: [{ env_profile: "dev", key: "KEY_A_STALE", configured: true, revision: 1 }],
    })
  );
  await flushMicrotasks();
  assert.equal(ctrl.getSnapshot().checkpoints[0]?.checkpoint_id, "cp-B", "A->B stale A must not overwrite B");
  assert.equal(ctrl.getSnapshot().secretKeys[0]?.key, "KEY_B");

  // Now test A -> B -> A out-of-order with a fresh slow A #1b
  const slowCpA1b = createDeferred();
  const slowSecA1b = createDeferred();
  cpCallsA = 0;
  secCallsA = 0;
  bridge.handlers.dispatch = async (dir, req) => {
    if (dir === "/proj/a" && req.command === "vcs_checkpoint_status") {
      cpCallsA += 1;
      if (cpCallsA === 1) return slowCpA1b.promise;
      return okResponse("vcs_checkpoint_status", {
        checkpoints: [{ checkpoint_id: "cp-A-newest", note: "newest", file_count: 5 }],
      });
    }
    if (dir === "/proj/a" && req.command === "secret_list_keys") {
      secCallsA += 1;
      if (secCallsA === 1) return slowSecA1b.promise;
      return okResponse("secret_list_keys", {
        keys: [{ env_profile: "dev", key: "KEY_A_NEWEST", configured: true, revision: 9 }],
      });
    }
    return okResponse(req.command, { checkpoints: [], keys: [] });
  };

  ctrl.syncProps("/proj/a", 0); // load #1b (slow)
  ctrl.syncProps("/proj/b", 0);
  ctrl.syncProps("/proj/a", 0); // load #2 (fast)
  await flushMicrotasks();
  assert.equal(ctrl.getSnapshot().checkpoints[0]?.checkpoint_id, "cp-A-newest");

  slowCpA1b.resolve(
    okResponse("vcs_checkpoint_status", {
      checkpoints: [{ checkpoint_id: "cp-A-oldest", note: "oldest", file_count: 1 }],
    })
  );
  slowSecA1b.resolve(
    okResponse("secret_list_keys", {
      keys: [{ env_profile: "dev", key: "KEY_A_OLDEST", configured: true, revision: 1 }],
    })
  );
  await flushMicrotasks();

  assert.equal(
    ctrl.getSnapshot().checkpoints[0]?.checkpoint_id,
    "cp-A-newest",
    "A->B->A slow #1 must not overwrite newer A"
  );
  assert.equal(ctrl.getSnapshot().secretKeys[0]?.key, "KEY_A_NEWEST");
});

test("M-13: loadPendingCliL3 out-of-order guard preserves newer items and loading state", async () => {
  const bridge = createFakeBridge();
  const slowCli1 = createDeferred();
  const slowCli2 = createDeferred();
  let calls = 0;

  bridge.handlers.listPendingL3CliRequests = async () => {
    calls += 1;
    return calls === 1 ? slowCli1.promise : slowCli2.promise;
  };

  const ctrl = createWorkspaceSafetyController(bridge);
  ctrl.mount();
  const p1 = ctrl.loadPendingCliL3();
  const p2 = ctrl.loadPendingCliL3();
  assert.equal(ctrl.getSnapshot().pendingCliL3Loading, true);

  // Resolve slow #1 while #2 is still in flight
  slowCli1.resolve([{ request_id: "req-stale", command_id: "cmd1", project_scope: "s", project_dir: "/a", request_json: "{}", expires_at_ms: 9999999999999 }]);
  await p1;
  assert.equal(ctrl.getSnapshot().pendingCliL3Reqs.length, 0, "stale #1 must not populate list");
  assert.equal(ctrl.getSnapshot().pendingCliL3Loading, true, "stale #1 finally must not clear loading while #2 is pending");

  slowCli2.resolve([{ request_id: "req-fresh", command_id: "cmd2", project_scope: "s", project_dir: "/a", request_json: "{}", expires_at_ms: 9999999999999 }]);
  await p2;
  assert.equal(ctrl.getSnapshot().pendingCliL3Reqs[0]?.request_id, "req-fresh");
  assert.equal(ctrl.getSnapshot().pendingCliL3Loading, false);
});

test("M-13: envProfile switch clears secretKeys/secretFeedback immediately and guards out-of-order responses", async () => {
  const bridge = createFakeBridge();
  const stagingDeferred = createDeferred();
  const devSlowDeferred = createDeferred();
  let devCalls = 0;
  let useSlowDev = false;

  bridge.handlers.dispatch = async (_dir, req) => {
    if (req.command === "vcs_checkpoint_status") {
      return okResponse("vcs_checkpoint_status", { checkpoints: [] });
    }
    if (req.command === "secret_list_keys") {
      if (req.params.env_profile === "dev") {
        devCalls += 1;
        if (!useSlowDev) {
          return okResponse("secret_list_keys", {
            keys: [{ env_profile: "dev", key: "DEV_KEY", configured: true, revision: devCalls }],
          });
        }
        return devSlowDeferred.promise;
      }
      if (req.params.env_profile === "staging") {
        return stagingDeferred.promise;
      }
    }
    return okResponse(req.command, {});
  };

  const ctrl = createWorkspaceSafetyController(bridge);
  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);
  await flushMicrotasks();
  assert.equal(ctrl.getSnapshot().secretKeys[0]?.key, "DEV_KEY");

  // Save a secret to populate secretFeedback
  ctrl.setSecretKeyInput("DEV_KEY");
  ctrl.setSecretValueInput("secret123");
  await ctrl.handleSetSecret();
  assert.ok(ctrl.getSnapshot().secretFeedback);

  // Switch envProfile dev -> staging while staging is pending
  useSlowDev = true;
  ctrl.setEnvProfile("staging");
  assert.deepEqual(ctrl.getSnapshot().secretKeys, [], "envProfile switch must immediately clear secretKeys");
  assert.equal(ctrl.getSnapshot().secretFeedback, null, "envProfile switch must immediately clear secretFeedback");

  // Switch back staging -> dev (slow dev #2), wait no: test staging resolving after switching to prod or dev slow resolving after staging
  stagingDeferred.resolve(
    okResponse("secret_list_keys", {
      keys: [{ env_profile: "staging", key: "STAGING_KEY", configured: true, revision: 1 }],
    })
  );
  await flushMicrotasks();
  assert.equal(ctrl.getSnapshot().secretKeys[0]?.key, "STAGING_KEY");

  // Trigger dev (slow), then immediately switch to staging (fast)
  const staging2 = createDeferred();
  bridge.handlers.dispatch = async (_dir, req) => {
    if (req.command === "secret_list_keys" && req.params.env_profile === "dev") {
      return devSlowDeferred.promise;
    }
    if (req.command === "secret_list_keys" && req.params.env_profile === "staging") {
      return staging2.promise;
    }
    return okResponse(req.command, { checkpoints: [] });
  };
  ctrl.setEnvProfile("dev");
  ctrl.setEnvProfile("staging");
  staging2.resolve(
    okResponse("secret_list_keys", {
      keys: [{ env_profile: "staging", key: "STAGING_V2", configured: true, revision: 2 }],
    })
  );
  await flushMicrotasks();

  devSlowDeferred.resolve(
    okResponse("secret_list_keys", {
      keys: [{ env_profile: "dev", key: "STALE_DEV", configured: true, revision: 1 }],
    })
  );
  await flushMicrotasks();
  assert.equal(ctrl.getSnapshot().secretKeys[0]?.key, "STAGING_V2");
});

test("M-13: !cpRes.ok and !secRes.ok error branches clear stale checkpoints/secretKeys and surface load errors", async () => {
  const bridge = createFakeBridge();
  let failNext = false;

  bridge.handlers.dispatch = async (_dir, req) => {
    if (req.command === "vcs_checkpoint_status") {
      return failNext
        ? errResponse("vcs_checkpoint_status", "checkpoint read error")
        : okResponse("vcs_checkpoint_status", {
            checkpoints: [{ checkpoint_id: "cp-1", note: "init", file_count: 3 }],
          });
    }
    if (req.command === "secret_list_keys") {
      return failNext
        ? errResponse("secret_list_keys", "keyring unavailable")
        : okResponse("secret_list_keys", {
            keys: [{ env_profile: "dev", key: "API_KEY", configured: true, revision: 1 }],
          });
    }
    return okResponse(req.command, {});
  };

  const ctrl = createWorkspaceSafetyController(bridge);
  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);
  await flushMicrotasks();
  assert.equal(ctrl.getSnapshot().checkpoints.length, 1);
  assert.equal(ctrl.getSnapshot().secretKeys.length, 1);

  failNext = true;
  await ctrl.loadSafetyData();

  assert.deepEqual(ctrl.getSnapshot().checkpoints, [], "!cpRes.ok must clear stale checkpoints");
  assert.deepEqual(ctrl.getSnapshot().secretKeys, [], "!secRes.ok must clear stale secretKeys");
  assert.match(ctrl.getSnapshot().cpLoadError ?? "", /checkpoint read error/);
  assert.match(ctrl.getSnapshot().secretLoadError ?? "", /keyring unavailable/);
});

test("M-13: projectDir switch clears pendingL3, l3Busy, tplFeedback, secretValueInput and binds targetProjectDir + sessionSeq at modal initiation", async () => {
  const bridge = createFakeBridge();
  const restoreCalls = [];
  bridge.handlers.dispatch = async (dir, req) => {
    if (req.command === "vcs_checkpoint_restore") {
      restoreCalls.push({ dir, params: req.params });
      return okResponse("vcs_checkpoint_restore", {
        safety_checkpoint_id: "cp-safe",
        restored_files_count: 2,
      });
    }
    if (req.command === "template_preview") {
      return errResponse("template_preview", "bad template");
    }
    return okResponse(req.command, { checkpoints: [], keys: [] });
  };

  const ctrl = createWorkspaceSafetyController(bridge);
  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);
  await flushMicrotasks();

  // Populate secretValueInput, tplFeedback, and open pendingL3 in A
  ctrl.setSecretValueInput("top-secret-value");
  await ctrl.handlePreviewTemplate();
  assert.ok(ctrl.getSnapshot().tplFeedback);

  ctrl.handleRestoreCheckpoint("cp-A");
  const modalA = ctrl.getSnapshot().pendingL3;
  assert.ok(modalA);
  assert.equal(modalA.targetProjectDir, "/proj/a");
  assert.equal(typeof modalA.sessionSeq, "number");

  // Switch A -> B: modal, secretValueInput, tplFeedback must be cleared immediately
  ctrl.syncProps("/proj/b", 0);
  const snapB = ctrl.getSnapshot();
  assert.equal(snapB.pendingL3, null, "pendingL3 must be cleared on projectDir switch");
  assert.equal(snapB.l3Busy, false);
  assert.equal(snapB.tplFeedback, null, "tplFeedback must be cleared on projectDir switch");
  assert.equal(snapB.secretValueInput, "", "secretValueInput must be cleared on projectDir switch");

  // Even if stale modalA.onConfirm() is invoked directly after switching to B, it must NOT dispatch restore
  await modalA.onConfirm();
  assert.equal(restoreCalls.length, 0, "stale modal onConfirm must abort when active project != targetProjectDir");

  // Cancel test in B
  ctrl.handleRestoreCheckpoint("cp-B");
  assert.ok(ctrl.getSnapshot().pendingL3);
  ctrl.cancelPendingL3();
  assert.equal(ctrl.getSnapshot().pendingL3, null);
  assert.equal(restoreCalls.length, 0);
});

test("M-13: submit-then-switch (handleCreateCheckpoint, handleRestoreCheckpoint confirm, handleSetSecret, requestTemplateUpgrade confirm) never leaks into B", async () => {
  const bridge = createFakeBridge();
  const cpDeferred = createDeferred();
  const restoreDeferred = createDeferred();
  const secretDeferred = createDeferred();
  const upgradeDeferred = createDeferred();
  let safetyLoadsOnA = 0;

  bridge.handlers.dispatch = async (dir, req) => {
    if (dir === "/proj/a" && req.command === "vcs_checkpoint_create") return cpDeferred.promise;
    if (dir === "/proj/a" && req.command === "vcs_checkpoint_restore") return restoreDeferred.promise;
    if (dir === "/proj/a" && req.command === "secret_set") return secretDeferred.promise;
    if (dir === "/proj/a" && req.command === "template_upgrade") return upgradeDeferred.promise;
    if (dir === "/proj/a" && req.command === "vcs_checkpoint_status") {
      safetyLoadsOnA += 1;
      return okResponse("vcs_checkpoint_status", { checkpoints: [] });
    }
    if (dir === "/proj/b" && req.command === "vcs_checkpoint_status") {
      return okResponse("vcs_checkpoint_status", {
        checkpoints: [{ checkpoint_id: "cp-B-clean", note: "clean", file_count: 1 }],
      });
    }
    return okResponse(req.command, { checkpoints: [], keys: [] });
  };

  const ctrl = createWorkspaceSafetyController(bridge);
  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);
  await flushMicrotasks();
  const loadsBefore = safetyLoadsOnA;

  // Start create checkpoint, set secret, restore confirm, upgrade confirm in A
  const pCreate = ctrl.handleCreateCheckpoint();

  ctrl.setSecretKeyInput("OPENAI_API_KEY");
  ctrl.setSecretValueInput("sk-A");
  const pSecret = ctrl.handleSetSecret();

  ctrl.handleRestoreCheckpoint("cp-A");
  const pRestore = ctrl.runL3Confirmed();

  // Switch to B while in flight, type a new secret value in B
  ctrl.syncProps("/proj/b", 0);
  await flushMicrotasks();
  ctrl.setSecretValueInput("sk-B-typed");

  cpDeferred.resolve(okResponse("vcs_checkpoint_create", {}));
  secretDeferred.resolve(okResponse("secret_set", {}));
  restoreDeferred.resolve(
    okResponse("vcs_checkpoint_restore", { safety_checkpoint_id: "cp-s", restored_files_count: 1 })
  );
  await Promise.all([pCreate, pSecret, pRestore]);
  await flushMicrotasks();

  const snapB = ctrl.getSnapshot();
  assert.equal(snapB.cpFeedback, null, "A checkpoint feedback must not leak into B");
  assert.equal(snapB.secretFeedback, null, "A secret feedback must not leak into B");
  assert.equal(snapB.secretValueInput, "sk-B-typed", "A secret save must not wipe B secretValueInput");
  assert.equal(snapB.checkpoints[0]?.checkpoint_id, "cp-B-clean");
  assert.equal(safetyLoadsOnA, loadsBefore, "post-switch A handlers must not trigger extra A loadSafetyData");

  // Also test requestTemplateUpgrade confirm across A -> B switch
  ctrl.syncProps("/proj/a", 0);
  await flushMicrotasks();
  ctrl.requestTemplateUpgrade([], []);
  const pUpgrade = ctrl.runL3Confirmed();
  ctrl.syncProps("/proj/b", 0);
  await flushMicrotasks();

  upgradeDeferred.resolve(
    okResponse("template_upgrade", {
      from_version: "1.0.0",
      to_version: "1.1.0",
      safety_checkpoint_id: "cp-up",
      updated_files: ["a"],
      preserved_user_files: [],
      conflict_warnings: [],
      fully_applied: true,
    })
  );
  await pUpgrade;
  assert.equal(ctrl.getSnapshot().tplUpgrade, null);
  assert.equal(ctrl.getSnapshot().tplFeedback, null);
});

test("M-13: unmount during in-flight async causes zero state updates and StrictMode remount succeeds", async () => {
  const bridge = createFakeBridge();
  const cpDeferred = createDeferred();
  const cliDeferred = createDeferred();
  const cloudDeferred = createDeferred();
  const updateDeferred = createDeferred();
  let cpCalls = 0;

  bridge.handlers.dispatch = async (_dir, req) => {
    if (req.command === "vcs_checkpoint_status") {
      cpCalls += 1;
      if (cpCalls === 1) return cpDeferred.promise;
      return okResponse("vcs_checkpoint_status", {
        checkpoints: [{ checkpoint_id: "cp-remounted", note: "ok", file_count: 1 }],
      });
    }
    if (req.command === "cloud_templates_list") return cloudDeferred.promise;
    return okResponse(req.command, { keys: [], templates: [] });
  };
  bridge.handlers.listPendingL3CliRequests = async () => cliDeferred.promise;
  bridge.handlers.checkDesktopUpdate = async () => updateDeferred.promise;

  const ctrl = createWorkspaceSafetyController(bridge);
  let notifications = 0;
  ctrl.subscribe(() => {
    notifications += 1;
  });

  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);
  const pCloud = ctrl.handleLoadCloudTemplates();
  const pUpd = ctrl.handleCheckUpdate();

  ctrl.unmount();
  const countAtUnmount = notifications;

  cpDeferred.resolve(
    okResponse("vcs_checkpoint_status", {
      checkpoints: [{ checkpoint_id: "cp-unmounted", note: "stale", file_count: 1 }],
    })
  );
  cliDeferred.resolve([{ request_id: "req-u", command_id: "c", project_scope: "s", project_dir: "/a", request_json: "{}", expires_at_ms: 9999999999999 }]);
  cloudDeferred.resolve(okResponse("cloud_templates_list", { templates: [] }));
  updateDeferred.resolve({
    current_version: "0.1.0",
    update_available: true,
    latest_version: "0.2.0",
    detail: "unmounted",
  });
  await Promise.all([pCloud, pUpd]);
  await flushMicrotasks();

  assert.equal(notifications, countAtUnmount, "must emit zero notifications after unmount");
  assert.deepEqual(ctrl.getSnapshot().checkpoints, []);
  assert.equal(ctrl.getSnapshot().updateCheck, null);

  // StrictMode remount
  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);
  await flushMicrotasks();
  assert.equal(ctrl.getSnapshot().checkpoints[0]?.checkpoint_id, "cp-remounted");
});

test("M-13: template preview, cloud templates, and auto-updater handlers guard against out-of-order and switch races", async () => {
  const bridge = createFakeBridge();
  const slowPreview = createDeferred();
  const slowCloud = createDeferred();
  const slowUpdateCheck = createDeferred();
  let previewCalls = 0;
  let cloudCalls = 0;
  let updateCalls = 0;

  bridge.handlers.dispatch = async (_dir, req) => {
    if (req.command === "template_preview") {
      previewCalls += 1;
      if (previewCalls === 1) return slowPreview.promise;
      return okResponse("template_preview", {
        manifest: { template_id: "fresh", name: "Fresh", version: "2.0.0", description: "d", profile: "web", created_at: "t", managed_paths: [] },
        file_count: 5,
        safe_to_import: true,
        safety_warnings: [],
        signature_trust_level: "official_verified",
        recipe_valid: true,
        wizard_fields: [],
      });
    }
    if (req.command === "cloud_templates_list") {
      cloudCalls += 1;
      if (cloudCalls === 1) return slowCloud.promise;
      return okResponse("cloud_templates_list", {
        templates: [{ id: "tpl-new", slug: "tpl-new", name: "New Cloud", visibility: "free_public", profile: "web", latest_version: "1.2.0", description: "" }],
      });
    }
    return okResponse(req.command, { checkpoints: [], keys: [] });
  };
  bridge.handlers.checkDesktopUpdate = async () => {
    updateCalls += 1;
    if (updateCalls === 1) return slowUpdateCheck.promise;
    return { current_version: "0.1.0", update_available: true, latest_version: "0.3.0", detail: "fresh" };
  };

  const ctrl = createWorkspaceSafetyController(bridge);
  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);

  // Out-of-order preview
  const pPrev1 = ctrl.handlePreviewTemplate();
  await ctrl.handlePreviewTemplate();
  slowPreview.resolve(errResponse("template_preview", "stale preview error"));
  await pPrev1;
  assert.equal(ctrl.getSnapshot().tplPreview?.manifest.name, "Fresh");
  assert.equal(ctrl.getSnapshot().tplFeedback, null);

  // Out-of-order cloud load (slow #1 finishes while #2 already finished)
  const pCloud1 = ctrl.handleLoadCloudTemplates();
  await ctrl.handleLoadCloudTemplates();
  slowCloud.resolve(errResponse("cloud_templates_list", "stale cloud err"));
  await pCloud1;
  assert.equal(ctrl.getSnapshot().cloudTemplates[0]?.id, "tpl-new");

  // Out-of-order update check
  const pUpd1 = ctrl.handleCheckUpdate();
  await ctrl.handleCheckUpdate();
  slowUpdateCheck.resolve({ current_version: "0.1.0", update_available: false, latest_version: null, detail: "stale" });
  await pUpd1;
  assert.equal(ctrl.getSnapshot().updateCheck?.latest_version, "0.3.0");
});

test("ConfirmL3Modal.tsx and WorkspaceSafetyTab.tsx SSR renderToStaticMarkup smoke tests", async () => {
  const closedHtml = renderToStaticMarkup(
    createElement(ConfirmL3Modal, {
      open: false,
      title: "Hidden",
      description: "Hidden",
      onCancel: () => {},
      onConfirm: () => {},
    })
  );
  assert.equal(closedHtml, "");

  const openHtml = renderToStaticMarkup(
    createElement(ConfirmL3Modal, {
      open: true,
      title: "确认还原时光机快照 cp-1",
      description: "测试描述",
      targetSummary: "/proj/a <- cp-1",
      busy: true,
      onCancel: () => {},
      onConfirm: () => {},
    })
  );
  assert.match(openHtml, /role="dialog"/);
  assert.match(openHtml, /\/proj\/a &lt;- cp-1/);

  const bridge = createFakeBridge();
  bridge.handlers.dispatch = async (_dir, req) => {
    if (req.command === "vcs_checkpoint_status") {
      return okResponse("vcs_checkpoint_status", {
        checkpoints: [{ checkpoint_id: "cp-ssr", note: "ssr", file_count: 4 }],
      });
    }
    return okResponse(req.command, { keys: [], templates: [] });
  };
  const ctrl = createWorkspaceSafetyController(bridge, { initialProjectDir: "/proj/a" });
  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);
  await flushMicrotasks();
  ctrl.handleRestoreCheckpoint("cp-ssr");

  const tabHtml = renderToStaticMarkup(
    createElement(WorkspaceSafetyTab, {
      projectDir: "/proj/a",
      refreshToken: 0,
      profileInfo: null,
      onSelectProjectDir: () => {},
      onProjectsChanged: () => {},
      controller: ctrl,
    })
  );
  assert.match(tabHtml, /影子时光机快照与还原/);
  assert.match(tabHtml, /恢复（需人工确认）/);
  assert.match(tabHtml, /role="dialog"/);
  assert.match(tabHtml, /cp-ssr/);
});

test("Challenge 1 (Probe 1C): handleCheckUpdate during handleInstallUpdate never deadlocks installingUpdate and disables Check Update button", async () => {
  const bridge = createFakeBridge();
  const installDeferred = createDeferred();
  const check2Deferred = createDeferred();
  let checkCount = 0;

  bridge.handlers.checkDesktopUpdate = async () => {
    checkCount += 1;
    if (checkCount === 1) {
      return {
        current_version: "0.1.0",
        update_available: true,
        latest_version: "0.2.0",
        detail: "v0.2.0 available",
      };
    }
    return check2Deferred.promise;
  };
  bridge.handlers.installDesktopUpdate = async () => installDeferred.promise;

  const ctrl = createWorkspaceSafetyController(bridge, { initialProjectDir: "/proj/a" });
  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);
  await ctrl.handleCheckUpdate();
  assert.equal(ctrl.getSnapshot().updateCheck?.update_available, true);

  const pInstall = ctrl.handleInstallUpdate();
  assert.equal(ctrl.getSnapshot().installingUpdate, true);

  // Render WorkspaceSafetyTab while installingUpdate === true: Check Update button must be disabled
  const htmlDuringInstall = renderToStaticMarkup(
    createElement(WorkspaceSafetyTab, {
      projectDir: "/proj/a",
      refreshToken: 0,
      profileInfo: null,
      onSelectProjectDir: () => {},
      onProjectsChanged: () => {},
      controller: ctrl,
    })
  );
  assert.match(
    htmlDuringInstall,
    /<button[^>]*disabled=""[^>]*>[\s\S]*?检查桌面端更新[\s\S]*?<\/button>/,
    "Check Update button must be disabled while installingUpdate is true"
  );

  // Even if handleCheckUpdate is triggered programmatically during install, installingUpdate must still reset
  const pCheck2 = ctrl.handleCheckUpdate();
  check2Deferred.resolve({
    current_version: "0.1.0",
    update_available: true,
    latest_version: "0.2.1",
    detail: "v0.2.1 available",
  });
  await pCheck2;

  installDeferred.resolve({
    installed: true,
    version: "0.2.0",
    detail: "installed ok",
  });
  await pInstall;

  assert.equal(
    ctrl.getSnapshot().installingUpdate,
    false,
    "installingUpdate must reset to false even when handleCheckUpdate ran while install was pending"
  );
  assert.equal(ctrl.getSnapshot().updateInstall?.installed, true);
});

test("Challenge 2 (Probe 4C): handleSetSecret guards dev->staging->dev round-trip and same-profile secretInputEpoch", async () => {
  const bridge = createFakeBridge();
  const secretDeferred1 = createDeferred();
  const secretDeferred2 = createDeferred();
  let secretSetCalls = 0;
  let devSecretListCalls = 0;

  bridge.handlers.dispatch = async (_dir, req) => {
    if (req.command === "secret_set") {
      secretSetCalls += 1;
      return secretSetCalls === 1 ? secretDeferred1.promise : secretDeferred2.promise;
    }
    if (req.command === "secret_list_keys") {
      if (req.params.env_profile === "dev") {
        devSecretListCalls += 1;
      }
      return okResponse("secret_list_keys", { keys: [] });
    }
    return okResponse(req.command, { checkpoints: [] });
  };

  const ctrl = createWorkspaceSafetyController(bridge, { initialProjectDir: "/proj/a" });
  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);
  await flushMicrotasks();

  ctrl.setSecretKeyInput("API_KEY");
  ctrl.setSecretValueInput("old-dev-secret");
  const pSave1 = ctrl.handleSetSecret();

  // Switch dev -> staging -> dev while secret_set #1 is pending, then user types new secret
  ctrl.setEnvProfile("staging");
  ctrl.setEnvProfile("dev");
  await flushMicrotasks();
  const devListCallsBeforeResolve = devSecretListCalls;
  ctrl.setSecretValueInput("new-secret-user-typing");

  secretDeferred1.resolve(okResponse("secret_set", {}));
  await pSave1;
  await flushMicrotasks();

  assert.equal(
    ctrl.getSnapshot().secretValueInput,
    "new-secret-user-typing",
    "stale secret_set after dev->staging->dev must not wipe user's new secretValueInput"
  );
  assert.equal(
    ctrl.getSnapshot().secretFeedback,
    null,
    "stale secret_set after dev->staging->dev must not overwrite secretFeedback"
  );
  assert.equal(
    devSecretListCalls,
    devListCallsBeforeResolve,
    "stale secret_set after dev->staging->dev must not trigger extra loadSafetyData"
  );

  // Same-profile edit while secret_set #2 is pending: feedback updates, but newer input is preserved
  ctrl.setSecretKeyInput("API_KEY_2");
  ctrl.setSecretValueInput("initial-value");
  const pSave2 = ctrl.handleSetSecret();
  ctrl.setSecretValueInput("edited-while-saving");

  secretDeferred2.resolve(okResponse("secret_set", {}));
  await pSave2;
  await flushMicrotasks();

  assert.equal(
    ctrl.getSnapshot().secretValueInput,
    "edited-while-saving",
    "secretValueInput edited in same profile while save is pending must not be wiped"
  );
  assert.match(ctrl.getSnapshot().secretFeedback ?? "", /API_KEY_2/);
});

test("Challenge 3 (Probe 4B): runL3Confirmed finally must not clear l3Busy for M2 after cancelPendingL3", async () => {
  const bridge = createFakeBridge();
  const restoreM1 = createDeferred();
  const restoreM2 = createDeferred();
  let restoreCalls = 0;

  bridge.handlers.dispatch = async (_dir, req) => {
    if (req.command === "vcs_checkpoint_restore") {
      restoreCalls += 1;
      return restoreCalls === 1 ? restoreM1.promise : restoreM2.promise;
    }
    return okResponse(req.command, { checkpoints: [], keys: [] });
  };

  const ctrl = createWorkspaceSafetyController(bridge, { initialProjectDir: "/proj/a" });
  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);
  await flushMicrotasks();

  // Confirm M1
  ctrl.handleRestoreCheckpoint("cp-1");
  const pM1 = ctrl.runL3Confirmed();
  assert.equal(ctrl.getSnapshot().l3Busy, true);

  // Cancel M1 programmatically, open and confirm M2
  ctrl.cancelPendingL3();
  ctrl.handleRestoreCheckpoint("cp-2");
  const pM2 = ctrl.runL3Confirmed();
  assert.equal(ctrl.getSnapshot().l3Busy, true);

  // M1 settles while M2 is still pending -> l3Busy must remain true
  restoreM1.resolve(
    okResponse("vcs_checkpoint_restore", { safety_checkpoint_id: "cp-s1", restored_files_count: 1 })
  );
  await pM1;
  assert.equal(
    ctrl.getSnapshot().l3Busy,
    true,
    "M1 finally must not set l3Busy=false while M2 is still executing"
  );
  assert.ok(ctrl.getSnapshot().pendingL3, "M2 pendingL3 must remain open while M2 is executing");

  restoreM2.resolve(
    okResponse("vcs_checkpoint_restore", { safety_checkpoint_id: "cp-s2", restored_files_count: 2 })
  );
  await pM2;
  assert.equal(ctrl.getSnapshot().l3Busy, false);
  assert.equal(ctrl.getSnapshot().pendingL3, null);
});

test("Challenge 4 (Probe 5D): unmount mid-mutation resets busy flags cleanly on remount", async () => {
  const bridge = createFakeBridge();
  const cloudDeferred = createDeferred();
  const installDeferred = createDeferred();
  const restoreDeferred = createDeferred();
  const cliL3Deferred = createDeferred();
  let cloudCalls = 0;

  bridge.handlers.dispatch = async (_dir, req) => {
    if (req.command === "cloud_templates_list") {
      cloudCalls += 1;
      if (cloudCalls === 1) return cloudDeferred.promise;
      return okResponse("cloud_templates_list", { templates: [] });
    }
    if (req.command === "vcs_checkpoint_restore") return restoreDeferred.promise;
    return okResponse(req.command, { checkpoints: [], keys: [] });
  };
  bridge.handlers.installDesktopUpdate = async () => installDeferred.promise;
  bridge.handlers.listPendingL3CliRequests = async () => cliL3Deferred.promise;

  const ctrl = createWorkspaceSafetyController(bridge, { initialProjectDir: "/proj/a" });
  let notifications = 0;
  ctrl.subscribe(() => {
    notifications += 1;
  });

  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);
  const pCloud = ctrl.handleLoadCloudTemplates();
  const pInstall = ctrl.handleInstallUpdate();
  ctrl.handleRestoreCheckpoint("cp-1");
  const pL3 = ctrl.runL3Confirmed();

  assert.equal(ctrl.getSnapshot().cloudLoading, true);
  assert.equal(ctrl.getSnapshot().installingUpdate, true);
  assert.equal(ctrl.getSnapshot().l3Busy, true);
  assert.equal(ctrl.getSnapshot().pendingCliL3Loading, true);

  ctrl.unmount();
  const countAtUnmount = notifications;

  cloudDeferred.resolve(okResponse("cloud_templates_list", { templates: [] }));
  installDeferred.resolve({ installed: true, version: "0.2.0", detail: "ok" });
  restoreDeferred.resolve(
    okResponse("vcs_checkpoint_restore", { safety_checkpoint_id: "cp-s", restored_files_count: 1 })
  );
  cliL3Deferred.resolve([]);
  await Promise.all([pCloud, pInstall, pL3]);
  await flushMicrotasks();

  assert.equal(notifications, countAtUnmount, "must emit zero notifications after unmount");

  ctrl.mount();
  const snap = ctrl.getSnapshot();
  assert.equal(snap.cloudLoading, false, "cloudLoading must be reset after unmount->mount");
  assert.equal(snap.installingUpdate, false, "installingUpdate must be reset after unmount->mount");
  assert.equal(snap.l3Busy, false, "l3Busy must be reset after unmount->mount");
  assert.equal(snap.pendingCliL3Loading, false, "pendingCliL3Loading must be reset after unmount->mount");
});

test("M-13 bridge rejection hardening: rejected bridge promises never throw unhandled rejections and surface errors", async () => {
  const bridge = createFakeBridge();
  bridge.handlers.dispatch = async () => {
    throw new Error("ipc dispatch crashed");
  };
  bridge.handlers.checkDesktopUpdate = async () => {
    throw new Error("update check network failed");
  };
  bridge.handlers.pickDirectory = async () => {
    throw new Error("dialog failed");
  };

  const ctrl = createWorkspaceSafetyController(bridge, { initialProjectDir: "/proj/a" });
  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);
  await flushMicrotasks();
  assert.match(ctrl.getSnapshot().cpLoadError ?? "", /ipc dispatch crashed/);
  assert.match(ctrl.getSnapshot().secretLoadError ?? "", /ipc dispatch crashed/);

  await ctrl.handleCreateCheckpoint();
  assert.match(ctrl.getSnapshot().cpFeedback ?? "", /ipc dispatch crashed/);

  ctrl.setSecretKeyInput("MY_KEY");
  ctrl.setSecretValueInput("my-val");
  await ctrl.handleSetSecret();
  assert.match(ctrl.getSnapshot().secretFeedback ?? "", /ipc dispatch crashed/);

  await ctrl.handlePackTemplate();
  assert.match(ctrl.getSnapshot().tplFeedback ?? "", /ipc dispatch crashed/);

  await ctrl.handlePreviewTemplate();
  assert.match(ctrl.getSnapshot().tplFeedback ?? "", /ipc dispatch crashed/);

  await ctrl.handleLoadCloudTemplates();
  assert.match(ctrl.getSnapshot().cloudMsg ?? "", /ipc dispatch crashed/);
  assert.equal(ctrl.getSnapshot().cloudLoading, false);

  await ctrl.handleCheckUpdate();
  assert.match(ctrl.getSnapshot().updateCheck?.detail ?? "", /update check network failed/);

  await ctrl.handlePickOfficialDestDir();
  await ctrl.handlePickCloudDestBase();
});

test("R-10 & M-04: template pack parses optional migrations JSON and trust-reset requires L3 confirmation", async () => {
  const bridge = createFakeBridge();
  const ctrl = createWorkspaceSafetyController(bridge, { initialProjectDir: "/proj/a" });
  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);
  await flushMicrotasks();

  // 1. Invalid migrations JSON blocks pack locally without dispatching
  bridge.calls.length = 0;
  ctrl.setPackMigrationsJson("{broken json");
  await ctrl.handlePackTemplate();
  assert.equal(bridge.calls.filter((c) => c.method === "dispatch").length, 0);
  assert.ok((ctrl.getSnapshot().tplFeedback ?? "").length > 0);

  // 2. Valid migrations JSON passes structured migrations in template_pack payload
  ctrl.setPackMigrationsJson('{"renames":[{"from":"deploy/old.yml","to":"deploy/new.yml"}]}');
  await ctrl.handlePackTemplate();
  const packCalls = bridge.calls.filter((c) => c.method === "dispatch");
  assert.equal(packCalls.length, 1);
  assert.equal(packCalls[0].request.command, "template_pack");
  assert.deepStrictEqual(packCalls[0].request.params.migrations, {
    renames: [{ from: "deploy/old.yml", to: "deploy/new.yml" }],
  });

  // 3. M-04 trust-reset opens L3 confirmation modal and dispatches template_trust_reset on confirm
  bridge.calls.length = 0;
  bridge.handlers.dispatch = async (_dir, req) => {
    if (req.command === "template_trust_reset") {
      return okResponse("template.trust.reset", {
        reset: true,
        registry_url: req.params.registry_url,
        backup_path: "/tmp/trusted-template-registries.json.bak",
        cleared_entries: 1,
      });
    }
    return okResponse(req.command, {});
  };
  ctrl.setCloudApiUrl("https://cloud.example.com");
  ctrl.handleResetTemplateTrust();
  assert.ok(ctrl.getSnapshot().pendingL3 !== null, "trust reset must require L3 confirmation");
  assert.equal(ctrl.getSnapshot().pendingL3.danger, true);
  assert.equal(
    bridge.calls.filter((c) => c.method === "dispatch").length,
    0,
    "must not dispatch before L3 confirmation"
  );

  await ctrl.runL3Confirmed();
  const resetCalls = bridge.calls.filter((c) => c.method === "dispatch");
  assert.equal(resetCalls.length, 1);
  assert.equal(resetCalls[0].request.command, "template_trust_reset");
  assert.equal(
    resetCalls[0].request.params.registry_url,
    "https://cloud.example.com"
  );
  assert.match(ctrl.getSnapshot().cloudMsg ?? "", /trusted-template-registries\.json\.bak/);

  // 4. template_adopt + template_upgrade_with_migrations dispatches
  bridge.calls.length = 0;
  ctrl.setTemplateFile("/tmp/demo-starter.tplpkg");
  ctrl.handleAdoptTemplate();
  assert.ok(ctrl.getSnapshot().pendingL3 !== null);
  await ctrl.runL3Confirmed();
  const adoptCalls = bridge.calls.filter((c) => c.method === "dispatch");
  assert.equal(adoptCalls.some((c) => c.request.command === "template_adopt"), true);

  bridge.calls.length = 0;
  ctrl.setUpgradeWithMigrations(true);
  ctrl.handleUpgradeTemplate();
  await ctrl.runL3Confirmed();
  const upgradeMigCalls = bridge.calls.filter((c) => c.method === "dispatch");
  assert.equal(
    upgradeMigCalls.some((c) => c.request.command === "template_upgrade_with_migrations"),
    true
  );
});

test("Lineage brief_get prefill, two-tier categories, wizard fields, validate, publish & full upgrade review", async () => {
  const bridge = createFakeBridge();
  bridge.handlers.dispatch = async (_dir, req) => {
    if (req.command === "vcs_checkpoint_status") {
      return okResponse("vcs_checkpoint_status", { checkpoints: [] });
    }
    if (req.command === "secret_list_keys") {
      return okResponse("secret_list_keys", { keys: [] });
    }
    if (req.command === "brief_get") {
      return okResponse("brief_get", {
        project: {
          project_id: "proj_lin",
          slug: "agent-app",
          name: "Agent App",
          profile: "ai-llm",
          mode: "dev_local",
          governance_level: "soft_advisory",
          created_at: "2026-12-06T00:00:00Z",
          spec_frozen: false,
        },
        template_lock: {
          template_id: "mcp-starter",
          template_version: "2.3.1",
          primary_category: "ai-agents",
          category: "mcp-agent",
          origin_kind: "cloud_market",
          logical_source: "cloud://tpl_mcp@2.3.1",
          source_path: "/cache/tpl_mcp.tplpkg",
          managed_files_count: 5,
          signer_public_key_b64: "SignerPubKeyBase64Value",
        },
      });
    }
    if (req.command === "template_validate") {
      return okResponse("template_validate", {
        passed: true,
        errors: [],
        bundle: {
          schema_version: "1.0",
          template_id: "mcp-starter",
          version: "2.3.1",
          package_sha256: "f".repeat(64),
          level: "instantiate",
          recipe_valid: true,
        },
      });
    }
    if (req.command === "template_cloud_publish") {
      return okResponse("template_cloud_publish", {
        template_id: "tpl_pub_1",
        slug: "mcp-starter",
        version: "2.3.1",
        primary_category: "ai-agents",
        category: "mcp-agent",
        visibility: "free_public",
        status: "active",
        review_status: "approved",
        is_new_version: false,
      });
    }
    return okResponse(req.command, {});
  };
  bridge.handlers.pickDirectory = async () => "/tmp/picked-out";

  const ctrl = createWorkspaceSafetyController(bridge, { initialProjectDir: "/proj/lineage" });
  ctrl.mount();
  ctrl.syncProps("/proj/lineage", 0);
  await flushMicrotasks();

  // 1. Lineage card & untouched smart prefill from brief_get (including L1/L2 categories)
  let snap = ctrl.getSnapshot();
  assert.equal(snap.templateLock?.template_id, "mcp-starter");
  assert.equal(snap.templateLock?.origin_kind, "cloud_market");
  assert.equal(snap.packId, "mcp-starter");
  assert.equal(snap.packName, "Agent App");
  assert.equal(snap.packVersion, "2.3.1");
  assert.equal(snap.packPrimaryCategory, "ai-agents");
  assert.equal(snap.packCategory, "mcp-agent");

  // 2. Pack directory picker, L1/L2 categories, custom wizard fields & description
  await ctrl.handlePickPackOutputDir();
  assert.match(ctrl.getSnapshot().packOutput, /picked-out[\/\\]mcp-starter\.tplpkg$/);
  ctrl.setPackPrimaryCategory("ai-agents");
  ctrl.setPackCategory("mcp-agent");
  ctrl.setPackDescription("Custom MCP template");
  ctrl.setPackWizardFields([
    {
      key: "model",
      title: "LLM Model",
      field_type: "string",
      default_value: "gpt-4o",
      options_csv: "gpt-4o, claude-3.7",
      required: true,
    },
  ]);
  await ctrl.handlePackTemplate();
  const packCall = bridge.calls.findLast((c) => c.request.command === "template_pack");
  assert.equal(packCall.request.params.primary_category, "ai-agents");
  assert.equal(packCall.request.params.category, "mcp-agent");
  assert.equal(packCall.request.params.description, "Custom MCP template");
  assert.equal(packCall.request.params.wizard_fields.length, 1);
  assert.deepStrictEqual(packCall.request.params.wizard_fields[0].options, ["gpt-4o", "claude-3.7"]);

  // 3. Validate forwards wizard default answers and populates inline validation bundle
  await ctrl.handleValidatePackage();
  const valCall = bridge.calls.findLast((c) => c.request.command === "template_validate");
  assert.deepStrictEqual(valCall.request.params.wizard_answers, { model: "gpt-4o" });
  snap = ctrl.getSnapshot();
  assert.equal(snap.validateReport?.passed, true);
  assert.ok(snap.publishValidationPath.startsWith("{"));

  // 4. Publish forwards license + upstream_url and dispatches template_cloud_publish after L3 confirmation
  ctrl.setPublishLicense("Apache-2.0");
  ctrl.setPublishUpstreamUrl("https://github.com/wpmmcc/mcp-starter");
  ctrl.handlePublishToCloud();
  assert.ok(ctrl.getSnapshot().pendingL3 !== null);
  await ctrl.runL3Confirmed();
  const pubCall = bridge.calls.findLast((c) => c.request.command === "template_cloud_publish");
  assert.equal(pubCall.request.params.primary_category, "ai-agents");
  assert.equal(pubCall.request.params.category, "mcp-agent");
  assert.equal(pubCall.request.params.license, "Apache-2.0");
  assert.equal(pubCall.request.params.upstream_url, "https://github.com/wpmmcc/mcp-starter");
  assert.equal(ctrl.getSnapshot().publishResult?.template_id, "tpl_pub_1");

  // 5. Upgrade review forwards accept_delete_paths, accept_renames, and allow_signer_change
  ctrl.requestTemplateUpgrade(
    ["workspace.toml"],
    ["scripts/check.sh"],
    ["deploy/deprecated.yml"],
    ["old.yml->new.yml"],
    true
  );
  await ctrl.runL3Confirmed();
  const upgCall = bridge.calls.findLast((c) => c.request.command === "template_upgrade_with_migrations");
  assert.deepStrictEqual(upgCall.request.params.accept_delete_paths, ["deploy/deprecated.yml"]);
  assert.deepStrictEqual(upgCall.request.params.accept_renames, ["old.yml->new.yml"]);
  assert.equal(upgCall.request.params.allow_signer_change, true);
});
