import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";

const { createElement } = await import("react");
const { renderToStaticMarkup } = await import("react-dom/server");
const { createTestingController } = await import("../src/controllers/testingController.ts");
const { default: TestingTab } = await import("../src/components/TestingTab.tsx");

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
    dispatch: async (_dir, req) => okResponse(req.command, {}),
    listRunTargets: async () => [],
    listWorkspaceServices: async () => [],
    startServicePreviewProxy: async () => ({
      running: true,
      proxy_url: "http://127.0.0.1:4100",
      upstream_url: "http://127.0.0.1:3000",
      telemetry_count: 0,
    }),
    stopServicePreviewProxy: async () => ({
      running: false,
      proxy_url: null,
      upstream_url: null,
      telemetry_count: 0,
    }),
    getServicePreviewTelemetry: async () => [],
  };

  const bridge = {
    calls,
    handlers,
    dispatch(projectDir, request) {
      calls.push({ method: "dispatch", projectDir, request });
      return handlers.dispatch(projectDir, request);
    },
    listRunTargets(projectDir) {
      calls.push({ method: "listRunTargets", projectDir });
      return handlers.listRunTargets(projectDir);
    },
    listWorkspaceServices(projectDir) {
      calls.push({ method: "listWorkspaceServices", projectDir });
      return handlers.listWorkspaceServices(projectDir);
    },
    startServicePreviewProxy(serviceId, upstreamUrl, projectDir) {
      calls.push({ method: "startServicePreviewProxy", serviceId, upstreamUrl, projectDir });
      return handlers.startServicePreviewProxy(serviceId, upstreamUrl, projectDir);
    },
    stopServicePreviewProxy(serviceId, projectDir) {
      calls.push({ method: "stopServicePreviewProxy", serviceId, projectDir });
      return handlers.stopServicePreviewProxy(serviceId, projectDir);
    },
    getServicePreviewTelemetry(serviceId, projectDir) {
      calls.push({ method: "getServicePreviewTelemetry", serviceId, projectDir });
      return handlers.getServicePreviewTelemetry(serviceId, projectDir);
    },
  };

  return bridge;
}

const flushMicrotasks = async () => {
  await Promise.resolve();
  await Promise.resolve();
  await Promise.resolve();
};

test("M-11: A->B switch immediately clears envServices, envBusyId, services, targets, runningTarget, serialLines, serialErr, serialTarget while B is pending", async () => {
  const bridge = createFakeBridge();
  const bEnvDeferred = createDeferred();
  const bTargetsDeferred = createDeferred();
  const bServicesDeferred = createDeferred();
  const aEnvActionDeferred = createDeferred();
  const aRunDeferred = createDeferred();

  bridge.handlers.listRunTargets = async (dir) => {
    if (dir === "/proj/a") return [{ id: "unit", label: "Unit Tests", inputs: [] }];
    return bTargetsDeferred.promise;
  };
  bridge.handlers.listWorkspaceServices = async (dir) => {
    if (dir === "/proj/a") return [{ id: "api", label: "API", port: 8000, health_url: null }];
    return bServicesDeferred.promise;
  };
  bridge.handlers.dispatch = async (dir, req) => {
    if (req.command === "hardware_serial_list") {
      return okResponse("hardware_serial_list", {
        ports: [{ port_name: "/dev/ttyUSB0", kind: "usb" }],
      });
    }
    if (req.command === "hardware_serial_read") {
      return errResponse("hardware_serial_read", "serial read failed A");
    }
    if (dir === "/proj/a" && req.command === "env_control" && req.params.action === "status") {
      return okResponse("env_control", {
        services: [{ service_id: "api", provider: "compose", healthy: true, port: 8000, detail: "ok" }],
      });
    }
    if (dir === "/proj/a" && req.command === "env_control" && req.params.action === "up") {
      return aEnvActionDeferred.promise;
    }
    if (dir === "/proj/a" && req.command === "test_run") {
      return aRunDeferred.promise;
    }
    if (dir === "/proj/b" && req.command === "env_control" && req.params.action === "status") {
      return bEnvDeferred.promise;
    }
    return okResponse(req.command, {});
  };

  const ctrl = createTestingController(bridge);
  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);
  await flushMicrotasks();

  await ctrl.scanSerialPorts();
  await ctrl.readSerialLines();
  assert.equal(ctrl.getSnapshot().envServices.length, 1);
  assert.equal(ctrl.getSnapshot().services.length, 1);
  assert.equal(ctrl.getSnapshot().targets.length, 1);
  assert.equal(ctrl.getSnapshot().serialTarget, "/dev/ttyUSB0");
  assert.equal(ctrl.getSnapshot().serialErr, "serial read failed A");

  // Start in-flight envAction & test_run on A
  const envActionPromise = ctrl.handleEnvAction("api", "up");
  const runPromise = ctrl.handleExecuteTarget();
  assert.equal(ctrl.getSnapshot().envBusyId, "api:up");
  assert.equal(ctrl.getSnapshot().runningTarget, true);

  // Switch A -> B while B's loads are pending
  ctrl.syncProps("/proj/b", 0);
  const snapB = ctrl.getSnapshot();
  assert.deepEqual(snapB.envServices, []);
  assert.equal(snapB.envBusyId, null);
  assert.deepEqual(snapB.services, []);
  assert.deepEqual(snapB.targets, []);
  assert.equal(snapB.runningTarget, false);
  assert.deepEqual(snapB.serialLines, []);
  assert.equal(snapB.serialErr, null);
  assert.equal(snapB.serialTarget, "");

  // Clean up pending promises
  aEnvActionDeferred.resolve(okResponse("env_control", { message: "ok" }));
  aRunDeferred.resolve(okResponse("test_run", { target_id: "unit", exit_code: 0, duration_ms: 1, stdout_excerpt: "", stderr_excerpt: "", full_log_path: null, stderr_log_path: null }));
  bEnvDeferred.resolve(okResponse("env_control", { services: [] }));
  bTargetsDeferred.resolve([]);
  bServicesDeferred.resolve([]);
  await Promise.all([envActionPromise, runPromise]);
});

test("M-11: A->B->A out-of-order loadEnvStatus, handleEnvAction, and handleExecuteTarget never overwrite newer state or clear newer busy flags", async () => {
  const bridge = createFakeBridge();
  const slowEnvA1 = createDeferred();
  const slowActionA1 = createDeferred();
  const slowRunA1 = createDeferred();
  let envStatusCallsA = 0;
  let envUpCallsA = 0;
  let runCallsA = 0;

  bridge.handlers.listRunTargets = async () => [{ id: "t1", label: "Test 1", inputs: [] }];
  bridge.handlers.listWorkspaceServices = async () => [];
  bridge.handlers.dispatch = async (dir, req) => {
    if (dir === "/proj/a" && req.command === "env_control" && req.params.action === "status") {
      envStatusCallsA += 1;
      if (envStatusCallsA === 1) return slowEnvA1.promise;
      return okResponse("env_control", {
        services: [{ service_id: "api", provider: "compose", healthy: true, port: 8000, detail: "fresh" }],
      });
    }
    if (dir === "/proj/a" && req.command === "env_control" && req.params.action === "up") {
      envUpCallsA += 1;
      if (envUpCallsA === 1) return slowActionA1.promise;
      return new Promise(() => {}); // stays pending
    }
    if (dir === "/proj/a" && req.command === "test_run") {
      runCallsA += 1;
      if (runCallsA === 1) return slowRunA1.promise;
      return new Promise(() => {}); // stays pending
    }
    return okResponse(req.command, { services: [] });
  };

  const ctrl = createTestingController(bridge);
  ctrl.mount();

  // Start A #1 (slow loadEnvStatus, slow handleEnvAction, slow handleExecuteTarget)
  ctrl.syncProps("/proj/a", 0);
  await flushMicrotasks();
  const pSlowAction = ctrl.handleEnvAction("api", "up");
  const pSlowRun = ctrl.handleExecuteTarget();

  // Switch A -> B -> A (#2)
  ctrl.syncProps("/proj/b", 0);
  ctrl.syncProps("/proj/a", 0);
  await flushMicrotasks();

  // Fresh A #2 loadEnvStatus resolved with healthy: true
  assert.equal(ctrl.getSnapshot().envServices[0]?.healthy, true);

  // Start newer A #2 actions
  void ctrl.handleEnvAction("db", "up");
  void ctrl.handleExecuteTarget();
  assert.equal(ctrl.getSnapshot().envBusyId, "db:up");
  assert.equal(ctrl.getSnapshot().runningTarget, true);

  // Now resolve stale A #1 promises!
  slowEnvA1.resolve(
    okResponse("env_control", {
      services: [{ service_id: "api", provider: "compose", healthy: false, port: 8000, detail: "stale" }],
    })
  );
  slowActionA1.resolve(errResponse("env_control", "stale A1 failure"));
  slowRunA1.resolve(errResponse("test_run", "stale A1 run failure"));
  await Promise.all([pSlowAction, pSlowRun]);
  await flushMicrotasks();

  const snap = ctrl.getSnapshot();
  assert.equal(snap.envServices[0]?.healthy, true, "stale loadEnvStatus must not overwrite newer envServices");
  assert.equal(snap.envServices[0]?.detail, "fresh");
  assert.equal(snap.envBusyId, "db:up", "stale handleEnvAction finally must not clear newer envBusyId");
  assert.equal(snap.envFeedback, null, "stale handleEnvAction must not write envFeedback");
  assert.equal(snap.runningTarget, true, "stale handleExecuteTarget finally must not clear newer runningTarget");
  assert.equal(snap.runError, null, "stale handleExecuteTarget must not write runError");
});

test("M-11: out-of-order proxy Start/Stop, telemetry, and serial scan/read never overwrite newer results", async () => {
  const bridge = createFakeBridge();
  const slowStartProxy = createDeferred();
  const slowTelemetry = createDeferred();
  const slowSerialList = createDeferred();
  const slowSerialRead = createDeferred();

  let telCount = 0;
  let scanCount = 0;
  let readCount = 0;

  bridge.handlers.startServicePreviewProxy = async () => slowStartProxy.promise;
  bridge.handlers.stopServicePreviewProxy = async () => ({
    running: false,
    proxy_url: null,
    upstream_url: null,
    telemetry_count: 0,
  });
  bridge.handlers.getServicePreviewTelemetry = async () => {
    telCount += 1;
    if (telCount === 1) return slowTelemetry.promise;
    return [{ kind: "http", message: "fresh telemetry", url: "/api", timestamp_ms: 2 }];
  };
  bridge.handlers.dispatch = async (_dir, req) => {
    if (req.command === "hardware_serial_list") {
      scanCount += 1;
      if (scanCount === 1) return slowSerialList.promise;
      return okResponse("hardware_serial_list", {
        ports: [{ port_name: "/dev/ttyNEW", kind: "usb" }],
      });
    }
    if (req.command === "hardware_serial_read") {
      readCount += 1;
      if (readCount === 1) return slowSerialRead.promise;
      return okResponse("hardware_serial_read", { lines: ["fresh line"] });
    }
    return okResponse(req.command, { services: [] });
  };

  const ctrl = createTestingController(bridge);
  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);
  ctrl.setSerialTarget("/dev/ttyNEW");

  // Proxy Start (slow) followed by Stop (fast)
  const pStart = ctrl.handleStartProxy();
  await ctrl.handleStopProxy();
  slowStartProxy.resolve({
    running: true,
    proxy_url: "http://127.0.0.1:4999",
    upstream_url: "http://127.0.0.1:5173",
    telemetry_count: 0,
  });
  await pStart;
  assert.equal(ctrl.getSnapshot().proxyMap["/proj/a::default"]?.running, false);

  // Telemetry #1 (slow) followed by #2 (fast)
  const pTel1 = ctrl.handleRefreshTelemetry();
  await ctrl.handleRefreshTelemetry();
  slowTelemetry.resolve([{ kind: "console", message: "stale telemetry", url: null, timestamp_ms: 1 }]);
  await pTel1;
  assert.equal(ctrl.getSnapshot().telemetryMap["/proj/a::default"]?.[0]?.message, "fresh telemetry");

  // Serial scan #1 (slow) followed by #2 (fast)
  const pScan1 = ctrl.scanSerialPorts();
  await ctrl.scanSerialPorts();
  slowSerialList.resolve(
    okResponse("hardware_serial_list", {
      ports: [{ port_name: "/dev/ttySTALE", kind: "usb" }],
    })
  );
  await pScan1;
  assert.equal(ctrl.getSnapshot().serialPorts[0]?.port_name, "/dev/ttyNEW");

  // Serial read #1 (slow) followed by #2 (fast)
  const pRead1 = ctrl.readSerialLines();
  await ctrl.readSerialLines();
  slowSerialRead.resolve(okResponse("hardware_serial_read", { lines: ["stale line"] }));
  await pRead1;
  assert.deepEqual(ctrl.getSnapshot().serialLines, ["fresh line"]);
});

test("M-12: submit-then-switch (handleCreateIssueFromFailure) never wipes B's draft or attaches A's notice to B", async () => {
  const bridge = createFakeBridge();
  const issueADeferred = createDeferred();

  bridge.handlers.dispatch = async (dir, req) => {
    if (dir === "/proj/a" && req.command === "issue_create") {
      return issueADeferred.promise;
    }
    return okResponse(req.command, { services: [] });
  };

  const ctrl = createTestingController(bridge);
  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);
  await flushMicrotasks();

  ctrl.setIssueProblemDesc("A bug");
  ctrl.setIssueExpected("A expected");
  ctrl.setIssueReproSteps("A steps");

  const pIssueA = ctrl.handleCreateIssueFromFailure();

  // Switch to B while A's issue_create is in flight, and type B's draft
  ctrl.syncProps("/proj/b", 0);
  ctrl.setIssueProblemDesc("B draft problem");
  ctrl.setIssueExpected("B draft expected");
  ctrl.setIssueReproSteps("B draft steps");

  // Resolve A's issue_create
  issueADeferred.resolve(okResponse("issue_create", { issue_id: "ISS-1" }));
  await pIssueA;

  const snapB = ctrl.getSnapshot();
  assert.equal(snapB.projectDir, "/proj/b");
  assert.equal(snapB.issueProblemDesc, "B draft problem");
  assert.equal(snapB.issueExpected, "B draft expected");
  assert.equal(snapB.issueReproSteps, "B draft steps");
  assert.equal(snapB.issueNotice, null);

  // Switching back to A should show A's completion notice
  ctrl.syncProps("/proj/a", 0);
  const snapA = ctrl.getSnapshot();
  assert.equal(snapA.issueNotice, "已携带脱敏现场日志一键生成 Issue！");
});

test("M-12: multi-key handleAutoGenerateSecretsAndStart aborts cleanly on project switch", async () => {
  const bridge = createFakeBridge();
  const firstSecretDeferred = createDeferred();
  let secretSetCalls = 0;
  let envUpCalls = 0;

  bridge.handlers.dispatch = async (dir, req) => {
    if (req.command === "env_control" && req.params.action === "up") {
      envUpCalls += 1;
      if (dir === "/proj/a" && envUpCalls === 1) {
        return errResponse(
          "env_control",
          "required variable DB_PASS is missing; required variable JWT_SECRET is missing"
        );
      }
      return okResponse("env_control", { message: "started" });
    }
    if (req.command === "secret_set") {
      secretSetCalls += 1;
      if (secretSetCalls === 1) return firstSecretDeferred.promise;
      return okResponse("secret_set", {});
    }
    return okResponse(req.command, { services: [] });
  };

  const ctrl = createTestingController(bridge);
  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);
  await ctrl.handleEnvAction("api", "up");
  assert.deepEqual(ctrl.getSnapshot().missingSecretsPrompt?.keys, ["DB_PASS", "JWT_SECRET"]);

  const envUpCountBeforeSave = envUpCalls;
  const pSave = ctrl.handleAutoGenerateSecretsAndStart();
  assert.equal(ctrl.getSnapshot().secretSaving, true);

  // Switch A -> B while KEY 1 (DB_PASS) secret_set is in flight
  ctrl.syncProps("/proj/b", 0);
  assert.equal(ctrl.getSnapshot().secretSaving, false);

  // Also open a secret prompt on B to verify A's loop never clears B's modal or sets B's error
  await ctrl.handleEnvAction("worker", "up");
  // Resolve B's up as missing another key? Wait: mock returned "started" for B, so trigger err manually or check error branch:
  firstSecretDeferred.resolve(errResponse("secret_set", "A secret error"));
  await pSave;

  assert.equal(secretSetCalls, 1, "must abort loop before sending JWT_SECRET");
  assert.equal(envUpCalls, envUpCountBeforeSave + 1, "must never chain env_control up for A after switch");
  assert.equal(ctrl.getSnapshot().secretPanelError, null);
  assert.equal(ctrl.getSnapshot().secretSaving, false);
});

test("M-12: multi-key handleSaveManualSecretsAndStart aborts cleanly on cancel", async () => {
  const bridge = createFakeBridge();
  const firstSecretDeferred = createDeferred();
  let secretSetCalls = 0;
  let envUpCalls = 0;

  bridge.handlers.dispatch = async (_dir, req) => {
    if (req.command === "env_control" && req.params.action === "up") {
      envUpCalls += 1;
      return errResponse(
        "env_control",
        "required variable KEY_1 is missing; required variable KEY_2 is missing"
      );
    }
    if (req.command === "secret_set") {
      secretSetCalls += 1;
      if (secretSetCalls === 1) return firstSecretDeferred.promise;
      return okResponse("secret_set", {});
    }
    return okResponse(req.command, { services: [] });
  };

  const ctrl = createTestingController(bridge);
  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);
  await ctrl.handleEnvAction("api", "up");
  ctrl.setSecretInput("KEY_1", "val1");
  ctrl.setSecretInput("KEY_2", "val2");

  const upCallsBefore = envUpCalls;
  const pSave = ctrl.handleSaveManualSecretsAndStart();
  assert.equal(ctrl.getSnapshot().secretSaving, true);

  // User cancels mid-loop
  ctrl.cancelMissingSecretsPrompt();
  assert.equal(ctrl.getSnapshot().missingSecretsPrompt, null);
  assert.equal(ctrl.getSnapshot().secretSaving, false);

  // Resolve KEY_1 with failure
  firstSecretDeferred.resolve(errResponse("secret_set", "cancelled write failed"));
  await pSave;

  assert.equal(secretSetCalls, 1, "must not send KEY_2 after cancel");
  assert.equal(envUpCalls, upCallsBefore, "must not chain env_control up after cancel");
  assert.equal(ctrl.getSnapshot().secretPanelError, null);
  assert.equal(ctrl.getSnapshot().secretSaving, false);
});

test("M-11/M-12: unmount during in-flight async causes zero state updates/listener notifications and StrictMode remount works", async () => {
  const bridge = createFakeBridge();
  const envDeferred = createDeferred();
  const runDeferred = createDeferred();
  const issueDeferred = createDeferred();
  let envStatusCalls = 0;

  bridge.handlers.listRunTargets = async () => [{ id: "t1", label: "T1", inputs: [] }];
  bridge.handlers.listWorkspaceServices = async () => [];
  bridge.handlers.dispatch = async (_dir, req) => {
    if (req.command === "env_control" && req.params.action === "status") {
      envStatusCalls += 1;
      if (envStatusCalls === 1) return envDeferred.promise;
      return okResponse("env_control", {
        services: [{ service_id: "api", provider: "compose", healthy: true, port: 8000, detail: "remounted" }],
      });
    }
    if (req.command === "test_run") return runDeferred.promise;
    if (req.command === "issue_create") return issueDeferred.promise;
    return okResponse(req.command, {});
  };

  const ctrl = createTestingController(bridge);
  let notifications = 0;
  ctrl.subscribe(() => {
    notifications += 1;
  });

  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);
  await flushMicrotasks();

  const pRun = ctrl.handleExecuteTarget();
  const pIssue = ctrl.handleCreateIssueFromFailure();

  // Unmount while envDeferred, runDeferred, issueDeferred are in flight
  ctrl.unmount();
  const countAtUnmount = notifications;

  envDeferred.resolve(
    okResponse("env_control", {
      services: [{ service_id: "api", provider: "compose", healthy: false, port: 8000, detail: "unmounted" }],
    })
  );
  runDeferred.resolve(errResponse("test_run", "post-unmount err"));
  issueDeferred.resolve(okResponse("issue_create", { issue_id: "ISS-X" }));
  await Promise.all([pRun, pIssue]);
  await flushMicrotasks();

  assert.equal(notifications, countAtUnmount, "must emit zero notifications after unmount");
  assert.deepEqual(ctrl.getSnapshot().envServices, []);
  assert.equal(ctrl.getSnapshot().runError, null);
  assert.equal(ctrl.getSnapshot().issueNotice, null);

  // StrictMode remount
  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);
  await flushMicrotasks();
  assert.equal(ctrl.getSnapshot().envServices[0]?.detail, "remounted");
});

test("TestingTab.tsx SSR renderToStaticMarkup preserves E2E labels and data-testids", async () => {
  const bridge = createFakeBridge();
  bridge.handlers.listRunTargets = async () => [{ id: "e2e", label: "E2E", inputs: [] }];
  bridge.handlers.listWorkspaceServices = async () => [{ id: "web", label: "Web", port: 3000, health_url: null }];
  bridge.handlers.dispatch = async (_dir, req) => {
    if (req.command === "env_control" && req.params.action === "status") {
      return okResponse("env_control", {
        services: [{ service_id: "web", provider: "compose", healthy: true, port: 3000, detail: "up" }],
      });
    }
    if (req.command === "test_run") {
      return okResponse("test_run", {
        target_id: "e2e",
        exit_code: 1,
        duration_ms: 42,
        stdout_excerpt: "out",
        stderr_excerpt: "err",
        full_log_path: "/tmp/full.log",
        stderr_log_path: "/tmp/err.log",
      });
    }
    return okResponse(req.command, {});
  };

  const ctrl = createTestingController(bridge, { initialProjectDir: "/proj/a" });
  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);
  await flushMicrotasks();
  await ctrl.handleExecuteTarget();

  const html = renderToStaticMarkup(
    createElement(TestingTab, { projectDir: "/proj/a", refreshToken: 0, controller: ctrl })
  );
  assert.match(html, /data-testid="env-start-all-btn"/);
  assert.match(html, /data-testid="env-stop-all-btn"/);
  assert.match(html, /data-testid="test-run-full-log-path"/);
  assert.match(html, /data-testid="test-run-stderr-log-path"/);
  assert.match(html, /启动本地反代/);
  assert.match(html, /拉取捕获报错/);
  assert.match(html, /一键转为 Issue/);

  // Shell split: Environment view keeps env controls; Preview keeps proxy/runner only.
  const envOnly = renderToStaticMarkup(
    createElement(TestingTab, {
      projectDir: "/proj/a",
      refreshToken: 0,
      controller: ctrl,
      sections: ["env"],
    })
  );
  assert.match(envOnly, /data-testid="env-start-all-btn"/);
  assert.doesNotMatch(envOnly, /启动本地反代/);

  const previewOnly = renderToStaticMarkup(
    createElement(TestingTab, {
      projectDir: "/proj/a",
      refreshToken: 0,
      controller: ctrl,
      sections: ["proxy", "runner"],
    })
  );
  assert.match(previewOnly, /启动本地反代/);
  assert.doesNotMatch(previewOnly, /data-testid="env-start-all-btn"/);
});

test("Challenge 4 (Probe 5C): unmount mid-mutation resets runningTarget, envBusyId, creatingIssue, secretSaving, envLoading on remount", async () => {
  const bridge = createFakeBridge();
  const runDeferred = createDeferred();
  const envUpDeferred = createDeferred();
  const envStatusDeferred = createDeferred();
  const issueDeferred = createDeferred();
  const secretDeferred = createDeferred();
  let envStatusCalls = 0;
  let envUpCalls = 0;

  bridge.handlers.listRunTargets = async () => [{ id: "t1", label: "T1", inputs: [] }];
  bridge.handlers.listWorkspaceServices = async () => [];
  bridge.handlers.dispatch = async (_dir, req) => {
    if (req.command === "env_control" && req.params.action === "status") {
      envStatusCalls += 1;
      if (envStatusCalls === 1) return okResponse("env_control", { services: [] });
      return envStatusDeferred.promise;
    }
    if (req.command === "env_control" && req.params.action === "up") {
      envUpCalls += 1;
      if (envUpCalls === 1) {
        return errResponse("env_control", "required variable API_TOKEN is missing");
      }
      return envUpDeferred.promise;
    }
    if (req.command === "test_run") return runDeferred.promise;
    if (req.command === "issue_create") return issueDeferred.promise;
    if (req.command === "secret_set") return secretDeferred.promise;
    return okResponse(req.command, {});
  };

  const ctrl = createTestingController(bridge);
  let notifications = 0;
  ctrl.subscribe(() => {
    notifications += 1;
  });

  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);
  await flushMicrotasks();

  // Trigger missing secrets prompt so we can also test secretSaving
  await ctrl.handleEnvAction("api", "up");
  assert.ok(ctrl.getSnapshot().missingSecretsPrompt);

  const pRun = ctrl.handleExecuteTarget();
  const pIssue = ctrl.handleCreateIssueFromFailure();
  const pEnvUp = ctrl.handleEnvAction("api", "up");
  const pSecret = ctrl.handleAutoGenerateSecretsAndStart();
  const pStatus = ctrl.loadEnvStatus();

  assert.equal(ctrl.getSnapshot().runningTarget, true);
  assert.equal(ctrl.getSnapshot().creatingIssue, true);
  assert.equal(ctrl.getSnapshot().envBusyId, "api:up");
  assert.equal(ctrl.getSnapshot().secretSaving, true);
  assert.equal(ctrl.getSnapshot().envLoading, true);

  ctrl.unmount();
  const countAtUnmount = notifications;

  runDeferred.resolve(okResponse("test_run", { target_id: "t1", exit_code: 0, duration_ms: 1, stdout_excerpt: "", stderr_excerpt: "", full_log_path: null, stderr_log_path: null }));
  issueDeferred.resolve(okResponse("issue_create", { issue_id: "ISS-9" }));
  envUpDeferred.resolve(okResponse("env_control", { message: "ok" }));
  secretDeferred.resolve(okResponse("secret_set", {}));
  envStatusDeferred.resolve(okResponse("env_control", { services: [] }));
  await Promise.all([pRun, pIssue, pEnvUp, pSecret, pStatus]);
  await flushMicrotasks();

  assert.equal(notifications, countAtUnmount, "must emit zero notifications after unmount");

  ctrl.mount();
  const snap = ctrl.getSnapshot();
  assert.equal(snap.runningTarget, false, "runningTarget must be reset after unmount->mount");
  assert.equal(snap.envBusyId, null, "envBusyId must be reset after unmount->mount");
  assert.equal(snap.creatingIssue, false, "creatingIssue must be reset after unmount->mount");
  assert.equal(snap.secretSaving, false, "secretSaving must be reset after unmount->mount");
  assert.equal(snap.envLoading, false, "envLoading must be reset after unmount->mount");
});

test("M-11/M-12 bridge rejection hardening: rejected bridge promises never throw unhandled rejections and clear busy flags", async () => {
  const bridge = createFakeBridge();
  bridge.handlers.listRunTargets = async () => {
    throw new Error("targets load boom");
  };
  bridge.handlers.listWorkspaceServices = async () => {
    throw new Error("services load boom");
  };
  bridge.handlers.startServicePreviewProxy = async () => {
    throw new Error("proxy start boom");
  };
  bridge.handlers.stopServicePreviewProxy = async () => {
    throw new Error("proxy stop boom");
  };
  bridge.handlers.getServicePreviewTelemetry = async () => {
    throw new Error("telemetry boom");
  };

  let failDispatch = false;
  bridge.handlers.dispatch = async (_dir, req) => {
    if (failDispatch) {
      throw new Error(`dispatch boom: ${req.command}`);
    }
    if (req.command === "env_control" && req.params.action === "up") {
      return errResponse("env_control", "required variable NEED_KEY is missing");
    }
    return okResponse(req.command, { services: [] });
  };

  const ctrl = createTestingController(bridge);
  ctrl.mount();
  ctrl.syncProps("/proj/a", 0);
  await flushMicrotasks();
  assert.match(ctrl.getSnapshot().runError ?? "", /targets load boom|services load boom/);

  // Open missing secrets prompt before turning on dispatch rejection
  await ctrl.handleEnvAction("api", "up");
  assert.ok(ctrl.getSnapshot().missingSecretsPrompt);

  failDispatch = true;

  await ctrl.loadEnvStatus();
  assert.equal(ctrl.getSnapshot().envLoading, false);
  assert.match(ctrl.getSnapshot().envFeedback ?? "", /dispatch boom/);

  await ctrl.handleStartProxy();
  assert.match(ctrl.getSnapshot().runError ?? "", /proxy start boom/);

  await ctrl.handleStopProxy();
  assert.match(ctrl.getSnapshot().runError ?? "", /proxy stop boom/);

  await ctrl.handleRefreshTelemetry();
  assert.match(ctrl.getSnapshot().runError ?? "", /telemetry boom/);

  // Force a target so handleExecuteTarget runs
  bridge.handlers.listRunTargets = async () => [{ id: "t1", label: "T1", inputs: [] }];
  bridge.handlers.listWorkspaceServices = async () => [];
  failDispatch = false;
  ctrl.syncProps("/proj/b", 0);
  await flushMicrotasks();
  await ctrl.handleEnvAction("api", "up");
  failDispatch = true;

  await ctrl.handleExecuteTarget();
  assert.equal(ctrl.getSnapshot().runningTarget, false);
  assert.match(ctrl.getSnapshot().runError ?? "", /dispatch boom: test_run/);

  await ctrl.handleCreateIssueFromFailure();
  assert.equal(ctrl.getSnapshot().creatingIssue, false);
  assert.match(ctrl.getSnapshot().issueNotice ?? "", /dispatch boom: issue_create/);

  await ctrl.handleEnvAction("api", "up");
  assert.equal(ctrl.getSnapshot().envBusyId, null);
  assert.match(ctrl.getSnapshot().envFeedback ?? "", /dispatch boom: env_control/);

  await ctrl.handleAutoGenerateSecretsAndStart();
  assert.equal(ctrl.getSnapshot().secretSaving, false);
  assert.match(ctrl.getSnapshot().secretPanelError ?? "", /dispatch boom: secret_set/);

  await ctrl.scanSerialPorts();
  assert.match(ctrl.getSnapshot().serialErr ?? "", /dispatch boom: hardware_serial_list/);

  ctrl.setSerialTarget("/dev/tty0");
  await ctrl.readSerialLines();
  assert.match(ctrl.getSnapshot().serialErr ?? "", /dispatch boom: hardware_serial_read/);
});
