import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";

const appModule = await import("../src/App.tsx");
const { shouldRefreshOnBusEvent, handleBusEvent } = appModule;

function makeEvent(overrides = {}) {
  return {
    event_id: "ev_test_1",
    epoch: "ep-1",
    seq: 1,
    event: "operation.completed",
    project_id: null,
    env_id: null,
    execution_id: "op_1",
    detail: null,
    resync_required: false,
    ...overrides,
  };
}

test("shouldRefreshOnBusEvent suppresses operation.started, e2e.native.ping, and PureRead completions", () => {
  assert.equal(typeof shouldRefreshOnBusEvent, "function", "App.tsx must export shouldRefreshOnBusEvent");
  assert.equal(typeof handleBusEvent, "function", "App.tsx must export handleBusEvent");

  assert.equal(
    shouldRefreshOnBusEvent(
      makeEvent({ event: "operation.started", detail: { command_id: "board.upsert" } })
    ),
    false
  );
  assert.equal(
    shouldRefreshOnBusEvent(
      makeEvent({ event: "e2e.native.ping", seq: 0, epoch: "", detail: "native-window-ok" })
    ),
    false
  );

  for (const evtName of ["operation.completed", "operation.failed", "operation.cancelled"]) {
    for (const cmd of ["project.list", "board.list", "hw.doctor", "audit.log.list", "issue.list"]) {
      assert.equal(
        shouldRefreshOnBusEvent(makeEvent({ event: evtName, detail: { command_id: cmd } })),
        false,
        `${evtName} for PureRead ${cmd} must not trigger refresh`
      );
    }
  }
});

test("shouldRefreshOnBusEvent refreshes on resync, fs.changed, domain events, and mutating operations", () => {
  assert.equal(typeof shouldRefreshOnBusEvent, "function", "App.tsx must export shouldRefreshOnBusEvent");

  assert.equal(
    shouldRefreshOnBusEvent(makeEvent({ event: "bus.resync_required", resync_required: true })),
    true
  );
  assert.equal(
    shouldRefreshOnBusEvent(makeEvent({ event: "operation.started", resync_required: true })),
    true
  );
  assert.equal(
    shouldRefreshOnBusEvent(makeEvent({ event: "fs.changed", seq: 0, detail: "src/main.rs" })),
    true
  );
  assert.equal(
    shouldRefreshOnBusEvent(makeEvent({ event: "board.upsert.completed", detail: { card_id: "C-1" } })),
    true
  );
  for (const evtName of ["operation.completed", "operation.failed", "operation.cancelled"]) {
    for (const cmd of ["board.upsert", "test.run", "issue.create", "project.init"]) {
      assert.equal(
        shouldRefreshOnBusEvent(makeEvent({ event: evtName, detail: { command_id: cmd } })),
        true,
        `${evtName} for mutating ${cmd} must trigger refresh`
      );
    }
  }
});

test("handleBusEvent preserves lastBusEvent for e2e.native.ping without triggering loadProjects or refreshToken", () => {
  assert.equal(typeof handleBusEvent, "function", "App.tsx must export handleBusEvent");

  const lastEvents = [];
  let loadCount = 0;
  let refreshCount = 0;
  const actions = {
    setLastBusEvent: (v) => lastEvents.push(v),
    loadProjects: () => {
      loadCount += 1;
    },
    bumpRefreshToken: () => {
      refreshCount += 1;
    },
  };

  handleBusEvent(
    makeEvent({ event: "e2e.native.ping", seq: 0, epoch: "", detail: "native-window-ok" }),
    actions
  );
  assert.deepEqual(lastEvents, ["e2e.native.ping: native-window-ok"]);
  assert.equal(loadCount, 0);
  assert.equal(refreshCount, 0);

  handleBusEvent(
    makeEvent({ event: "operation.completed", detail: { command_id: "project.list", ok: true } }),
    actions
  );
  assert.equal(loadCount, 0);
  assert.equal(refreshCount, 0);

  handleBusEvent(
    makeEvent({ event: "operation.completed", detail: { command_id: "board.upsert", ok: true } }),
    actions
  );
  assert.equal(loadCount, 1);
  assert.equal(refreshCount, 1);
});
