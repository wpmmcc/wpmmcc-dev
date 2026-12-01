import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";

const {
  createBusEventCursorHandler,
  extractErrorCode,
  formatBusEventDetail,
  subscribeBusEvents,
} = await import("../src/services/bridge.ts");

test("createBusEventCursorHandler passes seq=0 local events cleanly and detects seq gaps & epoch changes", () => {
  const received = [];
  const handle = createBusEventCursorHandler((evt) => received.push(evt));

  handle({
    event_id: "ev1",
    epoch: "ep-1",
    seq: 1,
    event: "project.created",
    project_id: "p1",
    env_id: null,
    execution_id: null,
    detail: { ok: true },
    resync_required: false,
  });

  // seq === 0 local sideband events must pass straight through without disrupting cursor
  handle({
    event_id: "ev-local-ping",
    epoch: "",
    seq: 0,
    event: "e2e.native.ping",
    project_id: null,
    env_id: null,
    execution_id: null,
    detail: "native-window-ok",
    resync_required: false,
  });

  handle({
    event_id: "ev2",
    epoch: "ep-1",
    seq: 2,
    event: "board.updated",
    project_id: "p1",
    env_id: null,
    execution_id: null,
    detail: "card-1",
    resync_required: false,
  });

  // Sequence gap: jump from seq 2 -> seq 5
  handle({
    event_id: "ev5",
    epoch: "ep-1",
    seq: 5,
    event: "operation.completed",
    project_id: "p1",
    env_id: null,
    execution_id: "op_1",
    detail: { command_id: "test_run" },
    resync_required: false,
  });

  // Epoch change: ep-1 -> ep-2
  handle({
    event_id: "ev1-ep2",
    epoch: "ep-2",
    seq: 1,
    event: "owner.ready",
    project_id: null,
    env_id: null,
    execution_id: null,
    detail: "restarted",
    resync_required: false,
  });

  assert.deepEqual(
    received.map((e) => [e.event, e.seq, e.epoch, e.resync_required]),
    [
      ["project.created", 1, "ep-1", false],
      ["e2e.native.ping", 0, "", false],
      ["board.updated", 2, "ep-1", false],
      ["bus.resync_required", 5, "ep-1", true],
      ["operation.completed", 5, "ep-1", false],
      ["bus.resync_required", 1, "ep-2", true],
      ["owner.ready", 1, "ep-2", false],
    ]
  );
});

test("subscribeBusEvents in UI-bridge mode tracks since_seq/epoch and emits resync_required", async () => {
  const prevWindow = globalThis.window;
  const prevFetch = globalThis.fetch;
  const requestedUrls = [];
  const emitted = [];

  const responses = [
    {
      ok: true,
      epoch: "ep-a",
      current_seq: 10,
      oldest_seq: 1,
      resync_required: false,
      events: [],
      total_count: 10,
    },
    {
      ok: true,
      epoch: "ep-a",
      current_seq: 11,
      oldest_seq: 1,
      resync_required: false,
      events: [
        {
          event_id: "ev11",
          epoch: "ep-a",
          seq: 11,
          event: "operation.completed",
          project_id: "p1",
          env_id: null,
          execution_id: "op_11",
          detail: { command_id: "board_upsert", ok: true },
          resync_required: false,
        },
      ],
      total_count: 11,
    },
    {
      ok: true,
      epoch: "ep-b",
      current_seq: 1,
      oldest_seq: 1,
      resync_required: true,
      events: [
        {
          event_id: "ev-b1",
          epoch: "ep-b",
          seq: 1,
          event: "board.updated",
          project_id: "p1",
          env_id: null,
          execution_id: null,
          detail: "fresh",
          resync_required: false,
        },
      ],
      total_count: 1,
    },
  ];
  let idx = 0;

  globalThis.window = {
    __WPMMCC_UI_BRIDGE__: { token: "test-ui-token" },
  };
  globalThis.fetch = async (url) => {
    requestedUrls.push(String(url));
    const payload = responses[Math.min(idx++, responses.length - 1)];
    return {
      ok: true,
      status: 200,
      json: async () => payload,
    };
  };

  let unsubscribe = () => {};
  try {
    unsubscribe = await subscribeBusEvents((evt) => emitted.push(evt), {
      pollIntervalMs: 15,
    });

    const deadline = Date.now() + 1500;
    while (requestedUrls.length < 3 && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 15));
    }
    unsubscribe();
  } finally {
    unsubscribe();
    globalThis.window = prevWindow;
    globalThis.fetch = prevFetch;
  }

  assert.equal(requestedUrls[0], "/api/ui/events");
  assert.equal(requestedUrls[1], "/api/ui/events?since_seq=10&epoch=ep-a");
  assert.equal(requestedUrls[2], "/api/ui/events?since_seq=11&epoch=ep-a");

  assert.deepEqual(
    emitted.map((e) => [e.event, e.epoch, e.seq, e.resync_required]),
    [
      ["operation.completed", "ep-a", 11, false],
      ["bus.resync_required", "ep-b", 1, true],
      ["board.updated", "ep-b", 1, false],
    ]
  );
});

test("extractErrorCode and formatBusEventDetail handle structured & string payloads", () => {
  assert.equal(extractErrorCode({ code: "OWNER_UNAVAILABLE", message: "down" }), "OWNER_UNAVAILABLE");
  assert.equal(
    extractErrorCode(new Error("UI bridge GET /api/ui/handshake failed: [UNSUPPORTED_PROTOCOL_VERSION] bad")),
    "UNSUPPORTED_PROTOCOL_VERSION"
  );
  assert.equal(extractErrorCode("plain error"), null);
  assert.equal(formatBusEventDetail("native-window-ok"), "native-window-ok");
  assert.equal(formatBusEventDetail(null), "");
  assert.equal(formatBusEventDetail({ command_id: "board_upsert" }), '{"command_id":"board_upsert"}');
});
