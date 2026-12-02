import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";

const { createElement } = await import("react");
const { renderToStaticMarkup } = await import("react-dom/server");
const { I18nProvider, MESSAGES } = await import("../src/i18n.tsx");
const {
  OFFICIAL_CLOUD_API_BASE_URL,
  createUserIntentIdempotencyKey,
  dispatch,
  exportFallbackDiagnostics,
  extractErrorCode,
  getOwnerStatus,
  isOfficialCloudApiUrl,
  parseDeeplinkAuth,
  restartOwner,
  touchPreviewProxyLease,
} = await import("../src/services/bridge.ts");
const { handleBusEvent, shouldRefreshOnBusEvent } = await import("../src/App.tsx");
const { createWorkspaceSafetyController } = await import(
  "../src/controllers/workspaceSafetyController.ts"
);
const { default: WorkspaceSafetyTab } = await import(
  "../src/components/WorkspaceSafetyTab.tsx"
);
const { default: CloudCollabTab } = await import(
  "../src/components/CloudCollabTab.tsx"
);
const { default: OverviewTab } = await import(
  "../src/components/OverviewTab.tsx"
);

function renderWithLocale(locale, element) {
  return renderToStaticMarkup(
    createElement(I18nProvider, { initialLocale: locale }, element)
  );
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

function errResponse(command, code, message) {
  return {
    protocol_version: "1.0",
    ok: false,
    command_id: command,
    project_id: null,
    advisory_warnings: [],
    data: null,
    error: {
      code,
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

const flushMicrotasks = async () => {
  await Promise.resolve();
  await Promise.resolve();
  await Promise.resolve();
};

test("K30/B5: parseDeeplinkAuth defaults missing api_url to official HTTPS and supports 60s code param", async () => {
  const codeOnly = await parseDeeplinkAuth("wpmmcc://auth/callback?code=one-time-code-xyz");
  assert.ok(codeOnly, "code-only deeplink must parse");
  assert.equal(codeOnly.api_url, OFFICIAL_CLOUD_API_BASE_URL);
  assert.equal(codeOnly.api_url, "https://api.wpmmcc.dev");
  assert.equal(codeOnly.code, "one-time-code-xyz");
  assert.equal(codeOnly.token, "");

  const legacy = await parseDeeplinkAuth(
    "wpmmcc-dev://auth/callback?email=dev%40example.com&token=tok_legacy_123"
  );
  assert.ok(legacy, "legacy email+token deeplink must parse");
  assert.equal(legacy.api_url, "https://api.wpmmcc.dev");
  assert.equal(legacy.email, "dev@example.com");
  assert.equal(legacy.token, "tok_legacy_123");
  assert.equal(legacy.code, null);

  const customApi = await parseDeeplinkAuth(
    "wpmmcc://auth/callback?code=abc&api_url=https%3A%2F%2Fcustom.example.com"
  );
  assert.equal(customApi?.api_url, "https://custom.example.com");
  assert.equal(customApi?.code, "abc");

  assert.equal(await parseDeeplinkAuth("https://evil.example.com/auth/callback?code=abc"), null);
  assert.equal(await parseDeeplinkAuth("wpmmcc://auth/callback?email=only-email"), null);

  assert.equal(isOfficialCloudApiUrl("https://api.wpmmcc.dev"), true);
  assert.equal(isOfficialCloudApiUrl("https://api.wpmmcc.dev/"), true);
  assert.equal(isOfficialCloudApiUrl("http://api.wpmmcc.dev"), false);
  assert.equal(isOfficialCloudApiUrl("https://evil.example.com"), false);
});

test("extractErrorCode extracts Wave 2/3 domain error codes cleanly", () => {
  assert.equal(
    extractErrorCode(errResponse("secret_list_keys", "KEYRING_UNAVAILABLE", "keyring locked").error),
    "KEYRING_UNAVAILABLE"
  );
  assert.equal(
    extractErrorCode(errResponse("env_control", "UNTRUSTED_PROJECT", "untrusted external repo").error),
    "UNTRUSTED_PROJECT"
  );
  assert.equal(
    extractErrorCode(errResponse("board_upsert", "RECOVERY_REQUIRED", "owner error").error),
    "RECOVERY_REQUIRED"
  );
  assert.equal(extractErrorCode("HTTP 403 UNTRUSTED_PROJECT: external origin"), "UNTRUSTED_PROJECT");
  assert.equal(extractErrorCode(okResponse("board_list", {}).error), null);
});

test("F-06 / A5 / A10 / B6: bridge dispatch idempotency_key and new UI bridge endpoints", async () => {
  const prevWindow = globalThis.window;
  const prevFetch = globalThis.fetch;
  const fetchCalls = [];

  try {
    globalThis.window = {
      __WPMMCC_UI_BRIDGE__: { token: "wave3-test-token" },
    };
    globalThis.fetch = async (url, init) => {
      fetchCalls.push({ url, init });
      if (url === "/api/ui/owner/status") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            state: "error",
            safe_mode: false,
            recent_restarts: 2,
            max_restarts_per_window: 2,
            last_error: "crash loop",
            instance_id: "inst-1",
            epoch: "ep-1",
          }),
        };
      }
      if (url === "/api/ui/owner/restart") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            state: "ready",
            safe_mode: true,
            recent_restarts: 0,
            max_restarts_per_window: 2,
            last_error: null,
            instance_id: "inst-2",
            epoch: "ep-2",
          }),
        };
      }
      if (url === "/api/ui/fallback-diagnostics") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true,
            path: "/Users/demo/.wpmmcc-dev/logs/fallback-diagnostics-123.json",
          }),
        };
      }
      if (url === "/api/ui/preview/lease") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ ok: true, renewed: true }),
        };
      }
      return {
        ok: true,
        status: 200,
        json: async () => okResponse("mock", {}),
      };
    };

    // 1. PureRead commands omit idempotency_key
    await dispatch("/workspace/demo", { command: "running_services_list" });
    await dispatch("/workspace/demo", { command: "cloud_invitation_list" });
    assert.equal("idempotency_key" in JSON.parse(fetchCalls[0].init.body), false);
    assert.equal("idempotency_key" in JSON.parse(fetchCalls[1].init.body), false);

    // 2. Mutating commands auto-generate a user-intent idempotency_key
    await dispatch("/workspace/demo", {
      command: "project_set_exec_trusted",
      params: { trusted: true },
    });
    const mutBody = JSON.parse(fetchCalls[2].init.body);
    assert.equal(typeof mutBody.idempotency_key, "string");
    assert.match(mutBody.idempotency_key, /^ui_/);

    // 3. Explicit caller-supplied idempotencyKey is preserved verbatim
    const explicitKey = createUserIntentIdempotencyKey("retry");
    await dispatch(
      "/workspace/demo",
      { command: "running_services_stop_all" },
      explicitKey
    );
    assert.equal(JSON.parse(fetchCalls[3].init.body).idempotency_key, explicitKey);

    // 4. Owner supervisor + fallback diagnostics + preview proxy lease endpoints
    const status = await getOwnerStatus();
    assert.equal(status.state, "error");
    assert.equal(status.recent_restarts, 2);

    const restarted = await restartOwner(true);
    assert.equal(restarted.state, "ready");
    assert.equal(restarted.safe_mode, true);
    assert.deepStrictEqual(JSON.parse(fetchCalls[5].init.body), { safe_mode: true });

    const diagPath = await exportFallbackDiagnostics();
    assert.match(diagPath, /fallback-diagnostics-123\.json$/);

    const renewed = await touchPreviewProxyLease("web", "/workspace/demo");
    assert.equal(renewed, true);
    assert.deepStrictEqual(JSON.parse(fetchCalls[7].init.body), {
      service_id: "web",
      project_dir: "/workspace/demo",
    });
  } finally {
    if (prevWindow === undefined) delete globalThis.window;
    else globalThis.window = prevWindow;
    if (prevFetch === undefined) delete globalThis.fetch;
    else globalThis.fetch = prevFetch;
  }
});

test("K26 & PureRead filtering: hw.storage_migrated refreshes profileInfo and new Wave 2 PureReads stay quiet", () => {
  for (const cmd of [
    "cloud.invitation.list",
    "env.services.running",
    "vcs.checkpoint.restore_preview",
    "agent.adapter.preview",
    "release.export.manifest",
    "schemas.export",
  ]) {
    assert.equal(
      shouldRefreshOnBusEvent({
        event_id: `ev_${cmd}`,
        epoch: "ep-1",
        seq: 10,
        event: "operation.completed",
        project_id: null,
        env_id: null,
        execution_id: "op-1",
        detail: { command_id: cmd },
        resync_required: false,
      }),
      false,
      `Wave 2 PureRead ${cmd} must not trigger refresh storm`
    );
  }

  let profileRefreshCount = 0;
  let projectLoadCount = 0;
  let bumpCount = 0;
  handleBusEvent(
    {
      event_id: "ev_storage_mig",
      epoch: "ep-1",
      seq: 11,
      event: "hw.storage_migrated",
      project_id: null,
      env_id: null,
      execution_id: "op-2",
      detail: { new_runtimes_dir: "/Volumes/SSD/wpmmcc/runtimes" },
      resync_required: false,
    },
    {
      setLastBusEvent: () => {},
      loadProjects: () => {
        projectLoadCount += 1;
      },
      bumpRefreshToken: () => {
        bumpCount += 1;
      },
      refreshProfileInfo: () => {
        profileRefreshCount += 1;
      },
    }
  );
  assert.equal(profileRefreshCount, 1, "hw.storage_migrated must trigger refreshProfileInfo");
  assert.equal(projectLoadCount, 1);
  assert.equal(bumpCount, 1);
});

test("K18: WorkspaceSafetyTab renders storage_backend badges and KEYRING_UNAVAILABLE guidance cleanly", async () => {
  let failKeyring = false;
  const fakeBridge = {
    dispatch: async (_dir, req) => {
      if (req.command === "vcs_checkpoint_status") {
        return okResponse("vcs_checkpoint_status", { checkpoints: [] });
      }
      if (req.command === "secret_list_keys") {
        if (failKeyring) {
          return errResponse("secret_list_keys", "KEYRING_UNAVAILABLE", "OS keyring unavailable");
        }
        return okResponse("secret_list_keys", {
          keys: [
            {
              key: "OPENAI_API_KEY",
              env_profile: "dev",
              configured: true,
              revision: 2,
              updated_at: "2026-12-03T00:00:00Z",
              storage_backend: "os_keyring",
            },
            {
              key: "FALLBACK_TOKEN",
              env_profile: "dev",
              configured: true,
              revision: 1,
              updated_at: "2026-12-03T00:00:00Z",
              storage_backend: "profile_file_vault",
            },
          ],
        });
      }
      return okResponse(req.command, { templates: [] });
    },
    listPendingL3CliRequests: async () => [],
    approvePendingL3CliRequest: async () => ({ request_id: "r", ticket: "t", ttl_secs: 60 }),
    checkDesktopUpdate: async () => ({
      current_version: "0.1.0",
      update_available: false,
      latest_version: null,
      detail: "ok",
    }),
    installDesktopUpdate: async () => ({ installed: false, version: null, detail: "ok" }),
    pickDirectory: async () => null,
    copyToClipboard: async () => {},
  };

  const ctrl = createWorkspaceSafetyController(fakeBridge, { initialProjectDir: "/proj/k18" });
  ctrl.mount();
  ctrl.syncProps("/proj/k18", 0);
  await flushMicrotasks();

  assert.equal(ctrl.getSnapshot().secretKeyringUnavailable, false);

  const zhHtml = renderWithLocale(
    "zh",
    createElement(WorkspaceSafetyTab, {
      projectDir: "/proj/k18",
      refreshToken: 0,
      profileInfo: null,
      onSelectProjectDir: () => {},
      onProjectsChanged: () => {},
      controller: ctrl,
    })
  );
  assert.match(zhHtml, /data-testid="secret-backend-badge-OPENAI_API_KEY"/);
  assert.match(zhHtml, /OS 钥匙串/);
  assert.match(zhHtml, /data-testid="secret-backend-badge-FALLBACK_TOKEN"/);
  assert.match(zhHtml, /文件保险库/);
  assert.doesNotMatch(zhHtml, /data-testid="keyring-unavailable-guidance"/);

  // Trigger KEYRING_UNAVAILABLE error
  failKeyring = true;
  await ctrl.loadSafetyData();
  assert.equal(ctrl.getSnapshot().secretKeyringUnavailable, true);

  const enGuidanceHtml = renderWithLocale(
    "en",
    createElement(WorkspaceSafetyTab, {
      projectDir: "/proj/k18",
      refreshToken: 0,
      profileInfo: null,
      onSelectProjectDir: () => {},
      onProjectsChanged: () => {},
      controller: ctrl,
    })
  );
  assert.match(enGuidanceHtml, /data-testid="keyring-unavailable-guidance"/);
  assert.match(enGuidanceHtml, /WPMMCC_SECRET_BACKEND=file/);
  const guidanceMatch = enGuidanceHtml.match(
    /<div data-testid="keyring-unavailable-guidance"[\s\S]*?<\/div><div class="max-h-52/
  );
  assert.ok(guidanceMatch, "keyring-unavailable-guidance block must be present");
  assert.doesNotMatch(
    guidanceMatch[0],
    /[\u4e00-\u9fff]/,
    "EN locale keyring guidance block must contain zero CJK characters"
  );

  // Switching project clears secretKeyringUnavailable immediately
  failKeyring = false;
  ctrl.syncProps("/proj/k18-other", 0);
  assert.equal(ctrl.getSnapshot().secretKeyringUnavailable, false);
});

test("K30/B5/F03: CloudCollabTab SSR renders PKCE sign-in, custom HTTPS toggle, and incremental/full P2P pack toggle", () => {
  const props = {
    projectDir: "/workspace/demo",
    refreshToken: 0,
    profileInfo: {
      profile_name: "default",
      instance_id: "inst-1",
      data_dir: "/Users/demo/.wpmmcc-dev",
      bin_dir: "/Users/demo/.wpmmcc-dev/bin",
      runtimes_dir: "/Users/demo/.wpmmcc-dev/runtimes",
      logs_dir: "/Users/demo/.wpmmcc-dev/logs",
      daemon_file: "/Users/demo/.wpmmcc-dev/daemon.json",
      app_version: "0.1.0",
      default_projects_dir: "/Users/demo/wpmmcc-projects",
    },
    onProjectsChanged: () => {},
  };

  const zhHtml = renderWithLocale("zh", createElement(CloudCollabTab, props));
  assert.match(zhHtml, /data-testid="cloud-pkce-login-btn"/);
  assert.match(zhHtml, /data-testid="cloud-allow-custom-api-checkbox"/);
  assert.match(zhHtml, /data-testid="p2p-pack-mode-incremental"/);
  assert.match(zhHtml, /data-testid="p2p-pack-mode-full"/);
  assert.match(zhHtml, /https:\/\/api\.wpmmcc\.dev/);

  const enHtml = renderWithLocale("en", createElement(CloudCollabTab, props));
  assert.match(enHtml, /data-testid="cloud-pkce-login-btn"/);
  assert.match(enHtml, /data-testid="cloud-allow-custom-api-checkbox"/);
  assert.match(enHtml, /data-testid="p2p-pack-mode-incremental"/);
  assert.match(enHtml, /data-testid="p2p-pack-mode-full"/);
  assert.doesNotMatch(
    enHtml,
    /[\u4e00-\u9fff]/,
    "EN locale CloudCollabTab must contain zero CJK characters"
  );
});

test("K26: OverviewTab displays live profileInfo.runtimes_dir and BoardTab i18n keys exist for all Wave 2 commands", () => {
  const liveRuntimesDir = "/Volumes/FastSSD/wpmmcc/runtimes";
  const overviewHtml = renderWithLocale(
    "en",
    createElement(OverviewTab, {
      projectDir: "/workspace/demo",
      refreshToken: 0,
      profileInfo: {
        profile_name: "default",
        instance_id: "inst-1",
        data_dir: "/Users/demo/.wpmmcc-dev",
        bin_dir: "/Users/demo/.wpmmcc-dev/bin",
        runtimes_dir: liveRuntimesDir,
        logs_dir: "/Users/demo/.wpmmcc-dev/logs",
        daemon_file: "/Users/demo/.wpmmcc-dev/daemon.json",
        app_version: "0.1.0",
        default_projects_dir: "/Users/demo/wpmmcc-projects",
      },
      onSelectProjectDir: () => {},
      onProjectsChanged: () => {},
      hwReport: {
        os: "macos",
        arch: "aarch64",
        os_version: "15.0",
        hostname: "test-host",
        cpu_brand: "Apple M3",
        cpu_physical_cores: 8,
        cpu_logical_cores: 8,
        ram_total_mb: 16384,
        ram_available_mb: 8192,
        disks: [],
        tools: [],
        proxy: { http_proxy: null, https_proxy: null, no_proxy: null },
        gpus: [],
        wsl2_status: null,
        recommendations: [],
      },
    })
  );
  assert.match(overviewHtml, /data-testid="storage-current-runtimes-dir"/);
  assert.match(overviewHtml, /\/Volumes\/FastSSD\/wpmmcc\/runtimes/);

  const wave2AuditKeys = [
    "boardAuditCmdCloudAuthExchange",
    "boardAuditCmdCloudLogin",
    "boardAuditCmdCloudLogout",
    "boardAuditCmdCloudInvitationList",
    "boardAuditCmdCloudInvitationRespond",
    "boardAuditCmdCloudSharedProjectInvite",
    "boardAuditCmdProjectTrustSet",
    "boardAuditCmdCheckpointRestorePreview",
    "boardAuditCmdRunningServicesList",
    "boardAuditCmdRunningServicesStopAll",
    "boardAuditCmdAdapterPreview",
    "boardAuditCmdReleaseExportManifest",
    "boardAuditCmdSchemasExport",
    "boardAuditCmdP2pSyncPack",
    "boardAuditCmdP2pSyncApply",
    "boardAuditCmdP2pNetPush",
    "boardAuditCmdP2pNetPull",
    "boardAuditCmdHwStorageMigrate",
    "boardAuditCmdHwWslAssist",
    "boardAuditCmdRuntimeInstall",
    "boardAuditCmdRegistryRefresh",
  ];
  for (const key of wave2AuditKeys) {
    assert.ok(MESSAGES.zh[key], `Missing ZH audit label key: ${key}`);
    assert.ok(MESSAGES.en[key], `Missing EN audit label key: ${key}`);
    assert.doesNotMatch(MESSAGES.en[key], /[\u4e00-\u9fff]/, `EN audit label ${key} has CJK`);
  }
});
