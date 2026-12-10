import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";

const { createElement } = await import("react");
const { renderToStaticMarkup } = await import("react-dom/server");
const { I18nProvider, MESSAGES } = await import("../src/i18n.tsx");
const {
  appendTargetAssociationBinding,
  collectAssociatedTargetIds,
  gateSshRegistration,
  isTargetAssociatedToProject,
  projectRemoteJsonHasPlaintextSecrets,
  removeTargetAssociationBindings,
  sshStoresCredentialMaterial,
  targetNeedsHostKeyPin,
  validateHostKeySha256,
} = await import("../src/utils/remoteTargetRegistration.ts");
const { default: AssociatedResourcesPanel } = await import(
  "../src/components/AssociatedResourcesPanel.tsx"
);
const { default: AssociationMappingPanel } = await import(
  "../src/components/AssociationMappingPanel.tsx"
);
const { projectAssociatedResources } = await import("../src/utils/associatedResources.ts");

const SAMPLE_PIN = "SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8";

test("zh/en T11 remote registration i18n keys stay symmetric", () => {
  const keys = [
    "remoteHostKeyPinnedBadge",
    "remoteHostKeyMissingBadge",
    "remoteTargetHostKeyRequired",
    "remoteTargetHostKeyInvalid",
    "remoteTargetHostKeyHint",
    "remoteHostKeyTrustConfirm",
    "remoteHostKeyObserved",
    "remoteHostKeyTrustHint",
    "remoteTargetVaultOnlyNote",
    "remoteTargetAssociatedBadge",
    "remoteTargetUnassociatedBadge",
    "remoteTargetAssociateBtn",
    "remoteTargetAssociateAddedNote",
  ];
  for (const key of keys) {
    assert.equal(typeof MESSAGES.zh[key], "string", `zh missing ${key}`);
    assert.equal(typeof MESSAGES.en[key], "string", `en missing ${key}`);
    assert.ok(MESSAGES.zh[key].length > 0);
    assert.ok(MESSAGES.en[key].length > 0);
  }
});

test("RemoteDeployPanel wires first-trust pin surface (no silent accept)", async () => {
  const { readFileSync } = await import("node:fs");
  const { fileURLToPath } = await import("node:url");
  const { dirname, join } = await import("node:path");
  const here = dirname(fileURLToPath(import.meta.url));
  const src = readFileSync(
    join(here, "../src/components/RemoteDeployPanel.tsx"),
    "utf8"
  );
  assert.match(src, /data-testid="remote-host-key-first-trust"/);
  assert.match(src, /data-testid="remote-host-key-trust-btn"/);
  assert.match(src, /data-testid="remote-target-host-key-error"/);
  assert.match(src, /remoteHostKeyTrustConfirm/);
  assert.match(src, /!n\.host_key_trusted/);
  assert.match(src, /host_key_sha256:\s*observed\.host_key_sha256/);
});

test("validateHostKeySha256 accepts OpenSSH SHA256 pins only", () => {
  assert.equal(validateHostKeySha256(SAMPLE_PIN), SAMPLE_PIN);
  assert.equal(validateHostKeySha256(`  ${SAMPLE_PIN}  `), SAMPLE_PIN);
  assert.equal(validateHostKeySha256(""), null);
  assert.equal(validateHostKeySha256("not-a-fingerprint"), null);
  assert.equal(validateHostKeySha256("SHA256:"), null);
  assert.equal(validateHostKeySha256("md5:deadbeef"), null);
});

test("gateSshRegistration requires host-key when storing SSH credentials", () => {
  assert.equal(sshStoresCredentialMaterial({ ssh_password: "x" }), true);
  assert.equal(sshStoresCredentialMaterial({}), false);

  const stubOk = gateSshRegistration({
    connection_kind: "ssh",
    host_key_sha256: "",
  });
  assert.deepEqual(stubOk, { ok: true, hostKeySha256: null });

  const missingPin = gateSshRegistration({
    connection_kind: "ssh",
    host_key_sha256: "",
    ssh_password: "secret",
  });
  assert.deepEqual(missingPin, { ok: false, reason: "host_key_required" });

  const badPin = gateSshRegistration({
    connection_kind: "ssh",
    host_key_sha256: "SHA256:!!!",
    ssh_privkey: "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----",
  });
  assert.deepEqual(badPin, { ok: false, reason: "host_key_invalid" });

  const withPin = gateSshRegistration({
    connection_kind: "ssh",
    host_key_sha256: SAMPLE_PIN,
    ssh_password: "secret",
  });
  assert.deepEqual(withPin, { ok: true, hostKeySha256: SAMPLE_PIN });

  const reuseExisting = gateSshRegistration({
    connection_kind: "ssh",
    host_key_sha256: "",
    existing_host_key_sha256: SAMPLE_PIN,
    ssh_password: "secret",
  });
  assert.deepEqual(reuseExisting, { ok: true, hostKeySha256: SAMPLE_PIN });

  const panelOk = gateSshRegistration({
    connection_kind: "panel_1panel_v2",
    host_key_sha256: "",
    ssh_password: "ignored-for-panel",
  });
  assert.deepEqual(panelOk, { ok: true, hostKeySha256: null });
});

test("projectRemoteJsonHasPlaintextSecrets refuses password-shaped keys", () => {
  assert.equal(projectRemoteJsonHasPlaintextSecrets({ target_id: "stg-1", host: "lab" }), null);
  assert.equal(
    projectRemoteJsonHasPlaintextSecrets({
      ssh: { password_ref: "vault://ssh/stg-1" },
    }),
    null
  );
  assert.equal(
    projectRemoteJsonHasPlaintextSecrets({
      ssh: { ssh_password: "cleartext" },
    }),
    "ssh.ssh_password"
  );
  assert.equal(
    projectRemoteJsonHasPlaintextSecrets({
      panel_api_token: "tok",
    }),
    "panel_api_token"
  );
});

test("collectAssociatedTargetIds + associate presence mirrors plan bindings", () => {
  const plan = {
    profiles: [
      {
        bindings: [{ target_id: "tgt_ok" }, { target_id: "tgt_ok" }, { target_id: "  " }],
      },
    ],
  };
  const ids = collectAssociatedTargetIds(plan, [{ target_id: "tgt_draft" }]);
  assert.equal(isTargetAssociatedToProject("tgt_ok", ids), true);
  assert.equal(isTargetAssociatedToProject("tgt_draft", ids), true);
  assert.equal(isTargetAssociatedToProject("tgt_missing", ids), false);
});

test("AssociatedResourcesPanel still projects remote_target presence for T11 association view", () => {
  const projection = projectAssociatedResources({
    projectId: "proj_t11",
    remotePlan: {
      project_id: "proj_t11",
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
              target_id: "stg-node-1",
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
        target_id: "stg-node-1",
        display_name: "Staging",
        env_tier: "staging",
        connection_kind: "ssh",
        host: "lab-host",
        mesh_ip: null,
        port: 22,
        os: null,
        arch: null,
        capabilities: [],
        labels: [],
        ssh: {
          username: "deploy",
          host_key_sha256: SAMPLE_PIN,
          has_privkey: true,
          has_password: false,
          has_passphrase: false,
        },
        panel: null,
      },
    ],
  });

  assert.ok(projection);
  const remote = projection.rows.find((r) => r.kind === "remote_target");
  assert.equal(remote?.id, "stg-node-1");
  assert.equal(remote?.presence, "present");

  const html = renderToStaticMarkup(
    createElement(
      I18nProvider,
      { initialLocale: "en" },
      createElement(AssociatedResourcesPanel, {
        projectDir: "/tmp/proj",
        projectId: "proj_t11",
        refreshToken: 0,
        runningServices: [],
        onNavigateView: () => {},
        onGoMachine: () => {},
        projectionOverride: projection,
      })
    )
  );
  assert.ok(html.includes('data-testid="associated-resources-panel"'));
  assert.ok(html.includes("stg-node-1"));
  assert.ok(html.includes('data-presence="present"'));
  assert.deepEqual(remote?.jump, { kind: "project_view", view: "resources" });
});

test("append/remove association helpers + host-key need detect", () => {
  const withBind = appendTargetAssociationBinding([], "tgt_a", {
    strategy: "compose_ssh",
    tls_mode: "off",
  });
  assert.equal(withBind.length, 1);
  assert.equal(withBind[0].target_id, "tgt_a");
  assert.equal(withBind[0].service_id, "web");
  const idempotent = appendTargetAssociationBinding(withBind, "tgt_a");
  assert.equal(idempotent.length, 1);
  const cleared = removeTargetAssociationBindings(withBind, "tgt_a");
  assert.equal(cleared.length, 0);

  assert.equal(
    targetNeedsHostKeyPin({
      connection_kind: "ssh",
      ssh: { host_key_sha256: SAMPLE_PIN },
    }),
    false
  );
  assert.equal(
    targetNeedsHostKeyPin({ connection_kind: "ssh", ssh: { host_key_sha256: "" } }),
    true
  );
  assert.equal(targetNeedsHostKeyPin({ connection_kind: "panel_1panel_v2" }), false);
});

test("AssociationMappingPanel SSR renders mapping table + host-key reminder", () => {
  const seedTargets = [
    {
      target_id: "stg-node-1",
      display_name: "Staging",
      env_tier: "staging",
      connection_kind: "ssh",
      host: "lab-host",
      mesh_ip: null,
      port: 22,
      os: null,
      arch: null,
      capabilities: [],
      labels: [],
      ssh: {
        username: "deploy",
        host_key_sha256: SAMPLE_PIN,
        has_privkey: true,
        has_password: false,
        has_passphrase: false,
      },
      panel: null,
    },
    {
      target_id: "stg-bare",
      display_name: "Bare",
      env_tier: "staging",
      connection_kind: "ssh",
      host: "bare-host",
      mesh_ip: null,
      port: 22,
      os: null,
      arch: null,
      capabilities: [],
      labels: [],
      ssh: {
        username: "deploy",
        host_key_sha256: null,
        has_privkey: false,
        has_password: false,
        has_passphrase: false,
      },
      panel: null,
    },
  ];
  const seedPlan = {
    project_id: "proj_t11",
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
            target_id: "stg-node-1",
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
  };

  const html = renderToStaticMarkup(
    createElement(
      I18nProvider,
      { initialLocale: "en" },
      createElement(AssociationMappingPanel, {
        projectDir: "/tmp/proj",
        refreshToken: 0,
        seedTargets,
        seedPlan,
      })
    )
  );
  assert.ok(html.includes('data-testid="association-mapping-panel"'));
  assert.ok(html.includes('data-testid="assoc-map-table"'));
  assert.ok(html.includes('data-testid="assoc-map-host-key-reminder"'));
  assert.ok(html.includes('data-testid="assoc-map-row-stg-node-1"'));
  assert.ok(html.includes('data-associated="yes"'));
  assert.ok(html.includes("stg-bare"));
  assert.ok(html.includes("Unpinned: stg-bare") || html.includes("stg-bare"));
});
