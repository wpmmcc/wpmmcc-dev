import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  apiRequest,
  uploadBinaryTemplate,
} from "../src/api.ts";

const orgPanelSrc = () =>
  readFileSync(new URL("../src/components/OrganizationsPanel.tsx", import.meta.url), "utf8");
const appSrc = () => readFileSync(new URL("../src/App.tsx", import.meta.url), "utf8");
const marketSrc = () =>
  readFileSync(new URL("../src/components/TemplateMarketPanel.tsx", import.meta.url), "utf8");
const sharedSrc = () =>
  readFileSync(new URL("../src/components/SharedProjectsPanel.tsx", import.meta.url), "utf8");

test("App wires OrganizationsPanel under organizations section", () => {
  const src = appSrc();
  assert.match(src, /import OrganizationsPanel from "\.\/components\/OrganizationsPanel"/);
  assert.match(src, /id: "organizations"/);
  assert.match(src, /portalSection === "organizations"/);
  assert.match(src, /<OrganizationsPanel/);
});

test("OrganizationsPanel contracts: endpoints, seat copy, and testid", () => {
  const src = orgPanelSrc();
  assert.match(src, /data-testid="organizations-panel"/);
  assert.match(src, /\/v1\/organizations"/);
  assert.match(src, /\/v1\/organizations\/invitations"/);
  assert.match(src, /\/v1\/organizations\/invitations\/accept"/);
  assert.match(src, /\/v1\/organizations\/\$\{[^}]+\}\/invitations/);
  assert.match(src, /\/v1\/organizations\/\$\{[^}]+\}\/members/);
  assert.match(src, /\/v1\/organizations\/\$\{[^}]+\}\/skills/);
  assert.match(src, /\/v1\/organizations\/\$\{[^}]+\}\/env-bindings/);
  assert.match(src, /\/v1\/organizations\/\$\{[^}]+\}\/remote-targets/);
  assert.match(src, /\/v1\/organizations\/\$\{[^}]+\}\/p2p-expose/);
  assert.match(src, /约 \$15\/年\/人/);
  assert.match(src, /组织本身 \$0/);
  assert.match(src, /expires_in_hours:\s*2/);
  assert.match(src, /keyring_key_names/);
  assert.match(src, /package_b64/);
});

test("TemplateMarketPanel supports visibility=org + org_id publish", () => {
  const src = marketSrc();
  assert.match(src, /visibility.*org|["']org["']/);
  assert.match(src, /tplOrgId/);
  assert.match(src, /org_id:\s*tplVisibility === "org"/);
  assert.match(src, /org_id（发布到组织私有库/);
});

test("SharedProjectsPanel can attach shared project to org_id", () => {
  const src = sharedSrc();
  assert.match(src, /org_id/);
  assert.match(src, /createOrgId/);
  assert.match(src, /placeholder="org_id（推荐）"/);
});

test("uploadBinaryTemplate sends X-Template-Org-Id when org_id set", async () => {
  const bundle = {
    version: "1.0.0",
    level: "instantiate",
    package_sha256: "c".repeat(64),
    recipe_valid: true,
    warnings: [],
  };
  const calls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    return Response.json({ ok: true, template_id: "tpl_org", latest_version: "1.0.0" });
  };
  try {
    await uploadBinaryTemplate("https://api.wpmmcc.dev/", "tok_org", {
      slug: "org-web",
      name: "Org Web",
      profile: "web",
      visibility: "org",
      version: "1.0.0",
      org_id: "org_acme",
      validationBundle: bundle,
      data: new Uint8Array([9, 8, 7]),
    });
    assert.equal(
      decodeURIComponent(calls[0].init.headers["X-Template-Org-Id"]),
      "org_acme"
    );
    assert.equal(
      decodeURIComponent(calls[0].init.headers["X-Template-Visibility"]),
      "org"
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("upload without org_id omits X-Template-Org-Id", async () => {
  const calls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (_url, init) => {
    calls.push(init);
    return Response.json({ ok: true, template_id: "tpl_free" });
  };
  try {
    await uploadBinaryTemplate("https://api.wpmmcc.dev/", "tok", {
      slug: "free",
      name: "Free",
      profile: "web",
      visibility: "free_public",
      version: "1.0.0",
      validationBundle: {
        version: "1.0.0",
        level: "instantiate",
        package_sha256: "d".repeat(64),
        recipe_valid: true,
        warnings: [],
      },
      data: new Uint8Array([1]),
    });
    assert.equal(calls[0].headers["X-Template-Org-Id"], undefined);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("apiRequest hits org invite accept path with bearer token", async () => {
  const calls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    return Response.json({ ok: true, org_id: "org_1", role: "member" });
  };
  try {
    const resp = await apiRequest(
      "https://api.wpmmcc.dev",
      "/v1/organizations/invitations/accept",
      "wpt_member",
      { method: "POST", body: JSON.stringify({ invitation_id: "oinv_1" }) },
    );
    assert.equal(resp.org_id, "org_1");
    assert.equal(calls[0].url, "https://api.wpmmcc.dev/v1/organizations/invitations/accept");
    assert.equal(calls[0].init.headers.Authorization, "Bearer wpt_member");
    assert.equal(calls[0].init.method, "POST");
  } finally {
    globalThis.fetch = originalFetch;
  }
});
