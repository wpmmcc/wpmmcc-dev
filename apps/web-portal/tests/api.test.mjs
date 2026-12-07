import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  acceptSharedProjectInvitation,
  adminRefundOrder,
  adminReloadRegistry,
  adminUnsuspendTemplate,
  adminUploadOfficialTemplate,
  apiRequest,
  buildAdminHeaders,
  buildDesktopLoopbackRedirectUrl,
  buildEffectiveDeeplink,
  declineSharedProjectInvitation,
  deleteUserAccount,
  describeAdminRefundOutcome,
  encodeHeaderValue,
  exportAccountData,
  extractRevenueByCurrency,
  fetchMyInvitations,
  fetchProjectInvitations,
  fetchRegistryBundle,
  fetchRegistryPublicKey,
  fetchSharedProjectMembers,
  formatBytes,
  formatCurrencyCents,
  formatMoney,
  inviteSharedProjectMember,
  isCurrentAccountRequest,
  logoutSession,
  normalizeTemplateTags,
  parseDesktopConnectParams,
  publishTemplateVersion,
  readTemplateValidationBundle,
  removeSharedProjectMember,
  requestDesktopCode,
  resolveDownloadUrl,
  revokeSharedProjectInvitation,
  uploadBinaryTemplate,
  validateDesktopLoopbackCallback,
} from "../src/api.ts";
import {
  formatCategoryDisplay,
  getPrimaryGroup,
  inferPrimaryCategory,
  TEMPLATE_CATEGORY_TAXONOMY,
} from "../src/templateTaxonomy.ts";

test("CLI evidence is version- and level-checked and sent on each binary upload path", async () => {
  const bundle = {
    version: "2.0.0", level: "instantiate", package_sha256: "a".repeat(64), recipe_valid: true,
    warnings: ["模型进度 10%"],
  };
  const evidence = new Blob([JSON.stringify(bundle)]);
  assert.deepEqual(await readTemplateValidationBundle(evidence, "2.0.0", "instantiate"), bundle);
  await assert.rejects(readTemplateValidationBundle(null, "2.0.0", "instantiate"), /请选择/);
  await assert.rejects(readTemplateValidationBundle(evidence, "2.0.1", "instantiate"), /版本不一致/);
  await assert.rejects(readTemplateValidationBundle(evidence, "2.0.0", "env_live"), /L-C/);
  await assert.rejects(readTemplateValidationBundle(new Blob(["{}{" ]), "2.0.0", "instantiate"), /无法读取/);
  const metadata = { slug: "fixture", name: "Fixture", profile: "web", version: "2.0.0",
    validationBundle: bundle, data: new Uint8Array([1, 2, 3]) };
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url, init });
    return Response.json({ ok: true });
  };
  try {
    const base = "http://127.0.0.1:8787";
    await uploadBinaryTemplate(base, "creator", { ...metadata, visibility: "free_public" });
    await publishTemplateVersion(base, "creator", "tpl_1", metadata);
    await adminUploadOfficialTemplate(base, "admin-session", metadata);
    await adminUploadOfficialTemplate(base, { secret: "bootstrap" }, metadata);
    assert.equal(calls[2].init.headers.Authorization, "Bearer admin-session");
    assert.equal(calls[3].init.headers["X-Admin-Secret"], "bootstrap");
    for (const { init } of calls) {
      assert.deepEqual(JSON.parse(decodeURIComponent(init.headers["X-Validation-Bundle"])), bundle);
      assert.deepEqual(new Uint8Array(init.body), metadata.data);
    }
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("resolveDownloadUrl handles S3 presigned URLs and relative CDN paths", () => {
  const s3Url =
    "https://cdn.wpmmcc.dev/wpmmcc-tpls/templates/tpl_abc.tplpkg?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=deadbeef";
  assert.equal(resolveDownloadUrl("https://api.wpmmcc.dev/", s3Url), s3Url);
  assert.equal(
    resolveDownloadUrl("http://127.0.0.1:8787", "http://minio:9000/bucket/obj"),
    "http://minio:9000/bucket/obj"
  );
  assert.equal(
    resolveDownloadUrl(
      "http://127.0.0.1:8787/",
      "/v1/cdn/templates/tpl_1/1.0.0?exp=999&sig=sig1"
    ),
    "http://127.0.0.1:8787/v1/cdn/templates/tpl_1/1.0.0?exp=999&sig=sig1"
  );
  assert.equal(
    resolveDownloadUrl("https://api.wpmmcc.dev", "v1/cdn/templates/tpl_1/1.0.0"),
    "https://api.wpmmcc.dev/v1/cdn/templates/tpl_1/1.0.0"
  );
  assert.equal(resolveDownloadUrl("https://api.wpmmcc.dev", "   "), "");
});

test("buildEffectiveDeeplink appends api_url only when missing", () => {
  assert.equal(
    buildEffectiveDeeplink(
      "wpmmcc-dev://auth/callback?email=a@b.com&token=wpt_1",
      "https://api.wpmmcc.dev/"
    ),
    "wpmmcc-dev://auth/callback?email=a@b.com&token=wpt_1&api_url=https%3A%2F%2Fapi.wpmmcc.dev"
  );
  assert.equal(
    buildEffectiveDeeplink(
      "wpmmcc://auth/callback?email=a@b.com&token=wpt_1&api_url=http://127.0.0.1:8787",
      "https://api.wpmmcc.dev"
    ),
    "wpmmcc://auth/callback?email=a@b.com&token=wpt_1&api_url=http://127.0.0.1:8787"
  );
  assert.equal(
    buildEffectiveDeeplink(null, "http://127.0.0.1:8787/", "dev@test.io", "wpt_2"),
    "wpmmcc-dev://auth/callback?email=dev%40test.io&token=wpt_2&api_url=http%3A%2F%2F127.0.0.1%3A8787"
  );
});

test("buildAdminHeaders and encodeHeaderValue sanitize headers cleanly", () => {
  assert.deepEqual(
    buildAdminHeaders({
      secret: " sec_123 ",
      totp: " 654321 ",
      actor: "ops@wpmmcc.dev",
    }),
    {
      "X-Admin-Secret": "sec_123",
      "X-Admin-Totp": "654321",
      "X-Admin-Actor": "ops@wpmmcc.dev",
    }
  );
  assert.deepEqual(
    buildAdminHeaders({ secret: "sec_123", totp: "   ", actor: "" }),
    { "X-Admin-Secret": "sec_123" }
  );
  assert.equal(encodeHeaderValue("Clean ASCII\r\nTitle"), "Clean ASCII Title");
  assert.equal(encodeHeaderValue("中文模板"), "%E4%B8%AD%E6%96%87%E6%A8%A1%E6%9D%BF");
});

test("apiRequest forwards extraHeaders, bearer token, and handles errors", async () => {
  const originalFetch = globalThis.fetch;
  let captured = null;
  globalThis.fetch = async (url, init) => {
    captured = { url, init };
    return new Response(JSON.stringify({ ok: true, users_total: 42 }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };

  try {
    const res = await apiRequest(
      "http://127.0.0.1:8787/",
      "/v1/admin/overview",
      "wpt_tok",
      { method: "GET" },
      { "X-Admin-Secret": "admin_sec", "X-Admin-Totp": "123456" }
    );
    assert.equal(res.users_total, 42);
    assert.equal(captured.url, "http://127.0.0.1:8787/v1/admin/overview");
    assert.equal(captured.init.headers.Authorization, "Bearer wpt_tok");
    assert.equal(captured.init.headers["X-Admin-Secret"], "admin_sec");
    assert.equal(captured.init.headers["X-Admin-Totp"], "123456");

    globalThis.fetch = async () =>
      new Response(JSON.stringify({ ok: false, error: "权限不足" }), {
        status: 403,
      });
    await assert.rejects(
      () => apiRequest("http://127.0.0.1:8787", "/v1/me", "wpt_tok"),
      /权限不足/
    );

    globalThis.fetch = async () => new Response("Bad Gateway", { status: 502 });
    await assert.rejects(
      () => apiRequest("http://127.0.0.1:8787", "/v1/me", "wpt_tok"),
      /HTTP 502: Bad Gateway/
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("uploadBinaryTemplate posts raw bytes with X-Template-* headers and bearer token", async () => {
  const originalFetch = globalThis.fetch;
  let captured = null;
  globalThis.fetch = async (url, init) => {
    captured = { url, init };
    return new Response(
      JSON.stringify({
        ok: true,
        template_id: "tpl_123456",
        visibility: "free_public",
        latest_version: "1.2.0",
        review_status: "approved",
      }),
      { status: 200 }
    );
  };

  try {
    const payload = new Uint8Array([0x28, 0xb5, 0x2f, 0xfd, 0x01, 0x02]);
    const resp = await uploadBinaryTemplate("http://127.0.0.1:8787/", "wpt_user", {
      slug: "rag-starter",
      name: "AI RAG Starter",
      profile: "ai-llm",
      visibility: "free_public",
      version: "1.2.0",
      description: "Clean zstd package",
      data: payload,
    });

    assert.equal(resp.template_id, "tpl_123456");
    assert.equal(captured.url, "http://127.0.0.1:8787/v1/templates/upload");
    assert.equal(captured.init.method, "POST");
    assert.equal(captured.init.headers.Authorization, "Bearer wpt_user");
    assert.equal(captured.init.headers["Content-Type"], "application/octet-stream");
    assert.equal(captured.init.headers["X-Template-Slug"], "rag-starter");
    assert.equal(captured.init.headers["X-Template-Name"], "AI RAG Starter");
    assert.equal(captured.init.headers["X-Template-Profile"], "ai-llm");
    assert.equal(captured.init.headers["X-Template-Visibility"], "free_public");
    assert.equal(captured.init.headers["X-Template-Version"], "1.2.0");
    assert.equal(
      captured.init.headers["X-Template-Description"],
      "Clean zstd package"
    );
    assert.deepEqual(new Uint8Array(captured.init.body), payload);

    await assert.rejects(
      () =>
        uploadBinaryTemplate("http://127.0.0.1:8787", "", {
          slug: "x",
          name: "x",
          profile: "web",
          visibility: "free_public",
          version: "1.0.0",
          data: payload,
        }),
      /请先登录/
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("currency and byte formatters format accurately", () => {
  assert.equal(formatMoney(1500, "USD"), "$15.00");
  assert.equal(formatMoney(1500), "$15.00");
  assert.equal(formatMoney(300, "USD"), "$3.00");
  assert.equal(formatMoney(10800, "CNY"), "¥108.00");
  assert.equal(formatMoney(2200, "CNY"), "¥22.00");
  assert.equal(formatMoney(2200, "cny"), "¥22.00");
  assert.equal(formatCurrencyCents(1500), "$15.00");
  assert.equal(formatCurrencyCents(300, "USD"), "$3.00");
  assert.equal(formatCurrencyCents(1500, "CNY"), "¥15.00");
  assert.equal(formatBytes(0), "0 B");
  assert.equal(formatBytes(512), "512 B");
  assert.equal(formatBytes(1099511627776), "1.00 TB");
});

test("extractRevenueByCurrency keeps USD cents and CNY fen strictly separated", () => {
  const overviewResp = {
    ok: true,
    total_revenue_cents: 1500,
    total_revenue_usd_cents: 1500,
    total_revenue_cny_fen: 13000,
    revenue_by_currency: {
      USD: 1500,
      CNY: 13000,
    },
  };
  const sep = extractRevenueByCurrency(overviewResp, []);
  assert.equal(sep.usdCents, 1500);
  assert.equal(sep.cnyFen, 13000);
  assert.equal(formatMoney(sep.usdCents, "USD"), "$15.00");
  assert.equal(formatMoney(sep.cnyFen, "CNY"), "¥130.00");
  assert.notEqual(sep.usdCents, 14500);
  assert.notEqual(sep.cnyFen, 14500);
  assert.deepEqual(sep.byCurrency, { USD: 1500, CNY: 13000 });

  // Fallback aggregation from mixed USD + CNY orders (including partial refund & full refund)
  const fallback = extractRevenueByCurrency(null, [
    { status: "paid", amount_cents: 1500, currency: "USD", refunded_amount_cents: 0 },
    { status: "paid", amount_cents: 10800, currency: "CNY", refunded_amount_cents: 0 },
    { status: "paid", amount_cents: 2200, currency: "CNY", refunded_amount_cents: 200 },
    { status: "refunded", amount_cents: 1500, currency: "USD", refunded_amount_cents: 1500 },
    { status: "pending", amount_cents: 10800, currency: "CNY", refunded_amount_cents: 0 },
  ]);
  assert.equal(fallback.usdCents, 1500);
  assert.equal(fallback.cnyFen, 12800);
  assert.equal(formatMoney(fallback.usdCents, "USD"), "$15.00");
  assert.equal(formatMoney(fallback.cnyFen, "CNY"), "¥128.00");

  // Partial refund outcome notice formats refunded amount in order currency
  const partialNotice = describeAdminRefundOutcome({
    ok: true,
    order_id: "ord_part_cny",
    status: "paid",
    currency: "CNY",
    refunded_amount_cents: 3000,
    refund_channel_status: "partially_refunded",
  });
  assert.equal(partialNotice.tone, "info");
  assert.match(partialNotice.message, /partially_refunded/);
  assert.match(partialNotice.message, /¥30\.00/);
});

test("uploadBinaryTemplate forwards unified metadata headers (category, tags, license, upstream_url)", async () => {
  const originalFetch = globalThis.fetch;
  let captured = null;
  globalThis.fetch = async (url, init) => {
    captured = { url, init };
    return new Response(
      JSON.stringify({
        ok: true,
        template_id: "tpl_meta_01",
        visibility: "designated_paid",
        latest_version: "1.0.0",
        category: "rag",
      }),
      { status: 200 }
    );
  };

  try {
    const payload = new Uint8Array([0x28, 0xb5, 0x2f, 0xfd, 0x10]);
    const resp = await uploadBinaryTemplate("https://api.wpmmcc.dev/", "wpt_pro", {
      slug: "enterprise-rag",
      name: "企业知识库模板",
      profile: "ai-llm",
      visibility: "designated_paid",
      version: "1.0.0",
      description: "包含中文说明",
      category: "rag",
      tags: ["rag", " vector ", "企业"],
      license: "Apache-2.0",
      upstream_url: "https://github.com/wpmmcc/rag-template",
      data: payload,
    });

    assert.equal(resp.template_id, "tpl_meta_01");
    assert.equal(captured.url, "https://api.wpmmcc.dev/v1/templates/upload");
    assert.equal(captured.init.headers["X-Template-Category"], "rag");
    assert.equal(
      captured.init.headers["X-Template-Tags"],
      encodeHeaderValue("rag,vector,企业")
    );
    assert.equal(captured.init.headers["X-Template-License"], "Apache-2.0");
    assert.equal(
      captured.init.headers["X-Template-Upstream-Url"],
      "https://github.com/wpmmcc/rag-template"
    );
    assert.equal(
      normalizeTemplateTags("  nextjs, tailwind , , prisma "),
      "nextjs,tailwind,prisma"
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("adminUploadOfficialTemplate posts to /v1/admin/templates/upload with admin headers and metadata", async () => {
  const originalFetch = globalThis.fetch;
  let captured = null;
  globalThis.fetch = async (url, init) => {
    captured = { url, init };
    return new Response(
      JSON.stringify({
        ok: true,
        template_id: "tpl_official_01",
        visibility: "free_public",
        latest_version: "1.0.0",
        is_official: true,
        category: "fullstack",
      }),
      { status: 200 }
    );
  };

  try {
    const payload = new Uint8Array([0x28, 0xb5, 0x2f, 0xfd, 0xaa, 0xbb]);
    const resp = await adminUploadOfficialTemplate(
      "http://127.0.0.1:8787/",
      { secret: "adm_sec", totp: "123456", actor: "ops管理员" },
      {
        slug: "official-saas",
        name: "官方 SaaS 启动器",
        profile: "web",
        version: "1.0.0",
        description: "官方开箱即用模板",
        category: "fullstack",
        tags: "saas,nextjs,postgres",
        license: "MIT",
        upstream_url: "https://github.com/wpmmcc/official-saas",
        data: payload,
      }
    );

    assert.equal(resp.template_id, "tpl_official_01");
    assert.equal(resp.is_official, true);
    assert.equal(captured.url, "http://127.0.0.1:8787/v1/admin/templates/upload");
    assert.equal(captured.init.method, "POST");
    assert.equal(captured.init.headers["Content-Type"], "application/octet-stream");
    assert.equal(captured.init.headers["X-Admin-Secret"], "adm_sec");
    assert.equal(captured.init.headers["X-Admin-Totp"], "123456");
    assert.equal(
      captured.init.headers["X-Admin-Actor"],
      encodeHeaderValue("ops管理员")
    );
    assert.equal(captured.init.headers.Authorization, undefined);
    assert.equal(captured.init.headers["X-Template-Visibility"], undefined);
    assert.equal(captured.init.headers["X-Template-Slug"], "official-saas");
    assert.equal(
      captured.init.headers["X-Template-Name"],
      encodeHeaderValue("官方 SaaS 启动器")
    );
    assert.equal(captured.init.headers["X-Template-Profile"], "web");
    assert.equal(captured.init.headers["X-Template-Version"], "1.0.0");
    assert.equal(captured.init.headers["X-Template-Category"], "fullstack");
    assert.equal(captured.init.headers["X-Template-Tags"], "saas,nextjs,postgres");
    assert.equal(captured.init.headers["X-Template-License"], "MIT");
    assert.equal(
      captured.init.headers["X-Template-Upstream-Url"],
      "https://github.com/wpmmcc/official-saas"
    );
    assert.deepEqual(new Uint8Array(captured.init.body), payload);

    await assert.rejects(
      () =>
        adminUploadOfficialTemplate(
          "http://127.0.0.1:8787",
          { secret: "   " },
          {
            slug: "x",
            name: "x",
            profile: "web",
            version: "1.0.0",
            data: payload,
          }
        ),
      /X-Admin-Secret/
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("publishTemplateVersion posts binary upgrade with version and changelog headers", async () => {
  const originalFetch = globalThis.fetch;
  let captured = null;
  globalThis.fetch = async (url, init) => {
    captured = { url, init };
    return new Response(
      JSON.stringify({
        ok: true,
        template_id: "tpl_abc",
        version: "1.1.0",
        latest_version: "1.1.0",
        review_status: "approved",
      }),
      { status: 200 }
    );
  };

  try {
    const payload = new Uint8Array([1, 2, 3, 4]);
    const resp = await publishTemplateVersion(
      "http://127.0.0.1:8787/",
      "wpt_creator",
      "tpl_abc",
      {
        version: "1.1.0",
        changelog: "升级依赖并修复配置",
        data: payload,
      }
    );

    assert.equal(resp.version, "1.1.0");
    assert.equal(
      captured.url,
      "http://127.0.0.1:8787/v1/templates/tpl_abc/versions"
    );
    assert.equal(captured.init.method, "POST");
    assert.equal(captured.init.headers.Authorization, "Bearer wpt_creator");
    assert.equal(captured.init.headers["Content-Type"], "application/octet-stream");
    assert.equal(captured.init.headers["X-Template-Version"], "1.1.0");
    assert.equal(
      captured.init.headers["X-Template-Changelog"],
      encodeHeaderValue("升级依赖并修复配置")
    );
    assert.deepEqual(new Uint8Array(captured.init.body), payload);

    await assert.rejects(
      () =>
        publishTemplateVersion("http://127.0.0.1:8787", "", "tpl_abc", {
          version: "1.1.0",
          data: payload,
        }),
      /请先登录/
    );
    await assert.rejects(
      () =>
        publishTemplateVersion("http://127.0.0.1:8787", "wpt_creator", "tpl_abc", {
          version: "  ",
          data: payload,
        }),
      /新版本号/
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("fetchSharedProjectMembers and removeSharedProjectMember call member management endpoints", async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url, init });
    if (init.method === "GET") {
      return new Response(
        JSON.stringify({
          ok: true,
          shared_project_id: "shr_proj1",
          members: [
            {
              user_id: "usr_owner",
              email: "owner@wpmmcc.dev",
              role: "owner",
              node_id: "node_a",
              last_seen_at: "2026-11-29T12:00:00Z",
            },
            {
              user_id: "usr_collab",
              email: "collab@wpmmcc.dev",
              role: "collaborator",
              node_id: "node_b",
              last_seen_at: null,
            },
          ],
        }),
        { status: 200 }
      );
    }
    if (init.method === "DELETE") {
      return new Response(
        JSON.stringify({
          ok: true,
          shared_project_id: "shr_proj1",
          removed_user_id: "usr_collab",
        }),
        { status: 200 }
      );
    }
    return new Response("Method Not Allowed", { status: 405 });
  };

  try {
    const membersResp = await fetchSharedProjectMembers(
      "https://api.wpmmcc.dev/",
      "wpt_owner",
      "shr_proj1"
    );
    assert.equal(membersResp.members.length, 2);
    assert.equal(membersResp.members[0].email, "owner@wpmmcc.dev");
    assert.equal(membersResp.members[1].user_id, "usr_collab");
    assert.equal(
      calls[0].url,
      "https://api.wpmmcc.dev/v1/shared-projects/shr_proj1/members"
    );
    assert.equal(calls[0].init.method, "GET");
    assert.equal(calls[0].init.headers.Authorization, "Bearer wpt_owner");

    const delResp = await removeSharedProjectMember(
      "https://api.wpmmcc.dev/",
      "wpt_owner",
      "shr_proj1",
      "usr_collab"
    );
    assert.equal(delResp.ok, true);
    assert.equal(delResp.removed_user_id, "usr_collab");
    assert.equal(
      calls[1].url,
      "https://api.wpmmcc.dev/v1/shared-projects/shr_proj1/members/usr_collab"
    );
    assert.equal(calls[1].init.method, "DELETE");
    assert.equal(calls[1].init.headers.Authorization, "Bearer wpt_owner");

    await assert.rejects(
      () => fetchSharedProjectMembers("https://api.wpmmcc.dev", "", "shr_proj1"),
      /请先登录/
    );
    await assert.rejects(
      () =>
        removeSharedProjectMember(
          "https://api.wpmmcc.dev",
          "wpt_owner",
          "shr_proj1",
          ""
        ),
      /不能为空/
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("adminRefundOrder and describeAdminRefundOutcome distinguish all 4 backend refund outcomes", async () => {
  const originalFetch = globalThis.fetch;
  const creds = { secret: "adm_sec", totp: "654321", actor: "ops-admin" };

  try {
    // 1) Async refund_pending (HTTP 202)
    let captured = null;
    globalThis.fetch = async (url, init) => {
      captured = { url, init };
      return new Response(
        JSON.stringify({
          ok: true,
          order_id: "ord_async",
          refunded: false,
          status: "refund_pending",
          order_status: "refund_pending",
          refund_request_id: "ref_ord_async",
          refund_channel_status: "pending",
          refund_provider_id: "wx_ref_1",
        }),
        { status: 202 }
      );
    };
    const pendingResp = await adminRefundOrder(
      "https://api.wpmmcc.dev/",
      creds,
      "ord_async",
      "user requested refund"
    );
    assert.equal(captured.url, "https://api.wpmmcc.dev/v1/admin/orders/ord_async/refund");
    assert.equal(captured.init.headers["X-Admin-Secret"], "adm_sec");
    assert.equal(pendingResp.status, "refund_pending");
    assert.equal(pendingResp.refund_channel_status, "pending");
    const pendingNotice = describeAdminRefundOutcome(pendingResp);
    assert.equal(pendingNotice.tone, "info");
    assert.match(pendingNotice.message, /refund_pending/);

    // 2) Sandbox local ledger reversal (HTTP 200)
    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          ok: true,
          order_id: "ord_sb",
          refunded: true,
          status: "refunded",
          order_status: "refunded",
          refund_channel_status: "sandbox_ledger_only",
        }),
        { status: 200 }
      );
    const sbResp = await adminRefundOrder("https://api.wpmmcc.dev", creds, "ord_sb");
    const sbNotice = describeAdminRefundOutcome(sbResp);
    assert.equal(sbNotice.tone, "info");
    assert.match(sbNotice.message, /沙箱订单已执行本地账本撤销/);

    // 3) Live gateway refund succeeded (HTTP 200)
    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          ok: true,
          order_id: "ord_live",
          refunded: true,
          status: "refunded",
          order_status: "refunded",
          refund_channel_status: "succeeded",
          refund_provider_id: "re_123",
        }),
        { status: 200 }
      );
    const okResp = await adminRefundOrder("https://api.wpmmcc.dev", creds, "ord_live");
    const okNotice = describeAdminRefundOutcome(okResp);
    assert.equal(okNotice.tone, "success");
    assert.match(okNotice.message, /原路退款/);

    // 4) Upstream refund failed (HTTP 502 with refund_channel_status = failed)
    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          ok: false,
          code: "BAD_GATEWAY",
          error: "stripe charge already disputed",
          order_id: "ord_fail",
          status: "paid",
          order_status: "paid",
          refunded: false,
          refund_channel_status: "failed",
        }),
        { status: 502 }
      );
    const failResp = await adminRefundOrder("https://api.wpmmcc.dev", creds, "ord_fail");
    assert.equal(failResp.ok, false);
    assert.equal(failResp.refund_channel_status, "failed");
    assert.equal(failResp.status, "paid");
    const failNotice = describeAdminRefundOutcome(failResp);
    assert.equal(failNotice.tone, "error");
    assert.match(failNotice.message, /paid/);
    assert.match(failNotice.message, /stripe charge already disputed/);

    // Non-refund HTTP error (e.g. 403) still rejects
    globalThis.fetch = async () =>
      new Response(JSON.stringify({ ok: false, error: "管理员密钥无效" }), {
        status: 403,
      });
    await assert.rejects(
      () => adminRefundOrder("https://api.wpmmcc.dev", creds, "ord_403"),
      /管理员密钥无效/
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("adminUnsuspendTemplate posts to /v1/admin/templates/{id}/unsuspend with admin headers", async () => {
  const originalFetch = globalThis.fetch;
  let captured = null;
  globalThis.fetch = async (url, init) => {
    captured = { url, init };
    return new Response(
      JSON.stringify({
        ok: true,
        template_id: "tpl_susp_01",
        status: "active",
        review_status: "approved",
      }),
      { status: 200 }
    );
  };

  try {
    const resp = await adminUnsuspendTemplate(
      "https://api.wpmmcc.dev/",
      { secret: "adm_sec", totp: "123456", actor: "ops-admin" },
      "tpl_susp_01",
      "compliance review cleared"
    );
    assert.equal(resp.ok, true);
    assert.equal(resp.status, "active");
    assert.equal(
      captured.url,
      "https://api.wpmmcc.dev/v1/admin/templates/tpl_susp_01/unsuspend"
    );
    assert.equal(captured.init.method, "POST");
    assert.equal(captured.init.headers["X-Admin-Secret"], "adm_sec");
    assert.equal(captured.init.headers["X-Admin-Totp"], "123456");
    assert.deepEqual(JSON.parse(captured.init.body), {
      reason: "compliance review cleared",
    });

    await assert.rejects(
      () =>
        adminUnsuspendTemplate(
          "https://api.wpmmcc.dev",
          { secret: "  " },
          "tpl_susp_01"
        ),
      /X-Admin-Secret/
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("exportAccountData calls GET /v1/account/export with bearer auth", async () => {
  const originalFetch = globalThis.fetch;
  let captured = null;
  globalThis.fetch = async (url, init) => {
    captured = { url, init };
    return new Response(
      JSON.stringify({
        ok: true,
        exported_at: "2026-11-30T11:00:00Z",
        profile: {
          id: "usr_gdpr_01",
          email: "gdpr@wpmmcc.dev",
          email_verified: true,
          status: "active",
          role: "user",
          created_at: "2026-10-01T00:00:00Z",
        },
        sessions: [
          {
            device_id: "web-portal",
            created_at: "2026-11-30T10:00:00Z",
            expires_at: "2026-12-30T10:00:00Z",
          },
        ],
        membership: null,
        membership_grants: [],
        relay_quota: {
          included_remaining_bytes: 0,
          topup_remaining_bytes: 0,
          total_used_bytes: 0,
          updated_at: "2026-11-30T10:00:00Z",
        },
        topup_batches: [],
        billing_orders: [],
        owned_templates: [],
        shared_projects: [],
      }),
      { status: 200 }
    );
  };

  try {
    const resp = await exportAccountData("https://api.wpmmcc.dev/", "wpt_gdpr_tok");
    assert.equal(resp.ok, true);
    assert.equal(resp.profile.id, "usr_gdpr_01");
    assert.equal(resp.profile.email, "gdpr@wpmmcc.dev");
    assert.equal(resp.sessions.length, 1);
    assert.equal(captured.url, "https://api.wpmmcc.dev/v1/account/export");
    assert.equal(captured.init.method, "GET");
    assert.equal(captured.init.headers.Authorization, "Bearer wpt_gdpr_tok");

    await assert.rejects(
      () => exportAccountData("https://api.wpmmcc.dev", ""),
      /请先登录/
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("deleteUserAccount posts password and DELETE confirm to /v1/account/delete", async () => {
  const originalFetch = globalThis.fetch;
  let captured = null;
  globalThis.fetch = async (url, init) => {
    captured = { url, init };
    return new Response(
      JSON.stringify({
        ok: true,
        deleted: true,
        user_id: "usr_gdpr_01",
      }),
      { status: 200 }
    );
  };

  try {
    const resp = await deleteUserAccount(
      "https://api.wpmmcc.dev/",
      "wpt_gdpr_tok",
      "SecretPass!123",
      "DELETE"
    );
    assert.equal(resp.ok, true);
    assert.equal(resp.deleted, true);
    assert.equal(resp.user_id, "usr_gdpr_01");
    assert.equal(captured.url, "https://api.wpmmcc.dev/v1/account/delete");
    assert.equal(captured.init.method, "POST");
    assert.equal(captured.init.headers.Authorization, "Bearer wpt_gdpr_tok");
    assert.deepEqual(JSON.parse(captured.init.body), {
      password: "SecretPass!123",
      confirm: "DELETE",
    });

    await assert.rejects(
      () => deleteUserAccount("https://api.wpmmcc.dev", "", "SecretPass!123"),
      /请先登录/
    );
    await assert.rejects(
      () => deleteUserAccount("https://api.wpmmcc.dev", "wpt_gdpr_tok", ""),
      /密码/
    );

    globalThis.fetch = async () =>
      new Response(JSON.stringify({ ok: false, error: "当前密码验证失败" }), {
        status: 401,
      });
    await assert.rejects(
      () => deleteUserAccount("https://api.wpmmcc.dev", "wpt_gdpr_tok", "wrong"),
      /当前密码验证失败/
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("S4 isCurrentAccountRequest prevents cross-account stale export race", async () => {
  assert.equal(isCurrentAccountRequest("tok_a", "tok_a", 1, 1), true);
  assert.equal(isCurrentAccountRequest("tok_b", "tok_a", 2, 1), false);
  assert.equal(isCurrentAccountRequest("tok_a", "tok_a", 2, 1), false);
  assert.equal(isCurrentAccountRequest(null, "tok_a", 2, 1), false);
  assert.equal(isCurrentAccountRequest("tok_a", null, 1, 1), false);

  const originalFetch = globalThis.fetch;
  let resolveA;
  let resolveB;
  globalThis.fetch = async (_url, init) => {
    const auth = init?.headers?.Authorization;
    if (auth === "Bearer tok_user_a") {
      return new Promise((res) => {
        resolveA = () =>
          res(
            new Response(
              JSON.stringify({
                ok: true,
                exported_at: "2026-11-30T11:00:00Z",
                profile: {
                  id: "usr_a",
                  email: "alice@wpmmcc.dev",
                  email_verified: true,
                  status: "active",
                  role: "user",
                  created_at: "2026-10-01T00:00:00Z",
                },
                sessions: [],
                membership: null,
                membership_grants: [],
                relay_quota: {
                  included_remaining_bytes: 0,
                  topup_remaining_bytes: 0,
                  total_used_bytes: 0,
                  updated_at: "2026-11-30T11:00:00Z",
                },
                topup_batches: [],
                billing_orders: [],
                owned_templates: [],
                shared_projects: [],
              }),
              { status: 200 }
            )
          );
      });
    }
    return new Promise((res) => {
      resolveB = () =>
        res(
          new Response(
            JSON.stringify({
              ok: true,
              exported_at: "2026-11-30T11:01:00Z",
              profile: {
                id: "usr_b",
                email: "bob@wpmmcc.dev",
                email_verified: true,
                status: "active",
                role: "user",
                created_at: "2026-10-02T00:00:00Z",
              },
              sessions: [],
              membership: null,
              membership_grants: [],
              relay_quota: {
                included_remaining_bytes: 0,
                topup_remaining_bytes: 0,
                total_used_bytes: 0,
                updated_at: "2026-11-30T11:01:00Z",
              },
              topup_batches: [],
              billing_orders: [],
              owned_templates: [],
              shared_projects: [],
            }),
            { status: 200 }
          )
        );
    });
  };

  try {
    let activeToken = "tok_user_a";
    let reqSeq = 0;
    let displayedExport = null;
    let exporting = false;
    const notifications = [];

    const startExport = async () => {
      const capturedToken = activeToken;
      const capturedSeq = ++reqSeq;
      exporting = true;
      try {
        const data = await exportAccountData("https://api.wpmmcc.dev", capturedToken);
        if (!isCurrentAccountRequest(activeToken, capturedToken, reqSeq, capturedSeq)) {
          return;
        }
        displayedExport = data;
        notifications.push(`exported:${data.profile.id}`);
      } finally {
        if (isCurrentAccountRequest(activeToken, capturedToken, reqSeq, capturedSeq)) {
          exporting = false;
        }
      }
    };

    const switchAccount = (nextToken) => {
      activeToken = nextToken;
      reqSeq += 1;
      displayedExport = null;
      exporting = false;
    };

    // 1. User A triggers slow export
    const exportAPromise = startExport();
    assert.equal(exporting, true);

    // 2. User switches to Account B before A resolves
    switchAccount("tok_user_b");
    assert.equal(displayedExport, null);
    assert.equal(exporting, false);

    // 3. User B triggers export; A resolves LATE while B is still in flight
    const exportBPromise = startExport();
    assert.equal(exporting, true);
    resolveA();
    await exportAPromise;

    // A's stale response MUST NOT overwrite B's state, emit a notification, or clear B's spinner
    assert.equal(displayedExport, null);
    assert.equal(exporting, true);
    assert.deepEqual(notifications, []);

    // 4. B resolves cleanly and updates UI
    resolveB();
    await exportBPromise;
    assert.equal(displayedExport?.profile?.id, "usr_b");
    assert.equal(exporting, false);
    assert.deepEqual(notifications, ["exported:usr_b"]);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("A-04 LegalComplianceModal clarifies Forgejo/Plane issue sync and omits retired remote panel triggers", () => {
  const modalSrc = readFileSync(
    new URL("../src/components/LegalComplianceModal.tsx", import.meta.url),
    "utf8"
  );
  assert.doesNotMatch(modalSrc, /通过标准 HTTP REST \/ Webhook 协议解耦触发/);
  assert.doesNotMatch(modalSrc, /解耦触发/);
  assert.match(modalSrc, /Forgejo.*Plane[\s\S]*Issue 同步/);
  assert.match(modalSrc, /绝不连接用户生产服务器或发起远程面板部署触发/);
});


test("M3C AdminConsolePanel removes client-supplied X-Admin-Actor and wires session auth + RBAC role gating", async () => {
  const adminSrc = readFileSync(
    new URL("../src/components/AdminConsolePanel.tsx", import.meta.url),
    "utf8"
  );

  // 1. Zero client-supplied X-Admin-Actor state, input, or header usage
  assert.doesNotMatch(adminSrc, /X-Admin-Actor/);
  assert.doesNotMatch(adminSrc, /const\s+\[actor,\s*setActor\]/);

  // 2. Session Login + Me + Logout endpoints and Bootstrap placeholders preserved
  assert.match(adminSrc, /\/v1\/admin\/auth\/login/);
  assert.match(adminSrc, /\/v1\/admin\/auth\/me/);
  assert.match(adminSrc, /\/v1\/admin\/auth\/logout/);
  assert.match(adminSrc, /X-Admin-Secret（必填）/);
  assert.match(adminSrc, /X-Admin-Totp（可选 6 位 MFA 验证码）/);
  assert.match(adminSrc, /验证并进入管理后台/);
  assert.match(adminSrc, /审计日志/);
  assert.match(adminSrc, /data-testid="admin-identity-badge"/);
  assert.match(adminSrc, /data-testid="admin-role-badge"/);
  assert.match(adminSrc, /data-testid="admin-rbac-error"/);

  // 3. Role-gated initial fanout (zero 403 fanout on unlock) & ban/unban guard
  assert.match(adminSrc, /roleCaps\.canTemplates\s*\?\s*adminGet/);
  assert.match(adminSrc, /roleCaps\.canUsersRead\s*\?\s*adminGet/);
  assert.match(adminSrc, /roleCaps\.canOrders\s*\?\s*adminGet/);
  assert.match(adminSrc, /roleCaps\.canAuditLogs\s*\?\s*adminGet/);
  assert.match(adminSrc, /caps\.canUsersBan\s*&&/);

  // 4. Execute getAdminRoleCapabilities extracted from AdminConsolePanel.tsx
  const ts = (await import("typescript")).default;
  const fnMatch = adminSrc.match(
    /export function getAdminRoleCapabilities[\s\S]*?\n\}\n/
  );
  assert.ok(fnMatch, "Expected exported getAdminRoleCapabilities function");
  const { outputText } = ts.transpileModule(fnMatch[0], {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  });
  const mod = await import(
    `data:text/javascript;base64,${Buffer.from(outputText).toString("base64")}`
  );
  const { getAdminRoleCapabilities } = mod;

  assert.deepStrictEqual(getAdminRoleCapabilities("super_admin"), {
    canOverview: true,
    canTemplates: true,
    canUsersRead: true,
    canUsersGrant: true,
    canUsersBan: true,
    canOrders: true,
    canAuditLogs: true,
  });
  assert.deepStrictEqual(getAdminRoleCapabilities("billing_admin"), {
    canOverview: true,
    canTemplates: false,
    canUsersRead: true,
    canUsersGrant: true,
    canUsersBan: false,
    canOrders: true,
    canAuditLogs: false,
  });
  assert.deepStrictEqual(getAdminRoleCapabilities("template_reviewer"), {
    canOverview: true,
    canTemplates: true,
    canUsersRead: false,
    canUsersGrant: false,
    canUsersBan: false,
    canOrders: false,
    canAuditLogs: false,
  });
  assert.deepStrictEqual(getAdminRoleCapabilities("unknown_role"), {
    canOverview: false,
    canTemplates: false,
    canUsersRead: false,
    canUsersGrant: false,
    canUsersBan: false,
    canOrders: false,
    canAuditLogs: false,
  });
});

test("K28 logoutSession posts to /v1/auth/logout with bearer token", async () => {
  const originalFetch = globalThis.fetch;
  let captured = null;
  globalThis.fetch = async (url, init) => {
    captured = { url, init };
    return new Response(
      JSON.stringify({ ok: true, logged_out: true, revoked: true, device_id: "web-portal" }),
      { status: 200 }
    );
  };
  try {
    const resp = await logoutSession("https://api.wpmmcc.dev/", "wpt_sess_1");
    assert.equal(resp.ok, true);
    assert.equal(resp.logged_out, true);
    assert.equal(resp.revoked, true);
    assert.equal(captured.url, "https://api.wpmmcc.dev/v1/auth/logout");
    assert.equal(captured.init.method, "POST");
    assert.equal(captured.init.headers.Authorization, "Bearer wpt_sess_1");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("K30/B5 desktop loopback callback validator, query parser, redirect URL builder, and requestDesktopCode", async () => {
  // Valid strict loopback URL
  assert.equal(
    validateDesktopLoopbackCallback("http://127.0.0.1:43210/auth/callback/abc12345"),
    "http://127.0.0.1:43210/auth/callback/abc12345"
  );
  // Reject non-loopback, https, localhost, missing port, bad path, query, fragment
  for (const bad of [
    "http://localhost:43210/auth/callback/abc12345",
    "https://127.0.0.1:43210/auth/callback/abc12345",
    "http://127.0.0.1/auth/callback/abc12345",
    "http://127.0.0.1:43210/auth/callback/short",
    "http://127.0.0.1:43210/other/abc12345",
    "http://127.0.0.1:43210/auth/callback/abc12345?x=1",
    "http://127.0.0.1:43210/auth/callback/abc12345#frag",
    "https://evil.example/auth/callback/abc12345",
  ]) {
    assert.equal(validateDesktopLoopbackCallback(bad), null, `should reject ${bad}`);
  }

  const parsed = parseDesktopConnectParams(
    "?desktop_callback=http%3A%2F%2F127.0.0.1%3A51234%2Fauth%2Fcallback%2Fnonce123456&state=st_xyz&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&device_name=macbook"
  );
  assert.deepEqual(parsed, {
    callbackUrl: "http://127.0.0.1:51234/auth/callback/nonce123456",
    state: "st_xyz",
    codeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    codeChallengeMethod: "S256",
    deviceName: "macbook",
  });
  assert.equal(
    parseDesktopConnectParams(
      "?desktop_callback=http%3A%2F%2Fevil.com%3A51234%2Fauth%2Fcallback%2Fnonce123456&state=st&code_challenge=abc12345678901234567890123456789012345678901"
    ),
    null
  );

  const redirect = buildDesktopLoopbackRedirectUrl(
    "http://127.0.0.1:51234/auth/callback/nonce123456",
    "wpc_onetime_60s",
    "st_xyz",
    "https://api.wpmmcc.dev/"
  );
  assert.ok(redirect.includes("code=wpc_onetime_60s"));
  assert.ok(redirect.includes("state=st_xyz"));
  assert.ok(redirect.includes("api_url=https%3A%2F%2Fapi.wpmmcc.dev"));
  assert.ok(!redirect.includes("token="), "loopback redirect must NEVER contain long-lived token");

  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url, init });
    return new Response(
      JSON.stringify({
        ok: true,
        code: "wpc_test_code",
        expires_in_secs: 60,
        expires_at: "2026-12-03T00:01:00Z",
        manual_mode: JSON.parse(init.body).manual_mode === true,
      }),
      { status: 200 }
    );
  };
  try {
    const pkceResp = await requestDesktopCode("https://api.wpmmcc.dev/", "wpt_web", {
      code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      code_challenge_method: "S256",
      device_name: "macbook",
    });
    assert.equal(pkceResp.code, "wpc_test_code");
    assert.equal(pkceResp.expires_in_secs, 60);
    assert.equal(calls[0].url, "https://api.wpmmcc.dev/v1/auth/desktop-code");
    assert.equal(calls[0].init.headers.Authorization, "Bearer wpt_web");
    assert.deepEqual(JSON.parse(calls[0].init.body), {
      code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      code_challenge_method: "S256",
      device_name: "macbook",
    });

    const manualResp = await requestDesktopCode("https://api.wpmmcc.dev/", "wpt_web", {
      manual_mode: true,
      device_name: "desktop-manual",
    });
    assert.equal(manualResp.manual_mode, true);
    assert.deepEqual(JSON.parse(calls[1].init.body), {
      manual_mode: true,
      device_name: "desktop-manual",
    });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("K29 shared project invitation endpoints (invite, list inbox/project, accept, decline, revoke)", async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url, init });
    return new Response(
      JSON.stringify({
        ok: true,
        accepted: true,
        status: "invitation_submitted",
        shared_project_id: "shr_k29",
        message: "如果该邮箱满足协作条件，邀请已发送至对方收件箱。",
        invitations: [],
        invitation_id: "spi_1",
      }),
      { status: 200 }
    );
  };

  try {
    const inv = await inviteSharedProjectMember(
      "https://api.wpmmcc.dev/",
      "wpt_owner",
      "shr_k29",
      "peer@example.com"
    );
    assert.equal(inv.status, "invitation_submitted");
    assert.equal(calls[0].url, "https://api.wpmmcc.dev/v1/shared-projects/shr_k29/invitations");
    assert.equal(calls[0].init.method, "POST");

    await fetchMyInvitations("https://api.wpmmcc.dev/", "wpt_peer");
    assert.equal(calls[1].url, "https://api.wpmmcc.dev/v1/shared-projects/invitations");
    assert.equal(calls[1].init.method, "GET");

    await fetchProjectInvitations("https://api.wpmmcc.dev/", "wpt_owner", "shr_k29");
    assert.equal(calls[2].url, "https://api.wpmmcc.dev/v1/shared-projects/shr_k29/invitations");
    assert.equal(calls[2].init.method, "GET");

    await acceptSharedProjectInvitation("https://api.wpmmcc.dev/", "wpt_peer", "spi_1");
    assert.equal(calls[3].url, "https://api.wpmmcc.dev/v1/shared-projects/invitations/spi_1/accept");
    assert.equal(calls[3].init.method, "POST");

    await declineSharedProjectInvitation("https://api.wpmmcc.dev/", "wpt_peer", "spi_1");
    assert.equal(calls[4].url, "https://api.wpmmcc.dev/v1/shared-projects/invitations/spi_1/decline");
    assert.equal(calls[4].init.method, "POST");

    await revokeSharedProjectInvitation("https://api.wpmmcc.dev/", "wpt_owner", "shr_k29", "spi_1");
    assert.equal(calls[5].url, "https://api.wpmmcc.dev/v1/shared-projects/shr_k29/invitations/spi_1");
    assert.equal(calls[5].init.method, "DELETE");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("K28/K29/K30 UI contract checks for apiBase token isolation, logout revocation, PKCE desktop code, and invitation inbox", () => {
  const appSrc = readFileSync(new URL("../src/App.tsx", import.meta.url), "utf8");
  const accountSrc = readFileSync(
    new URL("../src/components/AccountPanel.tsx", import.meta.url),
    "utf8"
  );
  const sharedSrc = readFileSync(
    new URL("../src/components/SharedProjectsPanel.tsx", import.meta.url),
    "utf8"
  );

  // App.tsx: apiBaseInput decoupled from active apiBase; token bound to apiBase; handleLogout calls logoutSession
  assert.match(appSrc, /apiBaseInput/);
  assert.match(appSrc, /STORAGE_TOKEN_API_KEY/);
  assert.match(appSrc, /handleApplyApiBase/);
  assert.match(appSrc, /logoutSession\(/);

  // AccountPanel.tsx: no raw long-lived token deeplink UI; exposes 60s single-use desktop code & loopback PKCE
  assert.doesNotMatch(accountSrc, /buildEffectiveDeeplink/);
  assert.match(accountSrc, /requestDesktopCode/);
  assert.match(accountSrc, /生成一次性桌面登录码（60秒有效）/);
  assert.match(accountSrc, /buildDesktopLoopbackRedirectUrl/);

  // SharedProjectsPanel.tsx: uses invitation workflow (never POST .../members) and renders inbox with accept/decline
  assert.doesNotMatch(sharedSrc, /\/members["'`],\s*token,\s*\{\s*method:\s*["']POST["']/);
  assert.match(sharedSrc, /inviteSharedProjectMember/);
  assert.match(sharedSrc, /我的协作邀请/);
  assert.match(sharedSrc, /acceptSharedProjectInvitation/);
  assert.match(sharedSrc, /declineSharedProjectInvitation/);
});

test("Two-tier template taxonomy and X-Template-Primary-Category / X-Template-Category headers", async () => {
  assert.equal(TEMPLATE_CATEGORY_TAXONOMY.length, 8);
  const totalSubs = TEMPLATE_CATEGORY_TAXONOMY.reduce(
    (sum, group) => sum + group.subcategories.length,
    0
  );
  assert.equal(totalSubs, 33);
  assert.equal(inferPrimaryCategory("mcp-agent"), "ai-agents");
  assert.equal(inferPrimaryCategory("embedded-esp32"), "hardware-iot");
  assert.equal(getPrimaryGroup("ai-agents").subcategories[0].id, "rag");
  assert.equal(formatCategoryDisplay("ai-agents", "mcp-agent").primaryId, "ai-agents");

  const bundle = {
    version: "1.0.0",
    level: "env_live",
    package_sha256: "b".repeat(64),
    recipe_valid: true,
    warnings: [],
  };
  const calls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    calls.push({ url, init });
    return Response.json({ ok: true, template_id: "tpl_cat", latest_version: "1.0.0" });
  };
  try {
    await uploadBinaryTemplate("http://127.0.0.1:8787", "tok_u", {
      slug: "cat-demo",
      name: "Cat Demo",
      profile: "web",
      visibility: "free_public",
      version: "1.0.0",
      primary_category: "ai-agents",
      category: "mcp-agent",
      validationBundle: bundle,
      data: new Uint8Array([1, 2, 3]),
    });
    await adminUploadOfficialTemplate("http://127.0.0.1:8787", "admin_tok", {
      slug: "off-cat",
      name: "Official Cat",
      profile: "web",
      version: "1.0.0",
      primary_category: "data-bi",
      category: "data-etl",
      validationBundle: bundle,
      data: new Uint8Array([4, 5]),
    });
    assert.equal(decodeURIComponent(calls[0].init.headers["X-Template-Primary-Category"]), "ai-agents");
    assert.equal(decodeURIComponent(calls[0].init.headers["X-Template-Category"]), "mcp-agent");
    assert.equal(decodeURIComponent(calls[1].init.headers["X-Template-Primary-Category"]), "data-bi");
    assert.equal(decodeURIComponent(calls[1].init.headers["X-Template-Category"]), "data-etl");
  } finally {
    globalThis.fetch = originalFetch;
  }

  const marketSrc = readFileSync(new URL("../src/components/TemplateMarketPanel.tsx", import.meta.url), "utf8");
  const adminSrc = readFileSync(new URL("../src/components/AdminConsolePanel.tsx", import.meta.url), "utf8");
  assert.match(marketSrc, /TEMPLATE_CATEGORY_TAXONOMY\.flatMap/);
  assert.doesNotMatch(marketSrc, /TEMPLATE_CATEGORIES\.map/);
  assert.match(marketSrc, /primaryCategoryFilter/);
  assert.match(adminSrc, /TEMPLATE_CATEGORY_TAXONOMY/);
  assert.match(adminSrc, /officialPrimaryCategory/);
});

test("ecosystem Track-B registry bundle, public-key, and admin reload helpers call official endpoints", async () => {
  const calls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    calls.push({ url, init });
    return Response.json({
      ok: true,
      schema_version: "1.0",
      algorithm: "ed25519",
      etag: '"abc"',
      generated_at: "2026-12-06T12:00:00Z",
      key_id: "kid_1",
      public_key_b64: "pub_b64",
      summaries: {},
      envelopes: {},
    });
  };
  try {
    await fetchRegistryBundle("https://api.wpmmcc.dev/");
    await fetchRegistryPublicKey("https://api.wpmmcc.dev/");
    await adminReloadRegistry("https://api.wpmmcc.dev/", "admin_tok");
    assert.equal(calls[0].url, "https://api.wpmmcc.dev/v1/meta/registry/bundle");
    assert.equal(calls[1].url, "https://api.wpmmcc.dev/v1/meta/registry-public-key");
    assert.equal(calls[2].url, "https://api.wpmmcc.dev/v1/admin/registry/reload");
    assert.equal(calls[2].init.method, "POST");
    assert.equal(calls[2].init.headers.Authorization, "Bearer admin_tok");
  } finally {
    globalThis.fetch = originalFetch;
  }

  const ecoSrc = readFileSync(
    new URL("../src/components/EcosystemCatalogPanel.tsx", import.meta.url),
    "utf8"
  );
  assert.match(ecoSrc, /ecosystem-catalog-panel/);
  assert.match(ecoSrc, /ecosystem-pubkey-b64/);
});
