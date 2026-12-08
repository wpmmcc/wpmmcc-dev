import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";

const { createElement } = await import("react");
const { renderToStaticMarkup } = await import("react-dom/server");
const { I18nProvider, MESSAGES } = await import("../src/i18n.tsx");
const {
  STAGING_LEASE_ALLOWED_COMMANDS,
  STAGING_LEASE_DEFAULT_TTL_MINUTES,
  STAGING_LEASE_GRANT_COMMAND,
  STAGING_LEASE_REVOKE_COMMAND,
  resolveStagingLeaseUi,
} = await import("../src/utils/stagingLeaseUi.ts");
const { default: StagingLeaseBar } = await import(
  "../src/components/StagingLeaseBar.tsx"
);

function renderWithLocale(locale, element) {
  return renderToStaticMarkup(
    createElement(I18nProvider, { initialLocale: locale }, element)
  );
}

test("zh/en staging lease i18n keys stay symmetric", () => {
  const keys = [
    "remoteLeaseTitle",
    "remoteLeaseActiveText",
    "remoteLeaseActiveOtherText",
    "remoteLeaseNoneStagingText",
    "remoteLeaseProductionLockedText",
    "remoteLeaseGrantBtn",
    "remoteLeaseGrantConfirmTitle",
    "remoteLeaseGrantConfirmDesc",
    "remoteLeaseRevokeBtn",
    "remoteLeaseRevokeConfirmTitle",
    "remoteLeaseRevokeConfirmDesc",
  ];
  for (const key of keys) {
    assert.equal(typeof MESSAGES.zh[key], "string", `zh missing ${key}`);
    assert.equal(typeof MESSAGES.en[key], "string", `en missing ${key}`);
    assert.ok(MESSAGES.zh[key].length > 0);
    assert.ok(MESSAGES.en[key].length > 0);
  }
});

test("staging lease bridge command constants match Owner protocol wiring", () => {
  assert.equal(STAGING_LEASE_GRANT_COMMAND, "remote_staging_lease_grant");
  assert.equal(STAGING_LEASE_REVOKE_COMMAND, "remote_staging_lease_revoke");
  assert.equal(STAGING_LEASE_DEFAULT_TTL_MINUTES, 120);
  assert.deepEqual([...STAGING_LEASE_ALLOWED_COMMANDS], [
    "remote.deploy",
    "remote.rollback",
  ]);
});

test("resolveStagingLeaseUi surfaces production lock, active, other-profile, none", () => {
  assert.equal(
    resolveStagingLeaseUi({
      envTier: "production",
      selectedProfileName: "prd",
      activeLease: null,
    }).mode,
    "production_locked"
  );

  const active = resolveStagingLeaseUi({
    envTier: "staging",
    selectedProfileName: "stg",
    activeLease: {
      lease_id: "rlease_1",
      target_profile: "stg",
      remaining_secs: 600,
    },
  });
  assert.equal(active.mode, "active");
  assert.equal(active.lease?.lease_id, "rlease_1");

  const other = resolveStagingLeaseUi({
    envTier: "staging",
    selectedProfileName: "stg-b",
    activeLease: {
      lease_id: "rlease_2",
      target_profile: "stg-a",
      remaining_secs: 120,
    },
  });
  assert.equal(other.mode, "active_other_profile");
  assert.equal(other.lease?.target_profile, "stg-a");

  assert.equal(
    resolveStagingLeaseUi({
      envTier: "staging",
      selectedProfileName: "stg",
      activeLease: null,
    }).mode,
    "none"
  );
});

test("StagingLeaseBar SSR renders grant / revoke / production modes", () => {
  const noneHtml = renderWithLocale(
    "en",
    createElement(StagingLeaseBar, {
      mode: "none",
      selectedProfileName: "staging",
      lease: null,
      canGrant: true,
      onGrant: () => {},
      onRevoke: () => {},
    })
  );
  assert.ok(noneHtml.includes('data-testid="staging-lease-bar"'));
  assert.ok(noneHtml.includes('data-lease-mode="none"'));
  assert.ok(noneHtml.includes('data-testid="staging-lease-grant-btn"'));
  assert.ok(noneHtml.includes("Grant 120m Staging Lease"));
  assert.equal(/[\u4E00-\u9FFF]/.test(noneHtml), false);

  const activeHtml = renderWithLocale(
    "en",
    createElement(StagingLeaseBar, {
      mode: "active",
      selectedProfileName: "staging",
      lease: {
        lease_id: "rlease_ssr",
        target_profile: "staging",
        remaining_secs: 42,
      },
      canGrant: false,
      onGrant: () => {},
      onRevoke: () => {},
    })
  );
  assert.ok(activeHtml.includes('data-lease-mode="active"'));
  assert.ok(activeHtml.includes('data-testid="staging-lease-revoke-btn"'));
  assert.ok(activeHtml.includes("staging"));
  assert.ok(activeHtml.includes("42"));

  const otherHtml = renderWithLocale(
    "en",
    createElement(StagingLeaseBar, {
      mode: "active_other_profile",
      selectedProfileName: "stg-b",
      lease: {
        lease_id: "rlease_other",
        target_profile: "stg-a",
        remaining_secs: 99,
      },
      canGrant: false,
      onGrant: () => {},
      onRevoke: () => {},
    })
  );
  assert.ok(otherHtml.includes('data-lease-mode="active_other_profile"'));
  assert.ok(otherHtml.includes("stg-a"));
  assert.ok(otherHtml.includes("stg-b"));
  assert.ok(otherHtml.includes('data-testid="staging-lease-revoke-btn"'));

  const prodHtml = renderWithLocale(
    "zh",
    createElement(StagingLeaseBar, {
      mode: "production_locked",
      selectedProfileName: "prd",
      lease: null,
      canGrant: false,
      onGrant: () => {},
      onRevoke: () => {},
    })
  );
  assert.ok(prodHtml.includes('data-lease-mode="production_locked"'));
  assert.ok(prodHtml.includes("Production"));
});
