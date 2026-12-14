import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const PLATFORM_IDS = [
  "win-x64",
  "win-arm64",
  "darwin-x64",
  "darwin-arm64",
  "linux-x64",
  "linux-arm64",
];
const EXPECTED_FILENAMES = {
  "win-x64": "wpmmcc-dev_win-x64.exe",
  "win-arm64": "wpmmcc-dev_win-arm64.exe",
  "darwin-x64": "wpmmcc-dev_darwin-x64.dmg",
  "darwin-arm64": "wpmmcc-dev_darwin-arm64.dmg",
  "linux-x64": "wpmmcc-dev_linux-x64.deb",
  "linux-arm64": "wpmmcc-dev_linux-arm64.deb",
};
const PACK_SUFFIXES = new Set([".exe", ".dmg", ".deb", ".AppImage", ".msi"]);

function assertManifestUnavailableUntilPacks(relPath) {
  const releasesDir = join(root, "public/releases");
  const raw = readFileSync(join(root, relPath), "utf8");
  const body = JSON.parse(raw);
  assert.equal(Array.isArray(body.artifacts), true);
  assert.equal(body.artifacts.length, 6);
  const ids = new Set();
  for (const a of body.artifacts) {
    assert.ok(a.id);
    assert.ok(a.filename);
    ids.add(a.id);
    const packPath = join(releasesDir, EXPECTED_FILENAMES[a.id] || a.filename);
    const packExists =
      existsSync(packPath) && statSync(packPath).isFile() && statSync(packPath).size > 0;
    if (!packExists) {
      assert.equal(
        a.available,
        false,
        `${relPath}: ${a.id} available must stay false until pack exists`
      );
      assert.equal(
        a.sha256 || "",
        "",
        `${relPath}: ${a.id} sha256 must be empty while pack absent`
      );
    } else if (a.available) {
      assert.ok(
        a.sha256,
        `${relPath}: ${a.id} available=true requires non-empty sha256`
      );
    }
  }
  for (const id of PLATFORM_IDS) {
    assert.ok(ids.has(id), `${relPath}: missing platform ${id}`);
  }
}

test("R03 manifest lists six platforms all unavailable until G3 signing packs exist", () => {
  assertManifestUnavailableUntilPacks("public/releases/manifest.json");
});

test("R03 manifest.example stays unavailable until packs exist", () => {
  assertManifestUnavailableUntilPacks("public/releases/manifest.example.json");
});

test("T13 public/releases has no installer packs while available is false", () => {
  const releasesDir = join(root, "public/releases");
  const blobs = readdirSync(releasesDir).filter((name) => {
    const lower = name.toLowerCase();
    return [...PACK_SUFFIXES].some((suf) => lower.endsWith(suf.toLowerCase()));
  });
  assert.deepEqual(
    blobs,
    [],
    "installer blobs under public/releases must be absent until G3 signed packs land"
  );
});

test("DesktopDownloadPanel wires manifest fetch and guest copy", () => {
  const src = readFileSync(
    join(root, "src/components/DesktopDownloadPanel.tsx"),
    "utf8"
  );
  assert.match(src, /data-testid="desktop-download-panel"/);
  assert.match(src, /manifest\.json/);
  assert.match(src, /\.tplpkg/);
  assert.match(src, /DESKTOP_ARTIFACTS_FALLBACK/);
  assert.match(
    src,
    /available:\s*Boolean\(\s*hit\.available\s*&&\s*hit\.sha256\s*\)/
  );
  const fallbackFalses = [...src.matchAll(/available:\s*false/g)];
  assert.ok(
    fallbackFalses.length >= 6,
    "DESKTOP_ARTIFACTS_FALLBACK must keep six available: false rows"
  );
});

test("Portal honesty triad stays present and distinguishes free vs membership vs unsigned packs", () => {
  const src = readFileSync(
    join(root, "src/components/DesktopDownloadPanel.tsx"),
    "utf8"
  );
  assert.match(src, /data-testid="portal-honesty-triad"/);
  assert.match(src, /本机免费可用/);
  assert.match(src, /会员权益（Mock 可测）/);
  assert.match(src, /签名安装包未开放/);
  assert.match(src, /available:false/);
});
