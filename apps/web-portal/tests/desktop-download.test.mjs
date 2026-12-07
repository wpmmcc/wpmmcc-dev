import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");

test("R03 manifest lists six platforms all unavailable until G3 signing", () => {
  const raw = readFileSync(join(root, "public/releases/manifest.json"), "utf8");
  const body = JSON.parse(raw);
  assert.equal(Array.isArray(body.artifacts), true);
  assert.equal(body.artifacts.length, 6);
  for (const a of body.artifacts) {
    assert.equal(a.available, false);
    assert.ok(a.id);
    assert.ok(a.filename);
  }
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
});
