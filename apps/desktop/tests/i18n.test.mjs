import "./ts-loader.mjs";

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const { MESSAGES, translate } = await import("../src/i18n.tsx");

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DESKTOP_SRC_DIR = path.resolve(__dirname, "../src");
const I18N_FILE = path.resolve(DESKTOP_SRC_DIR, "i18n.tsx");

const CJK_RE = /[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\u3001-\u303f\uff01-\uffef]/;
const SOURCE_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs"]);

function collectSourceFiles(dir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectSourceFiles(full));
    } else if (entry.isFile() && SOURCE_EXTS.has(path.extname(entry.name))) {
      results.push(full);
    }
  }
  results.sort();
  return results;
}

function scriptKindFor(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === ".tsx") return ts.ScriptKind.TSX;
  if (ext === ".jsx") return ts.ScriptKind.JSX;
  if (ext === ".js" || ext === ".mjs") return ts.ScriptKind.JS;
  return ts.ScriptKind.TS;
}

test("i18n MESSAGES maintains strict ZH/EN key parity and clean EN translations", () => {
  const zhKeys = Object.keys(MESSAGES.zh).sort();
  const enKeys = Object.keys(MESSAGES.en).sort();

  const missingInEn = zhKeys.filter((k) => !(k in MESSAGES.en));
  const extraInEn = enKeys.filter((k) => !(k in MESSAGES.zh));

  assert.deepStrictEqual(missingInEn, [], `Keys missing in MESSAGES.en: ${missingInEn.join(", ")}`);
  assert.deepStrictEqual(extraInEn, [], `Extra keys in MESSAGES.en: ${extraInEn.join(", ")}`);
  assert.ok(zhKeys.length > 0, "MESSAGES.zh must not be empty");

  for (const key of zhKeys) {
    const zhVal = MESSAGES.zh[key];
    const enVal = MESSAGES.en[key];
    assert.equal(typeof zhVal, "string", `MESSAGES.zh.${key} must be string`);
    assert.equal(typeof enVal, "string", `MESSAGES.en.${key} must be string`);
    assert.ok(zhVal.trim().length > 0, `MESSAGES.zh.${key} must not be empty`);
    assert.ok(enVal.trim().length > 0, `MESSAGES.en.${key} must not be empty`);

    if (key !== "localeSwitchLabel") {
      assert.equal(
        CJK_RE.test(enVal),
        false,
        `MESSAGES.en.${key} must not contain CJK characters: ${enVal}`
      );
    }

    const zhVars = [...zhVal.matchAll(/\{([a-zA-Z0-9_]+)\}/g)].map((m) => m[1]).sort();
    const enVars = [...enVal.matchAll(/\{([a-zA-Z0-9_]+)\}/g)].map((m) => m[1]).sort();
    assert.deepStrictEqual(
      enVars,
      zhVars,
      `Placeholder mismatch for ${key}: zh=[${zhVars.join(",")}] vs en=[${enVars.join(",")}]`
    );
  }

  assert.equal(
    translate("en", "diagExportSummaryMsg", { files: 3, redacted: 2, path: "/a/b.zip" }),
    "Diagnostics exported (3 files, 2 redacted): /a/b.zip"
  );
  assert.equal(
    translate("zh", "diagExportSummaryMsg", { files: 3, redacted: 2, path: "/a/b.zip" }),
    "已导出诊断包（3 个文件，已脱敏 2 处）：/a/b.zip"
  );

  console.log(`I18N_PARITY_OK keys=${zhKeys.length}`);
});

test("desktop src AST contains zero hardcoded CJK literals outside i18n.tsx", () => {
  const files = collectSourceFiles(DESKTOP_SRC_DIR).filter(
    (filePath) => path.resolve(filePath) !== I18N_FILE
  );
  assert.ok(files.length > 0, "Expected TypeScript/JSX files in apps/desktop/src");

  const violations = [];
  for (const filePath of files) {
    const content = fs.readFileSync(filePath, "utf8");
    const sf = ts.createSourceFile(
      filePath,
      content,
      ts.ScriptTarget.Latest,
      true,
      scriptKindFor(filePath)
    );

    const visit = (node) => {
      if (
        ts.isStringLiteral(node) ||
        ts.isNoSubstitutionTemplateLiteral(node) ||
        ts.isTemplateHead(node) ||
        ts.isTemplateMiddle(node) ||
        ts.isTemplateTail(node) ||
        ts.isJsxText(node)
      ) {
        if (CJK_RE.test(node.text)) {
          const { line, character } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
          const rel = path.relative(DESKTOP_SRC_DIR, filePath);
          violations.push(`${rel}:${line + 1}:${character + 1}: ${JSON.stringify(node.text.trim())}`);
        }
      }
      ts.forEachChild(node, visit);
    };

    visit(sf);
  }

  assert.deepStrictEqual(
    violations,
    [],
    `Hardcoded CJK literals found outside i18n.tsx:\n${violations.join("\n")}`
  );
});
