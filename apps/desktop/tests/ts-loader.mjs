import fs from "node:fs";
import { registerHooks } from "node:module";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";

const REGISTERED_KEY = Symbol.for("wpmmcc.desktop.tsLoaderRegistered");

if (!(globalThis)[REGISTERED_KEY]) {
  (globalThis)[REGISTERED_KEY] = true;

  const CANDIDATE_EXTS = [
    "",
    ".ts",
    ".tsx",
    ".mts",
    ".mjs",
    ".js",
    ".jsx",
    "/index.ts",
    "/index.tsx",
    "/index.js",
  ];

  registerHooks({
    resolve(specifier, context, nextResolve) {
      if (
        (specifier.startsWith("./") || specifier.startsWith("../")) &&
        context.parentURL &&
        context.parentURL.startsWith("file:")
      ) {
        const parentDir = path.dirname(fileURLToPath(context.parentURL));
        const basePath = path.resolve(parentDir, specifier);
        for (const ext of CANDIDATE_EXTS) {
          const candidate = basePath + ext;
          try {
            if (fs.statSync(candidate).isFile()) {
              return {
                shortCircuit: true,
                url: pathToFileURL(candidate).href,
              };
            }
          } catch {
            // Try next extension
          }
        }
      }
      return nextResolve(specifier, context);
    },

    load(url, context, nextLoad) {
      if (url.startsWith("file:") && (url.endsWith(".ts") || url.endsWith(".tsx")) && !url.endsWith(".d.ts")) {
        const filename = fileURLToPath(url);
        const source = fs.readFileSync(filename, "utf8");
        const { outputText } = ts.transpileModule(source, {
          fileName: filename,
          compilerOptions: {
            module: ts.ModuleKind.ESNext,
            target: ts.ScriptTarget.ES2022,
            jsx: ts.JsxEmit.ReactJSX,
            esModuleInterop: true,
            isolatedModules: true,
          },
        });
        return {
          shortCircuit: true,
          format: "module",
          source: outputText,
        };
      }
      return nextLoad(url, context);
    },
  });
}
