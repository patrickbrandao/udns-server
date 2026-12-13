// @vitest-environment node
import { readFile } from "node:fs/promises";
import { ESLint } from "eslint";
import tseslint from "typescript-eslint";
import { describe, expect, it } from "vitest";

/**
 * The real configuration without the part that needs types: loading the whole project takes
 * longer than a case may take on a busy machine, and none of the rules tried here reads types.
 * The rules that need them are off here only; `npm run lint` still applies them.
 */
const eslint = new ESLint({
  cwd: process.cwd(),
  overrideConfig: tseslint.configs.disableTypeChecked,
});

/** Rules that the code must never break, tried on code that does not exist. */
async function problems(filePath: string, code: string): Promise<string[]> {
  const [result] = await eslint.lintText(code, { filePath });
  return [...new Set((result?.messages ?? []).map((m) => m.ruleId ?? m.message))];
}

describe("lint", () => {
  const simulated = 'import { simulation } from "../mock/server";\nsimulation.finishWaits();\n';

  it.each([
    ["src/pages/ZonesPage.tsx", simulated],
    ["src/layout/Root.tsx", 'export * from "../mock/state";\n'],
    [
      "src/api/client.ts",
      'import type { State } from "../mock/state.ts";\nexport type S = State;\n',
    ],
    ["src/pages/ZonesPage.tsx", 'export { renderAs } from "../test/render";\n'],
    ["src/pages/zone/drafts.ts", 'import "../../test/setup.ts";\n'],
    ["src/pages/ZonesPage.tsx", 'import "./pages.test";\n'],
    ["src/pages/ZonesPage.tsx", 'import "../main";\n'],
    ["src/pages/ZonesPage.tsx", 'import "./pages.test.js";\n'],
    ["src/pages/ZonesPage.tsx", 'import "./pages.test.jsx";\n'],
    ["src/pages/ZonesPage.tsx", 'import "./pages.test.tsx?raw";\n'],
    ["src/routes.tsx", 'import "./main.js";\n'],
    ["src/routes.tsx", 'import "./main.tsx";\n'],
    ["src/routes.tsx", 'import "./main.mjs";\n'],
    ["src/ui/CopyButton.tsx", 'import "../main.js";\n'],
    ["src/ui/CopyButton.tsx", simulated],
  ])("refuses the simulated data in %s", async (path, code) => {
    expect(await problems(path, code)).toEqual(["@typescript-eslint/no-restricted-imports"]);
  });

  it.each([
    'export const load = () => import("../mock/server");\n',
    'export const all = import.meta.glob("../mock/*.ts");\n',
    'export const all = import.meta["glob"]("../mock/*.ts");\n',
    'export const url = new URL("../mock/server.ts", import.meta.url);\n',
  ])("refuses to load it in another way: %s", async (code) => {
    expect(await problems("src/pages/ZonesPage.tsx", code)).toEqual(["no-restricted-syntax"]);
  });

  it("accepts a name that only looks like theirs", async () => {
    const code = 'import "./domain";\nimport "./latest";\nimport "./main-menu.js";\n';
    expect(await problems("src/pages/ZonesPage.tsx", code)).toEqual([]);
  });

  it("accepts it in the transport as it is", async () => {
    const path = "src/api/transport.ts";
    const source = await readFile(path, "utf8");
    expect(source).toContain("../mock/");
    expect(await problems(path, source)).toEqual([]);
  });

  it.each([
    'export { simulation } from "../mock/server";\n',
    'export * from "../mock/server";\n',
    'export * as mock from "../mock/server";\n',
    'import { simulation } from "../mock/server";\nexport { simulation };\n',
    'import { simulation } from "../mock/server";\nexport default simulation;\n',
    'import { simulation } from "../mock/server";\nexport const other = simulation;\n',
    'import { simulation } from "../mock/server";\nexport function other() {\n  return simulation;\n}\n',
  ])("refuses to hand it on from the transport: %s", async (code) => {
    expect(await problems("src/api/transport.ts", code)).toEqual(["no-restricted-syntax"]);
  });
});

// What the types refuse, and the rules that need types, are in forms.test.ts.
describe("data from other people", () => {
  it.each([
    ["src/ui/Diff.tsx", 'export const A = () => <p dangerouslySetInnerHTML={{ __html: "" }} />;\n'],
    ["src/ui/Diff.tsx", 'export const props = { dangerouslySetInnerHTML: { __html: "" } };\n'],
    ["src/ui/focus.ts", 'document.body.innerHTML = "";\n'],
    ["src/ui/focus.ts", 'document.body.outerHTML = "";\n'],
    ["src/ui/focus.ts", 'document.createElement("iframe").srcdoc = "";\n'],
    ["src/ui/Diff.tsx", 'export const props = { "dangerouslySetInnerHTML": { __html: "" } };\n'],
    ["src/ui/Diff.tsx", 'export const A = () => <iframe srcDoc="x" />;\n'],
    ["src/ui/focus.ts", 'document.body["innerHTML"] = "";\n'],
    ["src/ui/focus.ts", "document.body[`innerHTML`] = '';\n"],
    ["src/ui/focus.ts", 'Object.assign(document.body, { innerHTML: "" });\n'],
    ["src/ui/focus.ts", 'const innerHTML = "";\nObject.assign(document.body, { innerHTML });\n'],
    ["src/ui/focus.ts", 'document.body.setHTMLUnsafe("");\n'],
    ["src/ui/focus.ts", 'export const d = Document.parseHTMLUnsafe("");\n'],
    ["src/ui/focus.ts", 'export const d = new DOMParser().parseFromString("", "text/html");\n'],
    ["src/ui/focus.ts", 'export const f = new Range().createContextualFragment("");\n'],
    ["src/ui/focus.ts", 'document.createElement("iframe").setAttribute("srcdoc", "");\n'],
    ["src/ui/focus.ts", 'document.write("");\n'],
    ["src/ui/focus.ts", 'document.writeln("");\n'],
    ["src/ui/focus.ts", "export const { writeln } = document;\n"],
    ["src/mock/rules.ts", 'document.body.insertAdjacentHTML("beforeend", "");\n'],
  ])("refuses HTML made from text in %s", async (path, code) => {
    expect(await problems(path, code)).toEqual(["no-restricted-syntax"]);
  });

  it.each([
    ["src/ui/focus.ts", 'eval("");\n', "no-eval"],
    ["src/ui/focus.ts", 'window.eval("");\n', "no-eval"],
    ["src/ui/focus.ts", 'globalThis["eval"]("");\n', "no-eval"],
    ["src/ui/focus.ts", "export const run = eval;\n", "no-eval"],
    ["src/ui/focus.ts", 'export const f = new Function("");\n', "no-new-func"],
    ["src/ui/focus.ts", 'export const f = Function("");\n', "no-new-func"],
    ["src/mock/rules.ts", 'eval("");\n', "no-eval"],
    ["src/api/transport.ts", 'export const transport = new Function("");\n', "no-new-func"],
  ])("is never made into code in %s: %s", async (path, code, rule) => {
    expect(await problems(path, code)).toContain(rule);
  });
});
