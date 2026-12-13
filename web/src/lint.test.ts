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

describe("data from other people", () => {
  it.each([
    '<p>{raw("x")}</p>',
    "<p>{`The name ${raw('x')}`}</p>",
    '<p title={raw("x")} />',
    "<p aria-label={`Delete ${raw('x')}`} />",
  ])("is refused on the page without its marks: %s", async (element) => {
    const code = `import { raw } from "../untrusted";\nexport const A = () => ${element};\n`;
    expect(await problems("src/ui/Diff.tsx", code)).toEqual(["no-restricted-syntax"]);
  });

  it("is accepted with them, and where it is not shown", async () => {
    const code =
      'import { plain, raw } from "../untrusted";\n' +
      'export const A = () => <p key={raw("x")} title={plain(`${raw("x")}.`)} />;\n';
    expect(await problems("src/ui/Diff.tsx", code)).toEqual([]);
  });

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
    ["src/mock/rules.ts", 'document.body.insertAdjacentHTML("beforeend", "");\n'],
  ])("refuses HTML made from text in %s", async (path, code) => {
    expect(await problems(path, code)).toEqual(["no-restricted-syntax"]);
  });
});
