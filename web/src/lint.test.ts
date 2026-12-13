// @vitest-environment node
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
  return (result?.messages ?? []).map((m) => m.ruleId ?? m.message);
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
  ])("refuses the simulated data in %s", async (path, code) => {
    expect(await problems(path, code)).toEqual(["@typescript-eslint/no-restricted-imports"]);
  });

  it("refuses to load it later", async () => {
    const code = 'export const load = () => import("../mock/server");\n';
    expect(await problems("src/pages/ZonesPage.tsx", code)).toEqual(["no-restricted-syntax"]);
  });

  it("accepts it in the transport", async () => {
    expect(await problems("src/api/transport.ts", simulated)).toEqual([]);
  });

  it.each([
    ["src/ui/Diff.tsx", 'export const A = () => <p dangerouslySetInnerHTML={{ __html: "" }} />;\n'],
    ["src/ui/Diff.tsx", 'export const props = { dangerouslySetInnerHTML: { __html: "" } };\n'],
    ["src/ui/focus.ts", 'document.body.innerHTML = "";\n'],
    ["src/ui/focus.ts", 'document.body.outerHTML = "";\n'],
    ["src/ui/focus.ts", 'document.createElement("iframe").srcdoc = "";\n'],
    ["src/mock/rules.ts", 'document.body.insertAdjacentHTML("beforeend", "");\n'],
  ])("refuses HTML made from text in %s", async (path, code) => {
    expect(await problems(path, code)).toEqual(["no-restricted-syntax"]);
  });
});
