// @vitest-environment node
import { ESLint } from "eslint";
import ts from "typescript";
import { beforeAll, describe, expect, it } from "vitest";

/*
 * Ways to put the exact text of somebody else on the page, and the ones that are right. Each is
 * a file that does not exist, and that the compiler or ESLint, with the configuration of the
 * project, has to refuse or to accept. All of them are compiled together, once.
 */

/** Wrong ones, with what says so: the number of an error of types, or a rule. */
const refused: [string, string, string][] = [
  ["in the page", "export const A = () => <p>{raw(name)}</p>;", "TS2322"],
  ["in an attribute", "export const A = () => <p title={raw(name)} />;", "TS2322"],
  [
    "in a template, in the page",
    "export const A = () => <p>{`The name ${raw(name)}`}</p>;",
    "@typescript-eslint/restrict-template-expressions",
  ],
  [
    "in a template, in an attribute",
    "export const A = () => <p aria-label={`Delete ${raw(name)}`} />;",
    "@typescript-eslint/restrict-template-expressions",
  ],
  [
    "through a variable",
    "const text = raw(name);\nexport const A = () => <p>{text}</p>;",
    "TS2322",
  ],
  [
    "with another name of the import",
    'import { raw as same } from "./untrusted";\nexport const A = () => <p>{same(name)}</p>;',
    "TS2322",
  ],
  [
    "through the whole module",
    'import * as all from "./untrusted";\nexport const A = () => <p>{all.raw(name)}</p>;',
    "TS2322",
  ],
  ["with a method of strings", "export const A = () => <p>{raw(name).trim()}</p>;", "TS2339"],
  [
    "in one side of a choice",
    'export const A = ({ on }: { on: boolean }) => <p>{on ? raw(name) : "none"}</p>;',
    "TS2322",
  ],
  [
    "after a condition",
    "export const A = ({ on }: { on: boolean }) => <p>{on && raw(name)}</p>;",
    "TS2322",
  ],
  [
    "put together with +",
    'export const A = () => <p>{"The name " + raw(name)}</p>;',
    "@typescript-eslint/restrict-plus-operands",
  ],
  [
    "as a string",
    "export const A = () => <p>{String(raw(name))}</p>;",
    "@typescript-eslint/no-base-to-string",
  ],
  [
    "by its own method",
    "export const A = () => <p>{raw(name).toString()}</p>;",
    "@typescript-eslint/no-base-to-string",
  ],
  [
    "in a list put together",
    'export const A = () => <p>{[raw(name)].join(", ")}</p>;',
    "@typescript-eslint/no-base-to-string",
  ],
  ["in a list", "export const A = () => <p>{[name].map(raw)}</p>;", "TS2322"],
  ["as a key, which is a string", "export const A = () => <p key={raw(name)} />;", "TS2322"],
  ["in the title of the window", "document.title = raw(name);", "TS2322"],
  ["in an error", "export const e = new Error(raw(name));", "TS2769"],
  ["as JSON", "export const A = () => <p>{JSON.stringify(name)}</p>;", "TS2322"],
  ["as JSON, after raw", "export const A = () => <p>{JSON.stringify(raw(name))}</p>;", "TS2322"],
  [
    "as JSON of something with it inside",
    'import type { Zone } from "./api/types";\nexport const A = ({ zone }: { zone: Zone }) => <p>{JSON.stringify([{ zone }])}</p>;',
    "TS2322",
  ],
  [
    "as JSON with another name",
    "const { stringify } = JSON;\nexport const A = () => <p>{stringify({ name }, null, 2)}</p>;",
    "TS2322",
  ],
  [
    "as JSON, with a function that chooses",
    "export const A = () => <p>{JSON.stringify({ name }, (_, value) => value)}</p>;",
    "TS2322",
  ],
  [
    "as JSON, with a list that chooses",
    'export const A = () => <p>{JSON.stringify({ name }, ["name"], "  ")}</p>;',
    "TS2322",
  ],
  [
    "by String, handed to a list",
    "export const A = () => <p>{[name].map(String)}</p>;",
    "no-restricted-syntax",
  ],
  [
    "by String, handed to make a list",
    "export const A = () => <p>{Array.from([name], String)}</p>;",
    "no-restricted-syntax",
  ],
  [
    "by String, handed to make an object",
    "class Shown {\n  constructor(readonly text: (value: unknown) => string) {}\n}\nexport const A = () => <p>{new Shown(String).text(name)}</p>;",
    "no-restricted-syntax",
  ],
  [
    "by String, with another name",
    "const text = String;\nexport const A = () => <p>{text(name)}</p>;",
    "no-restricted-syntax",
  ],
  [
    "in a template without escapes",
    "export const A = () => <p>{String.raw`The name ${name}`}</p>;",
    "TS2322",
  ],
  [
    "as the values of an object, put together",
    'import type { Zone } from "./api/types";\nexport const A = ({ zone }: { zone: Zone }) => <p>{Object.values(zone).join()}</p>;',
    "@typescript-eslint/no-base-to-string",
  ],
  [
    "as the entries of an object, put together",
    'import type { Zone } from "./api/types";\nexport const A = ({ zone }: { zone: Zone }) => <p>{Object.entries(zone).map(([, value]) => value).join()}</p>;',
    "@typescript-eslint/no-base-to-string",
  ],
  ["in a window of the browser", "window.alert(name);", "no-alert"],
  [
    "as the string that only some files may have",
    'import { exact } from "./untrusted";\nexport const A = () => <p>{exact(name)}</p>;',
    "@typescript-eslint/no-restricted-imports",
  ],
  [
    "as that string, with another name",
    'import { exact as text } from "./untrusted.ts";\nexport const A = () => <p>{text(name)}</p>;',
    "@typescript-eslint/no-restricted-imports",
  ],
  [
    "as that string, through the whole module",
    'import * as all from "./untrusted";\nexport const A = () => <p>{all.exact(name)}</p>;',
    "@typescript-eslint/no-restricted-imports",
  ],
  [
    "as that string, handed on",
    'export { exact } from "./untrusted";',
    "@typescript-eslint/no-restricted-imports",
  ],
  ["without any of them", "export const A = () => <p>{name}</p>;", "TS2322"],
];

const accepted: [string, string][] = [
  ["to compare", 'export const same = raw(name) === raw("admin");'],
  [
    "to send back",
    'import { api } from "./api/client";\nexport const go = () => api.login(raw(name), "x");',
  ],
  [
    "in a request with more of them",
    'import type { Change } from "./api/types";\nexport const c: Change = { op: "put", name: raw(name), type: "A", records: [name].map(raw), version: null };',
  ],
  ["as a key", "export const A = () => <p key={keyOf(name)} />;"],
  ["as a key, after raw", 'export const A = () => <p key={keyOf(raw(name), "A")} />;'],
  ["in an address", "export const path = `/users/${addressPart(name)}`;"],
  [
    "to copy",
    'import { CopyButton } from "./ui/CopyButton";\nexport const A = () => <CopyButton what="name" text={name} />;',
  ],
  [
    "in the page, with its marks",
    'import { Data } from "./ui/Data";\nexport const A = () => <p><Data value={joined`${name}.`} /></p>;',
  ],
  ["in an attribute, with its marks", "export const A = () => <p title={plain(name)} />;"],
  [
    "numbers and codes, in every way that a text is not",
    'export const A = () => <p>{[1].map((n) => String(n))}{String.raw`\\d${1}`}{Object.values({ a: 1 }).join()}{JSON.stringify([1], null, "  ")}</p>;',
  ],
  [
    "JSON without any of them",
    'export const A = () => <p>{JSON.stringify({ type: "A", list: [1] })}</p>;',
  ],
];

const header = `import { addressPart, joined, keyOf, plain, raw, untrusted } from "./untrusted";
const name = untrusted("x");
export const used = [addressPart, joined, keyOf, plain, raw, name];
`;

describe("the exact text of somebody else", () => {
  const files = new Map<string, string>();
  const fileOf = (code: string) => {
    const found = [...files].find(([, text]) => text === `${header}${code}\n`);
    if (found === undefined) throw new Error("not a file of this test");
    return found[0];
  };
  let program: ts.Program;
  let eslint: ESLint;

  beforeAll(() => {
    const root = process.cwd();
    for (const [i, [, code]] of [...refused, ...accepted].entries()) {
      files.set(`${root}/src/form${String(i)}.tsx`, `${header}${code}\n`);
    }
    const config = ts.getParsedCommandLineOfConfigFile("tsconfig.json", undefined, {
      ...ts.sys,
      onUnRecoverableConfigFileDiagnostic: ({ messageText }) => {
        throw new Error(ts.flattenDiagnosticMessageText(messageText, "\n"));
      },
    });
    if (config === undefined) throw new Error("no tsconfig.json");
    const host = ts.createCompilerHost(config.options);
    program = ts.createProgram([...files.keys()], config.options, {
      ...host,
      fileExists: (path) => files.has(path) || host.fileExists(path),
      readFile: (path) => files.get(path) ?? host.readFile(path),
      getSourceFile: (path, options, ...rest) => {
        const text = files.get(path);
        return text === undefined
          ? host.getSourceFile(path, options, ...rest)
          : ts.createSourceFile(path, text, options, true);
      },
    });
    eslint = new ESLint({
      overrideConfig: {
        languageOptions: { parserOptions: { projectService: false, programs: [program] } },
      },
    });
    // Compiling takes some seconds, and much longer while other checks use every processor.
  }, 600_000);

  /** The errors of types and the rules broken by one of the files. */
  async function problems(code: string): Promise<string[]> {
    const path = fileOf(code);
    const types = ts.getPreEmitDiagnostics(program, program.getSourceFile(path));
    const [result] = await eslint.lintText(files.get(path) ?? "", { filePath: path });
    return [
      ...new Set([
        ...types.map(({ code: number }) => `TS${String(number)}`),
        ...(result?.messages ?? []).map((m) => m.ruleId ?? m.message),
      ]),
    ];
  }

  it.each(refused)("is refused %s", { timeout: 600_000 }, async (_, code, problem) => {
    expect(await problems(code)).toContain(problem);
  });

  it.each(accepted)("is accepted %s", { timeout: 600_000 }, async (_, code) => {
    expect(await problems(code)).toEqual([]);
  });
});
