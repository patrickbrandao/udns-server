import js from "@eslint/js";
import reactHooks from "eslint-plugin-react-hooks";
import { defineConfig, globalIgnores } from "eslint/config";
import globals from "globals";
import tseslint from "typescript-eslint";

/** Everything of the browser and of React that reads a text as HTML. */
const htmlNames =
  "/^(dangerouslySetInnerHTML|innerHTML|outerHTML|insertAdjacentHTML|srcdoc|setHTMLUnsafe|parseHTMLUnsafe|parseFromString|createContextualFragment|writeln)$/i";

// The name is refused wherever it is written, also in quotes, as a property or to assign it.
const dataAsHtml = {
  selector: [
    `Identifier[name=${htmlNames}]`,
    `JSXIdentifier[name=${htmlNames}]`,
    `Literal[value=${htmlNames}]`,
    `TemplateElement[value.raw=${htmlNames}]`,
    "MemberExpression[object.name='document'][property.name='write']",
  ].join(", "),
  message: "Show data as text, never as HTML.",
};

const simulatedMessage =
  "Only src/api/transport.ts and src/main.tsx may import the simulated data, and nothing but them and the tests, what is made for the tests.";

/** What nothing may import but who controls it: the tests and their tools, and the entry point. */
const simulated = {
  // With any extension, as the one of the file once compiled, and the options of Vite after "?".
  regex: "(^|/)(mock|test)(/|$)|(\\.test|^\\.{1,2}/(.*/)?main)(\\.[cm]?[jt]sx?)?(\\?.*)?$",
  message: simulatedMessage,
};

// Data from other people is shown by <Data>: see src/untrusted.ts. The types keep it off the page
// everywhere else.
const exactText = {
  regex: "(^|/)untrusted(\\.[cm]?[jt]s)?$",
  importNames: ["exact"],
  message: "It gives the text of somebody else as a string: use <Data>, plain(), raw() or keyOf().",
};

// The ways to load a file that the rule about imports does not see.
const hiddenImports = [
  {
    selector: "ImportExpression",
    message: "Use a static import, which the rule about src/mock/ can check.",
  },
  {
    selector: "MetaProperty[meta.name='import']",
    message: "import.meta can load src/mock/ without an import: nothing here needs it.",
  },
];

// Handed to somebody else to call, as in `map(String)`, it is not seen by the rule about what
// becomes a string.
const stringAsFunction = {
  selector: [
    "CallExpression > Identifier.arguments[name='String']",
    "NewExpression > Identifier.arguments[name='String']",
    "VariableDeclarator > Identifier.init[name='String']",
  ].join(", "),
  message: "Call it, as in (x) => String(x): the text of somebody else is refused there.",
};

export default defineConfig([
  globalIgnores(["dist", "coverage", "node_modules"]),
  {
    files: ["**/*.{ts,tsx}"],
    extends: [
      js.configs.recommended,
      tseslint.configs.strictTypeChecked,
      tseslint.configs.stylisticTypeChecked,
      reactHooks.configs.flat.recommended,
    ],
    languageOptions: {
      ecmaVersion: 2023,
      globals: globals.browser,
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
  },
  {
    // Text of records, names and errors comes from other people: it is never read as HTML.
    files: ["src/**/*.{ts,tsx}"],
    rules: {
      "no-restricted-syntax": ["error", dataAsHtml, stringAsFunction],
    },
  },
  {
    // The simulated data goes away in phase F2: the pages must not notice. Only the transport
    // and the entry point know it, besides the tests, which control what it answers.
    files: ["src/**/*.{ts,tsx}"],
    ignores: [
      "src/mock/**",
      "src/api/transport.ts",
      "src/main.tsx",
      "src/test/**",
      "src/**/*.test.{ts,tsx}",
    ],
    rules: {
      "@typescript-eslint/no-restricted-imports": ["error", { patterns: [simulated, exactText] }],
      "no-restricted-syntax": ["error", dataAsHtml, stringAsFunction, ...hiddenImports],
    },
  },
  {
    // What has to hand the exact text to the browser or to the rules of DNS, as a string.
    files: [
      "src/ui/AccountName.tsx",
      "src/ui/CopyButton.tsx",
      "src/pages/UserPage.tsx",
      "src/pages/zone/RecordDialog.tsx",
    ],
    rules: {
      "@typescript-eslint/no-restricted-imports": ["error", { patterns: [simulated] }],
    },
  },
  {
    // The transport knows the simulated data, and must not hand it to who imports the transport.
    files: ["src/api/transport.ts"],
    rules: {
      "no-restricted-syntax": [
        "error",
        dataAsHtml,
        stringAsFunction,
        ...hiddenImports,
        {
          selector: [
            "ExportAllDeclaration",
            "ExportDefaultDeclaration",
            "ExportSpecifier",
            "ExportNamedDeclaration > :not(VariableDeclaration, TSTypeAliasDeclaration)",
            "ExportNamedDeclaration > VariableDeclaration > VariableDeclarator[id.name!='transport']",
          ].join(", "),
          message: "The transport exports only `Transport` and `transport`.",
        },
      ],
    },
  },
  {
    // Text that becomes code: the policy of the page refuses it too, but only when it runs.
    rules: { "no-eval": "error", "no-new-func": "error" },
  },
  {
    // The windows of the browser take any value, and write it without marks.
    files: ["src/**/*.{ts,tsx}"],
    rules: { "no-alert": "error" },
  },
  {
    files: ["**/*.{js,mjs}"],
    extends: [js.configs.recommended],
    languageOptions: {
      ecmaVersion: 2023,
      globals: globals.node,
    },
  },
  {
    // Functions passed to page.evaluate run in the browser.
    files: ["scripts/browser-test.mjs", "scripts/browser/*.mjs"],
    languageOptions: {
      globals: { ...globals.node, ...globals.browser },
    },
  },
]);
