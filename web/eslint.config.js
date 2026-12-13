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

// Data from other people is shown by <Data>: see src/untrusted.ts.
const rawOnScreen = {
  selector: [
    ":matches(JSXElement, JSXFragment) > JSXExpressionContainer > CallExpression[callee.name='raw']",
    ":matches(JSXElement, JSXFragment) > JSXExpressionContainer > TemplateLiteral > CallExpression[callee.name='raw']",
    "JSXAttribute[name.name=/^(aria-.+|title|alt|placeholder)$/] > JSXExpressionContainer > CallExpression[callee.name='raw']",
    "JSXAttribute[name.name=/^(aria-.+|title|alt|placeholder)$/] > JSXExpressionContainer > TemplateLiteral > CallExpression[callee.name='raw']",
  ].join(", "),
  message: "Show it with <Data> or plain(): raw() gives the text as somebody else wrote it.",
};

const simulatedMessage =
  "Only src/api/transport.ts and src/main.tsx may import the simulated data, and nothing but them and the tests, what is made for the tests.";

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
      "no-restricted-syntax": ["error", dataAsHtml, rawOnScreen],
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
      "@typescript-eslint/no-restricted-imports": [
        "error",
        {
          patterns: [
            {
              // Also by what knows them: the tests and their tools, and the entry point.
              regex: "(^|/)(mock|test)(/|$)|\\.test(\\.tsx?)?$|^\\.{1,2}/(.*/)?main(\\.tsx)?$",
              message: simulatedMessage,
            },
          ],
        },
      ],
      "no-restricted-syntax": ["error", dataAsHtml, rawOnScreen, ...hiddenImports],
    },
  },
  {
    // The transport knows the simulated data, and must not hand it to who imports the transport.
    files: ["src/api/transport.ts"],
    rules: {
      "no-restricted-syntax": [
        "error",
        dataAsHtml,
        rawOnScreen,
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
