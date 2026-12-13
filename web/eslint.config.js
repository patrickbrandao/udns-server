import js from "@eslint/js";
import reactHooks from "eslint-plugin-react-hooks";
import { defineConfig, globalIgnores } from "eslint/config";
import globals from "globals";
import tseslint from "typescript-eslint";

const dataAsHtml = {
  selector: [
    "JSXAttribute[name.name='dangerouslySetInnerHTML']",
    "Property[key.name='dangerouslySetInnerHTML']",
    "MemberExpression[property.name=/^(innerHTML|outerHTML|insertAdjacentHTML|srcdoc)$/]",
  ].join(", "),
  message: "Show data as text, never as HTML.",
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
      "no-restricted-syntax": ["error", dataAsHtml],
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
              regex: "(^|/)mock(/|$)",
              message: "Only src/api/transport.ts and src/main.tsx may import the simulated data.",
            },
          ],
        },
      ],
      "no-restricted-syntax": [
        "error",
        dataAsHtml,
        {
          selector: "ImportExpression",
          message: "Use a static import, which the rule about src/mock/ can check.",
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
