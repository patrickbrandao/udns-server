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
  "Only src/simulated.tsx may import the simulated data, and nothing but the tests, what is made for them.";

/** What nothing may import but who controls it: the tests and their tools, and the entry point. */
const simulated = {
  // With any extension, as the one of the file once compiled, and the options of Vite after "?".
  regex:
    "(^|/)(mock|test)(/|$)|(\\.test|^\\.{1,2}/(.*/)?(main|simulated))(\\.[cm]?[jt]sx?)?(\\?.*)?$",
  message: simulatedMessage,
};

// What chooses between the server and the simulated data.
const otherTransport = {
  regex: "(^|/)transport(\\.[cm]?[jt]s)?$",
  importNames: ["setTransport"],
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

/** Everything where a page keeps data in the browser after it is closed. */
const storeNames = "/^(localStorage|sessionStorage|indexedDB|caches|cookieStore)$/";
const nonPrefStoreNames = "/^(sessionStorage|indexedDB|caches|cookieStore)$/";

// Tokens and the data of zones never stay in the browser (specs/011). The session is in a cookie
// that only the server writes. Only display preferences in src/ui/preferences.ts may read/write
// localStorage (specs/011, specs/024).
const keptInBrowser = {
  selector: [
    `Identifier[name=${storeNames}]`,
    `Literal[value=${storeNames}]`,
    "MemberExpression[object.name='document'][property.name='cookie']",
  ].join(", "),
  message: "Nothing is kept in the browser: ask the server again.",
};

const keptInBrowserExceptPrefs = {
  selector: [
    `Identifier[name=${nonPrefStoreNames}]`,
    `Literal[value=${nonPrefStoreNames}]`,
    "MemberExpression[object.name='document'][property.name='cookie']",
  ].join(", "),
  message: "Only display preferences in localStorage are allowed here (specs/011, specs/024).",
};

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
    // The pages must not notice the simulated data, and the server does not deliver it. Only its
    // own entry point knows it, besides the tests, which control what it answers.
    files: ["src/**/*.{ts,tsx}"],
    ignores: ["src/mock/**", "src/simulated.tsx", "src/test/**", "src/**/*.test.{ts,tsx}"],
    rules: {
      "@typescript-eslint/no-restricted-imports": [
        "error",
        { patterns: [simulated, otherTransport, exactText] },
      ],
      "no-restricted-syntax": [
        "error",
        dataAsHtml,
        stringAsFunction,
        keptInBrowser,
        ...hiddenImports,
      ],
    },
  },
  {
    // Audited display-only UI preferences (per_page and List|Tree view mode; specs/011, specs/024).
    files: ["src/ui/preferences.ts"],
    rules: {
      "no-restricted-syntax": [
        "error",
        dataAsHtml,
        stringAsFunction,
        keptInBrowserExceptPrefs,
        ...hiddenImports,
      ],
    },
  },
  {
    // What has to hand the exact text to the browser or to the rules of DNS, as a string.
    files: [
      "src/ui/AccountName.tsx",
      "src/ui/CopyButton.tsx",
      "src/ui/DownloadButton.tsx",
      "src/pages/PermissionsMatrix.tsx",
      "src/pages/RecordRulesEditor.tsx",
      "src/pages/TenantPage.tsx",
      "src/pages/UserPage.tsx",
      "src/pages/zone/GeneratePage.tsx",
      "src/pages/zone/RecordDialog.tsx",
      "src/pages/zone/SettingsPage.tsx",
      "src/pages/zone/TransfersPage.tsx",
      "src/pages/groups/GroupSettingsPage.tsx",
      "src/pages/keys/TsigKeyDialogs.tsx",
    ],
    rules: {
      "@typescript-eslint/no-restricted-imports": [
        "error",
        { patterns: [simulated, otherTransport] },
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
