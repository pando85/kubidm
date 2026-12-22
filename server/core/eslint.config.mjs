import globals from "globals";
import pluginJs from "@eslint/js";

/** @type {import('eslint').Linter.Config[]} */
export default [
  {
    ignores: ["static/external/**", "static/rive/**"],
  },
  pluginJs.configs.recommended,
  {
    files: ["static/**/*.js", "static/**/*.mjs"],
    languageOptions: {
      globals: {
        ...globals.browser,
        Base64: "writeable", // to feed the Base64 class into the global scope
      },
    },
  },
  {
    files: ["tests/**/*.mjs"],
    languageOptions: {
      globals: {
        ...globals.node,
        // Playwright page callbacks are authored in these files but execute in the browser.
        ...globals.browser,
      },
    },
  },
  {
    // The guard in playwright.mjs keeps passkey prompts away from real authenticators.
    files: ["tests/**/*.mjs"],
    ignores: ["tests/guide/playwright.mjs", "tests/guide/playwright.config.mjs", "tests/ui/playwright.config.mjs"],
    rules: {
      "no-restricted-imports": [
        "error",
        {
          paths: ["@playwright/test", "playwright", "playwright-core"].map((name) => ({
            name,
            message: "Import from tests/guide/playwright.mjs, which blocks real passkey prompts.",
          })),
        },
      ],
    },
  },
  {
    files: ["scripts/**/*.mjs"],
    languageOptions: {
      globals: {
        ...globals.node,
      },
    },
  },
];
