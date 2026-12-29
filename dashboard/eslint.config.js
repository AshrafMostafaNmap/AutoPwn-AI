import js from "@eslint/js";
import jsxA11y from "eslint-plugin-jsx-a11y";
import reactHooks from "eslint-plugin-react-hooks";
import reactRefresh from "eslint-plugin-react-refresh";
import globals from "globals";
import tseslint from "typescript-eslint";

const SECURITY_RULES = {
  "no-restricted-properties": [
    "error",
    { object: "document", property: "cookie", message: "the refresh token is HttpOnly; never read document.cookie" },
  ],
  "no-restricted-syntax": [
    "error",
    { selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']", message: "no raw HTML injection; sanitize and render text" },
  ],
};

export default tseslint.config(
  { ignores: ["dist", "node_modules", "src/shared/api/schema.d.ts"] },
  {
    files: ["src/**/*.{ts,tsx}", "scripts/**/*.{ts,tsx}", "vite.config.ts", "vitest.setup.ts"],
    extends: [js.configs.recommended, ...tseslint.configs.recommended, jsxA11y.flatConfigs.recommended],
    languageOptions: {
      ecmaVersion: 2022,
      globals: { ...globals.browser },
    },
    plugins: {
      "react-hooks": reactHooks,
      "react-refresh": reactRefresh,
    },
    rules: {
      ...reactHooks.configs.recommended.rules,
      // Context + hook + helper live in one file here (a common, fine pattern); the rule only
      // affects dev HMR granularity, not correctness.
      "react-refresh/only-export-components": "off",
      // Tool output and report HTML are untrusted: never inject raw HTML (SECURITY, 03 §5).
      "react/no-danger": "off",
      ...SECURITY_RULES,
    },
  },
  {
    files: ["scripts/**", "vite.config.ts", "vitest.setup.ts"],
    languageOptions: { globals: { ...globals.node } },
  },
  {
    files: ["e2e/**/*.ts", "playwright.config.ts"],
    extends: [js.configs.recommended, ...tseslint.configs.recommended],
    languageOptions: {
      ecmaVersion: 2022,
      globals: { ...globals.node, ...globals.browser },
    },
    rules: {
      ...SECURITY_RULES,
    },
  },
);
