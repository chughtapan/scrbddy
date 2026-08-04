import { plugin as guard } from "eslint-plugin-agent-code-guard"

/**
 * agent-code-guard's recommended preset is the lint floor. Four of its rules
 * are calibrated for general TypeScript and misfire on Effect's own conventions,
 * so they are narrowed rather than followed into unidiomatic code.
 */
export default [
  { ignores: ["dist", "node_modules", ".repos", "migrations"] },
  {
    files: ["**/*.{ts,tsx,mts,cts}"],
    ...guard.configs.recommended
  },
  {
    files: ["**/*.{ts,tsx,mts,cts}"],
    rules: {
      // Layers and services are PascalCase by Effect convention: DatabaseLive,
      // ScanStateLive. Forcing camelCase would make this codebase read unlike
      // every other Effect codebase.
      "@typescript-eslint/naming-convention": [
        "error",
        { selector: "variable", format: ["camelCase", "UPPER_CASE", "PascalCase"] },
        { selector: "typeLike", format: ["PascalCase"] }
      ],
      // `export type T = typeof T.Type` is the documented Effect idiom for pairing
      // a schema with its inferred type. The redeclaration is intentional.
      "@typescript-eslint/no-redeclare": "off",
      // Fires on plain Schema.Struct exports, which are meant to be shared across
      // modules. The rule targets brand constructors; these are not brands.
      "agent-code-guard/no-exported-brand-constructor": "off"
    }
  }
]
