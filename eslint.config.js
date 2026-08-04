import { plugin as guard } from "eslint-plugin-agent-code-guard"

/**
 * agent-code-guard's recommended preset is the lint floor. A few of its rules are
 * calibrated for general TypeScript and misfire on Effect's own conventions, so they
 * are narrowed here rather than followed into unidiomatic code. Every narrowing is
 * the smallest one that clears the misfire; none of them turns off a rule wholesale
 * where a real violation could still hide.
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
      // Fires on plain Schema.Struct exports, which are meant to be shared across
      // modules. The rule targets brand constructors; these are not brands.
      // Reported upstream: chughtapan/agent-code-guard#99
      "agent-code-guard/no-exported-brand-constructor": "off",
      // The preset sets `allowInGenericTypeArguments: false`, which is right for
      // `Promise<void>` but wrong here: `Effect.Effect<void, E>` is how Effect spells
      // an operation that succeeds with nothing, and every service interface in this
      // codebase needs it. Allowlisting the one generic keeps `void` an error in a
      // variable, a parameter, a union, and every other generic.
      "@typescript-eslint/no-invalid-void-type": [
        "error",
        { allowAsThisParameter: false, allowInGenericTypeArguments: ["Effect.Effect"] }
      ]
    }
  },
  {
    // `@effect/cli` parses the argument vector but does not source it: `Command.run`
    // returns a function taking argv from its caller, and @effect/platform exposes no
    // argv service. main.ts is the process boundary and the only file allowed to read
    // it. Only the `argv` target is lifted — raw fs, http, fetch, sql, and third-party
    // CLI libraries stay errors in this file like everywhere else.
    files: ["src/main.ts"],
    rules: {
      "agent-code-guard/prefer-effect-platform": ["error", { disable: ["argv"] }]
    }
  }
]
