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
    // argv service. bin.ts is the process boundary and the only file allowed to read
    // it. Only the `argv` target is lifted — raw fs, http, fetch, sql, and third-party
    // CLI libraries stay errors in this file like everywhere else.
    files: ["src/bin.ts"],
    rules: {
      "agent-code-guard/prefer-effect-platform": ["error", { disable: ["argv"] }]
    }
  },
  {
    files: ["test/**/*.ts"],
    rules: {
      // `@effect/vitest` spells a property test `it.scoped.prop` / `it.scopedLive.prop`,
      // one spelling per test runtime. The rule's default `propertyCallNames` knows only
      // `it.prop`, so it read every one of this suite's property tests as another example
      // and reported scopes that do state their invariant. The defaults are kept and the
      // four Effect spellings added; the example threshold is untouched, so a scope that
      // really is example-only is still an error.
      "agent-code-guard/no-example-only-tests": [
        "error",
        {
          propertyCallNames: [
            "fc.property",
            "fc.asyncProperty",
            "it.prop",
            "test.prop",
            "it.effect.prop",
            "it.live.prop",
            "it.scoped.prop",
            "it.scopedLive.prop"
          ]
        }
      ],
      // Matches a call against a fixed list of test APIs that `@effect/vitest` is not on,
      // so a file whose every test is `it.effect`/`it.scoped`/`it.scopedLive` reads as
      // having none. It flagged five files holding 70-odd passing tests and cleared the
      // other five only because they happen to also contain a plain `it(...)`. The rule
      // takes no options, and vitest collecting zero tests from a file is a suite failure
      // rather than something a linter has to catch.
      "sonarjs/no-empty-test-file": "off"
    }
  }
]
