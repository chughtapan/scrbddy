/**
 * Undoing a redaction, end to end: a fixture is rewritten by the real `Redactor` against a
 * real migrated database, then put back by `Restore`, and the result is compared byte for
 * byte with what the file held before. Every database lives beneath a throwaway home
 * directory created for the test, so nothing here can reach the real `$HOME`.
 *
 * The key store is a fixture rather than the live vault. On darwin the live one writes to
 * the developer's login keychain, which a test must never touch; this one seals with the
 * same AES-256-GCM construction and the same context binding, so what these tests exercise
 * is the restore path rather than where a key is kept.
 *
 * Every secret here is synthetic: the shape of an allowed rule, none of the bytes of a
 * working credential.
 */

import { FileSystem, Path } from "@effect/platform"
import { NodeContext, NodeFileSystem, NodePath } from "@effect/platform-node"
import { describe, expect, it } from "@effect/vitest"
import {
  Clock,
  ConfigProvider,
  Context,
  Effect,
  FastCheck,
  Layer,
  Option,
  Ref,
  Schema,
  type Cause,
  type Scope
} from "effect"
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto"
import { Audit, auditLive, type RollbackCandidate } from "../src/Audit.js"
import { databaseLive } from "../src/Database.js"
import { Redactor, redactorLive } from "../src/Redactor.js"
import { Restore, restoreLive, type RestoreOutcome } from "../src/Restore.js"
import { ScanState, scanStateLive } from "../src/ScanState.js"
import { Vault, type SealContext, type Sealed, type VaultBackend } from "../src/Vault.js"
import { VaultUnavailable } from "../src/domain/errors.js"
import { redactionPlaceholder, type Finding, type Redaction } from "../src/domain/findings.js"
import type { SourceKind } from "../src/domain/sources.js"

/** Environment variable the database module resolves its state directory from. */
const HOME_VARIABLE = "HOME"

/** Prefix for the throwaway home directory each test builds its fixtures beneath. */
const HOME_PREFIX = "scrbddy-restore-"

/** Source every fixture redaction is attributed to. */
const SOURCE_ID = "claude-code"

/** Ruleset hash every run in this file is recorded under. */
const RULESET_HASH = "ruleset-a1b2c3d4"

/** Transcripts are rewritten a line at a time. */
const JSONL_KIND: SourceKind = "jsonl"

/** Shell history is rewritten as one unit. */
const TEXT_KIND: SourceKind = "text"

/** Name of the transcript fixture. */
const JSONL_NAME = "session.jsonl"

/** Name of the shell-history fixture. */
const HISTORY_NAME = "shell_history"

/** Name the transcript is moved to when a symlink takes its place. */
const MOVED_NAME = "elsewhere.jsonl"

/** Freshness window redaction is asked to honour, matching the shipped default. */
const FRESHNESS_SECONDS = 60

/** How far fixtures are backdated, so the freshness guard is exercised rather than met. */
const AGE_MS = 60 * 60 * 1000

/** The one rule every fixture secret is shaped like. */
const ANTHROPIC_RULE = "anthropic-api-key"

/** Characters of a secret the recorded hint ends in, used to tell two rows apart. */
const HINT_TAIL_LENGTH = 4

/** Shared, public prefix of the fixture secrets. Carries none of a credential's entropy. */
const KEY_PREFIX = "sk-ant-api03-"

/** A credential-shaped fixture standing in for a production key. */
const PROD_FIXTURE = `${KEY_PREFIX}RmFrZVByb2RWYWx1ZUZvclNjcmJkZHlUZXN0c05vdEFDcmVkZW50aWFs0001`

/** A second fixture of the same rule, distinct in its bytes and in its final four. */
const STAGE_FIXTURE = `${KEY_PREFIX}RmFrZVN0YWdlVmFsdWVGb3JTY3JiZGR5VGVzdHNOb3RBQ3JlZGVudGlhbA0002`

/** The transcript line carrying both fixture secrets at once. */
const TWIN_LINE = `{"role":"assistant","content":"prod ${PROD_FIXTURE} and staging ${STAGE_FIXTURE}"}`

/** Where that line sits in the transcript fixture. */
const TWIN_LINE_NUMBER = 2

/** A transcript whose middle line holds two different secrets of one rule. */
const TWIN_FIXTURE = `${[
  `{"role":"user","content":"which keys are live right now?"}`,
  TWIN_LINE,
  `{"role":"user","content":"thanks, rotating both"}`
].join("\n")}\n`

/** How many times the repeated fixture puts one secret into one unit. */
const REPEATED_SITES = 5

/** A shell history that pastes the same key five times. */
const REPEATED_FIXTURE = `${[
  `export ANTHROPIC_API_KEY=${PROD_FIXTURE}`,
  `curl -H "x-api-key: ${PROD_FIXTURE}" https://api.example.invalid/v1/models`,
  `echo ${PROD_FIXTURE} >> notes.txt`,
  `deploy --key ${PROD_FIXTURE}`,
  `printf '%s\\n' ${PROD_FIXTURE}`
].join("\n")}\n`

/** A transcript holding one secret, used where the second one adds nothing. */
const SINGLE_FIXTURE = `{"role":"user","content":"the key is ${PROD_FIXTURE} keep it safe"}\n`

/** Line opening the generated history, which must survive a restore untouched. */
const LEADING_COMMAND = "git status --short"

/** Line closing the generated history, which must survive a restore untouched. */
const TRAILING_COMMAND = "echo done"

/**
 * The body of an Anthropic-shaped key. Hex keeps the generated value free of newlines and
 * of the brackets a placeholder is built from, so no fixture can collide with its own
 * replacement text.
 */
const GENERATED_KEY_BODY = FastCheck.stringMatching(/^[0-9a-f]{24,48}$/)

/** How many times a generated history repeats its one secret. */
const GENERATED_SITES = FastCheck.integer({ min: 1, max: 6 })

/** How many generated histories one property run works through. */
const GENERATED_RUNS = 8

/** What the file is replaced with once its placeholder is no longer wanted. */
const CLEARED_FIXTURE = `{"role":"user","content":"cleared by hand"}\n`

/** Text a concurrent writer appends mid-swap, so the file grows under the restore. */
const APPENDED_LINE = `{"role":"user","content":"appended by a live session"}\n`

/** Outcome of a candidate that went back where it came from. */
const RESTORED: RestoreOutcome["state"] = "restored"

/** Outcome of a candidate whose file would not be rewritten. */
const REFUSED: RestoreOutcome["state"] = "refused"

/** Outcome of a candidate whose placeholder is no longer in the file. */
const NOT_FOUND: RestoreOutcome["state"] = "not-found"

/** Detail a refused symlink carries. */
const SYMLINK_DETAIL = "path is a symbolic link"

/** Detail a file touched inside the restore's freshness window carries. */
const FRESH_DETAIL = "modified within"

/** Detail a candidate whose placeholder is gone carries. */
const NOT_FOUND_DETAIL = "the file no longer holds this placeholder"

/** Detail a file that grew between the survey and the write carries. */
const MOVED_DETAIL = "the file changed between the survey and the write"

/** Suffix of the temp file an abandoned swap must not leave behind. */
const TEMP_SUFFIX = ".tmp"

/** Cipher the fixture vault seals with, matching the live one. */
const CIPHER = "aes-256-gcm"

/** Key length the cipher requires. */
const KEY_BYTES = 32

/** Nonce length the cipher requires. */
const IV_BYTES = 12

/** How much of the key digest a fingerprint keeps. */
const FINGERPRINT_LENGTH = 16

/** The single epoch every fixture secret is sealed under. */
const TEST_EPOCH = "test-epoch"

/** Backend the fixture vault reports, since it keeps its key in memory rather than a store. */
const TEST_BACKEND: VaultBackend = "file"

const encoder = new TextEncoder()

/**
 * Fingerprints a key the way the live vault does, so a row can be matched to its key
 * without attempting a decrypt.
 *
 * @param key The raw key bytes.
 * @returns A truncated hex digest.
 */
const fingerprintOf = (key: Uint8Array): string =>
  createHash("sha256").update(key).digest("hex").slice(0, FINGERPRINT_LENGTH)

/**
 * Binds ciphertext to the row it belongs to, so a seal opened against another token, path,
 * or rule fails its authentication tag instead of yielding the wrong plaintext.
 *
 * @param context What the seal is bound to.
 * @returns The associated data bytes.
 */
const associatedData = (context: SealContext): Uint8Array =>
  encoder.encode(`${context.token}|${context.path}|${context.rule}|${TEST_EPOCH}`)

/**
 * A vault holding its one epoch key in memory.
 *
 * Sealing and opening are the real AES-256-GCM operations bound to the real context, so a
 * restore that reaches for the wrong row still fails here; only the key store is a stand
 * in, because the live one is the developer's login keychain.
 */
const vaultFixture: Layer.Layer<Vault> = Layer.effect(
  Vault,
  Effect.gen(function* () {
    const held = yield* Ref.make(Option.some(new Uint8Array(randomBytes(KEY_BYTES))))

    const readKey = (keyId: string): Effect.Effect<Option.Option<Uint8Array>> =>
      keyId === TEST_EPOCH ? Ref.get(held) : Effect.succeed(Option.none<Uint8Array>())

    return {
      probe: () => Effect.succeed(TEST_BACKEND),

      currentEpoch: () => Effect.succeed(TEST_EPOCH),

      seal: (secret: string, context: SealContext) =>
        Effect.gen(function* () {
          const key = yield* Ref.get(held)
          if (Option.isNone(key)) {
            return yield* Effect.fail(
              new VaultUnavailable({ backend: TEST_BACKEND, reason: "the epoch key was destroyed" })
            )
          }
          const iv = new Uint8Array(randomBytes(IV_BYTES))
          const cipher = createCipheriv(CIPHER, key.value, iv)
          cipher.setAAD(associatedData(context))
          const ciphertext = Buffer.concat([cipher.update(secret, "utf8"), cipher.final()])
          return {
            ciphertext: new Uint8Array(ciphertext),
            iv,
            tag: new Uint8Array(cipher.getAuthTag()),
            keyId: TEST_EPOCH,
            keyFingerprint: fingerprintOf(key.value)
          }
        }),

      open: (sealed: Sealed, context: SealContext) =>
        Effect.gen(function* () {
          const key = yield* readKey(sealed.keyId)
          if (Option.isNone(key)) {
            return Option.none<string>()
          }
          return yield* Effect.try({
            try: () => {
              const decipher = createDecipheriv(CIPHER, key.value, sealed.iv)
              decipher.setAAD(associatedData(context))
              decipher.setAuthTag(sealed.tag)
              const plain = Buffer.concat([decipher.update(sealed.ciphertext), decipher.final()])
              return Option.some(plain.toString("utf8"))
            },
            catch: () => new Error("authentication failed")
          }).pipe(Effect.catchAll(() => Effect.succeed(Option.none<string>())))
        }),

      hasKey: (keyId: string, keyFingerprint: string) =>
        Effect.map(
          readKey(keyId),
          (key) => Option.isSome(key) && fingerprintOf(key.value) === keyFingerprint
        ),

      destroyEpoch: (keyId: string): Effect.Effect<void> =>
        keyId === TEST_EPOCH ? Ref.set(held, Option.none()) : Effect.void
    }
  })
).pipe(Layer.withSpan("vaultFixture"))

/** Redaction, restore, and the audit trail over one freshly migrated database. */
const restoreStack: Layer.Layer<
  Redactor | Restore | Audit | Vault | ScanState,
  never,
  FileSystem.FileSystem | Path.Path
> = Layer.mergeAll(redactorLive, restoreLive).pipe(
  Layer.provideMerge(
    Layer.mergeAll(auditLive, scanStateLive).pipe(
      Layer.provideMerge(Layer.merge(vaultFixture, databaseLive))
    )
  )
)

/**
 * A filesystem that grows one file at the moment a swap has finished writing its
 * replacement. `commit` chmods the temp file immediately before it re-stats the original,
 * so a change made here lands in exactly the window the move check exists to notice.
 *
 * @param target The file to append to.
 * @returns A filesystem layer that perturbs that file as each swap completes.
 */
const shiftingFileSystem = (target: string): Layer.Layer<FileSystem.FileSystem> =>
  Layer.effect(
    FileSystem.FileSystem,
    Effect.map(
      FileSystem.FileSystem,
      (fs): FileSystem.FileSystem => ({
        ...fs,
        chmod: (path: string, mode: number) =>
          Effect.zipRight(
            fs.chmod(path, mode),
            fs.writeFileString(target, APPENDED_LINE, { flag: "a" })
          )
      })
    )
  ).pipe(Layer.provide(NodeFileSystem.layer))

/** The services one test drives, plus the throwaway home they live beneath. */
interface Stack {
  readonly home: string
  readonly audit: Context.Tag.Service<Audit>
  readonly redactor: Context.Tag.Service<Redactor>
  readonly restore: Context.Tag.Service<Restore>
  readonly vault: Context.Tag.Service<Vault>
}

/**
 * Creates a throwaway home directory, removed when the test scope closes. Every fixture
 * and every database in this file lives beneath one, so no test can reach the real
 * `$HOME`.
 *
 * @returns The absolute path of the temporary home directory.
 */
const temporaryHome = Effect.fn("temporaryHome")(function* () {
  const fs = yield* FileSystem.FileSystem
  return yield* fs.makeTempDirectoryScoped({ prefix: HOME_PREFIX })
})

/**
 * Builds a layer into the enclosing scope with `HOME` resolved to a throwaway directory,
 * so `Database` creates its state directory there. The services stay alive until the test
 * scope closes, and the connection is closed before the directory is removed.
 *
 * @param home The temporary home directory the database is created beneath.
 * @param target The layer to build.
 * @returns The built context.
 */
const buildAt = <A, E>(
  home: string,
  target: Layer.Layer<A, E, FileSystem.FileSystem | Path.Path>
): Effect.Effect<
  Context.Context<A>,
  E,
  FileSystem.FileSystem | Path.Path | Scope.Scope
> =>
  Layer.build(target).pipe(
    Effect.withConfigProvider(ConfigProvider.fromMap(new Map([[HOME_VARIABLE, home]])))
  )

/**
 * Opens redaction and restore over a fresh database beneath a fresh throwaway home.
 *
 * @returns The services and the home directory they were built against.
 */
const openStack = Effect.fn("openStack")(function* () {
  const home = yield* temporaryHome()
  const context = yield* buildAt(home, restoreStack)
  return {
    home,
    audit: Context.get(context, Audit),
    redactor: Context.get(context, Redactor),
    restore: Context.get(context, Restore),
    state: Context.get(context, ScanState),
    vault: Context.get(context, Vault)
  }
})

/**
 * Pushes a file's mtime an hour into the past, so the freshness guard lets it through.
 *
 * @param target The file to backdate.
 * @returns An effect that completes once the timestamps are set.
 */
const backdate = Effect.fn("backdate")(function* (target: string) {
  const fs = yield* FileSystem.FileSystem
  const stamp = new Date((yield* Clock.currentTimeMillis) - AGE_MS)
  yield* fs.utimes(target, stamp, stamp)
})

/**
 * Writes a fixture and backdates it in one step.
 *
 * @param target The file to write.
 * @param text The content to write.
 * @returns An effect that completes once the file is on disk and aged.
 */
const writeAged = Effect.fn("writeAged")(function* (target: string, text: string) {
  const fs = yield* FileSystem.FileSystem
  yield* fs.writeFileString(target, text)
  yield* backdate(target)
})

/**
 * Describes one secret to the redactor as gitleaks would have reported it.
 *
 * @param target The file the secret was found in.
 * @param secret The matched credential.
 * @param line Where in the file it sits.
 * @returns The finding to hand to redaction.
 */
const findingFor = (target: string, secret: string, line: number): Finding => ({
  RuleID: ANTHROPIC_RULE,
  File: target,
  StartLine: line,
  StartColumn: 1,
  EndColumn: 1 + secret.length,
  Match: secret,
  Secret: secret
})

/**
 * Writes a fixture, redacts it for real, and answers what a rollback would be handed.
 *
 * @param input The stack to run against, the file to write, its kind, its content, and the
 * secrets planted in it.
 * @returns What redaction reported and the candidates recorded against that run.
 */
const redactFixture = Effect.fn("redactFixture")(function* (input: {
  readonly stack: Stack
  readonly path: string
  readonly kind: SourceKind
  readonly original: string
  readonly secrets: readonly string[]
}) {
  yield* writeAged(input.path, input.original)
  const runId = yield* input.stack.audit.startRun({
    dryRun: false,
    rulesetHash: RULESET_HASH
  })
  const outcome = yield* input.stack.redactor.redactFile({
    runId,
    path: input.path,
    kind: input.kind,
    sourceId: SOURCE_ID,
    findings: input.secrets.map((secret, index) => findingFor(input.path, secret, index + 1)),
    dryRun: false,
    freshnessSeconds: FRESHNESS_SECONDS
  })
  const candidates = yield* input.stack.audit.rollbackCandidates({ runId })
  return { candidates, outcome }
})

/**
 * The exact text a candidate's site was replaced with.
 *
 * @param candidate The redaction being undone.
 * @returns The placeholder written into the file for it.
 */
const siteOf = (candidate: RollbackCandidate): string =>
  redactionPlaceholder(candidate.rule, candidate.token)

/**
 * Finds the row recorded for one secret. The hint ends in that secret's final four
 * characters, which is what tells two rows of the same rule apart.
 *
 * @param redactions Every row redaction reported.
 * @param secret The credential whose row is wanted.
 * @returns The row describing that secret.
 */
const rowFor = (
  redactions: readonly Redaction[],
  secret: string
): Effect.Effect<Redaction, Cause.NoSuchElementException> =>
  Effect.fromNullable(
    redactions.find((row) => row.hint.endsWith(secret.slice(-HINT_TAIL_LENGTH)))
  )

/**
 * A shell history that repeats one secret a given number of times, between two lines that
 * carry none.
 *
 * @param secret The credential to plant.
 * @param sites How many times to plant it.
 * @returns The fixture content.
 */
const repeatedHistory = (secret: string, sites: number): string => {
  const site = `export ANTHROPIC_API_KEY=${secret}\n`
  return `${LEADING_COMMAND}\n${site.repeat(sites)}${TRAILING_COMMAND}\n`
}

/**
 * Counts non-overlapping occurrences of one string inside another.
 *
 * @param haystack The text to search.
 * @param needle The text to look for.
 * @returns How many times the needle appears.
 */
const occurrences = (haystack: string, needle: string): number =>
  haystack.split(needle).length - 1

/**
 * Asserts two byte sequences hold the same content. `readFile` hands back a Buffer, whose
 * prototype differs from a plain Uint8Array, so comparing sequences keeps the assertion
 * about content rather than class.
 *
 * @param actual The bytes read back.
 * @param expected The bytes they must match.
 */
const expectBytes = (actual: Uint8Array, expected: Uint8Array): void => {
  expect(Array.from(actual)).toEqual(Array.from(expected))
}

/**
 * Asserts an abandoned swap left nothing behind beside the file it gave up on.
 *
 * @param entries What the directory holds.
 */
const expectNoTemporaries = (entries: readonly string[]): void => {
  expect(entries.filter((entry) => entry.endsWith(TEMP_SUFFIX))).toHaveLength(0)
}

// Everything a restore does rests on the site it looks for being that row's and no other
// row's. That is a property of how a placeholder is built, so it is checked over generated
// tokens rather than over the two the fixtures happen to mint.
it.prop(
  "names a site by its token, so two rows of one rule never claim the same text",
  { left: Schema.String, right: Schema.String },
  ({ left, right }) => {
    const leftSite = redactionPlaceholder(ANTHROPIC_RULE, left)
    expect(leftSite).toContain(ANTHROPIC_RULE)
    expect(leftSite).toContain(left)
    expect(leftSite === redactionPlaceholder(ANTHROPIC_RULE, right)).toBe(left === right)
  }
)

describe("a restore that lands", () => {
  it.scopedLive("puts two secrets of one rule back at their own sites", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      const path = yield* Path.Path
      const stack = yield* openStack()
      const target = path.join(stack.home, JSONL_NAME)

      const { candidates, outcome } = yield* redactFixture({
        stack,
        path: target,
        kind: JSONL_KIND,
        original: TWIN_FIXTURE,
        secrets: [PROD_FIXTURE, STAGE_FIXTURE]
      })

      expect(outcome.refusal).toBeUndefined()
      expect(outcome.redactions).toHaveLength(2)
      const prod = yield* rowFor(outcome.redactions, PROD_FIXTURE)
      const stage = yield* rowFor(outcome.redactions, STAGE_FIXTURE)
      expect(prod.line).toBe(TWIN_LINE_NUMBER)
      expect(stage.line).toBe(TWIN_LINE_NUMBER)

      // Two rows of one rule are only separable because each carries its own token. Were
      // the placeholder a function of the rule alone, both sites would read identically
      // and neither secret could be put back where it came from.
      const prodSite = redactionPlaceholder(ANTHROPIC_RULE, prod.token)
      const stageSite = redactionPlaceholder(ANTHROPIC_RULE, stage.token)
      expect(prodSite).not.toEqual(stageSite)

      const redacted = yield* fs.readFileString(target)
      expect(redacted).toEqual(
        TWIN_FIXTURE.replace(PROD_FIXTURE, prodSite).replace(STAGE_FIXTURE, stageSite)
      )

      expect(candidates).toHaveLength(2)
      yield* backdate(target)
      const outcomes = yield* stack.restore.restore({ candidates, freshnessSeconds: FRESHNESS_SECONDS })

      expect(outcomes.map((entry) => entry.state)).toEqual([RESTORED, RESTORED])
      expectBytes(yield* fs.readFile(target), encoder.encode(TWIN_FIXTURE))
      expectNoTemporaries(yield* fs.readDirectory(stack.home))
    }).pipe(Effect.provide(NodeContext.layer))
  )

  it.scopedLive("puts a secret back at every site one unit repeated it across", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      const path = yield* Path.Path
      const stack = yield* openStack()
      const target = path.join(stack.home, HISTORY_NAME)

      const { candidates, outcome } = yield* redactFixture({
        stack,
        path: target,
        kind: TEXT_KIND,
        original: REPEATED_FIXTURE,
        secrets: [PROD_FIXTURE]
      })

      // One secret repeated in one unit is one row carrying one token, so the file holds
      // that single placeholder five times over.
      expect(outcome.redactions).toHaveLength(1)
      expect(candidates).toHaveLength(1)
      const candidate = yield* Effect.fromNullable(candidates[0])
      const redacted = yield* fs.readFileString(target)
      expect(occurrences(redacted, siteOf(candidate))).toBe(REPEATED_SITES)
      expect(redacted.includes(PROD_FIXTURE)).toBe(false)

      yield* backdate(target)
      const outcomes = yield* stack.restore.restore({ candidates, freshnessSeconds: FRESHNESS_SECONDS })

      expect(outcomes.map((entry) => entry.state)).toEqual([RESTORED])
      const restored = yield* fs.readFileString(target)
      expect(occurrences(restored, PROD_FIXTURE)).toBe(REPEATED_SITES)
      expectBytes(yield* fs.readFile(target), encoder.encode(REPEATED_FIXTURE))
    }).pipe(Effect.provide(NodeContext.layer))
  )

  it.scopedLive.prop(
    "returns the file to what it was, however many sites one secret occupied",
    { body: GENERATED_KEY_BODY, sites: GENERATED_SITES },
    ({ body, sites }) =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem
        const path = yield* Path.Path
        const stack = yield* openStack()
        const target = path.join(stack.home, HISTORY_NAME)
        const secret = `${KEY_PREFIX}${body}`
        const original = repeatedHistory(secret, sites)

        const { candidates } = yield* redactFixture({
          stack,
          path: target,
          kind: TEXT_KIND,
          original,
          secrets: [secret]
        })

        expect(candidates).toHaveLength(1)
        const candidate = yield* Effect.fromNullable(candidates[0])
        const redacted = yield* fs.readFileString(target)
        expect(occurrences(redacted, siteOf(candidate))).toBe(sites)
        expect(redacted.includes(secret)).toBe(false)

        yield* backdate(target)
        const outcomes = yield* stack.restore.restore({ candidates, freshnessSeconds: FRESHNESS_SECONDS })

        expect(outcomes.map((entry) => entry.state)).toEqual([RESTORED])
        expectBytes(yield* fs.readFile(target), encoder.encode(original))
      }).pipe(Effect.provide(NodeContext.layer)),
    { fastCheck: { numRuns: GENERATED_RUNS } }
  )
})

describe("a file that is no longer what was redacted", () => {
  it.scopedLive("reports a token whose placeholder is no longer in the file", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      const path = yield* Path.Path
      const stack = yield* openStack()
      const target = path.join(stack.home, JSONL_NAME)

      const { candidates } = yield* redactFixture({
        stack,
        path: target,
        kind: JSONL_KIND,
        original: SINGLE_FIXTURE,
        secrets: [PROD_FIXTURE]
      })
      expect(candidates).toHaveLength(1)

      yield* writeAged(target, CLEARED_FIXTURE)
      const outcomes = yield* stack.restore.restore({ candidates, freshnessSeconds: FRESHNESS_SECONDS })

      const outcome = yield* Effect.fromNullable(outcomes[0])
      expect(outcome.state).toBe(NOT_FOUND)
      expect(outcome.detail).toEqual(NOT_FOUND_DETAIL)
      expect(yield* fs.readFileString(target)).toEqual(CLEARED_FIXTURE)
      expectNoTemporaries(yield* fs.readDirectory(stack.home))
    }).pipe(Effect.provide(NodeContext.layer))
  )

  it.scopedLive("refuses a path that became a symlink after the redaction", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      const path = yield* Path.Path
      const stack = yield* openStack()
      const target = path.join(stack.home, JSONL_NAME)
      const moved = path.join(stack.home, MOVED_NAME)

      const { candidates } = yield* redactFixture({
        stack,
        path: target,
        kind: JSONL_KIND,
        original: SINGLE_FIXTURE,
        secrets: [PROD_FIXTURE]
      })
      const candidate = yield* Effect.fromNullable(candidates[0])

      yield* fs.rename(target, moved)
      yield* fs.symlink(moved, target)
      yield* backdate(moved)

      const outcomes = yield* stack.restore.restore({ candidates, freshnessSeconds: FRESHNESS_SECONDS })

      const outcome = yield* Effect.fromNullable(outcomes[0])
      expect(outcome.state).toBe(REFUSED)
      expect(outcome.detail).toEqual(SYMLINK_DETAIL)
      const linked = yield* fs.readFileString(moved)
      expect(linked).toContain(siteOf(candidate))
      expect(linked.includes(PROD_FIXTURE)).toBe(false)
    }).pipe(Effect.provide(NodeContext.layer))
  )
})

describe("a file changing under the restore", () => {
  it.scopedLive("refuses a file touched inside the freshness window", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      const path = yield* Path.Path
      const stack = yield* openStack()
      const target = path.join(stack.home, JSONL_NAME)

      const { candidates } = yield* redactFixture({
        stack,
        path: target,
        kind: JSONL_KIND,
        original: SINGLE_FIXTURE,
        secrets: [PROD_FIXTURE]
      })
      const candidate = yield* Effect.fromNullable(candidates[0])
      const redacted = yield* fs.readFileString(target)

      // Deliberately not backdated, and no scan-state row is recorded, so the restore
      // cannot tell scrbddy's own write from a live session still flushing. Refusing is
      // the safe reading of that ambiguity.
      const outcomes = yield* stack.restore.restore({ candidates, freshnessSeconds: FRESHNESS_SECONDS })

      const outcome = yield* Effect.fromNullable(outcomes[0])
      expect(outcome.state).toBe(REFUSED)
      expect(outcome.detail).toContain(FRESH_DETAIL)
      expect(yield* fs.readFileString(target)).toEqual(redacted)
      expect(redacted).toContain(siteOf(candidate))
    }).pipe(Effect.provide(NodeContext.layer))
  )

  it.scopedLive(
    "restores a file scrbddy itself just wrote, without waiting out the freshness window",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem
        const path = yield* Path.Path
        const stack = yield* openStack()
        const target = path.join(stack.home, JSONL_NAME)

        const { candidates } = yield* redactFixture({
          stack,
          path: target,
          kind: JSONL_KIND,
          original: SINGLE_FIXTURE,
          secrets: [PROD_FIXTURE]
        })

        // What the scan pipeline does after a redaction: record the post-write state.
        // That row is what lets the restore tell scrbddy's own write from a live one.
        const info = yield* fs.stat(target)
        yield* stack.state.record({
          path: target,
          sourceId: SOURCE_ID,
          mtimeMs: Option.getOrElse(info.mtime, () => new Date(0)).getTime(),
          size: Number(info.size),
          rulesetHash: RULESET_HASH,
          scannedAt: new Date().toISOString()
        })

        // No backdating: a rollback is most wanted in the minute right after the
        // redaction that prompted it, which is exactly when the file is freshest.
        const outcomes = yield* stack.restore.restore({ candidates, freshnessSeconds: FRESHNESS_SECONDS })

        expect(outcomes.map((outcome) => outcome.state)).toEqual(candidates.map(() => RESTORED))
        expect(yield* fs.readFileString(target)).toEqual(SINGLE_FIXTURE)
      }).pipe(Effect.provide(NodeContext.layer))
  )

  it.scopedLive("refuses a file that grew between the survey and the write", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      const path = yield* Path.Path
      const stack = yield* openStack()
      const target = path.join(stack.home, JSONL_NAME)

      const { candidates } = yield* redactFixture({
        stack,
        path: target,
        kind: JSONL_KIND,
        original: SINGLE_FIXTURE,
        secrets: [PROD_FIXTURE]
      })
      const candidate = yield* Effect.fromNullable(candidates[0])
      yield* backdate(target)

      // The same vault, so the secret still opens; only the filesystem differs, and it
      // differs by writing to the target at the instant the swap is about to commit.
      const perturbed = yield* Layer.build(
        restoreLive.pipe(
          Layer.provide(
            Layer.mergeAll(
              Layer.succeed(Vault, stack.vault),
              Layer.succeed(ScanState, stack.state),
              shiftingFileSystem(target),
              NodePath.layer
            )
          )
        )
      )
      const outcomes = yield* Context.get(perturbed, Restore).restore({ candidates, freshnessSeconds: FRESHNESS_SECONDS })

      const outcome = yield* Effect.fromNullable(outcomes[0])
      expect(outcome.state).toBe(REFUSED)
      expect(outcome.detail).toEqual(MOVED_DETAIL)
      const after = yield* fs.readFileString(target)
      expect(after).toContain(siteOf(candidate))
      expect(after.includes(PROD_FIXTURE)).toBe(false)
      expectNoTemporaries(yield* fs.readDirectory(stack.home))
    }).pipe(Effect.provide(NodeContext.layer))
  )
})
