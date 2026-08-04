/**
 * Redactor tests. Every fixture lives in a scoped temporary directory under the OS
 * temp dir and every database beneath a scoped temporary home, both created and removed
 * through the platform FileSystem, so no test can reach the real $HOME and no fixture
 * outlives the test that made it.
 *
 * The key store is a fixture rather than the live vault, which on darwin would write to
 * the developer's login keychain. It seals with the same AES-256-GCM construction bound to
 * the same context, so what these tests exercise is the rewrite rather than where a key is
 * kept.
 *
 * Every secret here is synthetic: the shape of an allowed rule, none of the bytes of a
 * working credential.
 */

import { FileSystem, Path } from "@effect/platform"
import { SystemError } from "@effect/platform/Error"
import { NodeContext, NodeFileSystem, NodePath } from "@effect/platform-node"
import { expect, it } from "@effect/vitest"
import {
  Clock,
  ConfigProvider,
  Context,
  Effect,
  FastCheck,
  Layer,
  Option,
  Schema,
  type Scope
} from "effect"
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto"
import { Audit, auditLive } from "../src/Audit.js"
import { databaseLive } from "../src/Database.js"
import { Redactor, redactorLive } from "../src/Redactor.js"
import { Vault, type SealContext, type Sealed, type VaultBackend } from "../src/Vault.js"
import { RedactionFailure } from "../src/domain/errors.js"
import {
  mintToken,
  redactionPlaceholder,
  type Finding,
  type RedactionOutcome,
  type RefusalReason
} from "../src/domain/findings.js"
import type { SourceKind } from "../src/domain/sources.js"

const TEMP_PREFIX = "scrbddy-redactor-"
const HOME_PREFIX = "scrbddy-redactor-home-"
const HOME_VARIABLE = "HOME"
const RULESET_HASH = "ruleset-a1b2c3d4"
const SOURCE_ID = "claude-code"
const JSONL_KIND: SourceKind = "jsonl"
const TEXT_KIND: SourceKind = "text"
const JSONL_NAME = "session.jsonl"
const HISTORY_NAME = "shell_history"

// Fixtures are backdated by an hour, so the default freshness window is exercised
// rather than disabled.
const FRESHNESS_SECONDS = 60
const AGE_MS = 60 * 60 * 1000

const ANTHROPIC_RULE = "anthropic-api-key"
const AWS_RULE = "aws-access-token"
const GITHUB_RULE = "github-pat"
const PRIVATE_KEY_RULE = "private-key"

const ANTHROPIC_PREFIX = "sk-ant-"
const HINT_TAIL_LENGTH = 4
const PLACEHOLDER_PREFIX = "[REDACTED:"
const PLACEHOLDER_SEPARATOR = "#"
const PLACEHOLDER_SUFFIX = "]"

const ANTHROPIC_FIXTURE =
  "sk-ant-api03-QmFzZTY0TGlrZUZpbGxlckZvclRlc3RzT25seV8wMTIzNDU2Nzg5QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY"
const AWS_FIXTURE = "AKIAQ7WZ3XN2VBRT5UMC"
const GITHUB_FIXTURE = "ghp_0aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uVwXy"

const PEM_BODY_HEAD = "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu"
const PEM_BLOCK = [
  "-----BEGIN RSA PRIVATE KEY-----",
  PEM_BODY_HEAD,
  "KUpRKfFLfRYC9AIKjbJTWit+CqvjWYzvQwECAwEAAQJAIJLixBy2qpFoS4DSmoEm",
  "-----END RSA PRIVATE KEY-----"
].join("\n")

// The same block as it appears inside a JSONL string: real newlines become the two
// characters backslash and n, which is what gitleaks reports and what must be matched.
const ESCAPED_PEM_BLOCK = PEM_BLOCK.split("\n").join("\\n")

const SYMLINK_REASON: RefusalReason = "symlink"
const FRESH_REASON: RefusalReason = "fresh"
const FUNCTIONAL_SECRET_REASON: RefusalReason = "functional-secret"
const NON_UTF8_REASON: RefusalReason = "non-utf8"
const OVERSIZE_REASON: RefusalReason = "oversize"

const MAX_TEXT_BYTES = 8 * 1024 * 1024
const FILL_BYTE = 0x61
const PERMISSION_BITS = 0o777
const FIXTURE_MODE = 0o600

// `echo ` followed by a lone continuation byte, the metafied form zsh writes into
// .zsh_history. Decoding it lossily would replace each stray byte with U+FFFD.
const METAFIED_BYTES = Uint8Array.from([0x65, 0x63, 0x68, 0x6f, 0x20, 0x83, 0xa0, 0x0a])

const FILLER_LINE_PADDING = 4096
const LONG_LINE_PADDING = 200_000
const FILLER_LINES_BEFORE = 60
const FILLER_LINES_AFTER = 60
const LONG_SECRET_LINE = FILLER_LINES_BEFORE + 1
const SECOND_LINE = 2
const PEM_START_LINE = 3

const PERMISSION_DENIED = "PermissionDenied"

const FUNCTIONAL_SECRET_NAMES = [".env", "auth.json", "deploy.pem"] as const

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

/** Backend the fixture vault reports, since it holds its key in memory rather than a store. */
const TEST_BACKEND: VaultBackend = "file"

/** The fixture vault's key, minted per test process and never written anywhere. */
const TEST_KEY = new Uint8Array(randomBytes(KEY_BYTES))

const encoder = new TextEncoder()

// The body of an Anthropic-shaped key: hex keeps the generated value free of newlines
// and JSON metacharacters, so the fixture line stays well-formed JSONL.
const GENERATED_KEY_BODY = FastCheck.stringMatching(/^[0-9a-f]{24,48}$/)

const transcriptLine = Schema.parseJson(
  Schema.Struct({ role: Schema.String, content: Schema.String })
)

const decodeTranscriptLine = Schema.decodeUnknown(transcriptLine)

/**
 * Fingerprints a key the way the live vault does, so a sealed row names the key that
 * produced it without attempting a decrypt.
 *
 * @param key The raw key bytes.
 * @returns A truncated hex digest.
 */
const fingerprintOf = (key: Uint8Array): string =>
  createHash("sha256").update(key).digest("hex").slice(0, FINGERPRINT_LENGTH)

/**
 * Binds ciphertext to the row it belongs to, exactly as the live vault does.
 *
 * @param context What the seal is bound to.
 * @returns The associated data bytes.
 */
const associatedData = (context: SealContext): Uint8Array =>
  encoder.encode(`${context.token}|${context.path}|${context.rule}|${TEST_EPOCH}`)

/**
 * A vault holding its one epoch key in memory.
 *
 * Real AES-256-GCM rather than a stub that stores its input: these tests write into a real
 * database, and a fake seal would put every fixture secret in it as plaintext — the one
 * thing the audit database exists to avoid.
 */
const vaultFixture: Layer.Layer<Vault> = Layer.succeed(Vault, {
  probe: () => Effect.succeed(TEST_BACKEND),

  currentEpoch: () => Effect.succeed(TEST_EPOCH),

  seal: (secret: string, context: SealContext) =>
    Effect.sync(() => {
      const iv = new Uint8Array(randomBytes(IV_BYTES))
      const cipher = createCipheriv(CIPHER, TEST_KEY, iv)
      cipher.setAAD(associatedData(context))
      const ciphertext = Buffer.concat([cipher.update(secret, "utf8"), cipher.final()])
      return {
        ciphertext: new Uint8Array(ciphertext),
        iv,
        tag: new Uint8Array(cipher.getAuthTag()),
        keyId: TEST_EPOCH,
        keyFingerprint: fingerprintOf(TEST_KEY)
      }
    }),

  open: (sealed: Sealed, context: SealContext) =>
    sealed.keyId === TEST_EPOCH
      ? Effect.try({
          try: () => {
            const decipher = createDecipheriv(CIPHER, TEST_KEY, sealed.iv)
            decipher.setAAD(associatedData(context))
            decipher.setAuthTag(sealed.tag)
            const plain = Buffer.concat([decipher.update(sealed.ciphertext), decipher.final()])
            return Option.some(plain.toString("utf8"))
          },
          catch: () => new Error("authentication failed")
        }).pipe(Effect.catchAll(() => Effect.succeed(Option.none<string>())))
      : Effect.succeed(Option.none<string>()),

  hasKey: (keyId: string, keyFingerprint: string) =>
    Effect.succeed(keyId === TEST_EPOCH && keyFingerprint === fingerprintOf(TEST_KEY)),

  destroyEpoch: () => Effect.void
})

/** Everything a redaction reaches for, over one freshly migrated database. */
type RedactorServices = Redactor | Audit

/**
 * Redaction over the real platform filesystem, the fixture vault, and a real database.
 * The vault and the audit trail are dependencies of redaction itself: sealing happens
 * inside the swap, so neither can be left out of a test that rewrites anything.
 */
const redactorStack: Layer.Layer<
  RedactorServices,
  never,
  FileSystem.FileSystem | Path.Path
> = redactorLive.pipe(
  Layer.provideMerge(auditLive.pipe(Layer.provideMerge(Layer.merge(vaultFixture, databaseLive))))
)

const renameRefused = (from: string, to: string): SystemError =>
  new SystemError({
    reason: "PermissionDenied",
    module: "FileSystem",
    method: "rename",
    pathOrDescriptor: to,
    description: `the test filesystem layer refuses to rename ${from}`
  })

// A filesystem identical to the platform one except that `rename` always fails, which
// is the last step of the atomic swap and the only one that can leave a temp file
// behind after the replacement bytes are already on disk.
const brokenRenameFileSystem = Layer.effect(
  FileSystem.FileSystem,
  Effect.map(
    FileSystem.FileSystem,
    (fs): FileSystem.FileSystem => ({
      ...fs,
      rename: (from: string, to: string) => Effect.fail(renameRefused(from, to))
    })
  )
).pipe(Layer.provide(NodeFileSystem.layer))

/** The same stack, over a filesystem whose rename never succeeds. */
const brokenRenameStack: Layer.Layer<RedactorServices> = redactorStack.pipe(
  Layer.provide(Layer.merge(brokenRenameFileSystem, NodePath.layer))
)

interface RedactRequest {
  readonly path: string
  readonly kind: SourceKind
  readonly findings: readonly Finding[]
  readonly dryRun: boolean
  readonly freshnessSeconds: number
}

const findingFor = (target: string, rule: string, secret: string, line: number): Finding => ({
  RuleID: rule,
  File: target,
  StartLine: line,
  StartColumn: 1,
  EndColumn: 1 + secret.length,
  Match: secret,
  Secret: secret
})

const tempDirectory = Effect.gen(function* () {
  const fs = yield* FileSystem.FileSystem
  return yield* fs.makeTempDirectoryScoped({ prefix: TEMP_PREFIX })
})

/**
 * Creates a throwaway home directory, removed when the test scope closes. Every database
 * in this file lives beneath one, so no test can reach the real `$HOME`.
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
): Effect.Effect<Context.Context<A>, E, FileSystem.FileSystem | Path.Path | Scope.Scope> =>
  Layer.build(target).pipe(
    Effect.withConfigProvider(ConfigProvider.fromMap(new Map([[HOME_VARIABLE, home]])))
  )

/**
 * Opens redaction and the audit trail over a fresh database beneath a fresh throwaway home.
 *
 * @param stack The layer to build, so a test can swap the filesystem beneath it.
 * @returns The services the tests drive.
 */
const openStack = Effect.fn("openStack")(function* (
  stack: Layer.Layer<RedactorServices, never, FileSystem.FileSystem | Path.Path>
) {
  const home = yield* temporaryHome()
  const context = yield* buildAt(home, stack)
  return {
    audit: Context.get(context, Audit),
    redactor: Context.get(context, Redactor)
  }
})

/**
 * Redacts one file against a stack of its own: a throwaway home, a migrated database, and
 * a run row for the findings to be recorded against.
 *
 * @param request What redaction is being asked to do.
 * @returns What the redaction produced.
 */
const redact = Effect.fn("redact")(function* (request: RedactRequest) {
  const { audit, redactor } = yield* openStack(redactorStack)
  const runId = yield* audit.startRun({ dryRun: request.dryRun, rulesetHash: RULESET_HASH })
  return yield* redactor.redactFile({ ...request, runId, sourceId: SOURCE_ID })
})

/**
 * The text written in place of one recorded secret.
 *
 * A placeholder carries a token minted for its own site, so the only way to name the text
 * a redaction wrote is to read the token off the row describing it.
 *
 * @param outcome What the redaction produced.
 * @param rule The rule that matched.
 * @returns The placeholder now in the file, and the row it belongs to.
 */
const soleSite = Effect.fn("soleSite")(function* (outcome: RedactionOutcome, rule: string) {
  const redaction = yield* Effect.fromNullable(outcome.redactions[0])
  return { redaction, placeholder: redactionPlaceholder(rule, redaction.token) }
})

// Pushes mtime an hour into the past so the freshness guard passes, and so the
// scan-to-write mtime comparison has a stable value to compare against.
const backdate = (target: string) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const stamp = new Date((yield* Clock.currentTimeMillis) - AGE_MS)
    yield* fs.utimes(target, stamp, stamp)
  })

const writeAgedString = (target: string, text: string) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    yield* fs.writeFileString(target, text)
    yield* backdate(target)
  })

const writeAgedBytes = (target: string, bytes: Uint8Array) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    yield* fs.writeFile(target, bytes)
    yield* backdate(target)
  })

const expectRefused = (
  outcome: RedactionOutcome,
  target: string,
  reason: RefusalReason
): void => {
  expect(outcome.redactions).toHaveLength(0)
  expect(outcome.refusal).toMatchObject({ path: target, reason })
}

// `readFile` hands back a Buffer, whose prototype differs from a plain Uint8Array;
// comparing byte sequences keeps the assertion about content rather than class.
const expectBytes = (actual: Uint8Array, expected: Uint8Array): void => {
  expect(Array.from(actual)).toEqual(Array.from(expected))
}

const fillerLine = (index: number): string =>
  `{"i":${index},"pad":"${"a".repeat(FILLER_LINE_PADDING)}"}`

const longSecretLine = (): string =>
  `{"i":${LONG_SECRET_LINE},"pad":"${"b".repeat(LONG_LINE_PADDING)}","text":"key ${ANTHROPIC_FIXTURE} here"}`

const streamingFixtureLines = (): readonly string[] => {
  const lines: string[] = []
  for (let index = 1; index <= FILLER_LINES_BEFORE; index += 1) {
    lines.push(fillerLine(index))
  }
  lines.push(longSecretLine())
  for (let index = 1; index <= FILLER_LINES_AFTER; index += 1) {
    lines.push(fillerLine(LONG_SECRET_LINE + index))
  }
  return lines
}

it.prop(
  "every placeholder names the rule that produced it and the token binding its site",
  { rule: Schema.String },
  ({ rule }) => {
    const token = mintToken()
    const placeholder = redactionPlaceholder(rule, token)
    expect(placeholder.startsWith(PLACEHOLDER_PREFIX)).toBe(true)
    expect(placeholder.endsWith(PLACEHOLDER_SUFFIX)).toBe(true)
    expect(placeholder.slice(PLACEHOLDER_PREFIX.length, -PLACEHOLDER_SUFFIX.length)).toEqual(
      `${rule}${PLACEHOLDER_SEPARATOR}${token}`
    )
  }
)

it.scopedLive("refuses a symlink and leaves the file it points at untouched", () =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const directory = yield* tempDirectory
    const real = path.join(directory, JSONL_NAME)
    const link = path.join(directory, "linked.jsonl")
    const original = `{"role":"user","content":"token ${ANTHROPIC_FIXTURE}"}\n`

    yield* writeAgedString(real, original)
    yield* fs.symlink(real, link)

    const outcome = yield* redact({
      path: link,
      kind: JSONL_KIND,
      findings: [findingFor(link, ANTHROPIC_RULE, ANTHROPIC_FIXTURE, 1)],
      dryRun: false,
      freshnessSeconds: FRESHNESS_SECONDS
    })

    expectRefused(outcome, link, SYMLINK_REASON)
    expect(yield* fs.readFileString(real)).toEqual(original)
  }).pipe(Effect.provide(NodeContext.layer))
)

it.scopedLive("refuses a file written inside the freshness window", () =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const directory = yield* tempDirectory
    const target = path.join(directory, JSONL_NAME)
    const original = `{"role":"user","content":"token ${GITHUB_FIXTURE}"}\n`

    // Deliberately not backdated: a live session may still be flushing this file.
    yield* fs.writeFileString(target, original)

    const outcome = yield* redact({
      path: target,
      kind: JSONL_KIND,
      findings: [findingFor(target, GITHUB_RULE, GITHUB_FIXTURE, 1)],
      dryRun: false,
      freshnessSeconds: FRESHNESS_SECONDS
    })

    expectRefused(outcome, target, FRESH_REASON)
    expect(yield* fs.readFileString(target)).toEqual(original)
  }).pipe(Effect.provide(NodeContext.layer))
)

it.scopedLive("refuses files whose credentials are load-bearing", () =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const directory = yield* tempDirectory
    const original = `AWS_ACCESS_KEY_ID=${AWS_FIXTURE}\n`

    for (const name of FUNCTIONAL_SECRET_NAMES) {
      const target = path.join(directory, name)
      yield* writeAgedString(target, original)

      const outcome = yield* redact({
        path: target,
        kind: TEXT_KIND,
        findings: [findingFor(target, AWS_RULE, AWS_FIXTURE, 1)],
        dryRun: false,
        freshnessSeconds: FRESHNESS_SECONDS
      })

      expectRefused(outcome, target, FUNCTIONAL_SECRET_REASON)
      expect(yield* fs.readFileString(target)).toEqual(original)
    }
  }).pipe(Effect.provide(NodeContext.layer))
)

it.scopedLive("refuses a jsonl file that is not valid UTF-8", () =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const directory = yield* tempDirectory
    const target = path.join(directory, JSONL_NAME)

    yield* writeAgedBytes(target, METAFIED_BYTES)

    const outcome = yield* redact({
      path: target,
      kind: JSONL_KIND,
      findings: [findingFor(target, AWS_RULE, AWS_FIXTURE, 1)],
      dryRun: false,
      freshnessSeconds: FRESHNESS_SECONDS
    })

    expectRefused(outcome, target, NON_UTF8_REASON)
    expectBytes(yield* fs.readFile(target), METAFIED_BYTES)
  }).pipe(Effect.provide(NodeContext.layer))
)

it.scopedLive("refuses a text file that is not valid UTF-8", () =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const directory = yield* tempDirectory
    const target = path.join(directory, HISTORY_NAME)

    yield* writeAgedBytes(target, METAFIED_BYTES)

    const outcome = yield* redact({
      path: target,
      kind: TEXT_KIND,
      findings: [findingFor(target, AWS_RULE, AWS_FIXTURE, 1)],
      dryRun: false,
      freshnessSeconds: FRESHNESS_SECONDS
    })

    expectRefused(outcome, target, NON_UTF8_REASON)
    expectBytes(yield* fs.readFile(target), METAFIED_BYTES)
  }).pipe(Effect.provide(NodeContext.layer))
)

it.scopedLive("refuses a text file past the size limit rather than reading it whole", () =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const directory = yield* tempDirectory
    const target = path.join(directory, HISTORY_NAME)

    yield* writeAgedBytes(target, new Uint8Array(MAX_TEXT_BYTES + 1).fill(FILL_BYTE))
    const before = yield* fs.stat(target)

    const outcome = yield* redact({
      path: target,
      kind: TEXT_KIND,
      findings: [findingFor(target, AWS_RULE, AWS_FIXTURE, 1)],
      dryRun: false,
      freshnessSeconds: FRESHNESS_SECONDS
    })

    expectRefused(outcome, target, OVERSIZE_REASON)
    const after = yield* fs.stat(target)
    expect(after.size).toEqual(before.size)
    expect(after.mtime).toEqual(before.mtime)
  }).pipe(Effect.provide(NodeContext.layer))
)

it.scopedLive("jsonl rewrites only the line carrying the finding and keeps its mode", () =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const directory = yield* tempDirectory
    const target = path.join(directory, JSONL_NAME)

    const before = [
      `{"role":"user","content":"hello"}`,
      `{"role":"assistant","content":"use ${ANTHROPIC_FIXTURE} for now"}`,
      `{"role":"user","content":"thanks"}`
    ]
    yield* fs.writeFileString(target, `${before.join("\n")}\n`)
    yield* fs.chmod(target, FIXTURE_MODE)
    yield* backdate(target)

    const outcome = yield* redact({
      path: target,
      kind: JSONL_KIND,
      findings: [findingFor(target, ANTHROPIC_RULE, ANTHROPIC_FIXTURE, SECOND_LINE)],
      dryRun: false,
      freshnessSeconds: FRESHNESS_SECONDS
    })

    expect(outcome.refusal).toBeUndefined()
    const { placeholder, redaction } = yield* soleSite(outcome, ANTHROPIC_RULE)
    expect(redaction.line).toBe(SECOND_LINE)
    expect(redaction.rule).toEqual(ANTHROPIC_RULE)
    expect(redaction.sourceId).toEqual(SOURCE_ID)

    const after = (yield* fs.readFileString(target)).split("\n")
    expect(after).toHaveLength(before.length + 1)
    expect(after[0]).toEqual(before[0])
    expect(after[2]).toEqual(before[2])
    expect(after[1]).toEqual(before[1]?.replace(ANTHROPIC_FIXTURE, placeholder))

    const info = yield* fs.stat(target)
    expect(info.mode & PERMISSION_BITS).toBe(FIXTURE_MODE)
  }).pipe(Effect.provide(NodeContext.layer))
)

it.scopedLive("jsonl streams a fixture larger than one read buffer, changing one line", () =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const directory = yield* tempDirectory
    const target = path.join(directory, JSONL_NAME)
    const before = streamingFixtureLines()

    yield* writeAgedString(target, `${before.join("\n")}\n`)

    const outcome = yield* redact({
      path: target,
      kind: JSONL_KIND,
      findings: [findingFor(target, ANTHROPIC_RULE, ANTHROPIC_FIXTURE, LONG_SECRET_LINE)],
      dryRun: false,
      freshnessSeconds: FRESHNESS_SECONDS
    })

    const { placeholder, redaction } = yield* soleSite(outcome, ANTHROPIC_RULE)
    expect(redaction.line).toBe(LONG_SECRET_LINE)

    const after = (yield* fs.readFileString(target)).split("\n")
    expect(after).toHaveLength(before.length + 1)
    for (let index = 0; index < before.length; index += 1) {
      const expected =
        index + 1 === LONG_SECRET_LINE
          ? before[index]?.replace(ANTHROPIC_FIXTURE, placeholder)
          : before[index]
      expect(after[index]).toEqual(expected)
    }
  }).pipe(Effect.provide(NodeContext.layer))
)

it.scopedLive("jsonl matches the raw line, not the parsed object", () =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const directory = yield* tempDirectory
    const target = path.join(directory, JSONL_NAME)
    const line = `{"role":"user","content":"deploy key ${ESCAPED_PEM_BLOCK} end"}`

    yield* writeAgedString(target, `${line}\n`)

    const outcome = yield* redact({
      path: target,
      kind: JSONL_KIND,
      // The raw escaped form is what gitleaks reports; the parsed string carries real
      // newlines and would match nothing.
      findings: [findingFor(target, PRIVATE_KEY_RULE, ESCAPED_PEM_BLOCK, 1)],
      dryRun: false,
      freshnessSeconds: FRESHNESS_SECONDS
    })

    expect(outcome.redactions).toHaveLength(1)
    const { placeholder } = yield* soleSite(outcome, PRIVATE_KEY_RULE)
    const after = yield* fs.readFileString(target)
    expect(after.includes(PEM_BODY_HEAD)).toBe(false)

    const [rewritten] = after.split("\n")
    const parsed = yield* decodeTranscriptLine(rewritten)
    expect(parsed.content).toEqual(`deploy key ${placeholder} end`)
  }).pipe(Effect.provide(NodeContext.layer))
)

it.scopedLive("text removes a PEM block that spans real newlines", () =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const directory = yield* tempDirectory
    const target = path.join(directory, HISTORY_NAME)
    const before = `git status\ncat <<EOF\n${PEM_BLOCK}\nEOF\necho done\n`

    yield* writeAgedString(target, before)

    const outcome = yield* redact({
      path: target,
      kind: TEXT_KIND,
      findings: [findingFor(target, PRIVATE_KEY_RULE, PEM_BLOCK, PEM_START_LINE)],
      dryRun: false,
      freshnessSeconds: FRESHNESS_SECONDS
    })

    const { placeholder, redaction } = yield* soleSite(outcome, PRIVATE_KEY_RULE)
    expect(redaction.line).toBe(PEM_START_LINE)

    const after = yield* fs.readFileString(target)
    expect(after).toEqual(before.replace(PEM_BLOCK, placeholder))
    expect(after.includes(PEM_BODY_HEAD)).toBe(false)
    expect(after.includes(PEM_BLOCK)).toBe(false)
  }).pipe(Effect.provide(NodeContext.layer))
)

it.scopedLive("a failed swap leaves the original intact and no temp file behind", () =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const directory = yield* tempDirectory
    const target = path.join(directory, JSONL_NAME)
    const before = `{"role":"user","content":"token ${AWS_FIXTURE}"}\n`

    yield* writeAgedString(target, before)

    const { audit, redactor } = yield* openStack(brokenRenameStack)
    const runId = yield* audit.startRun({ dryRun: false, rulesetHash: RULESET_HASH })
    const error = yield* redactor
      .redactFile({
        runId,
        path: target,
        kind: JSONL_KIND,
        sourceId: SOURCE_ID,
        findings: [findingFor(target, AWS_RULE, AWS_FIXTURE, 1)],
        dryRun: false,
        freshnessSeconds: FRESHNESS_SECONDS
      })
      .pipe(Effect.flip)

    expect(error).toBeInstanceOf(RedactionFailure)
    const failure = yield* Effect.fromNullable(
      error._tag === "RedactionFailure" ? error : undefined
    )
    expect(failure.path).toEqual(target)
    expect(failure.reason).toContain(PERMISSION_DENIED)
    expect(yield* fs.readFileString(target)).toEqual(before)
    expect(yield* fs.readDirectory(directory)).toEqual([JSONL_NAME])
  }).pipe(Effect.provide(NodeContext.layer))
)

it.scopedLive("a dry run reports every redaction and writes nothing", () =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const directory = yield* tempDirectory
    const transcript = path.join(directory, JSONL_NAME)
    const history = path.join(directory, HISTORY_NAME)
    const transcriptBefore = `{"role":"user","content":"token ${ANTHROPIC_FIXTURE}"}\n`
    const historyBefore = `export AWS_ACCESS_KEY_ID=${AWS_FIXTURE}\n`

    yield* writeAgedString(transcript, transcriptBefore)
    yield* writeAgedString(history, historyBefore)

    const transcriptOutcome = yield* redact({
      path: transcript,
      kind: JSONL_KIND,
      findings: [findingFor(transcript, ANTHROPIC_RULE, ANTHROPIC_FIXTURE, 1)],
      dryRun: true,
      freshnessSeconds: FRESHNESS_SECONDS
    })
    const historyOutcome = yield* redact({
      path: history,
      kind: TEXT_KIND,
      findings: [findingFor(history, AWS_RULE, AWS_FIXTURE, 1)],
      dryRun: true,
      freshnessSeconds: FRESHNESS_SECONDS
    })

    expect(transcriptOutcome.redactions).toHaveLength(1)
    expect(historyOutcome.redactions).toHaveLength(1)
    expect(yield* fs.readFileString(transcript)).toEqual(transcriptBefore)
    expect(yield* fs.readFileString(history)).toEqual(historyBefore)
    expect(yield* fs.readDirectory(directory)).toHaveLength(2)
  }).pipe(Effect.provide(NodeContext.layer))
)

it.scopedLive("the recorded hint, context and hash never carry the raw secret", () =>
  Effect.gen(function* () {
    const path = yield* Path.Path
    const directory = yield* tempDirectory
    const target = path.join(directory, JSONL_NAME)

    yield* writeAgedString(
      target,
      `{"role":"user","content":"here is ${ANTHROPIC_FIXTURE} keep it safe"}\n`
    )

    const outcome = yield* redact({
      path: target,
      kind: JSONL_KIND,
      findings: [findingFor(target, ANTHROPIC_RULE, ANTHROPIC_FIXTURE, 1)],
      dryRun: false,
      freshnessSeconds: FRESHNESS_SECONDS
    })

    const { placeholder, redaction } = yield* soleSite(outcome, ANTHROPIC_RULE)
    const tail = ANTHROPIC_FIXTURE.slice(-HINT_TAIL_LENGTH)
    const body = ANTHROPIC_FIXTURE.slice(ANTHROPIC_PREFIX.length, -HINT_TAIL_LENGTH)

    expect(redaction.hint).toEqual(`${ANTHROPIC_PREFIX}…${tail}`)
    expect(redaction.hint.includes(body)).toBe(false)
    expect(redaction.context).toContain(placeholder)
    expect(redaction.context.includes(ANTHROPIC_FIXTURE)).toBe(false)
    expect(redaction.context.includes(body)).toBe(false)
    expect(redaction.secretHash.includes(ANTHROPIC_FIXTURE)).toBe(false)
    expect(redaction.secretHash.includes(body)).toBe(false)
  }).pipe(Effect.provide(NodeContext.layer))
)

it.scopedLive.prop(
  "no generated secret survives redaction, on disk or in what is recorded",
  { body: GENERATED_KEY_BODY },
  ({ body }) =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      const path = yield* Path.Path
      const directory = yield* tempDirectory
      const target = path.join(directory, JSONL_NAME)
      const secret = `${ANTHROPIC_PREFIX}api03-${body}`

      yield* writeAgedString(target, `{"role":"user","content":"token ${secret} ok"}\n`)

      const outcome = yield* redact({
        path: target,
        kind: JSONL_KIND,
        findings: [findingFor(target, ANTHROPIC_RULE, secret, 1)],
        dryRun: false,
        freshnessSeconds: FRESHNESS_SECONDS
      })

      const { placeholder, redaction } = yield* soleSite(outcome, ANTHROPIC_RULE)
      const after = yield* fs.readFileString(target)
      expect(after.includes(secret)).toBe(false)
      expect(after).toContain(placeholder)

      expect(redaction.hint.includes(body)).toBe(false)
      expect(redaction.context.includes(secret)).toBe(false)
      expect(redaction.secretHash.includes(body)).toBe(false)
    }).pipe(Effect.provide(NodeContext.layer)),
  { fastCheck: { numRuns: 12 } }
)
