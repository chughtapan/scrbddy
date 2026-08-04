/**
 * In-place redaction of detected secrets. Redaction is irreversible and unbacked,
 * so every refusal gate runs before the first byte of a replacement is produced,
 * and the swap onto the original path is atomic.
 *
 * Each replacement carries a token minted for that one site, so the row recording a
 * redaction names the exact text written into the file rather than a shape every secret
 * under the same rule would share. The secret behind that token is sealed into the vault
 * in the same breath, in the one window where the plaintext is still on disk and the
 * replacement is already durable.
 */

import { FileSystem, Path } from "@effect/platform"
import type { PlatformError } from "@effect/platform/Error"
import { SqlClient, type SqlError } from "@effect/sql"
import {
  Chunk,
  Clock,
  Context,
  Duration,
  Effect,
  Either,
  Layer,
  Match,
  Option,
  Ref,
  Stream
} from "effect"
import { createHash } from "node:crypto"
import { Audit } from "./Audit.js"
import {
  commit,
  concatBytes,
  decodeUtf8,
  isFresh,
  isSymlink,
  lineStream,
  writeBytes,
  type Deps,
  type Emitter,
  type Writer
} from "./FileSwap.js"
import { Vault } from "./Vault.js"
import { RedactionFailure, type VaultUnavailable } from "./domain/errors.js"
import {
  mintToken,
  redactionPlaceholder,
  type Finding,
  type Redaction,
  type RedactionOutcome,
  type RefusalReason
} from "./domain/findings.js"
import type { SourceKind } from "./domain/sources.js"

/**
 * Rewrites matched spans of one file in place, per file kind.
 *
 * A vault or database failure stays in the error channel rather than becoming a per-file
 * refusal. Neither is local to one file: a run that cannot seal would otherwise carry on
 * producing edits nobody can undo, one refusal at a time.
 */
export class Redactor extends Context.Tag("Redactor")<
  Redactor,
  {
    readonly redactFile: (input: {
      readonly runId: number
      readonly path: string
      readonly kind: SourceKind
      readonly sourceId: string
      readonly findings: readonly Finding[]
      readonly dryRun: boolean
      readonly freshnessSeconds: number
    }) => Effect.Effect<
      RedactionOutcome,
      RedactionFailure | SqlError.SqlError | VaultUnavailable
    >
  }
>() {}

interface RedactInput {
  readonly runId: number
  readonly path: string
  readonly kind: SourceKind
  readonly sourceId: string
  readonly findings: readonly Finding[]
  readonly dryRun: boolean
  readonly freshnessSeconds: number
}

/**
 * What sealing needs: the key store, the audit trail, and the connection those two writes
 * share so a vault row and the redaction row naming it land together or not at all.
 */
interface Ledger {
  readonly vault: Context.Tag.Service<Vault>
  readonly audit: Context.Tag.Service<Audit>
  readonly sql: SqlClient.SqlClient
}

// Everything redacting one file can fail with, before the layer narrows the platform
// errors into this module's own type.
type RedactError = PlatformError | RedactionFailure | SqlError.SqlError | VaultUnavailable

interface SecretMatcher {
  readonly secret: string
  readonly rule: string
  readonly secretHash: string
  readonly hint: string
}

// A matcher paired with the placeholder that replaced it in one unit. The placeholder is
// minted per unit rather than per file, so two lines carrying the same secret produce two
// rows with two tokens and a restore knows which site each row describes.
interface AppliedMatcher {
  readonly matcher: SecretMatcher
  readonly token: string
  readonly placeholder: string
}

interface UnitContext {
  readonly path: string
  readonly sourceId: string
  readonly baseLine: number
}

interface UnitResult {
  readonly text: string
  readonly redactions: readonly Redaction[]
  readonly applied: readonly AppliedMatcher[]
}

interface LineUnit {
  readonly bytes: Uint8Array
  readonly redactions: readonly Redaction[]
  readonly applied: readonly AppliedMatcher[]
}

// What one file's rewrite produced: the rows to record, and — carried no further than the
// seal — the plaintext each row's token stands for. Nothing in here is ever logged or put
// in an error message; `~/.scrbddy/log/scan.err.log` is appended to forever and never
// rotated, so one leaked secret there outlives every file this run cleaned.
interface Harvest {
  readonly redactions: readonly Redaction[]
  readonly applied: readonly AppliedMatcher[]
}

/**
 * How long sealed ciphertext stays recoverable. Past this the epoch key is destroyed,
 * which erases the secret everywhere it was copied rather than only in this database.
 */
const VAULT_TTL = Duration.days(30)

const EMPTY_HARVEST: Harvest = { redactions: [], applied: [] }

const MAX_TEXT_BYTES = 8 * 1024 * 1024
const CONTEXT_RADIUS = 40
const HASH_PREFIX_LENGTH = 8
const HINT_TAIL_LENGTH = 4
const MIN_HINTABLE_SECRET_LENGTH = 8

// `ignoreBOM` keeps a leading U+FEFF in the decoded string, so a line re-encoded after a
// redaction is written back carrying the BOM it arrived with.
const decoder = new TextDecoder("utf-8", { ignoreBOM: true })
const encoder = new TextEncoder()

const CREDENTIAL_STORE_NAMES = new Set(["auth.json", ".credentials.json", "mcp-oauth-tokens.json"])
const KEY_EXTENSIONS = new Set([".pem", ".key"])

// Public, non-secret prefixes. The hint is built from this table rather than from the
// secret's own bytes so that an unknown rule can never leak leading characters.
const PROVIDER_PREFIXES = new Map([
  ["anthropic-api-key", "sk-ant-"],
  ["anthropic-admin-api-key", "sk-ant-admin"],
  ["openai-api-key", "sk-"],
  ["github-pat", "ghp_"],
  ["github-fine-grained-pat", "github_pat_"],
  ["github-oauth", "gho_"],
  ["github-app-token", "ghu_"],
  ["gitlab-pat", "glpat-"],
  ["aws-access-token", "AKIA"],
  ["slack-bot-token", "xoxb-"],
  ["slack-user-token", "xoxp-"],
  ["slack-app-token", "xapp-"],
  ["gcp-api-key", "AIza"],
  ["stripe-access-token", "sk_live_"],
  ["sendgrid-api-token", "SG."],
  ["twilio-api-key", "SK"],
  ["npm-access-token", "npm_"],
  ["pypi-upload-token", "pypi-"],
  ["private-key", "-----BEGIN"]
])

const secretHashOf = (secret: string): string =>
  `sha256:${createHash("sha256").update(secret, "utf8").digest("hex").slice(0, HASH_PREFIX_LENGTH)}`

// Enough to recognise the key in a provider console, never enough to reconstruct it.
// A secret too short to spare four characters contributes no tail at all.
const hintFor = (rule: string, secret: string): string => {
  const prefix = PROVIDER_PREFIXES.get(rule) ?? rule
  const tail =
    secret.length > MIN_HINTABLE_SECRET_LENGTH ? secret.slice(-HINT_TAIL_LENGTH) : ""
  return `${prefix}…${tail}`
}

const toMatcher = (finding: Finding): SecretMatcher => ({
  secret: finding.Secret,
  rule: finding.RuleID,
  secretHash: secretHashOf(finding.Secret),
  hint: hintFor(finding.RuleID, finding.Secret)
})

// Deduplicated by secret so one credential reported on many lines yields one matcher, and
// ordered longest-first so a secret contained in another is never cut out from under it.
const uniqueSecrets = (findings: readonly Finding[]): readonly SecretMatcher[] => {
  const bySecret = new Map<string, Finding>()
  for (const finding of findings) {
    if (finding.Secret.length > 0 && !bySecret.has(finding.Secret)) {
      bySecret.set(finding.Secret, finding)
    }
  }
  return Array.from(bySecret.values())
    .map(toMatcher)
    .sort((left, right) => right.secret.length - left.secret.length)
}

// Counts line breaks before an offset without materialising the prefix, which for an
// 8 MB text file would otherwise be copied and split in full.
const newlinesBefore = (text: string, end: number): number => {
  let count = 0
  let cursor = text.indexOf("\n")
  while (cursor !== -1 && cursor < end) {
    count += 1
    cursor = text.indexOf("\n", cursor + 1)
  }
  return count
}

// Matchers are applied to progressively rewritten text, so a placeholder that shared bytes
// with a secret in either direction would let a later matcher cut into text this pass
// inserted. No allowlisted rule matches a charset containing `[`, but widening the
// allowlist is a supported change and this is the check that keeps it safe.
const overlapsAnySecret = (placeholder: string, matchers: readonly SecretMatcher[]): boolean =>
  matchers.some(
    (matcher) => placeholder.includes(matcher.secret) || matcher.secret.includes(placeholder)
  )

// Context is sliced out of the already-redacted text, so the window either side of the
// placeholder can never carry the secret it surrounds — nor any other secret in the unit.
// The token makes the placeholder unique within the unit, so its first occurrence is the
// site; a secret repeated inside one unit shares a token and is anchored at the first.
const toRedaction = (redacted: string, applied: AppliedMatcher, ctx: UnitContext): Redaction => {
  const index = Math.max(0, redacted.indexOf(applied.placeholder))
  return {
    path: ctx.path,
    sourceId: ctx.sourceId,
    line: ctx.baseLine + newlinesBefore(redacted, index),
    rule: applied.matcher.rule,
    secretHash: applied.matcher.secretHash,
    hint: applied.matcher.hint,
    context: redacted.slice(
      Math.max(0, index - CONTEXT_RADIUS),
      index + applied.placeholder.length + CONTEXT_RADIUS
    ),
    token: applied.token
  }
}

// Presence is re-tested against the progressively redacted text, so a secret whose only
// occurrences sat inside a longer secret is not reported as separately redacted. A
// colliding placeholder fails the unit rather than the file, but the caller aborts on it
// either way: nothing has been renamed onto the original path yet.
const redactUnit = (
  original: string,
  matchers: readonly SecretMatcher[],
  ctx: UnitContext
): Either.Either<UnitResult, RedactionFailure> => {
  const applied: AppliedMatcher[] = []
  let text = original
  for (const matcher of matchers) {
    if (!text.includes(matcher.secret)) {
      continue
    }
    const token = mintToken()
    const placeholder = redactionPlaceholder(matcher.rule, token)
    if (overlapsAnySecret(placeholder, matchers)) {
      return Either.left(
        new RedactionFailure({
          path: ctx.path,
          reason: `placeholder for ${matcher.rule} overlaps a detected secret`
        })
      )
    }
    text = text.split(matcher.secret).join(placeholder)
    applied.push({ matcher, token, placeholder })
  }
  return Either.right({
    text,
    redactions: applied.map((entry) => toRedaction(text, entry, ctx)),
    applied
  })
}

const redactLine = (
  bytes: Uint8Array,
  matchers: readonly SecretMatcher[],
  ctx: UnitContext
): Either.Either<LineUnit, RedactionFailure> =>
  Either.map(redactUnit(decoder.decode(bytes), matchers, ctx), (unit) =>
    unit.redactions.length === 0
      ? { bytes, redactions: [], applied: [] }
      : { bytes: encoder.encode(unit.text), redactions: unit.redactions, applied: unit.applied }
  )

const refused = (target: string, reason: RefusalReason, detail: string): RedactionOutcome => ({
  path: target,
  redactions: [],
  refusal: { path: target, reason, detail }
})

const cleanOutcome = (target: string, redactions: readonly Redaction[]): RedactionOutcome => ({
  path: target,
  redactions
})

/**
 * Reports whether a file's credentials are load-bearing, which makes it off limits: a
 * redacted `.env` or credential store breaks the tool that reads it.
 *
 * Local to redaction rather than shared with the restore, because a refused file never
 * produces a row: there is nothing recorded against a credential store to put back.
 *
 * @param deps The platform filesystem and path services.
 * @param target The absolute path being considered.
 * @returns True when the file is a credential store rather than a transcript.
 */
const isFunctionalSecret = (deps: Deps, target: string): boolean => {
  const base = deps.paths.basename(target)
  if (base === ".env" || base.startsWith(".env.")) {
    return true
  }
  return CREDENTIAL_STORE_NAMES.has(base) || KEY_EXTENSIONS.has(deps.paths.extname(target))
}

/**
 * Seals every secret this rewrite removes and records the rows describing them.
 *
 * Sealing is gated on `!dryRun`, and the gate lives here rather than at the call site
 * because `scrbddy install` ends in a full-corpus dry run: a gate one layer up that
 * someone forgets to pass through would vault every credential on the machine while
 * modifying no file at all. A dry run still records its rows, so `--dry-run` reports what
 * it found; it just seals nothing.
 *
 * The vault rows and the redaction rows naming them go in as one transaction. Split
 * across two, a crash between them leaves either ciphertext no row points at or a row
 * promising a rollback the vault cannot serve.
 *
 * @param ledger The vault, the audit trail, and the connection they share.
 * @param input What this file's redaction was asked to do.
 * @param harvest The rows to record and the secrets standing behind them.
 * @returns The ids of the rows inserted, in the order they were recorded.
 */
const sealAndRecord = Effect.fn("Redactor.sealAndRecord")(function* (
  ledger: Ledger,
  input: RedactInput,
  harvest: Harvest
) {
  const sealable = input.dryRun ? [] : harvest.applied
  const now = yield* Clock.currentTimeMillis
  const expiresAt = new Date(now + Duration.toMillis(VAULT_TTL)).toISOString()
  const sealed = yield* Effect.forEach(
    sealable,
    (entry) =>
      Effect.map(
        ledger.vault.seal(entry.matcher.secret, {
          token: entry.token,
          path: input.path,
          rule: entry.matcher.rule
        }),
        (bytes) => ({ token: entry.token, sealed: bytes })
      ),
    { concurrency: 1 }
  )
  return yield* ledger.sql.withTransaction(
    Effect.gen(function* () {
      yield* Effect.forEach(
        sealed,
        (entry) =>
          ledger.audit.sealSecret({ token: entry.token, sealed: entry.sealed, expiresAt }),
        { concurrency: 1, discard: true }
      )
      return yield* Effect.forEach(
        harvest.redactions,
        (row) => ledger.audit.recordPending(input.runId, row, input.dryRun),
        { concurrency: 1 }
      )
    })
  )
})

// Rows go in `pending` and reach `applied` only once the rename has succeeded, so a crash
// between the two over-reports rather than leaving a rewritten file nobody recorded.
const promoteAll = (ledger: Ledger, ids: readonly number[]) => ledger.audit.promote(ids)

// The path taken when nothing is swapped: a dry run, and a whole-file unit that turned out
// to hold no secret. `sealAndRecord` seals nothing in either case. A file with no findings
// skips the transaction entirely rather than opening an empty one per clean file.
const recordOnly = (ledger: Ledger, input: RedactInput, harvest: Harvest) =>
  harvest.redactions.length === 0
    ? Effect.void
    : Effect.flatMap(sealAndRecord(ledger, input, harvest), (ids) => promoteAll(ledger, ids))

// The swap in this module's own vocabulary: a file that moved between the scan and the
// write is a refusal, not a silent pass. The ids come back through a Ref because the seal
// runs inside the swap, where only the produced value crosses the boundary.
const commitRedaction = (
  deps: Deps,
  ledger: Ledger,
  input: RedactInput,
  before: FileSystem.File.Info,
  emit: Emitter<Harvest, PlatformError | RedactionFailure>
): Effect.Effect<RedactionOutcome, RedactError> =>
  Effect.gen(function* () {
    const recorded = yield* Ref.make<readonly number[]>([])
    const swapped = yield* commit(
      deps,
      input.path,
      before,
      emit,
      (harvest) => harvest.redactions.length === 0,
      (harvest) =>
        Effect.flatMap(sealAndRecord(ledger, input, harvest), (ids) => Ref.set(recorded, ids))
    )
    if (Option.isNone(swapped)) {
      return refused(input.path, "io", "file changed between scan and write")
    }
    yield* promoteAll(ledger, yield* Ref.get(recorded))
    return cleanOutcome(input.path, swapped.value.redactions)
  })

// A colliding placeholder fails the chunk before any of its bytes are written. Bytes from
// earlier chunks are already in the temp file, which is discarded on the way out, so the
// original path never sees a partial rewrite.
const flushChunk = (
  chunk: Chunk.Chunk<Either.Either<LineUnit, RedactionFailure>>,
  collected: Ref.Ref<Harvest>,
  write: Writer
): Effect.Effect<void, PlatformError | RedactionFailure> =>
  Effect.gen(function* () {
    const units = yield* Either.all(Chunk.toReadonlyArray(chunk))
    const found = units.flatMap((unit) => unit.redactions)
    const applied = units.flatMap((unit) => unit.applied)
    yield* writeBytes(write, concatBytes(units.map((unit) => unit.bytes)))
    yield* found.length === 0
      ? Effect.void
      : Ref.update(collected, (prev) => ({
          redactions: [...prev.redactions, ...found],
          applied: [...prev.applied, ...applied]
        }))
  })

// Findings are matched against the raw line text. A PEM inside JSON is serialised with
// literal backslash-n, so the parsed string differs from the bytes gitleaks reported and
// a parse-then-replace pass finds nothing.
const streamRedact = (
  deps: Deps,
  input: RedactInput,
  matchers: readonly SecretMatcher[],
  write: Writer
): Effect.Effect<Harvest, PlatformError | RedactionFailure> =>
  Effect.gen(function* () {
    const collected = yield* Ref.make<Harvest>(EMPTY_HARVEST)
    yield* lineStream(deps, input.path).pipe(
      Stream.zipWithIndex,
      Stream.map(([bytes, index]) =>
        redactLine(bytes, matchers, {
          path: input.path,
          sourceId: input.sourceId,
          baseLine: index + 1
        })
      ),
      Stream.runForEachChunk((chunk: Chunk.Chunk<Either.Either<LineUnit, RedactionFailure>>) =>
        flushChunk(chunk, collected, write)
      )
    )
    return yield* Ref.get(collected)
  })

const hasInvalidUtf8 = (deps: Deps, target: string): Effect.Effect<boolean, PlatformError> =>
  lineStream(deps, target).pipe(
    Stream.filter((bytes) => Option.isNone(decodeUtf8(bytes))),
    Stream.runHead,
    Effect.map(Option.isSome)
  )

const redactJsonlFile = (
  deps: Deps,
  ledger: Ledger,
  input: RedactInput,
  info: FileSystem.File.Info,
  matchers: readonly SecretMatcher[]
): Effect.Effect<RedactionOutcome, RedactError> =>
  Effect.gen(function* () {
    if (yield* hasInvalidUtf8(deps, input.path)) {
      return refused(input.path, "non-utf8", "content is not valid UTF-8")
    }
    if (matchers.length === 0) {
      return cleanOutcome(input.path, [])
    }
    if (input.dryRun) {
      const harvest = yield* streamRedact(deps, input, matchers, () => Effect.void)
      yield* recordOnly(ledger, input, harvest)
      return cleanOutcome(input.path, harvest.redactions)
    }
    return yield* commitRedaction(deps, ledger, input, info, (write) =>
      streamRedact(deps, input, matchers, write)
    )
  })

// Whole file, one unit: in plaintext a PEM block spans real newlines, and a
// line-at-a-time pass matches none of them and leaves the key on disk.
const redactTextFile = (
  deps: Deps,
  ledger: Ledger,
  input: RedactInput,
  info: FileSystem.File.Info,
  matchers: readonly SecretMatcher[]
): Effect.Effect<RedactionOutcome, RedactError> =>
  Effect.gen(function* () {
    const size = Number(info.size)
    if (size > MAX_TEXT_BYTES) {
      return refused(
        input.path,
        "oversize",
        `${size} bytes exceeds the ${MAX_TEXT_BYTES} byte limit`
      )
    }
    const decoded = decodeUtf8(yield* deps.fs.readFile(input.path))
    if (Option.isNone(decoded)) {
      return refused(input.path, "non-utf8", "content is not valid UTF-8")
    }
    const unit = yield* redactUnit(decoded.value, matchers, {
      path: input.path,
      sourceId: input.sourceId,
      baseLine: 1
    })
    const harvest: Harvest = { redactions: unit.redactions, applied: unit.applied }
    if (unit.redactions.length === 0 || input.dryRun) {
      yield* recordOnly(ledger, input, harvest)
      return cleanOutcome(input.path, unit.redactions)
    }
    return yield* commitRedaction(deps, ledger, input, info, (write) =>
      Effect.as(writeBytes(write, encoder.encode(unit.text)), harvest)
    )
  })

const redactByKind = (
  deps: Deps,
  ledger: Ledger,
  input: RedactInput,
  info: FileSystem.File.Info,
  matchers: readonly SecretMatcher[]
): Effect.Effect<RedactionOutcome, RedactError> =>
  Match.value(input.kind).pipe(
    Match.when("jsonl", () => redactJsonlFile(deps, ledger, input, info, matchers)),
    Match.when("text", () => redactTextFile(deps, ledger, input, info, matchers)),
    Match.exhaustive
  )

// Every gate runs before a replacement is produced, and each one returns an outcome
// carrying a refusal rather than performing a write.
const runRedaction = Effect.fn("Redactor.redactFile")(function* (
  deps: Deps,
  ledger: Ledger,
  input: RedactInput
) {
  if (yield* isSymlink(deps, input.path)) {
    return refused(input.path, "symlink", "path is a symbolic link")
  }
  const info = yield* deps.fs.stat(input.path)
  if (yield* isFresh(info, input.freshnessSeconds)) {
    return refused(input.path, "fresh", `modified within ${input.freshnessSeconds}s`)
  }
  if (isFunctionalSecret(deps, input.path)) {
    return refused(
      input.path,
      "functional-secret",
      "the credentials in this file are load-bearing"
    )
  }
  return yield* redactByKind(deps, ledger, input, info, uniqueSecrets(input.findings))
})

/**
 * Redactor backed by the platform filesystem, sealing into the vault as it writes.
 *
 * The vault and the database are dependencies of redaction itself rather than of the
 * caller, because the seal has to happen inside the swap: only there is the replacement
 * durable and the plaintext still readable. Every service is captured once here, so the
 * returned method carries no requirements of its own.
 */
export const redactorLive: Layer.Layer<
  Redactor,
  never,
  FileSystem.FileSystem | Path.Path | Vault | Audit | SqlClient.SqlClient
> = Layer.effect(
  Redactor,
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const paths = yield* Path.Path
    const vault = yield* Vault
    const audit = yield* Audit
    const sql = yield* SqlClient.SqlClient
    const deps: Deps = { fs, paths }
    const ledger: Ledger = { vault, audit, sql }
    return {
      redactFile: (input: RedactInput) =>
        runRedaction(deps, ledger, input).pipe(
          Effect.catchTags({
            BadArgument: (error) =>
              new RedactionFailure({ path: input.path, reason: `bad argument: ${error.message}` }),
            SystemError: (error) =>
              new RedactionFailure({ path: input.path, reason: `${error.reason}: ${error.message}` })
          })
        )
    }
  })
).pipe(Layer.withSpan("redactorLive"))
