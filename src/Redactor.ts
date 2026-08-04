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
  Random,
  Ref,
  Stream
} from "effect"
import { createHash } from "node:crypto"
import { Audit } from "./Audit.js"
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
 * The platform services a swap needs. Exported because undoing a redaction runs through
 * the same helpers, and they take this rather than reaching for a service themselves.
 */
export interface Deps {
  readonly fs: FileSystem.FileSystem
  readonly paths: Path.Path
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

interface SwapPlan {
  readonly target: string
  readonly temp: string
  readonly mode: number
}

/** Writes one batch of bytes into the temp file a swap is building. */
export type Writer = FileSystem.File["writeAll"]

type Emitter<A, E> = (write: Writer) => Effect.Effect<A, E>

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
const PERMISSION_MASK = 0o7777
const LINE_FEED = 0x0a
const EMPTY_BYTES = new Uint8Array(0)

// `ignoreBOM` keeps a leading U+FEFF in the decoded string; without it the BOM is
// swallowed and a valid file fails the round-trip check below.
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

const bytesEqual = (left: Uint8Array, right: Uint8Array): boolean => {
  if (left.length !== right.length) {
    return false
  }
  for (let index = 0; index < left.length; index += 1) {
    if (left[index] !== right[index]) {
      return false
    }
  }
  return true
}

/**
 * Decodes bytes as UTF-8, or answers none when they are not valid UTF-8.
 *
 * A lossy decode would turn each stray byte into U+FFFD and corrupt the file on write, so
 * validity is established by re-encoding and comparing against the original bytes.
 * Exported because a restore rewrites the same files and owes them the same guarantee.
 *
 * @param bytes The raw bytes of one line or one whole file.
 * @returns The decoded text, or none when the bytes are not valid UTF-8.
 */
export const decodeUtf8 = (bytes: Uint8Array): Option.Option<string> => {
  const text = decoder.decode(bytes)
  return bytesEqual(bytes, encoder.encode(text)) ? Option.some(text) : Option.none()
}

/**
 * Joins byte batches into one buffer.
 *
 * @param parts The batches to join, in order.
 * @returns A single buffer holding every part end to end.
 */
export const concatBytes = (parts: readonly Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0))
  let offset = 0
  for (const part of parts) {
    out.set(part, offset)
    offset += part.length
  }
  return out
}

// Splits on the line-feed byte and keeps it attached, so a line that carries no finding
// is written back exactly as it was read, CRLF and final newline included. The byte 0x0a
// never appears inside a multi-byte UTF-8 sequence, so no character is ever split.
const cutLines = (buffer: Uint8Array): readonly [Uint8Array, readonly Uint8Array[]] => {
  const lines: Uint8Array[] = []
  let start = 0
  for (let index = 0; index < buffer.length; index += 1) {
    if (buffer[index] === LINE_FEED) {
      lines.push(buffer.subarray(start, index + 1))
      start = index + 1
    }
  }
  return [buffer.subarray(start), lines]
}

const splitStep = (
  carry: Uint8Array,
  item: Option.Option<Uint8Array>
): readonly [Uint8Array, readonly Uint8Array[]] => {
  if (Option.isNone(item)) {
    return [EMPTY_BYTES, carry.length === 0 ? [] : [carry]]
  }
  return cutLines(concatBytes([carry, item.value]))
}

/**
 * Streams a file as lines with their terminators attached.
 *
 * One line at a time, never the whole file: peak memory is the longest line, which is
 * half a megabyte across a corpus whose largest transcript is 115 MB. The trailing
 * `Option.none` is the end-of-stream marker that flushes a file lacking a final newline.
 * Exported so a restore reads a file exactly the way redaction wrote it.
 *
 * @param deps The platform filesystem and path services.
 * @param target The absolute path to read.
 * @returns A stream of lines, each still carrying its line feed where it had one.
 */
export const lineStream = (
  deps: Deps,
  target: string
): Stream.Stream<Uint8Array, PlatformError> =>
  deps.fs.stream(target).pipe(
    Stream.map((chunk: Uint8Array) => Option.some(chunk)),
    Stream.concat(Stream.make(Option.none<Uint8Array>())),
    Stream.mapAccum(EMPTY_BYTES, splitStep),
    Stream.flattenIterables
  )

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
 * Reports whether a path is a symbolic link. `readLink` succeeds only on a symlink, so its
 * failure is the negative answer. Exported because every gate that guards a redaction has
 * to guard a restore too: following a link would rewrite a file outside the scanned corpus.
 */
export const isSymlink = Effect.fn("Redactor.isSymlink")(function* (
  deps: Deps,
  target: string
) {
  return yield* deps.fs.readLink(target).pipe(
    Effect.as(true),
    Effect.catchTags({
      BadArgument: () => Effect.succeed(false),
      SystemError: () => Effect.succeed(false)
    })
  )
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
 * Reports whether a file was touched too recently to be safe to rewrite. An absent mtime
 * is treated as fresh: a file whose age cannot be established is one a live session may
 * still be flushing.
 */
export const isFresh = Effect.fn("Redactor.isFresh")(function* (
  info: FileSystem.File.Info,
  freshnessSeconds: number
) {
  const now = yield* Clock.currentTimeMillis
  return Option.match(info.mtime, {
    onNone: () => true,
    onSome: (mtime) => now - mtime.getTime() < freshnessSeconds * 1000
  })
})

const mtimeMillis = (info: FileSystem.File.Info): number =>
  Option.match(info.mtime, { onNone: () => 0, onSome: (mtime) => mtime.getTime() })

const hasMoved = (before: FileSystem.File.Info, after: FileSystem.File.Info): boolean =>
  Number(before.size) !== Number(after.size) || mtimeMillis(before) !== mtimeMillis(after)

const tempPathFor = (deps: Deps, target: string): Effect.Effect<string> =>
  Effect.map(Random.nextIntBetween(0x100000, 0xffffff), (token) =>
    deps.paths.join(
      deps.paths.dirname(target),
      `.${deps.paths.basename(target)}.scrbddy-${token.toString(16)}.tmp`
    )
  )

// The temp is scrbddy's own, created moments earlier under an exclusive flag, so a
// removal that itself fails must not mask the failure that triggered the cleanup.
const discardTemp = (deps: Deps, temp: string) =>
  deps.fs.remove(temp, { force: true }).pipe(Effect.ignore)

// Without a sync of the containing directory the rename is not durable across a power
// loss. It runs after the rename has already committed, so a directory that cannot be
// opened costs durability rather than correctness and is reported rather than raised.
const syncDirectory = (deps: Deps, target: string) =>
  Effect.scoped(
    Effect.flatMap(deps.fs.open(deps.paths.dirname(target), { flag: "r" }), (dir) => dir.sync)
  ).pipe(
    Effect.catchTags({
      BadArgument: (error) => Effect.logWarning(`directory sync skipped: ${error.message}`),
      SystemError: (error) => Effect.logWarning(`directory sync skipped: ${error.message}`)
    })
  )

/**
 * Writes one batch, skipping an empty one.
 *
 * `writeAll` fails with WriteZero on an empty buffer, and empty batches are routine: a
 * read chunk in the middle of a long line completes no line at all.
 *
 * @param write The temp file's writer.
 * @param bytes The batch to write.
 * @returns An effect that completes once the batch is written.
 */
export const writeBytes = (write: Writer, bytes: Uint8Array): Effect.Effect<void, PlatformError> =>
  bytes.length === 0 ? Effect.void : write(bytes)

// Permissions are applied before the sync so the durable copy already carries them;
// `open` alone is filtered by the process umask. Size and mtime are re-read immediately
// before the rename, and a file that moved since the scan is left alone.
const finishSwap = <A, E, E2>(
  deps: Deps,
  plan: SwapPlan,
  before: FileSystem.File.Info,
  emit: Emitter<A, E>,
  isEmpty: (produced: A) => boolean,
  beforeRename: (produced: A) => Effect.Effect<void, E2>,
  file: FileSystem.File
): Effect.Effect<Option.Option<A>, E | E2 | PlatformError> =>
  Effect.gen(function* () {
    const produced = yield* emit((bytes) => file.writeAll(bytes))
    yield* deps.fs.chmod(plan.temp, plan.mode)
    yield* file.sync
    if (isEmpty(produced)) {
      yield* discardTemp(deps, plan.temp)
      return Option.some(produced)
    }
    const after = yield* deps.fs.stat(plan.target)
    if (hasMoved(before, after)) {
      // `beforeRename` has not run yet, and that ordering is the point: a seal taken
      // before this check would store the secrets of a file that is then refused, leaving
      // ciphertext behind for an edit that never happened.
      yield* discardTemp(deps, plan.temp)
      return Option.none<A>()
    }
    // The last step before the plaintext leaves disk. Running it after the rename would
    // open a window in which the secret is gone from the file and no vault row names it,
    // which is exactly the state a crash makes permanent.
    yield* beforeRename(produced)
    yield* deps.fs.rename(plan.temp, plan.target)
    yield* syncDirectory(deps, plan.target)
    return Option.some(produced)
  })

/**
 * Replaces a file with what `emit` writes, atomically: exclusive temp, permissions, fsync
 * of the file, a re-stat that abandons the swap if the target moved since `before` was
 * taken, `beforeRename`, rename, then fsync of the parent directory. Whatever `emit`
 * produced is returned so the caller can record it; `isEmpty` says when the run wrote
 * nothing worth swapping in, which discards the temp and leaves the original untouched.
 * None means the target changed under the run and was left alone.
 *
 * `beforeRename` runs in the one window where the replacement is durable and the original
 * still holds the plaintext, so a step that must not outlive either goes there. It runs
 * only when the swap is actually going to happen, and a failure in it discards the temp
 * and leaves the target untouched.
 *
 * Exported so that undoing a redaction goes through this exact sequence rather than a
 * second implementation of it. The exclusive create sits outside the cleanup deliberately:
 * if `wx` fails the name was already taken by something scrbddy did not write, and removing
 * it would destroy a file this run never touched.
 *
 * @param deps The platform filesystem and path services.
 * @param target The file to replace.
 * @param before The stat taken before the rewrite was planned.
 * @param emit Writes the replacement and answers what it produced.
 * @param isEmpty Whether the run produced nothing worth swapping in.
 * @param beforeRename Runs between the move check and the rename, on the swap path only.
 * @returns What `emit` produced, or none when the target moved and was left alone.
 */
export const commit = Effect.fn("Redactor.commit")(function* <A, E, E2>(
  deps: Deps,
  target: string,
  before: FileSystem.File.Info,
  emit: Emitter<A, E>,
  isEmpty: (produced: A) => boolean,
  beforeRename: (produced: A) => Effect.Effect<void, E2>
) {
  const temp = yield* tempPathFor(deps, target)
  const plan: SwapPlan = { target, temp, mode: before.mode & PERMISSION_MASK }
  return yield* Effect.scoped(
    Effect.flatMap(deps.fs.open(plan.temp, { flag: "wx", mode: plan.mode }), (file) =>
      finishSwap(deps, plan, before, emit, isEmpty, beforeRename, file).pipe(
        Effect.onError(() => discardTemp(deps, plan.temp))
      )
    )
  )
})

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
const promoteAll = (ledger: Ledger, ids: readonly number[]) =>
  Effect.forEach(ids, (id) => ledger.audit.promote(id), { concurrency: 1, discard: true })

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
