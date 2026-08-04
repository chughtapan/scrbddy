/**
 * In-place redaction of detected secrets. Redaction is irreversible and unbacked,
 * so every refusal gate runs before the first byte of a replacement is produced,
 * and the swap onto the original path is atomic.
 */

import { FileSystem, Path } from "@effect/platform"
import type { PlatformError } from "@effect/platform/Error"
import { Chunk, Clock, Context, Effect, Layer, Match, Option, Random, Ref, Stream } from "effect"
import { createHash } from "node:crypto"
import { RedactionFailure } from "./domain/errors.js"
import { redactionPlaceholder, type Finding, type Redaction, type RedactionOutcome, type RefusalReason  } from "./domain/findings.js"
import type { SourceKind } from "./domain/sources.js"

/** Rewrites matched spans of one file in place, per file kind. */
export class Redactor extends Context.Tag("Redactor")<
  Redactor,
  {
    readonly redactFile: (input: {
      readonly path: string
      readonly kind: SourceKind
      readonly sourceId: string
      readonly findings: readonly Finding[]
      readonly dryRun: boolean
      readonly freshnessSeconds: number
    }) => Effect.Effect<RedactionOutcome, RedactionFailure>
  }
>() {}

interface RedactInput {
  readonly path: string
  readonly kind: SourceKind
  readonly sourceId: string
  readonly findings: readonly Finding[]
  readonly dryRun: boolean
  readonly freshnessSeconds: number
}

interface Deps {
  readonly fs: FileSystem.FileSystem
  readonly paths: Path.Path
}

interface SecretMatcher {
  readonly secret: string
  readonly rule: string
  readonly placeholder: string
  readonly secretHash: string
  readonly hint: string
}

interface UnitContext {
  readonly path: string
  readonly sourceId: string
  readonly baseLine: number
}

interface UnitResult {
  readonly text: string
  readonly redactions: readonly Redaction[]
}

interface LineUnit {
  readonly bytes: Uint8Array
  readonly redactions: readonly Redaction[]
}

interface SwapPlan {
  readonly target: string
  readonly temp: string
  readonly mode: number
}

type Writer = FileSystem.File["writeAll"]

type Emitter = (write: Writer) => Effect.Effect<readonly Redaction[], PlatformError>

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

// A lossy decode would turn each stray byte into U+FFFD and corrupt the file on write,
// so validity is established by re-encoding and comparing against the original bytes.
const decodeUtf8 = (bytes: Uint8Array): Option.Option<string> => {
  const text = decoder.decode(bytes)
  return bytesEqual(bytes, encoder.encode(text)) ? Option.some(text) : Option.none()
}

const concatBytes = (parts: readonly Uint8Array[]): Uint8Array => {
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

// One line at a time, never the whole file: peak memory is the longest line, which is
// half a megabyte across a corpus whose largest transcript is 115 MB. The trailing
// `Option.none` is the end-of-stream marker that flushes a file lacking a final newline.
const lineStream = (deps: Deps, target: string): Stream.Stream<Uint8Array, PlatformError> =>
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
  placeholder: redactionPlaceholder(finding.RuleID),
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

// Two secrets under the same rule share a placeholder, so each applied matcher claims the
// next occurrence rather than every row pointing at the first one.
const nthOccurrence = (text: string, needle: string, ordinal: number): number => {
  let index = text.indexOf(needle)
  for (let seen = 0; seen < ordinal && index !== -1; seen += 1) {
    index = text.indexOf(needle, index + needle.length)
  }
  return index
}

// Context is sliced out of the already-redacted text, so the window either side of the
// placeholder can never carry the secret it surrounds — nor any other secret in the unit.
const toRedaction = (
  redacted: string,
  matcher: SecretMatcher,
  ordinal: number,
  ctx: UnitContext
): Redaction => {
  const index = Math.max(0, nthOccurrence(redacted, matcher.placeholder, ordinal))
  return {
    path: ctx.path,
    sourceId: ctx.sourceId,
    line: ctx.baseLine + newlinesBefore(redacted, index),
    rule: matcher.rule,
    secretHash: matcher.secretHash,
    hint: matcher.hint,
    context: redacted.slice(
      Math.max(0, index - CONTEXT_RADIUS),
      index + matcher.placeholder.length + CONTEXT_RADIUS
    )
  }
}

// Presence is re-tested against the progressively redacted text, so a secret whose only
// occurrences sat inside a longer secret is not reported as separately redacted.
const redactUnit = (
  original: string,
  matchers: readonly SecretMatcher[],
  ctx: UnitContext
): UnitResult => {
  const applied: SecretMatcher[] = []
  let text = original
  for (const matcher of matchers) {
    if (text.includes(matcher.secret)) {
      text = text.split(matcher.secret).join(matcher.placeholder)
      applied.push(matcher)
    }
  }
  const claimed = new Map<string, number>()
  const redactions = applied.map((matcher) => {
    const ordinal = claimed.get(matcher.placeholder) ?? 0
    claimed.set(matcher.placeholder, ordinal + 1)
    return toRedaction(text, matcher, ordinal, ctx)
  })
  return { text, redactions }
}

const redactLine = (
  bytes: Uint8Array,
  matchers: readonly SecretMatcher[],
  ctx: UnitContext
): LineUnit => {
  const unit = redactUnit(decoder.decode(bytes), matchers, ctx)
  if (unit.redactions.length === 0) {
    return { bytes, redactions: [] }
  }
  return { bytes: encoder.encode(unit.text), redactions: unit.redactions }
}

const refused = (target: string, reason: RefusalReason, detail: string): RedactionOutcome => ({
  path: target,
  redactions: [],
  refusal: { path: target, reason, detail }
})

const cleanOutcome = (target: string, redactions: readonly Redaction[]): RedactionOutcome => ({
  path: target,
  redactions
})

// `readLink` succeeds only on a symlink, so its failure is the negative answer.
const isSymlink = (deps: Deps, target: string): Effect.Effect<boolean> =>
  deps.fs.readLink(target).pipe(
    Effect.as(true),
    Effect.catchTags({
      BadArgument: () => Effect.succeed(false),
      SystemError: () => Effect.succeed(false)
    })
  )

const isFunctionalSecret = (deps: Deps, target: string): boolean => {
  const base = deps.paths.basename(target)
  if (base === ".env" || base.startsWith(".env.")) {
    return true
  }
  return CREDENTIAL_STORE_NAMES.has(base) || KEY_EXTENSIONS.has(deps.paths.extname(target))
}

// An absent mtime is treated as fresh: a file whose age cannot be established is one a
// live session may still be flushing.
const isFresh = (info: FileSystem.File.Info, freshnessSeconds: number): Effect.Effect<boolean> =>
  Effect.map(Clock.currentTimeMillis, (now) =>
    Option.match(info.mtime, {
      onNone: () => true,
      onSome: (mtime) => now - mtime.getTime() < freshnessSeconds * 1000
    })
  )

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

// `writeAll` fails with WriteZero on an empty buffer, and empty batches are routine: a
// read chunk in the middle of a long line completes no line at all.
const writeBytes = (write: Writer, bytes: Uint8Array) =>
  bytes.length === 0 ? Effect.void : write(bytes)

// Permissions are applied before the sync so the durable copy already carries them;
// `open` alone is filtered by the process umask. Size and mtime are re-read immediately
// before the rename, and a file that moved since the scan is left alone.
const finishSwap = (
  deps: Deps,
  plan: SwapPlan,
  before: FileSystem.File.Info,
  emit: Emitter,
  file: FileSystem.File
): Effect.Effect<RedactionOutcome, PlatformError> =>
  Effect.gen(function* () {
    const redactions = yield* emit((bytes) => file.writeAll(bytes))
    yield* deps.fs.chmod(plan.temp, plan.mode)
    yield* file.sync
    if (redactions.length === 0) {
      yield* discardTemp(deps, plan.temp)
      return cleanOutcome(plan.target, [])
    }
    const after = yield* deps.fs.stat(plan.target)
    if (hasMoved(before, after)) {
      yield* discardTemp(deps, plan.temp)
      return refused(plan.target, "io", "file changed between scan and write")
    }
    yield* deps.fs.rename(plan.temp, plan.target)
    yield* syncDirectory(deps, plan.target)
    return cleanOutcome(plan.target, redactions)
  })

// The exclusive create sits outside the cleanup deliberately: if `wx` fails the name was
// already taken by something scrbddy did not write, and removing it would destroy a file
// this run never touched.
const commit = (
  deps: Deps,
  target: string,
  before: FileSystem.File.Info,
  emit: Emitter
): Effect.Effect<RedactionOutcome, PlatformError> =>
  Effect.gen(function* () {
    const temp = yield* tempPathFor(deps, target)
    const plan: SwapPlan = { target, temp, mode: before.mode & PERMISSION_MASK }
    return yield* Effect.scoped(
      Effect.flatMap(deps.fs.open(plan.temp, { flag: "wx", mode: plan.mode }), (file) =>
        finishSwap(deps, plan, before, emit, file).pipe(
          Effect.onError(() => discardTemp(deps, plan.temp))
        )
      )
    )
  })

const flushChunk = (
  chunk: Chunk.Chunk<LineUnit>,
  collected: Ref.Ref<readonly Redaction[]>,
  write: Writer
) => {
  const units = Chunk.toReadonlyArray(chunk)
  const found = units.flatMap((unit) => unit.redactions)
  return Effect.zipRight(
    writeBytes(write, concatBytes(units.map((unit) => unit.bytes))),
    found.length === 0 ? Effect.void : Ref.update(collected, (prev) => [...prev, ...found])
  )
}

// Findings are matched against the raw line text. A PEM inside JSON is serialised with
// literal backslash-n, so the parsed string differs from the bytes gitleaks reported and
// a parse-then-replace pass finds nothing.
const streamRedact = (
  deps: Deps,
  input: RedactInput,
  matchers: readonly SecretMatcher[],
  write: Writer
): Effect.Effect<readonly Redaction[], PlatformError> =>
  Effect.gen(function* () {
    const collected = yield* Ref.make<readonly Redaction[]>([])
    yield* lineStream(deps, input.path).pipe(
      Stream.zipWithIndex,
      Stream.map(([bytes, index]) =>
        redactLine(bytes, matchers, {
          path: input.path,
          sourceId: input.sourceId,
          baseLine: index + 1
        })
      ),
      Stream.runForEachChunk((chunk: Chunk.Chunk<LineUnit>) => flushChunk(chunk, collected, write))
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
  input: RedactInput,
  info: FileSystem.File.Info,
  matchers: readonly SecretMatcher[]
): Effect.Effect<RedactionOutcome, PlatformError> =>
  Effect.gen(function* () {
    if (yield* hasInvalidUtf8(deps, input.path)) {
      return refused(input.path, "non-utf8", "content is not valid UTF-8")
    }
    if (matchers.length === 0) {
      return cleanOutcome(input.path, [])
    }
    if (input.dryRun) {
      return cleanOutcome(
        input.path,
        yield* streamRedact(deps, input, matchers, () => Effect.void)
      )
    }
    return yield* commit(deps, input.path, info, (write) =>
      streamRedact(deps, input, matchers, write)
    )
  })

// Whole file, one unit: in plaintext a PEM block spans real newlines, and a
// line-at-a-time pass matches none of them and leaves the key on disk.
const redactTextFile = (
  deps: Deps,
  input: RedactInput,
  info: FileSystem.File.Info,
  matchers: readonly SecretMatcher[]
): Effect.Effect<RedactionOutcome, PlatformError> =>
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
    const unit = redactUnit(decoded.value, matchers, {
      path: input.path,
      sourceId: input.sourceId,
      baseLine: 1
    })
    if (unit.redactions.length === 0 || input.dryRun) {
      return cleanOutcome(input.path, unit.redactions)
    }
    return yield* commit(deps, input.path, info, (write) =>
      Effect.as(writeBytes(write, encoder.encode(unit.text)), unit.redactions)
    )
  })

const redactByKind = (
  deps: Deps,
  input: RedactInput,
  info: FileSystem.File.Info,
  matchers: readonly SecretMatcher[]
): Effect.Effect<RedactionOutcome, PlatformError> =>
  Match.value(input.kind).pipe(
    Match.when("jsonl", () => redactJsonlFile(deps, input, info, matchers)),
    Match.when("text", () => redactTextFile(deps, input, info, matchers)),
    Match.exhaustive
  )

// Every gate runs before a replacement is produced, and each one returns an outcome
// carrying a refusal rather than performing a write.
const runRedaction = Effect.fn("Redactor.redactFile")(function* (deps: Deps, input: RedactInput) {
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
  return yield* redactByKind(deps, input, info, uniqueSecrets(input.findings))
})

/** Redactor backed by the platform filesystem. */
export const redactorLive = Layer.effect(
  Redactor,
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const paths = yield* Path.Path
    const deps: Deps = { fs, paths }
    return {
      redactFile: (input: RedactInput) =>
        runRedaction(deps, input).pipe(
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
