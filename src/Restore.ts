/**
 * Undoing a redaction: opens the sealed secret and writes it back into the exact site its
 * placeholder marks.
 *
 * Restore is the only path that puts a credential back on disk, so it is more suspicious
 * of the file than redaction was. The gates redaction runs before rewriting run here too,
 * and a site is substituted only when the file still holds its placeholder. A token is
 * minted per secret per unit, so every occurrence of one placeholder stands for the same
 * plaintext and all of them go back together; zero occurrences means the file was edited
 * or re-redacted since, and that row is reported rather than guessed at.
 *
 * Files are rewritten once per path rather than once per secret, and through the swap
 * `Redactor` exports rather than a second implementation of temp, fsync, and rename.
 */

import { FileSystem, Path } from "@effect/platform"
import type { PlatformError } from "@effect/platform/Error"
import {
  Array as Arr,
  Chunk,
  Clock,
  Context,
  Effect,
  Either,
  Layer,
  Option,
  Ref,
  Stream
} from "effect"
import type { RollbackCandidate } from "./Audit.js"
import {
  commit,
  concatBytes,
  decodeUtf8,
  isFresh,
  isSymlink,
  lineStream,
  writeBytes,
  type Deps,
  type Writer
} from "./Redactor.js"
import { ScanState } from "./ScanState.js"
import { Vault, type SealContext } from "./Vault.js"
import { RestoreFailure } from "./domain/errors.js"
import { redactionPlaceholder } from "./domain/findings.js"

/** How one candidate ended. */
export interface RestoreOutcome {
  readonly path: string
  readonly redactionId: number
  readonly state: "restored" | "expired" | "key-missing" | "not-found" | "refused"
  readonly detail?: string
}

/**
 * Puts redacted secrets back where they were taken from.
 *
 * The audit trail is not written here. A caller marks the restored rows and drops their
 * ciphertext once it has seen which ones landed, so a crash mid-restore leaves rows that
 * can be retried rather than rows claiming a restore that never happened.
 */
export class Restore extends Context.Tag("Restore")<
  Restore,
  {
    readonly restore: (input: {
      readonly candidates: readonly RollbackCandidate[]
      readonly freshnessSeconds: number
    }) => Effect.Effect<readonly RestoreOutcome[], RestoreFailure>
  }
>() {}

const encoder = new TextEncoder()

/** Every candidate found in one file, which is rewritten as a single pass. */
interface PathGroup {
  readonly path: string
  readonly candidates: readonly RollbackCandidate[]
}

// One site to put a secret back into. `secret` is plaintext and is never logged, never
// put in a `detail`, and never leaves this module.
interface Substitution {
  readonly candidate: RollbackCandidate
  readonly placeholder: string
  readonly secret: string
}

// What a pass over the file established: whether it is still valid UTF-8, and how many
// times each candidate's placeholder appears, indexed alongside the group.
interface Survey {
  readonly valid: boolean
  readonly counts: readonly number[]
}

interface RewrittenLine {
  readonly bytes: Uint8Array
  readonly applied: number
}

/**
 * Names one candidate's outcome.
 *
 * @param candidate The redaction being undone.
 * @param state How it ended.
 * @returns The outcome for that candidate.
 */
const outcomeOf = (
  candidate: RollbackCandidate,
  state: RestoreOutcome["state"]
): RestoreOutcome => ({
  path: candidate.path,
  redactionId: candidate.redactionId,
  state
})

/**
 * Names one candidate's outcome and why it ended that way.
 *
 * @param candidate The redaction being undone.
 * @param state How it ended.
 * @param detail What to tell the user, never containing a secret.
 * @returns The outcome for that candidate.
 */
const detailed = (
  candidate: RollbackCandidate,
  state: RestoreOutcome["state"],
  detail: string
): RestoreOutcome => ({
  path: candidate.path,
  redactionId: candidate.redactionId,
  state,
  detail
})

// A gate that fails applies to the file, so every candidate in it ends the same way.
const refuseAll = (
  candidates: readonly RollbackCandidate[],
  detail: string
): readonly RestoreOutcome[] =>
  candidates.map((candidate) => detailed(candidate, "refused", detail))

/**
 * Groups candidates by the file they belong to, in the order the files first appear.
 *
 * @param candidates The redactions to undo.
 * @returns One group per distinct path.
 */
const groupByPath = (candidates: readonly RollbackCandidate[]): readonly PathGroup[] => {
  const groups = new Map<string, RollbackCandidate[]>()
  for (const candidate of candidates) {
    const existing = groups.get(candidate.path)
    if (existing === undefined) {
      groups.set(candidate.path, [candidate])
    } else {
      existing.push(candidate)
    }
  }
  return [...groups].map(([path, members]) => ({ path, candidates: members }))
}

// Non-overlapping count. The placeholder is never empty, so the cursor always advances.
const occurrences = (haystack: string, needle: string): number => {
  let count = 0
  let cursor = haystack.indexOf(needle)
  while (cursor !== -1) {
    count += 1
    cursor = haystack.indexOf(needle, cursor + needle.length)
  }
  return count
}

// Counts stop accumulating once a line fails to decode, which is fine: an invalid file is
// refused whole and its counts are discarded.
const surveyStep =
  (placeholders: readonly string[]) =>
  (state: Survey, bytes: Uint8Array): Survey => {
    const decoded = decodeUtf8(bytes)
    if (Option.isNone(decoded)) {
      return { valid: false, counts: state.counts }
    }
    const line = decoded.value
    return {
      valid: state.valid,
      counts: placeholders.map(
        (placeholder, index) => (state.counts[index] ?? 0) + occurrences(line, placeholder)
      )
    }
  }

/**
 * Reads the file once to establish that it is still UTF-8 and how many times each
 * placeholder appears in it.
 *
 * @param deps The platform filesystem and path services.
 * @param target The file being restored.
 * @param placeholders One placeholder per candidate, in group order.
 * @returns Validity and one occurrence count per placeholder.
 */
const surveyFile = (
  deps: Deps,
  target: string,
  placeholders: readonly string[]
): Effect.Effect<Survey, PlatformError> => {
  const initial: Survey = { valid: true, counts: placeholders.map(() => 0) }
  return lineStream(deps, target).pipe(Stream.runFold(initial, surveyStep(placeholders)))
}

// A line carrying no placeholder is written back byte for byte, so a restore of one site
// leaves the rest of the file untouched.
const rewriteLine = (
  bytes: Uint8Array,
  substitutions: readonly Substitution[]
): RewrittenLine => {
  const decoded = decodeUtf8(bytes)
  if (Option.isNone(decoded)) {
    return { bytes, applied: 0 }
  }
  const hits = substitutions.filter((substitution) =>
    decoded.value.includes(substitution.placeholder)
  )
  if (hits.length === 0) {
    return { bytes, applied: 0 }
  }
  const text = hits.reduce(
    (line, substitution) => line.split(substitution.placeholder).join(substitution.secret),
    decoded.value
  )
  return { bytes: encoder.encode(text), applied: hits.length }
}

// A secret holding another site's placeholder would let one substitution cut into text
// that another just inserted, and the survey's count for that site would already be
// stale. No credential realistically contains a 128-bit token, but the check is cheap and
// what it prevents is a secret written into the wrong place.
const overlapping = (substitutions: readonly Substitution[]): boolean =>
  substitutions.some((substitution) =>
    substitutions.some(
      (other) => other !== substitution && substitution.secret.includes(other.placeholder)
    )
  )

// One batch of lines, rewritten and written as a single call. Batching matters here for
// the same reason it does in redaction: a per-line write is one syscall per line across a
// file that can hold millions of them.
const flushChunk = (
  chunk: Chunk.Chunk<Uint8Array>,
  substitutions: readonly Substitution[],
  applied: Ref.Ref<number>,
  write: Writer
): Effect.Effect<void, PlatformError> =>
  Effect.gen(function* () {
    const lines = Chunk.toReadonlyArray(chunk).map((bytes) => rewriteLine(bytes, substitutions))
    yield* writeBytes(write, concatBytes(lines.map((line) => line.bytes)))
    const found = lines.reduce((total, line) => total + line.applied, 0)
    yield* found === 0 ? Effect.void : Ref.update(applied, (prev) => prev + found)
  })

/**
 * Streams the file back out with each approved placeholder replaced by its secret.
 *
 * @param deps The platform filesystem and path services.
 * @param target The file being restored.
 * @param substitutions The sites to put secrets back into.
 * @param write The temp file's writer.
 * @returns How many sites were substituted.
 */
const rewriteFile = (
  deps: Deps,
  target: string,
  substitutions: readonly Substitution[],
  write: Writer
): Effect.Effect<number, PlatformError> =>
  Effect.gen(function* () {
    const applied = yield* Ref.make(0)
    yield* lineStream(deps, target).pipe(
      Stream.runForEachChunk((chunk: Chunk.Chunk<Uint8Array>) =>
        flushChunk(chunk, substitutions, applied, write)
      )
    )
    return yield* Ref.get(applied)
  })

/**
 * Marks a candidate as ready to substitute.
 *
 * @param substitution The site and the secret that belongs in it.
 * @returns The substitution on the success side.
 */
const asSubstitution = (
  substitution: Substitution
): Either.Either<Substitution, RestoreOutcome> => Either.right(substitution)

/**
 * Marks a candidate as finished without a substitution.
 *
 * @param outcome How the candidate ended.
 * @returns The outcome on the failure side.
 */
const asOutcome = (outcome: RestoreOutcome): Either.Either<Substitution, RestoreOutcome> =>
  Either.left(outcome)

/**
 * Opens one candidate's secret.
 *
 * A key that is gone means one of two things, and they are worth telling apart: the epoch
 * expired and was destroyed on purpose, or the key store lost an entry it should still
 * have. A key that is present but does not authenticate the bytes is a mismatched row,
 * reported as missing rather than retried.
 *
 * @param vault The key store.
 * @param candidate The redaction being undone.
 * @param placeholder The text marking this candidate's site.
 * @returns The substitution to apply, or the outcome that ends this candidate.
 */
const openCandidate = Effect.fn("Restore.openCandidate")(function* (
  vault: Context.Tag.Service<Vault>,
  candidate: RollbackCandidate,
  placeholder: string
) {
  const context: SealContext = {
    token: candidate.token,
    path: candidate.path,
    rule: candidate.rule
  }
  const opened = yield* vault.open(
    {
      ciphertext: candidate.ciphertext,
      iv: candidate.iv,
      tag: candidate.tag,
      keyId: candidate.keyId,
      keyFingerprint: candidate.keyFingerprint
    },
    context
  )
  if (Option.isSome(opened)) {
    return asSubstitution({ candidate, placeholder, secret: opened.value })
  }
  if (yield* vault.hasKey(candidate.keyId, candidate.keyFingerprint)) {
    return asOutcome(detailed(candidate, "key-missing", "the sealed bytes did not authenticate"))
  }
  const now = yield* Clock.currentTimeMillis
  return asOutcome(
    Date.parse(candidate.expiresAt) <= now
      ? detailed(candidate, "expired", `sealed until ${candidate.expiresAt}`)
      : detailed(candidate, "key-missing", `no key for epoch ${candidate.keyId}`)
  )
})

/**
 * Decides what a candidate's occurrence count means.
 *
 * Any count above zero is opened and substituted everywhere it appears. A redaction mints
 * one token for one secret in one unit and replaces every occurrence of that secret with
 * it, so a placeholder appearing many times is one secret repeated, not two rows claiming
 * the same text — refusing it would leave a repeated credential permanently unrestorable.
 *
 * @param vault The key store.
 * @param candidate The redaction being undone.
 * @param placeholder The text marking its site.
 * @param count How many times that text appears in the file.
 * @returns The substitution to apply, or the outcome that ends this candidate.
 */
const classify = (
  vault: Context.Tag.Service<Vault>,
  candidate: RollbackCandidate,
  placeholder: string,
  count: number
) =>
  count === 0
    ? Effect.succeed(
        asOutcome(detailed(candidate, "not-found", "the file no longer holds this placeholder"))
      )
    : openCandidate(vault, candidate, placeholder)

/**
 * Restores every candidate in one file, rewriting it once.
 *
 * @param deps The platform filesystem and path services.
 * @param vault The key store.
 * @param group The file and the redactions recorded against it.
 * @returns One outcome per candidate in the group.
 */
const restoreGroup = Effect.fn("Restore.restoreGroup")(function* (
  deps: Deps,
  vault: Context.Tag.Service<Vault>,
  state: Context.Tag.Service<ScanState>,
  freshnessSeconds: number,
  group: PathGroup
) {
  if (yield* isSymlink(deps, group.path)) {
    return refuseAll(group.candidates, "path is a symbolic link")
  }
  const info = yield* deps.fs.stat(group.path)
  // The freshness guard exists so a restore never writes over a live session's flush.
  // scrbddy's own redaction also makes a file fresh, and a rollback is most wanted in
  // the minute right after one, so the guard is skipped when the file still matches the
  // state recorded after that write: the only recent writer was scrbddy itself.
  // An unreadable scan cache costs only the shortcut, so the file falls back to the age
  // check rather than refusing. A cache is an optimisation; it must not block the one
  // command that puts a credential back after a false positive.
  const untouched = yield* state
    .matchesRecorded({
    path: group.path,
    mtimeMs: Option.getOrElse(info.mtime, () => new Date(0)).getTime(),
      size: Number(info.size)
    })
    .pipe(Effect.catchTag("SqlError", () => Effect.succeed(false)))
  if (!untouched && (yield* isFresh(info, freshnessSeconds))) {
    return refuseAll(group.candidates, `modified within ${freshnessSeconds}s`)
  }
  const placeholders = group.candidates.map((candidate) =>
    redactionPlaceholder(candidate.rule, candidate.token)
  )
  const survey = yield* surveyFile(deps, group.path, placeholders)
  if (!survey.valid) {
    return refuseAll(group.candidates, "content is not valid UTF-8")
  }
  const decided = yield* Effect.forEach(
    group.candidates,
    (candidate, index) =>
      classify(
        vault,
        candidate,
        redactionPlaceholder(candidate.rule, candidate.token),
        survey.counts[index] ?? 0
      ),
    { concurrency: 1 }
  )
  const [finished, substitutions] = Arr.separate(decided)
  if (substitutions.length === 0) {
    return finished
  }
  if (overlapping(substitutions)) {
    return [
      ...finished,
      ...refuseAll(
        substitutions.map((substitution) => substitution.candidate),
        "a secret to restore contains another site's placeholder"
      )
    ]
  }
  const swapped = yield* commit(
    deps,
    group.path,
    info,
    (write: Writer) => rewriteFile(deps, group.path, substitutions, write),
    (applied: number) => applied === 0,
    () => Effect.void
  )
  // None means the file moved under the swap and was left alone; a swap that applied
  // nothing means the placeholders the survey saw were gone by the time it wrote. Both
  // leave the file as it was, and both are refusals rather than restores.
  const applied = Option.getOrElse(swapped, () => 0)
  return [
    ...finished,
    ...substitutions.map((substitution) =>
      applied === 0
        ? detailed(
            substitution.candidate,
            "refused",
            "the file changed between the survey and the write"
          )
        : outcomeOf(substitution.candidate, "restored")
    )
  ]
})

/**
 * Runs one group with its filesystem failures contained.
 *
 * A file that cannot be stat'd, read, or written refuses its own candidates; the rest of
 * the restore still runs. A vault that cannot answer at all is not local to one file, so
 * it ends the whole command instead.
 *
 * @param deps The platform filesystem and path services.
 * @param vault The key store.
 * @param state The scan cache, used to tell scrbddy's own write from a live one.
 * @param freshnessSeconds How recently a file may have been touched and still be rewritten.
 * @param group The file and the redactions recorded against it.
 * @returns One outcome per candidate in the group.
 */
const guardedGroup = (
  deps: Deps,
  vault: Context.Tag.Service<Vault>,
  state: Context.Tag.Service<ScanState>,
  freshnessSeconds: number,
  group: PathGroup
): Effect.Effect<readonly RestoreOutcome[], RestoreFailure> =>
  restoreGroup(deps, vault, state, freshnessSeconds, group).pipe(
    Effect.catchTags({
      BadArgument: (error) =>
        Effect.succeed(refuseAll(group.candidates, `bad argument: ${error.message}`)),
      SystemError: (error) =>
        Effect.succeed(refuseAll(group.candidates, `${error.reason}: ${error.message}`)),
      VaultUnavailable: (error) =>
        Effect.fail(
          new RestoreFailure({ path: group.path, reason: `vault unavailable: ${error.reason}` })
        )
    })
  )

/**
 * Restores every candidate, answering in the order they were given.
 *
 * @param deps The platform filesystem and path services.
 * @param vault The key store.
 * @param state The scan cache, used to tell scrbddy's own write from a live one.
 * @param candidates The redactions to undo.
 * @returns One outcome per candidate, in input order.
 */
const runRestore = Effect.fn("Restore.restore")(function* (
  deps: Deps,
  vault: Context.Tag.Service<Vault>,
  state: Context.Tag.Service<ScanState>,
  freshnessSeconds: number,
  candidates: readonly RollbackCandidate[]
) {
  const grouped = yield* Effect.forEach(
    groupByPath(candidates),
    (group) => guardedGroup(deps, vault, state, freshnessSeconds, group),
    { concurrency: 1 }
  )
  const byId = new Map(grouped.flat().map((outcome) => [outcome.redactionId, outcome]))
  return candidates.map(
    (candidate) =>
      byId.get(candidate.redactionId) ??
      detailed(candidate, "refused", "the file it belongs to was never reached")
  )
})

/** Restore backed by the platform filesystem and the vault's key store. */
export const restoreLive: Layer.Layer<
  Restore,
  never,
  Vault | ScanState | FileSystem.FileSystem | Path.Path
> = Layer.effect(
  Restore,
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const paths = yield* Path.Path
    const vault = yield* Vault
    const state = yield* ScanState
    const deps: Deps = { fs, paths }
    return {
      restore: (input: {
        readonly candidates: readonly RollbackCandidate[]
        readonly freshnessSeconds: number
      }) => runRestore(deps, vault, state, input.freshnessSeconds, input.candidates)
    }
  })
).pipe(Layer.withSpan("restoreLive"))
