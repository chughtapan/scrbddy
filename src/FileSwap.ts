/**
 * Replacing a file's contents atomically, and the byte-level reading that feeds it.
 *
 * Nothing here knows what a secret is. The swap is one sequence — exclusive temp,
 * permissions, fsync of the file, a re-stat that abandons the swap if the target moved,
 * a caller-supplied step, rename, fsync of the parent directory — and every writer in the
 * codebase goes through it, so there is one implementation of it rather than several that
 * drift apart.
 */

import type { FileSystem, Path } from "@effect/platform"
import type { PlatformError } from "@effect/platform/Error"
import { Clock, Effect, Option, Random, Stream } from "effect"

/** The platform services a swap needs, passed in rather than reached for. */
export interface Deps {
  readonly fs: FileSystem.FileSystem
  readonly paths: Path.Path
}

/** Writes one batch of bytes into the temp file a swap is building. */
export type Writer = FileSystem.File["writeAll"]

/** Produces the replacement through the temp file's writer and answers what it wrote. */
export type Emitter<A, E> = (write: Writer) => Effect.Effect<A, E>

interface SwapPlan {
  readonly target: string
  readonly temp: string
  readonly mode: number
}

const PERMISSION_MASK = 0o7777
const LINE_FEED = 0x0a
const EMPTY_BYTES = new Uint8Array(0)

// `ignoreBOM` keeps a leading U+FEFF in the decoded string; without it the BOM is
// swallowed and a valid file fails the round-trip check below.
const decoder = new TextDecoder("utf-8", { ignoreBOM: true })
const encoder = new TextEncoder()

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

/**
 * Reports whether a path is a symbolic link. `readLink` succeeds only on a symlink, so its
 * failure is the negative answer. Following a link would rewrite a file outside the
 * scanned corpus, which is why both writers gate on this before touching anything.
 *
 * @param deps The platform filesystem and path services.
 * @param target The absolute path being considered.
 * @returns True when the path is a symbolic link.
 */
export const isSymlink = (deps: Deps, target: string): Effect.Effect<boolean> =>
  deps.fs.readLink(target).pipe(
    Effect.as(true),
    Effect.orElseSucceed(() => false),
    Effect.withSpan("FileSwap.isSymlink")
  )

/**
 * Reports whether a file was touched too recently to be safe to rewrite. An absent mtime
 * is treated as fresh: a file whose age cannot be established is one a live session may
 * still be flushing.
 *
 * @param info The stat taken for the file.
 * @param freshnessSeconds How recently a file may have been touched and still be rewritten.
 * @returns True when the file is too recently modified to rewrite.
 */
export const isFresh = Effect.fn("FileSwap.isFresh")(function* (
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
    // The last step before the original leaves disk. Running it after the rename would
    // open a window in which the swap has happened and the step that had to accompany it
    // has not, which is exactly the state a crash makes permanent.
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
 * is still on disk, so a step that must not outlive either goes there. It runs only when
 * the swap is actually going to happen, and a failure in it discards the temp and leaves
 * the target untouched.
 *
 * The exclusive create sits outside the cleanup deliberately: if `wx` fails the name was
 * already taken by something scrbddy did not write, and removing it would destroy a file
 * this run never touched.
 *
 * @param deps The platform filesystem and path services.
 * @param target The file to replace.
 * @param before The stat taken before the rewrite was planned.
 * @param emit Writes the replacement and answers what it produced.
 * @param isEmpty Whether the run produced nothing worth swapping in.
 * @param beforeRename Runs between the move check and the rename, on the swap path only.
 * @returns What `emit` produced, or none when the target moved and was left alone.
 */
export const commit = Effect.fn("FileSwap.commit")(function* <A, E, E2>(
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
