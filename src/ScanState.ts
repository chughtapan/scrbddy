/**
 * Per-file scan cache. Holds the mtime, size, and ruleset hash each file was last
 * scanned under, so a scheduled run examines only what moved since the previous one.
 */

import { SqlClient, type SqlError } from "@effect/sql"
import { Context, Effect, Layer, Option, Schema } from "effect"
import type { FileState } from "./domain/state.js"

/** What is known about a file on disk before deciding whether to scan it. */
interface ScanCandidate {
  readonly path: string
  readonly mtimeMs: number
  readonly size: number
  readonly rulesetHash: string
}

/**
 * The three cached columns that decide staleness. The query aliases each column to
 * the field name here, so the decode holds whether or not the client is configured
 * to transform result names.
 */
const cachedState = Schema.Struct({
  mtimeMs: Schema.Number,
  size: Schema.Number,
  rulesetHash: Schema.String
})

const decodeCachedState = Schema.decodeUnknown(cachedState)

/** The subset a restore compares against: what scrbddy recorded after its own write. */
const recordedState = Schema.Struct({ mtimeMs: Schema.Number, size: Schema.Number })

const decodeRecordedState = Schema.decodeUnknown(Schema.Array(recordedState))

/**
 * Compares one cached row against a file's current state. A row that fails to decode
 * counts as stale, so an unreadable cache rescans the file rather than reporting a
 * verdict it could not read.
 *
 * @param row The raw cache row.
 * @param input The file's current state.
 * @returns True when the file must be scanned again.
 */
const isStale = (row: unknown, input: ScanCandidate): Effect.Effect<boolean> =>
  decodeCachedState(row).pipe(
    Effect.map(
      (cached) =>
        cached.mtimeMs !== input.mtimeMs ||
        cached.size !== input.size ||
        cached.rulesetHash !== input.rulesetHash
    ),
    Effect.catchTag("ParseError", () => Effect.succeed(true))
  )

/**
 * The per-file scan cache, keyed by absolute path. Reads decide what a run looks at;
 * whether a write happens at all is the caller's decision, never this service's.
 */
export class ScanState extends Context.Tag("ScanState")<
  ScanState,
  {
    /**
     * Reports whether a file must be scanned. True when no row exists, when the mtime
     * or the size moved, or when the row was written under a different ruleset hash,
     * because a ruleset change invalidates every earlier verdict regardless of mtime.
     *
     * @param input The file's identity and its current state.
     * @param input.path The absolute path of the file.
     * @param input.mtimeMs The file's current modification time in milliseconds.
     * @param input.size The file's current size in bytes.
     * @param input.rulesetHash The hash of the ruleset this run scans under.
     * @returns True when the file must be scanned.
     */
    readonly needsScan: (input: {
      readonly path: string
      readonly mtimeMs: number
      readonly size: number
      readonly rulesetHash: string
    }) => Effect.Effect<boolean, SqlError.SqlError>

    /**
     * Reports whether a file still matches the state recorded after scrbddy last wrote
     * it. True means nothing has touched the file since, which is what lets a restore
     * skip the freshness guard: the only recent writer was scrbddy itself.
     *
     * @param input The file's identity and its current state.
     * @param input.path The absolute path of the file.
     * @param input.mtimeMs The file's current modification time in milliseconds.
     * @param input.size The file's current size in bytes.
     * @returns True when the cache row matches what is on disk.
     */
    readonly matchesRecorded: (input: {
      readonly path: string
      readonly mtimeMs: number
      readonly size: number
    }) => Effect.Effect<boolean, SqlError.SqlError>
    /**
     * Records the state a file was left in, upserting on path. Call it only after the
     * rewrite, with post-write mtime and size, and only from a run that applies. A dry
     * run that recorded state would mark the corpus clean, and the first real run would
     * then find nothing, forever, while reporting success.
     *
     * @param state The post-write state of one file.
     * @returns An effect that completes once the row is written.
     */
    readonly record: (state: FileState) => Effect.Effect<void, SqlError.SqlError>
    /**
     * Drops one file's cached row. Call it after anything rewrites a file outside a
     * scan — a rollback, in particular — because the row then describes a file that no
     * longer exists in that state, and only a run that applies may write a new one.
     *
     * @param path The absolute path whose row is dropped.
     * @returns An effect that completes once the row is gone.
     */
    readonly forget: (path: string) => Effect.Effect<void, SqlError.SqlError>

    /**
     * Drops the cached rows for many paths at once. A rollback touches every file a run
     * changed, so this is one statement rather than one per file.
     *
     * @param paths The absolute paths whose rows are dropped.
     * @returns An effect that completes once the rows are gone.
     */
    readonly forgetAll: (
      paths: readonly string[]
    ) => Effect.Effect<void, SqlError.SqlError>
    /**
     * Drops every cached row, so the next run covers the whole corpus.
     *
     * @returns An effect that completes once the cache is empty.
     */
    readonly clearAll: () => Effect.Effect<void, SqlError.SqlError>
  }
>() {}

/**
 * The scan cache backed by the project database. One statement per method, each
 * against the `files` table.
 */
export const scanStateLive: Layer.Layer<ScanState, never, SqlClient.SqlClient> = Layer.effect(
  ScanState,
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    return {
      needsScan: (input: ScanCandidate) =>
        Effect.gen(function* () {
          const rows = yield* sql`
            SELECT mtime_ms AS mtimeMs, size, ruleset_hash AS rulesetHash
            FROM files
            WHERE path = ${input.path}
          `
          return yield* Option.match(Option.fromNullable(rows[0]), {
            onNone: () => Effect.succeed(true),
            onSome: (row) => isStale(row, input)
          })
        }),
      record: (state: FileState) =>
        sql`
          INSERT INTO files (path, source_id, mtime_ms, size, ruleset_hash, scanned_at)
          VALUES (
            ${state.path},
            ${state.sourceId},
            ${state.mtimeMs},
            ${state.size},
            ${state.rulesetHash},
            ${state.scannedAt}
          )
          ON CONFLICT(path) DO UPDATE SET
            source_id = excluded.source_id,
            mtime_ms = excluded.mtime_ms,
            size = excluded.size,
            ruleset_hash = excluded.ruleset_hash,
            scanned_at = excluded.scanned_at
        `.pipe(Effect.asVoid),
      matchesRecorded: (input: { readonly path: string; readonly mtimeMs: number
        readonly size: number }) =>
        Effect.gen(function* () {
          const rows = yield* sql`
            SELECT mtime_ms AS mtimeMs, size FROM files WHERE path = ${input.path}
          `
          const decoded = yield* decodeRecordedState(rows).pipe(
            Effect.catchTag("ParseError", () => Effect.succeed<ReadonlyArray<{ readonly mtimeMs: number
              readonly size: number }>>([]))
          )
          return Option.match(Option.fromNullable(decoded[0]), {
            onNone: () => false,
            onSome: (row) => row.mtimeMs === input.mtimeMs && row.size === input.size
          })
        }),
      forget: (path: string) => sql`DELETE FROM files WHERE path = ${path}`.pipe(Effect.asVoid),
      forgetAll: (paths: readonly string[]) =>
        paths.length === 0
          ? Effect.void
          : sql`DELETE FROM files WHERE ${sql.in("path", paths)}`.pipe(Effect.asVoid),
      clearAll: () => sql`DELETE FROM files`.pipe(Effect.asVoid)
    }
  })
).pipe(Layer.withSpan("scanStateLive"))
