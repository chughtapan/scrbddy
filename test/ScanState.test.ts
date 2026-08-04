/**
 * Per-file scan cache behaviour against a real, migrated SQLite database created
 * beneath a throwaway home directory: what makes a file stale, what a recorded row
 * holds, and how the cache is cleared.
 */

import { FileSystem, type Path } from "@effect/platform"
import { NodeContext } from "@effect/platform-node"
import { SqlClient } from "@effect/sql"
import { describe, expect, layer } from "@effect/vitest"
import { ConfigProvider, Context, Effect, Layer, Schema, type Scope } from "effect"
import { databaseLive } from "../src/Database.js"
import { ScanState, scanStateLive } from "../src/ScanState.js"
import type { FileState } from "../src/domain/state.js"

/** Environment variable the database module resolves its state directory from. */
const HOME_VARIABLE = "HOME"

/** Prefix for the throwaway home directory each test builds its database beneath. */
const HOME_PREFIX = "scrbddy-scanstate-"

/** Root the fixture paths sit under. Never touched on disk; stored only as text. */
const FIXTURE_ROOT = "/home/example/.claude/projects/scrbddy"

/** The file every test in this file asks about. */
const TRANSCRIPT_PATH = `${FIXTURE_ROOT}/session-a.jsonl`

/** A second file, so a per-path query has something to exclude. */
const OTHER_PATH = `${FIXTURE_ROOT}/session-b.jsonl`

/** Source the fixture file is attributed to. */
const SOURCE_ID = "claude-code"

/** A different source, so an upsert has a visible column to overwrite. */
const OTHER_SOURCE_ID = "codex"

/** Modification time the file carried when it was recorded. */
const RECORDED_MTIME = 1_754_000_000_000

/** A later modification time, standing for a session that wrote again. */
const LATER_MTIME = 1_754_000_060_000

/** Size the file carried when it was recorded. */
const RECORDED_SIZE = 4096

/** A larger size at the same modification time, which must still count as stale. */
const LARGER_SIZE = 8192

/** Hash of the ruleset the file was scanned under. */
const RULESET_HASH = "ruleset-a1b2c3d4"

/** Hash of a widened ruleset, which invalidates every earlier verdict. */
const WIDENED_RULESET_HASH = "ruleset-e5f6a7b8"

/** When the recorded scan happened. */
const SCANNED_AT = "2026-08-04T00:00:00.000Z"

/** A later scan instant, written by the second record of the same path. */
const RESCANNED_AT = "2026-08-04T01:00:00.000Z"

/** The state the fixture file was left in after its first scan. */
const RECORDED_STATE: FileState = {
  path: TRANSCRIPT_PATH,
  sourceId: SOURCE_ID,
  mtimeMs: RECORDED_MTIME,
  size: RECORDED_SIZE,
  rulesetHash: RULESET_HASH,
  scannedAt: SCANNED_AT
}

/** The state the same path is left in after a later scan. */
const RERECORDED_STATE: FileState = {
  path: TRANSCRIPT_PATH,
  sourceId: OTHER_SOURCE_ID,
  mtimeMs: LATER_MTIME,
  size: LARGER_SIZE,
  rulesetHash: WIDENED_RULESET_HASH,
  scannedAt: RESCANNED_AT
}

/** The file exactly as it was recorded, which is the only case that skips a scan. */
const UNCHANGED = {
  path: TRANSCRIPT_PATH,
  mtimeMs: RECORDED_MTIME,
  size: RECORDED_SIZE,
  rulesetHash: RULESET_HASH
}

/** The recorded file after a live session appended to it. */
const MOVED_MTIME = { ...UNCHANGED, mtimeMs: LATER_MTIME }

/** The recorded file grown without its mtime moving, as a coarse clock can leave it. */
const GROWN_SIZE = { ...UNCHANGED, size: LARGER_SIZE }

/** The recorded file untouched, but seen under a widened ruleset. */
const WIDENED_RULESET = { ...UNCHANGED, rulesetHash: WIDENED_RULESET_HASH }

/** Every candidate the cache must call stale, each moving one dimension only. */
const STALE_CANDIDATES = [MOVED_MTIME, GROWN_SIZE, WIDENED_RULESET] as const

/** Dimensions a stale candidate is allowed to differ from the recorded state in. */
const SINGLE_DIMENSION = 1

/** Row shape of the `files` table, aliased to the domain's field names. */
const storedFileState = Schema.Struct({
  path: Schema.String,
  sourceId: Schema.String,
  mtimeMs: Schema.Number,
  size: Schema.Number,
  rulesetHash: Schema.String,
  scannedAt: Schema.String
})

const decodeStoredStates = Schema.decodeUnknown(Schema.Array(storedFileState))

/** The scan cache over a freshly migrated database. */
const scanStateStack: Layer.Layer<
  ScanState | SqlClient.SqlClient,
  never,
  FileSystem.FileSystem | Path.Path
> = scanStateLive.pipe(Layer.provideMerge(databaseLive))

/**
 * Creates a throwaway home directory, removed when the test scope closes. Every
 * database in this file lives beneath one, so no test can reach the real `$HOME`.
 *
 * @returns The absolute path of the temporary home directory.
 */
const temporaryHome = Effect.fn("temporaryHome")(function* () {
  const fs = yield* FileSystem.FileSystem
  return yield* fs.makeTempDirectoryScoped({ prefix: HOME_PREFIX })
})

/**
 * Builds a layer into the enclosing scope with `HOME` resolved to a throwaway
 * directory, so `Database` creates its state directory there. The services stay
 * alive until the test scope closes, and the connection is closed before the
 * directory is removed.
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
 * Opens a scan cache over a fresh database beneath a fresh throwaway home.
 *
 * @returns The scan cache and the client beneath it.
 */
const openScanState = Effect.fn("openScanState")(function* () {
  const home = yield* temporaryHome()
  const context = yield* buildAt(home, scanStateStack)
  return {
    state: Context.get(context, ScanState),
    sql: Context.get(context, SqlClient.SqlClient)
  }
})

layer(NodeContext.layer)("ScanState", (it) => {
  // Each stale case below is named after the one dimension it moves. If a fixture moved
  // two, the case would still pass while proving less than its name claims, so the
  // matrix is checked before it is used.
  it("moves exactly one dimension per stale case", () => {
    for (const candidate of STALE_CANDIDATES) {
      const moved = [
        candidate.mtimeMs !== UNCHANGED.mtimeMs,
        candidate.size !== UNCHANGED.size,
        candidate.rulesetHash !== UNCHANGED.rulesetHash
      ].filter((changed) => changed)
      expect(moved).toHaveLength(SINGLE_DIMENSION)
    }
  })

  describe("a file the cache has never seen", () => {
    it.scoped("must be scanned, and stays unknown while another path is recorded", () =>
      Effect.gen(function* () {
        const { state } = yield* openScanState()
        expect(yield* state.needsScan(UNCHANGED)).toBe(true)

        yield* state.record({ ...RECORDED_STATE, path: OTHER_PATH })
        expect(yield* state.needsScan(UNCHANGED)).toBe(true)
      })
    )
  })

  describe("a recorded file", () => {
    it.scoped("is skipped while its mtime and size are unchanged", () =>
      Effect.gen(function* () {
        const { state } = yield* openScanState()
        yield* state.record(RECORDED_STATE)
        expect(yield* state.needsScan(UNCHANGED)).toBe(false)
      })
    )

    it.scoped("is stale once its mtime moves", () =>
      Effect.gen(function* () {
        const { state } = yield* openScanState()
        yield* state.record(RECORDED_STATE)
        expect(yield* state.needsScan(MOVED_MTIME)).toBe(true)
      })
    )

    it.scoped("is stale once its size changes, even at the same mtime", () =>
      Effect.gen(function* () {
        const { state } = yield* openScanState()
        yield* state.record(RECORDED_STATE)
        expect(yield* state.needsScan(GROWN_SIZE)).toBe(true)
      })
    )
  })

  describe("a ruleset change", () => {
    it.scoped("makes an otherwise untouched file stale again", () =>
      Effect.gen(function* () {
        const { state } = yield* openScanState()
        yield* state.record(RECORDED_STATE)
        expect(yield* state.needsScan(UNCHANGED)).toBe(false)
        expect(yield* state.needsScan(WIDENED_RULESET)).toBe(true)
      })
    )

    it.scoped("stops making it stale once it is recorded under the new hash", () =>
      Effect.gen(function* () {
        const { state } = yield* openScanState()
        yield* state.record(RECORDED_STATE)
        yield* state.record({ ...RECORDED_STATE, rulesetHash: WIDENED_RULESET_HASH })

        expect(yield* state.needsScan(WIDENED_RULESET)).toBe(false)
        expect(yield* state.needsScan(UNCHANGED)).toBe(true)
      })
    )
  })

  describe("the cache as a whole", () => {
    it.scoped("keeps one row per path, overwriting every column on re-record", () =>
      Effect.gen(function* () {
        const { state, sql } = yield* openScanState()
        yield* state.record(RECORDED_STATE)
        yield* state.record(RERECORDED_STATE)

        const rows = yield* sql`
          SELECT path, source_id AS sourceId, mtime_ms AS mtimeMs, size,
                 ruleset_hash AS rulesetHash, scanned_at AS scannedAt
          FROM files
        `
        const stored = yield* decodeStoredStates(rows)
        expect(stored).toEqual([RERECORDED_STATE])
      })
    )

    it.scoped("sends every recorded file back through the scanner once cleared", () =>
      Effect.gen(function* () {
        const { state } = yield* openScanState()
        yield* state.record(RECORDED_STATE)
        yield* state.record({ ...RECORDED_STATE, path: OTHER_PATH })
        expect(yield* state.needsScan(UNCHANGED)).toBe(false)

        yield* state.clearAll()
        expect(yield* state.needsScan(UNCHANGED)).toBe(true)
        expect(yield* state.needsScan({ ...UNCHANGED, path: OTHER_PATH })).toBe(true)
      })
    )
  })
})
