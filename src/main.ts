/**
 * CLI entrypoint. Defines the `@effect/cli` command tree, holds the scan
 * pipeline that stitches the services together, and provides every layer once
 * before handing the program to NodeRuntime. No other module provides a layer.
 */

import * as Cli from "@effect/cli"
import { FileSystem, Path } from "@effect/platform"
import type { PlatformError } from "@effect/platform/Error"
import { NodeContext, NodeRuntime } from "@effect/platform-node"
import { SqlClient } from "@effect/sql"
import { Cause, Clock, Config, Console, type Context, Effect, Layer, Option, Schema } from "effect"
import type { ParseError } from "effect/ParseResult"
import { Audit, auditLive, type RollbackCandidate } from "./Audit.js"
import { databaseLive } from "./Database.js"
import { Redactor, redactorLive } from "./Redactor.js"
import { Restore, restoreLive, type RestoreOutcome } from "./Restore.js"
import { Scanner, scannerLive } from "./Scanner.js"
import { ScanState, scanStateLive } from "./ScanState.js"
import { scheduleLive, ScheduleService } from "./Schedule.js"
import { SourceRegistry, sourceRegistryLive, sources } from "./Sources.js"
import { Vault, vaultLive, type VaultBackend } from "./Vault.js"
import { ScanFailure, VaultUnavailable } from "./domain/errors.js"
import { refusalReason, type RedactionOutcome, type Refusal, type RefusalReason  } from "./domain/findings.js"
import { sourceKind, type DetectedSource, type SourceKind  } from "./domain/sources.js"
import type { RotationEntry, SourceStatus } from "./domain/state.js"

/** Environment variable naming the user's home directory. */
const HOME_VARIABLE = "HOME"

/** Directory under the home directory holding every piece of scrbddy state. */
const STATE_DIRECTORY = ".scrbddy"

/** Name of the exclusive scan lock inside the state directory. */
const LOCK_FILE = "lock"

/** Owner-only directory bits, because the lock sits beside the audit database. */
const DIRECTORY_MODE = 0o700

/** Owner-only file bits for the lock. */
const FILE_MODE = 0o600

/** Freshness window applied when the settings table names none. */
const DEFAULT_FRESHNESS_SECONDS = 60

/** Settings key holding the freshness window. */
const FRESHNESS_KEY = "freshnessSeconds"

/** Source id under which custom paths are scanned and reported. */
const CUSTOM_SOURCE_ID = "custom"

/** Hour of the daily scheduled scan. */
const SCHEDULE_HOUR = 3

/** Minute of the daily scheduled scan. */
const SCHEDULE_MINUTE = 0

/** Rows `scrbddy audit` prints when no filter narrows the history. */
const HISTORY_LIMIT = 20

/** Milliseconds in a day, which turns a prune age in days into a timestamp cutoff. */
const MS_PER_DAY = 86_400_000

/** Version reported by `--version`. */
const VERSION = "0.1.0"

/**
 * A stored setting, a command-line value, or the environment could not be used
 * as given. Distinct from a scan or redaction failure: nothing was attempted.
 */
class InputInvalid extends Schema.TaggedError<InputInvalid>()("InputInvalid", {
  what: Schema.String,
  reason: Schema.String
}) {}

/** A `settings` row. */
const settingRow = Schema.Struct({ key: Schema.String, value: Schema.String })

/** A `custom_paths` row. */
const customPathRow = Schema.Struct({ path: Schema.String, kind: sourceKind })

/** A `file_errors` row, narrowed to what the status display needs. */
const fileErrorRow = Schema.Struct({ path: Schema.String, reason: refusalReason })

/** A `files` row, narrowed to the path it caches. */
const scannedRow = Schema.Struct({ path: Schema.String })

/** Applied redaction counts grouped by source. */
const sourceFindingRow = Schema.Struct({ sourceId: Schema.String, findings: Schema.Number })

/** A `redactions` row as the audit history renders it. */
const historyRow = Schema.Struct({
  ts: Schema.String,
  path: Schema.String,
  line: Schema.Number,
  rule: Schema.String,
  hint: Schema.String,
  state: Schema.String
})

/** A `redactions` row narrowed to the hint a rollback listing prints beside a candidate. */
const hintRow = Schema.Struct({ id: Schema.Number, hint: Schema.String })

/** A single aggregate count. */
const countRow = Schema.Struct({ count: Schema.Number })

/** The freshness window as it is stored: a positive whole number of seconds. */
const freshnessSetting = Schema.NumberFromString.pipe(Schema.int(), Schema.positive())

/** A user-supplied path, once expanded and resolved. */
const absolutePath = Schema.String.pipe(
  Schema.filter((value) => value.startsWith("/") && !value.includes("\0"), {
    message: () => "expected an absolute path holding no NUL byte"
  })
)

const decodeSettings = Schema.decodeUnknown(Schema.Array(settingRow))
const decodeCustomPaths = Schema.decodeUnknown(Schema.Array(customPathRow))
const decodeFileErrors = Schema.decodeUnknown(Schema.Array(fileErrorRow))
const decodeScanned = Schema.decodeUnknown(Schema.Array(scannedRow))
const decodeSourceFindings = Schema.decodeUnknown(Schema.Array(sourceFindingRow))
const decodeHistory = Schema.decodeUnknown(Schema.Array(historyRow))
const decodeHints = Schema.decodeUnknown(Schema.Array(hintRow))
const decodeCounts = Schema.decodeUnknown(Schema.Array(countRow))
const decodeFreshness = Schema.decodeUnknown(freshnessSetting)
const decodeAbsolutePath = Schema.decodeUnknown(absolutePath)

/** One row of the custom path table. */
type CustomPath = typeof customPathRow.Type

/** One row of the rendered redaction history. */
type HistoryEntry = typeof historyRow.Type

/**
 * Turns a row-decode failure into this module's error type. A row that cannot be
 * read is a refusal to render, never a silently dropped record.
 *
 * @param table The table whose row failed to decode.
 * @returns A handler producing an InputInvalid naming the table.
 */
const undecodable = (table: string) => (error: ParseError): Effect.Effect<never, InputInvalid> =>
  new InputInvalid({ what: `${table} row`, reason: error.message })

/**
 * The home directory every scrbddy path derives from. Nothing this CLI does is
 * meaningful without it, so its absence refuses the command outright.
 */
const homeDirectory: Effect.Effect<string, InputInvalid> = Effect.mapError(
  Config.string(HOME_VARIABLE),
  () => new InputInvalid({ what: HOME_VARIABLE, reason: "the environment variable is not set" })
)

/**
 * Rewrites a platform failure as a ScanFailure. Each variant is handled by tag so
 * the reason names what actually went wrong rather than "io error".
 *
 * @param target The path the failure is about.
 * @param step What was being attempted.
 * @param effect The platform effect to rewrite.
 * @returns The same effect with a ScanFailure error channel.
 */
const asScanFailure = <A, R>(
  target: string,
  step: string,
  effect: Effect.Effect<A, PlatformError, R>
): Effect.Effect<A, ScanFailure, R> =>
  effect.pipe(
    Effect.catchTags({
      BadArgument: (error) => new ScanFailure({ target, reason: `${step}: bad argument: ${error.message}` }),
      SystemError: (error) => new ScanFailure({ target, reason: `${step}: ${error.reason}: ${error.message}` })
    })
  )

/** The current instant as an ISO-8601 string, read through the Clock. */
const nowIso = Effect.map(Clock.currentTimeMillis, (ms) => new Date(ms).toISOString())

/**
 * Runs `body` while holding the scan lock, so a scheduled run and a manual one
 * never rewrite the same file at once. Effect's FileSystem exposes no `flock`, so
 * the lock is a file created with an exclusive flag; the finaliser removes it on
 * every ordinary exit, including interruption. A process killed outright leaves it
 * behind, and the refusal names the path so it can be cleared by hand.
 *
 * @param body The work to run under the lock.
 * @returns The body's result, or a ScanFailure describing the contention.
 */
const withScanLock = <A, E, R>(
  body: Effect.Effect<A, E, R>
): Effect.Effect<A, E | ScanFailure | InputInvalid, R | FileSystem.FileSystem | Path.Path> =>
  Effect.scoped(
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      const path = yield* Path.Path
      const directory = path.join(yield* homeDirectory, STATE_DIRECTORY)
      const lockPath = path.join(directory, LOCK_FILE)
      yield* asScanFailure(
        lockPath,
        "create state directory",
        fs.makeDirectory(directory, { recursive: true, mode: DIRECTORY_MODE })
      )
      yield* Effect.acquireRelease(fs.open(lockPath, { flag: "wx", mode: FILE_MODE }), () =>
        fs.remove(lockPath, { force: true }).pipe(
          Effect.catchTags({
            BadArgument: () => Effect.void,
            SystemError: () => Effect.void
          })
        )).pipe(
          Effect.catchTags({
            BadArgument: (error) =>
              new ScanFailure({ target: lockPath, reason: `bad argument: ${error.message}` }),
            SystemError: (error) =>
              new ScanFailure({
                target: lockPath,
                reason:
                  `another scrbddy run holds this lock, or a killed run left it behind (${error.reason}); ` +
                  `delete ${lockPath} to clear it`
              })
          })
        )
      return yield* body
    })
  )

/**
 * Reads every settings row into a map. Settings live in the database rather than
 * a config file, so this is the only place effective configuration comes from.
 */
const loadSettings = Effect.fn("loadSettings")(function* () {
  const sql = yield* SqlClient.SqlClient
  const rows = yield* sql`SELECT key, value FROM settings`
  const decoded = yield* decodeSettings(rows).pipe(Effect.catchTag("ParseError", undecodable("settings")))
  const entries: ReadonlyArray<readonly [string, string]> = decoded.map((row) => [row.key, row.value])
  return new Map(entries)
})

/**
 * Names the settings key holding whether one source is scanned.
 *
 * @param id The registry entry the flag applies to.
 * @returns The row key under which that entry's enabled flag is stored.
 */
const sourceKey = (id: string): string => `source.${id}`

/**
 * Reports whether a source is scanned. An absent row means enabled, so a fresh
 * install covers everything the registry knows about.
 *
 * @param settings The effective settings.
 * @param id The source id.
 * @returns True when the source participates in a scan.
 */
const isEnabled = (settings: ReadonlyMap<string, string>, id: string): boolean =>
  settings.get(sourceKey(id)) !== "disabled"

/**
 * Reads the freshness window. An unreadable value refuses the command rather than
 * falling back to the default, because a smaller window than the user asked for
 * widens what gets rewritten under a live session.
 *
 * @param settings The effective settings.
 * @returns The freshness window in seconds.
 */
const freshnessOf = (settings: ReadonlyMap<string, string>): Effect.Effect<number, InputInvalid> => {
  const raw = settings.get(FRESHNESS_KEY)
  if (raw === undefined) {
    return Effect.succeed(DEFAULT_FRESHNESS_SECONDS)
  }
  return decodeFreshness(raw).pipe(
    Effect.catchTag(
      "ParseError",
      (error) =>
        new InputInvalid({
          what: FRESHNESS_KEY,
          reason: `${error.message}; repair the settings row before scanning`
        })
    )
  )
}

/** Reads the custom paths the user added with `scrbddy path add`. */
const loadCustomPaths = Effect.fn("loadCustomPaths")(function* () {
  const sql = yield* SqlClient.SqlClient
  const rows = yield* sql`SELECT path, kind FROM custom_paths ORDER BY path`
  return yield* decodeCustomPaths(rows).pipe(Effect.catchTag("ParseError", undecodable("custom_paths")))
})

/**
 * Expands a leading tilde, resolves the result against the working directory, and
 * decodes it. Every path that reaches the database or the redactor passes here.
 */
const normalisePath = Effect.fn("normalisePath")(function* (raw: string) {
  const path = yield* Path.Path
  const home = yield* homeDirectory
  const expanded = raw.startsWith("~/") ? path.join(home, raw.slice(2)) : raw
  return yield* decodeAbsolutePath(path.resolve(expanded)).pipe(
    Effect.catchTag("ParseError", (error) => new InputInvalid({ what: raw, reason: error.message }))
  )
})

/** Every id `--source`, `source enable`, and `source disable` accept. */
const knownSourceIds: ReadonlySet<string> = new Set([
  ...sources.map((source) => source.id),
  CUSTOM_SOURCE_ID
])

/**
 * Refuses an unknown source id rather than scanning nothing and reporting success.
 *
 * @param id The id as the user typed it.
 * @returns The same id, or an InputInvalid.
 */
const requireKnownSource = (id: string): Effect.Effect<string, InputInvalid> =>
  knownSourceIds.has(id)
    ? Effect.succeed(id)
    : new InputInvalid({
      what: "source id",
      reason: `"${id}" is not a known source; "scrbddy status" lists them`
    })

/**
 * Validates the optional `--source` filter.
 *
 * @param only The filter as parsed from the command line.
 * @returns The same filter once its id is known to the registry.
 */
const validateOnly = (only: Option.Option<string>): Effect.Effect<Option.Option<string>, InputInvalid> =>
  Option.match(only, {
    onNone: (): Effect.Effect<Option.Option<string>, InputInvalid> => Effect.succeed(Option.none()),
    onSome: (id): Effect.Effect<Option.Option<string>, InputInvalid> =>
      Effect.map(requireKnownSource(id), Option.some)
  })

/** One file queued for scanning, carrying the source that supplied it. */
interface ScanTarget {
  readonly path: string
  readonly sourceId: string
  readonly kind: SourceKind
}

/** What one scan run holds constant across every file it touches. */
interface ScanContext {
  readonly runId: number
  readonly rulesetHash: string
  /**
   * The ruleset hash per file kind. A source's `kind` decides which parser and which
   * rewrite path a file goes through, so it belongs in the staleness identity: changing
   * a kind must re-scan that source rather than leaving its rows cached as clean.
   */
  readonly rulesetHashByKind: Readonly<Record<SourceKind, string>>
  readonly dryRun: boolean
  readonly all: boolean
  readonly freshnessSeconds: number
}

/** The services one scan run drives. */
interface ScanDeps {
  readonly fs: FileSystem.FileSystem
  readonly scanner: Context.Tag.Service<Scanner>
  readonly redactor: Context.Tag.Service<Redactor>
  readonly audit: Context.Tag.Service<Audit>
  readonly state: Context.Tag.Service<ScanState>
}

/** What one file contributed to the run totals. */
interface FileOutcome {
  readonly scanned: boolean
  readonly changed: boolean
  readonly redactions: number
  readonly refused: boolean
}

/** Totals a run reports and stores. */
interface RunSummary {
  readonly scanned: number
  readonly changed: number
  readonly redactions: number
  readonly refused: number
}

/** What `scan` was asked to do. */
interface ScanRequest {
  readonly dryRun: boolean
  readonly all: boolean
  readonly source: Option.Option<string>
}

/** A file the cache said had not moved. */
const notScanned: FileOutcome = { scanned: false, changed: false, redactions: 0, refused: false }

/** A file that was examined but left alone. */
const wasRefused: FileOutcome = { scanned: true, changed: false, redactions: 0, refused: true }

/**
 * Milliseconds of a stat's mtime.
 *
 * @param info The stat result.
 * @returns The modification time, or zero when the filesystem reports none.
 */
const mtimeMillis = (info: FileSystem.File.Info): number =>
  Option.match(info.mtime, { onNone: () => 0, onSome: (mtime) => mtime.getTime() })

/**
 * Reads the mtime and size a `files` row must hold for one path.
 *
 * @param deps The services this run drives.
 * @param target An absolute file path.
 * @returns The file's current modification time and size.
 */
const fileState = (deps: ScanDeps, target: string) =>
  Effect.map(deps.fs.stat(target), (info) => ({ mtimeMs: mtimeMillis(info), size: Number(info.size) }))

/**
 * Records a file that was not examined. Every refusal becomes a `file_errors` row
 * and a warning, never a silent pass that later renders green.
 *
 * @param deps The services this run drives.
 * @param ctx What this run holds constant.
 * @param refusal Which file was left alone, and why.
 * @returns The outcome that file contributes to the run totals.
 */
const recordRefusal = (deps: ScanDeps, ctx: ScanContext, refusal: Refusal) =>
  Effect.gen(function* () {
    const detail = refusal.detail ?? "no detail"
    yield* Effect.logWarning(`unexamined ${refusal.path}: ${refusal.reason} (${detail})`)
    yield* deps.audit.recordRefusal(ctx.runId, refusal)
    return wasRefused
  })

/**
 * Settles one file after the redactor has returned. The redaction rows are written by
 * the redactor itself, inside the swap, so the sealed secret and the row naming it land
 * together; what is left here is the `files` row. It is written only by a run that
 * applies, and only from post-write mtime and size: pre-write values re-queue the file
 * forever, and a dry run that cached them would mark the whole corpus clean before
 * anything had been touched.
 *
 * @param deps The services this run drives.
 * @param ctx What this run holds constant.
 * @param target The file that was processed.
 * @param outcome What the redactor reported.
 * @returns The outcome that file contributes to the run totals.
 */
const settle = (deps: ScanDeps, ctx: ScanContext, target: ScanTarget, outcome: RedactionOutcome) =>
  Effect.gen(function* () {
    const refusal = outcome.refusal
    if (refusal !== undefined) {
      return yield* recordRefusal(deps, ctx, refusal)
    }
    if (!ctx.dryRun) {
      const after = yield* fileState(deps, target.path)
      yield* deps.state.record({
        path: target.path,
        sourceId: target.sourceId,
        mtimeMs: after.mtimeMs,
        size: after.size,
        rulesetHash: ctx.rulesetHashByKind[target.kind],
        scannedAt: yield* nowIso
      })
    }
    const found = outcome.redactions.length
    const done: FileOutcome = { scanned: true, changed: found > 0, redactions: found, refused: false }
    return done
  })

/**
 * Scans and redacts one file. `--all` bypasses the cache; otherwise the cache
 * decides, and a differing ruleset hash counts as stale whatever the mtime says.
 *
 * @param deps The services this run drives.
 * @param ctx What this run holds constant.
 * @param target The file to process.
 * @returns The outcome that file contributes to the run totals.
 */
const scanOne = (deps: ScanDeps, ctx: ScanContext, target: ScanTarget) =>
  Effect.gen(function* () {
    const before = yield* fileState(deps, target.path)
    if (!ctx.all) {
      const needed = yield* deps.state.needsScan({
        path: target.path,
        mtimeMs: before.mtimeMs,
        size: before.size,
        rulesetHash: ctx.rulesetHashByKind[target.kind]
      })
      if (!needed) {
        return notScanned
      }
    }
    const findings = yield* deps.scanner.scanPath(target.path)
    const outcome = yield* deps.redactor.redactFile({
      runId: ctx.runId,
      path: target.path,
      kind: target.kind,
      sourceId: target.sourceId,
      findings,
      dryRun: ctx.dryRun,
      freshnessSeconds: ctx.freshnessSeconds
    })
    return yield* settle(deps, ctx, target, outcome)
  })

/**
 * Isolates one file's failures. A file that cannot be stat'd, scanned, or written
 * is recorded against the run and left alone; the rest of the corpus still runs.
 * A database failure is deliberately not caught here, because it is not local to
 * one file and the run has nowhere left to record anything. Neither is a vault
 * failure: one key store that stopped answering would otherwise write a refusal per
 * file, and the run would keep rewriting files it could no longer seal.
 *
 * @param deps The services this run drives.
 * @param ctx What this run holds constant.
 * @param target The file to process.
 * @returns The outcome that file contributes to the run totals.
 */
const guarded = (deps: ScanDeps, ctx: ScanContext, target: ScanTarget) =>
  scanOne(deps, ctx, target).pipe(
    Effect.catchTags({
      BadArgument: (error) =>
        recordRefusal(deps, ctx, {
          path: target.path,
          reason: "io",
          detail: `bad argument: ${error.message}`
        }),
      SystemError: (error) =>
        recordRefusal(deps, ctx, {
          path: target.path,
          reason: "io",
          detail: `${error.reason}: ${error.message}`
        }),
      ScanFailure: (error) =>
        recordRefusal(deps, ctx, { path: target.path, reason: "parse", detail: error.reason }),
      RedactionFailure: (error) =>
        recordRefusal(deps, ctx, { path: target.path, reason: "io", detail: error.reason })
    })
  )

/**
 * Folds per-file outcomes into the totals stored on the run.
 *
 * @param outcomes One entry per queued file.
 * @returns The run totals.
 */
const summarise = (outcomes: readonly FileOutcome[]): RunSummary =>
  outcomes.reduce<RunSummary>(
    (total, one) => ({
      scanned: total.scanned + (one.scanned ? 1 : 0),
      changed: total.changed + (one.changed ? 1 : 0),
      redactions: total.redactions + one.redactions,
      refused: total.refused + (one.refused ? 1 : 0)
    }),
    { scanned: 0, changed: 0, redactions: 0, refused: 0 }
  )

/**
 * Expands the enabled sources and custom paths into the files this run queues.
 *
 * @param input The detected sources, custom paths, settings, and `--source` filter.
 * @param input.detected Every source the registry resolved on this machine.
 * @param input.custom The custom paths the user added.
 * @param input.settings The effective settings.
 * @param input.only The `--source` filter, when one was given.
 * @returns The files to scan, in registry order.
 */
const selectTargets = (input: {
  readonly detected: readonly DetectedSource[]
  readonly custom: readonly CustomPath[]
  readonly settings: ReadonlyMap<string, string>
  readonly only: Option.Option<string>
}): readonly ScanTarget[] => {
  const wanted = (id: string): boolean =>
    isEnabled(input.settings, id) &&
    Option.match(input.only, { onNone: () => true, onSome: (only) => only === id })
  const fromRegistry = input.detected
    .filter((entry) => wanted(entry.source.id))
    .flatMap((entry) =>
      entry.files.map((file) => ({ path: file, sourceId: entry.source.id, kind: entry.source.kind })))
  const fromCustom: readonly ScanTarget[] = wanted(CUSTOM_SOURCE_ID)
    ? input.custom.map((row) => ({ path: row.path, sourceId: CUSTOM_SOURCE_ID, kind: row.kind }))
    : []
  return [...fromRegistry, ...fromCustom]
}

/**
 * Prints what a run did. A dry run says so in every line, because the counts are
 * otherwise indistinguishable from a run that rewrote the same files.
 *
 * @param dryRun Whether the run applied its findings.
 * @param queued How many files the run considered.
 * @param summary The run totals.
 * @returns An effect that completes once the report is printed.
 */
const reportScan = (dryRun: boolean, queued: number, summary: RunSummary) =>
  Effect.gen(function* () {
    const mode = dryRun ? "dry run" : "applied"
    const verb = dryRun ? "would change" : "changed"
    const noun = dryRun ? "would be redacted" : "redacted"
    yield* Console.log(
      `${mode}: ${queued} queued · ${summary.scanned} scanned · ${summary.changed} ${verb} · ` +
        `${summary.redactions} ${noun} · ${summary.refused} unexamined`
    )
    if (summary.refused > 0) {
      yield* Console.log(`  "scrbddy status" names every unexamined file and the gate that refused it`)
    }
    if (dryRun && summary.redactions > 0) {
      yield* Console.log(`  nothing was modified; run "scrbddy scan" to apply`)
    }
  })

/**
 * Establishes that sealing works before anything is scanned or rewritten.
 *
 * A vault that cannot supply a key fails the whole run, once, before the first
 * subprocess and the first file. Handling it per file would be wrong twice over: one
 * global cause would write a `file_errors` row against every path, and every file it
 * let through would be rewritten with no sealed copy behind it.
 *
 * The one tag the probe can fail with is caught by name and re-raised as itself with the
 * consequence spelled out, so the reason the user reads says what the run did about it.
 *
 * @param vault The key store.
 * @returns The backend that answered.
 */
const probeVault = (
  vault: Context.Tag.Service<Vault>
): Effect.Effect<VaultBackend, VaultUnavailable> =>
  vault.probe().pipe(
    Effect.catchTag("VaultUnavailable", (error) =>
      Effect.fail(
        new VaultUnavailable({
          backend: error.backend,
          reason:
            `${error.reason}; nothing was scanned. Redaction cannot be undone without the ` +
            `vault, so the run refuses rather than making edits it cannot reverse`
        })
      ))
  )

/**
 * Drops ciphertext past its retention window, then destroys the epoch keys nothing is
 * sealed under any more.
 *
 * Destroying the key is what actually erases those secrets: a DELETE leaves the
 * ciphertext in SQLite's freelist and its write-ahead log, and in every backup already
 * taken of both.
 *
 * @param audit The audit trail.
 * @param vault The key store.
 * @returns An effect that completes once expired secrets are unrecoverable.
 */
const purgeExpiredSecrets = Effect.fn("purgeExpiredSecrets")(function* (
  audit: Context.Tag.Service<Audit>,
  vault: Context.Tag.Service<Vault>
) {
  const spent = yield* audit.purgeExpiredVault(yield* nowIso)
  yield* Effect.forEach(spent, (keyId) => vault.destroyEpoch(keyId), {
    concurrency: 1,
    discard: true
  })
  yield* spent.length === 0
    ? Effect.void
    : Effect.logInfo(`destroyed ${spent.length} expired vault key(s): ${spent.join(", ")}`)
})

/**
 * One scan, end to end: open a run row, walk the selected files, and close it.
 * The lock is taken by the caller, so this never runs beside another pass.
 */
const scanPipeline = Effect.fn("scanPipeline")(function* (input: ScanRequest) {
  const deps: ScanDeps = {
    fs: yield* FileSystem.FileSystem,
    scanner: yield* Scanner,
    redactor: yield* Redactor,
    audit: yield* Audit,
    state: yield* ScanState
  }
  const vault = yield* Vault
  const registry = yield* SourceRegistry
  const only = yield* validateOnly(input.source)
  const settings = yield* loadSettings()
  const freshnessSeconds = yield* freshnessOf(settings)
  yield* probeVault(vault)
  const rulesetHash = yield* deps.scanner.rulesetHash("jsonl")
  const rulesetHashByKind = {
    jsonl: rulesetHash,
    text: yield* deps.scanner.rulesetHash("text")
  } as const
  const runId = yield* deps.audit.startRun({ dryRun: input.dryRun, rulesetHash })
  yield* deps.audit.reconcileStalePending(runId)
  yield* purgeExpiredSecrets(deps.audit, vault)
  const detected = yield* registry.detect()
  const custom = yield* loadCustomPaths()
  const targets = selectTargets({ detected, custom, settings, only })
  const ctx: ScanContext = {
    runId,
    rulesetHash,
    rulesetHashByKind,
    dryRun: input.dryRun,
    all: input.all,
    freshnessSeconds
  }
  const outcomes = yield* Effect.forEach(targets, (target) => guarded(deps, ctx, target), {
    concurrency: 1
  }).pipe(
    Effect.onError((cause) =>
      deps.audit
        .finishRun({ runId, filesScanned: 0, filesChanged: 0, error: Cause.pretty(cause) })
        .pipe(Effect.catchTag("SqlError", () => Effect.void)))
  )
  const summary = summarise(outcomes)
  yield* deps.audit.finishRun({
    runId,
    filesScanned: summary.scanned,
    filesChanged: summary.changed
  })
  yield* reportScan(input.dryRun, targets.length, summary)
})

/** One scan under the exclusive lock. Both `scan` and `install` come through here. */
const scanAll = Effect.fn("scanAll")(function* (input: ScanRequest) {
  yield* withScanLock(scanPipeline(input))
})

/** Everything `status` needs to judge a source without scanning it. */
interface StatusView {
  readonly scanned: ReadonlySet<string>
  readonly refusals: ReadonlyMap<string, RefusalReason>
  readonly findings: ReadonlyMap<string, number>
}

/**
 * Reads the ruleset hash, tolerating a gitleaks that cannot be run. Without it no
 * file can be shown as covered, which is what an empty hash renders.
 *
 * @param scanner The detection service.
 * @returns The current ruleset hash, or none.
 */
const rulesetHashOption = (
  scanner: Context.Tag.Service<Scanner>
): Effect.Effect<Option.Option<readonly string[]>> =>
  Effect.all([scanner.rulesetHash("jsonl"), scanner.rulesetHash("text")]).pipe(
    Effect.map(Option.some),
    Effect.catchTag("ScanFailure", (error) =>
      Effect.logWarning(`ruleset unavailable: ${error.reason}`).pipe(Effect.as(Option.none<readonly string[]>())))
  )

/** Reads the paths already scanned under the current ruleset. */
const scannedPaths = Effect.fn("scannedPaths")(function* (
  hashes: Option.Option<readonly string[]>
) {
  if (Option.isNone(hashes)) {
    return new Set<string>()
  }
  const sql = yield* SqlClient.SqlClient
  const rows = yield* sql`SELECT path FROM files WHERE ruleset_hash IN ${sql.in(hashes.value)}`
  const decoded = yield* decodeScanned(rows).pipe(Effect.catchTag("ParseError", undecodable("files")))
  return new Set(decoded.map((row) => row.path))
})

/** Reads the refusals recorded against the most recent run. */
const lastRunRefusals = Effect.fn("lastRunRefusals")(function* () {
  const sql = yield* SqlClient.SqlClient
  const rows = yield* sql`
    SELECT path, reason FROM file_errors WHERE run_id = (SELECT MAX(id) FROM runs)
  `
  const decoded = yield* decodeFileErrors(rows).pipe(
    Effect.catchTag("ParseError", undecodable("file_errors"))
  )
  const entries: ReadonlyArray<readonly [string, RefusalReason]> = decoded.map((row) => [
    row.path,
    row.reason
  ])
  return new Map(entries)
})

/** Counts applied redactions per source. */
const findingsBySource = Effect.fn("findingsBySource")(function* () {
  const sql = yield* SqlClient.SqlClient
  const rows = yield* sql`
    SELECT source_id AS sourceId, COUNT(*) AS findings
    FROM redactions
    WHERE dry_run = 0 AND state = 'applied'
    GROUP BY source_id
  `
  const decoded = yield* decodeSourceFindings(rows).pipe(
    Effect.catchTag("ParseError", undecodable("redactions"))
  )
  const entries: ReadonlyArray<readonly [string, number]> = decoded.map((row) => [
    row.sourceId,
    row.findings
  ])
  return new Map(entries)
})

/**
 * Chooses a source's headline state. A source with unexamined files is `partial`
 * whatever else is true of it: rendering it clean would assert coverage the run
 * never achieved, and rendering it as findings would hide the gap.
 *
 * @param files How many files the source resolved to.
 * @param unexamined How many of them were not covered.
 * @param findings How many secrets were redacted from the source.
 * @returns The state to render.
 */
const stateOf = (files: number, unexamined: number, findings: number): SourceStatus["state"] => {
  if (files === 0) {
    return "not-found"
  }
  if (unexamined > 0) {
    return "partial"
  }
  return findings > 0 ? "findings" : "clean"
}

/** Marker printed against each state, keyed so a new state fails to compile. */
const markers: Record<SourceStatus["state"], string> = {
  clean: "●",
  findings: "!",
  partial: "◐",
  "not-found": "○"
}

/**
 * Renders a file count.
 *
 * @param count How many files the source resolved to.
 * @returns The count as it appears in the status column.
 */
const fileCountText = (count: number): string => {
  if (count === 0) {
    return ""
  }
  return count === 1 ? "1 file" : `${count} files`
}

/**
 * Summarises why files went unexamined, so `partial` carries a reason rather than
 * a bare count.
 *
 * @param unexamined The paths that were not covered.
 * @param refusals The refusals recorded against the last run.
 * @returns A comma-separated breakdown by reason.
 */
const reasonBreakdown = (
  unexamined: readonly string[],
  refusals: ReadonlyMap<string, RefusalReason>
): string => {
  const counts = new Map<string, number>()
  for (const file of unexamined) {
    const reason = refusals.get(file) ?? "never scanned"
    counts.set(reason, (counts.get(reason) ?? 0) + 1)
  }
  return [...counts.entries()].map(([reason, count]) => `${count} ${reason}`).join(", ")
}

/**
 * Renders one source's line.
 *
 * @param label How the source is named in the display.
 * @param sourceId The source id findings are counted under.
 * @param files The files the source resolved to.
 * @param view What the database knows about coverage.
 * @returns The rendered line.
 */
const sourceLine = (
  label: string,
  sourceId: string,
  files: readonly string[],
  view: StatusView
): string => {
  const unexamined = files.filter((file) => !view.scanned.has(file))
  const findings = view.findings.get(sourceId) ?? 0
  const state = stateOf(files.length, unexamined.length, findings)
  const head = `  ${markers[state]} ${label.padEnd(24)}${fileCountText(files.length).padStart(10)}   ${
    state.padEnd(10)
  }`
  const notes: string[] = []
  if (findings > 0) {
    notes.push(findings === 1 ? "1 finding" : `${findings} findings`)
  }
  if (unexamined.length > 0) {
    notes.push(`${unexamined.length} unexamined (${reasonBreakdown(unexamined, view.refusals)})`)
  }
  return notes.length === 0 ? head : `${head} ${notes.join("; ")}`
}

/**
 * Pads a clock component to two digits.
 *
 * @param value An hour or a minute.
 * @returns The value as two digits.
 */
const pad2 = (value: number): string => value.toString().padStart(2, "0")

/**
 * Right-aligns a count in a fixed column.
 *
 * @param value The count to render.
 * @param width The column width.
 * @returns The count padded to the column width.
 */
const padCount = (value: number, width: number): string => value.toString().padStart(width)

/**
 * Renders a time of day.
 *
 * @param at The scheduled time.
 * @param at.hour The hour of the scheduled scan.
 * @param at.minute The minute of the scheduled scan.
 * @returns The time as `HH:MM`.
 */
const clockText = (at: { readonly hour: number; readonly minute: number }): string =>
  `${pad2(at.hour)}:${pad2(at.minute)}`

/**
 * Renders the schedule line. A schedule that cannot be read says so rather than
 * rendering as absent, which would read as "nothing is installed".
 *
 * @param schedule The schedule service.
 * @returns The line describing the installed schedule.
 */
const scheduleText = (schedule: Context.Tag.Service<ScheduleService>): Effect.Effect<string> =>
  schedule.status().pipe(
    Effect.map((at) =>
      Option.match(at, {
        onNone: () => "not scheduled",
        onSome: (time) => `scheduled   next run ${clockText(time)}`
      })),
    Effect.catchTag("ScheduleFailure", (error) => Effect.succeed(`schedule unreadable: ${error.reason}`))
  )

/**
 * Names the vault backend in words. The two are not equally strong — the keychain holds
 * the key where the login session gates it, the file backend in a 0600 file that
 * anything running as this user can read — and a status display that named neither
 * would imply they were the same thing.
 *
 * The probe is deliberate rather than a platform guess: it reports the backend a scan
 * would actually get, and says so when a scan would get none.
 *
 * @param vault The key store.
 * @returns The line describing the backend in use.
 */
const vaultText = (vault: Context.Tag.Service<Vault>): Effect.Effect<string> =>
  vault.probe().pipe(
    Effect.map((backend) =>
      backend === "keychain"
        ? "keychain (login keychain)"
        : "file (a 0600 key file, weaker than the keychain)"),
    Effect.catchTag("VaultUnavailable", (error) =>
      Effect.succeed(`unavailable: ${error.reason}; a scan refuses to run`))
  )

/**
 * Renders how a source is labelled, marking the ones a scan skips.
 *
 * @param settings The effective settings.
 * @param id The source id.
 * @returns The label for the status line.
 */
const labelFor = (settings: ReadonlyMap<string, string>, id: string): string =>
  isEnabled(settings, id) ? id : `${id} (disabled)`

/**
 * Lists the sources a scan currently skips.
 *
 * @param settings The effective settings.
 * @returns The disabled ids, or "none".
 */
const disabledList = (settings: ReadonlyMap<string, string>): string => {
  const ids = sources.filter((source) => !isEnabled(settings, source.id)).map((source) => source.id)
  return ids.length === 0 ? "none" : ids.join(", ")
}

/**
 * Renders the last completed run.
 *
 * @param last The most recent finished run, if any.
 * @returns The rendered line.
 */
const lastRunLine = (
  last: Option.Option<{
    readonly startedAt: string
    readonly filesScanned: number
    readonly filesChanged: number
  }>
): string =>
  Option.match(last, {
    onNone: () => "LAST RUN  never",
    onSome: (run) =>
      `LAST RUN  ${run.startedAt} · ${run.filesScanned} scanned · ${run.filesChanged} changed`
  })

/**
 * Renders one rotation row, the tool's primary output.
 *
 * @param entry One distinct secret that was redacted.
 * @returns The rendered line.
 */
const rotationLine = (entry: RotationEntry): string =>
  `  ${entry.rule.padEnd(26)}${entry.hint.padEnd(22)}${padCount(entry.hits, 4)} hits   last seen ${entry.lastSeen}`

/**
 * Renders one history row.
 *
 * @param row One recorded redaction.
 * @returns The rendered line.
 */
const historyLine = (row: HistoryEntry): string =>
  `  ${row.ts}  ${row.rule.padEnd(26)}${row.hint.padEnd(22)}${row.state.padEnd(9)}${row.path}:${row.line}`

/**
 * Renders the custom-path block, as one rollup line plus the paths behind it.
 *
 * @param custom The custom paths the user added.
 * @param view What the database knows about coverage.
 * @returns An effect that completes once the block is printed.
 */
const renderCustomBlock = (custom: readonly CustomPath[], view: StatusView) =>
  Effect.gen(function* () {
    if (custom.length === 0) {
      return
    }
    yield* Console.log("")
    yield* Console.log("CUSTOM")
    yield* Console.log(
      sourceLine(CUSTOM_SOURCE_ID, CUSTOM_SOURCE_ID, custom.map((row) => row.path), view)
    )
    yield* Effect.forEach(custom, (row) => Console.log(`      ${row.path} (${row.kind})`), {
      concurrency: 1,
      discard: true
    })
  })

/**
 * Renders the rotation list.
 *
 * @param rotation One entry per distinct secret.
 * @returns An effect that completes once the block is printed.
 */
const renderRotationBlock = (rotation: readonly RotationEntry[]) =>
  Effect.gen(function* () {
    if (rotation.length === 0) {
      return
    }
    yield* Console.log("")
    yield* Console.log("KEYS TO ROTATE")
    yield* Effect.forEach(rotation, (entry) => Console.log(rotationLine(entry)), {
      concurrency: 1,
      discard: true
    })
  })

/**
 * Renders the whole status display: schedule, per-source coverage, custom paths,
 * effective settings, the last run, and the rotation summary.
 */
const runStatus = Effect.fn("runStatus")(function* () {
  const registry = yield* SourceRegistry
  const scanner = yield* Scanner
  const audit = yield* Audit
  const schedule = yield* ScheduleService
  const vault = yield* Vault
  const settings = yield* loadSettings()
  const view: StatusView = {
    scanned: yield* scannedPaths(yield* rulesetHashOption(scanner)),
    refusals: yield* lastRunRefusals(),
    findings: yield* findingsBySource()
  }
  const detected = yield* registry.detect()
  const custom = yield* loadCustomPaths()
  const heading = yield* scheduleText(schedule)
  const freshness = yield* freshnessOf(settings)
  yield* Console.log("")
  yield* Console.log(`scrbddy  ${heading}`)
  yield* Console.log("")
  yield* Console.log("DETECTED")
  yield* Effect.forEach(
    detected,
    (entry) =>
      Console.log(sourceLine(labelFor(settings, entry.source.id), entry.source.id, entry.files, view)),
    { concurrency: 1, discard: true }
  )
  yield* renderCustomBlock(custom, view)
  yield* Console.log("")
  yield* Console.log("SETTINGS")
  yield* Console.log(`  freshnessSeconds  ${freshness}`)
  yield* Console.log(`  disabled sources  ${disabledList(settings)}`)
  yield* Console.log(`  vault backend     ${yield* vaultText(vault)}`)
  yield* Console.log(
    `  recoverable       ${yield* audit.vaultCount()} redaction(s); ` +
      `"scrbddy rollback --list" shows until when`
  )
  yield* Console.log("")
  yield* Console.log(lastRunLine(yield* audit.lastRun()))
  yield* renderRotationBlock(yield* audit.rotationList())
})

/** Prints the rotation list, narrowed by the audit filters. */
const renderRotationList = Effect.fn("renderRotationList")(function* (
  rule: Option.Option<string>,
  since: Option.Option<string>
) {
  const audit = yield* Audit
  const ruleFilter = Option.getOrNull(rule)
  const sinceFilter = Option.getOrNull(since)
  const rotation = (yield* audit.rotationList())
    .filter((entry) => ruleFilter === null || entry.rule === ruleFilter)
    .filter((entry) => sinceFilter === null || entry.lastSeen >= sinceFilter)
  if (rotation.length === 0) {
    yield* Console.log("no keys to rotate")
    return
  }
  yield* Console.log("KEYS TO ROTATE")
  yield* Effect.forEach(rotation, (entry) => Console.log(rotationLine(entry)), {
    concurrency: 1,
    discard: true
  })
})

/** Prints the redaction history, narrowed by the audit filters. */
const renderHistory = Effect.fn("renderHistory")(function* (
  rule: Option.Option<string>,
  since: Option.Option<string>
) {
  const sql = yield* SqlClient.SqlClient
  const ruleFilter = Option.getOrNull(rule)
  const sinceFilter = Option.getOrNull(since)
  const rows = yield* sql`
    SELECT ts, path, line, rule, hint, state
    FROM redactions
    WHERE dry_run = 0
      AND (${ruleFilter} IS NULL OR rule = ${ruleFilter})
      AND (${sinceFilter} IS NULL OR ts >= ${sinceFilter})
    ORDER BY ts DESC, id DESC
    LIMIT ${HISTORY_LIMIT}
  `
  const history = yield* decodeHistory(rows).pipe(
    Effect.catchTag("ParseError", undecodable("redactions"))
  )
  if (history.length === 0) {
    yield* Console.log("no redactions recorded")
    return
  }
  yield* Console.log("REDACTIONS")
  yield* Effect.forEach(history, (row) => Console.log(historyLine(row)), {
    concurrency: 1,
    discard: true
  })
})

/**
 * Counts the redactions a prune is about to make permanent.
 *
 * @param cutoff The ISO-8601 instant rows are pruned before.
 * @returns How many rows older than the cutoff still have a sealed secret behind them.
 */
const recoverableBefore = Effect.fn("recoverableBefore")(function* (cutoff: string) {
  const sql = yield* SqlClient.SqlClient
  const rows = yield* sql`
    SELECT COUNT(*) AS count
    FROM redactions r
    JOIN secret_vault v ON v.token = r.token
    WHERE r.ts < ${cutoff}
  `
  const counts = yield* decodeCounts(rows).pipe(
    Effect.catchTag("ParseError", undecodable("redactions"))
  )
  const first = counts[0]
  return first === undefined ? 0 : first.count
})

/**
 * Deletes audit rows older than the cutoff, and says what recoverability that costs
 * before it costs it.
 *
 * Sealed secrets go first. `secret_vault` is keyed by token and holds no foreign key,
 * so deleting the redactions naming those tokens would leave ciphertext behind that
 * nothing can reach, undo, or account for. The rest follows the same order for the
 * usual reason: children before the run rows they reference, and a run still holding
 * rows is kept.
 */
const pruneOlderThan = Effect.fn("pruneOlderThan")(function* (days: number) {
  const sql = yield* SqlClient.SqlClient
  const now = yield* Clock.currentTimeMillis
  const cutoff = new Date(now - days * MS_PER_DAY).toISOString()
  const losing = yield* recoverableBefore(cutoff)
  yield* Console.log(
    `${losing} redaction(s) recorded before ${cutoff} lose their sealed copy and stop ` +
      `being recoverable`
  )
  yield* sql.withTransaction(
    Effect.gen(function* () {
      yield* sql`
        DELETE FROM secret_vault
        WHERE token IN (
          SELECT token FROM redactions WHERE ts < ${cutoff} AND token IS NOT NULL
        )
      `
      yield* sql`DELETE FROM redactions WHERE ts < ${cutoff}`
      yield* sql`DELETE FROM file_errors WHERE ts < ${cutoff}`
      yield* sql`
        DELETE FROM runs
        WHERE started_at < ${cutoff}
          AND id NOT IN (SELECT run_id FROM redactions)
          AND id NOT IN (SELECT run_id FROM file_errors)
      `
    })
  )
  yield* Console.log(`pruned audit rows recorded before ${cutoff}`)
})

/** Answers `scrbddy audit`: prune, the rotation list, or the recent history. */
const runAudit = Effect.fn("runAudit")(function* (input: {
  readonly rotate: boolean
  readonly rule: Option.Option<string>
  readonly since: Option.Option<Date>
  readonly prune: Option.Option<number>
}) {
  if (Option.isSome(input.prune)) {
    yield* pruneOlderThan(input.prune.value)
    return
  }
  const since = Option.map(input.since, (date) => date.toISOString())
  if (input.rotate) {
    yield* renderRotationList(input.rule, since)
    return
  }
  yield* renderHistory(input.rule, since)
})

/** What a recorded redaction is worth now, judged without opening its ciphertext. */
type RecoveryState = "recoverable" | "expired" | "key-missing"

/** What `rollback` was asked to do. */
interface RollbackRequest {
  readonly list: boolean
  readonly run: Option.Option<number>
  readonly path: Option.Option<string>
  readonly id: Option.Option<number>
}

/** Which recorded redactions one rollback covers. */
interface RollbackScope {
  readonly runId?: number
  readonly path?: string
  readonly redactionId?: number
}

/**
 * Works out which redactions the invocation names.
 *
 * An unfiltered rollback would put every sealed secret in the database back on disk, so
 * it is refused rather than read as "all". `--list` needs no selector, because a listing
 * writes nothing.
 *
 * @param input The parsed command line.
 * @returns The scope to query candidates with.
 */
const rollbackScope = Effect.fn("rollbackScope")(function* (input: RollbackRequest) {
  const chosen = [
    Option.isSome(input.run),
    Option.isSome(input.path),
    Option.isSome(input.id)
  ].filter((selected) => selected).length
  if (chosen > 1) {
    return yield* new InputInvalid({
      what: "rollback",
      reason: "pass exactly one of --run, --path, and --id"
    })
  }
  if (chosen === 0 && !input.list) {
    return yield* new InputInvalid({
      what: "rollback",
      reason:
        "name what to undo with --run, --path, or --id; " +
        `"scrbddy rollback --list" shows what is recoverable`
    })
  }
  const target = yield* Option.match(input.path, {
    onNone: (): Effect.Effect<Option.Option<string>, InputInvalid, Path.Path> =>
      Effect.succeed(Option.none()),
    onSome: (raw): Effect.Effect<Option.Option<string>, InputInvalid, Path.Path> =>
      Effect.map(normalisePath(raw), Option.some)
  })
  const scope: RollbackScope = {
    ...(Option.isSome(input.run) ? { runId: input.run.value } : {}),
    ...(Option.isSome(target) ? { path: target.value } : {}),
    ...(Option.isSome(input.id) ? { redactionId: input.id.value } : {})
  }
  return scope
})

/**
 * Reads the hint recorded against each candidate. A rollback candidate carries only what
 * an open needs, and a listing has to name the key the way a provider console does.
 *
 * @param ids The redaction ids being listed.
 * @returns The hint recorded for each id.
 */
const hintsFor = Effect.fn("hintsFor")(function* (ids: readonly number[]) {
  if (ids.length === 0) {
    return new Map<number, string>()
  }
  const sql = yield* SqlClient.SqlClient
  const rows = yield* sql`SELECT id, hint FROM redactions WHERE ${sql.in("id", ids)}`
  const decoded = yield* decodeHints(rows).pipe(
    Effect.catchTag("ParseError", undecodable("redactions"))
  )
  const entries: ReadonlyArray<readonly [number, string]> = decoded.map((row) => [row.id, row.hint])
  return new Map(entries)
})

/**
 * Judges one candidate without opening it. Decrypting to render a listing would put a
 * plaintext credential in memory for a command whose whole job is to report.
 *
 * @param vault The key store.
 * @param candidate The recorded redaction.
 * @param nowMs The current wall-clock milliseconds.
 * @returns Whether the sealed secret can still be recovered.
 */
const recoveryStateOf = (
  vault: Context.Tag.Service<Vault>,
  candidate: RollbackCandidate,
  nowMs: number
): Effect.Effect<RecoveryState> =>
  Effect.map(vault.hasKey(candidate.keyId, candidate.keyFingerprint), (present) => {
    if (present) {
      return "recoverable"
    }
    return Date.parse(candidate.expiresAt) <= nowMs ? "expired" : "key-missing"
  })

/**
 * Renders one candidate of the rollback listing.
 *
 * @param candidate The recorded redaction.
 * @param hint The elided key the redaction removed.
 * @param state Whether its sealed secret can still be recovered.
 * @returns The rendered line.
 */
const candidateLine = (
  candidate: RollbackCandidate,
  hint: string,
  state: RecoveryState
): string =>
  `  ${padCount(candidate.redactionId, 6)}  ${state.padEnd(13)}${candidate.rule.padEnd(26)}` +
  `${hint.padEnd(22)}until ${candidate.expiresAt}  ${candidate.path}:${candidate.line}`

/**
 * Prints what is recoverable, and until when.
 *
 * @param vault The key store.
 * @param candidates The redactions with ciphertext still behind them.
 * @returns An effect that completes once the listing is printed.
 */
const renderRollbackList = Effect.fn("renderRollbackList")(function* (
  vault: Context.Tag.Service<Vault>,
  candidates: readonly RollbackCandidate[]
) {
  if (candidates.length === 0) {
    yield* Console.log("nothing is recoverable; no sealed secret survives for what this names")
    return
  }
  const hints = yield* hintsFor(candidates.map((candidate) => candidate.redactionId))
  const nowMs = yield* Clock.currentTimeMillis
  yield* Console.log("RECOVERABLE")
  yield* Effect.forEach(
    candidates,
    (candidate) =>
      Effect.flatMap(recoveryStateOf(vault, candidate, nowMs), (state) =>
        Console.log(candidateLine(candidate, hints.get(candidate.redactionId) ?? "", state))),
    { concurrency: 1, discard: true }
  )
  yield* Console.log("")
  yield* Console.log(`  "scrbddy rollback --id <id>" undoes one; --run and --path undo a set`)
})

/**
 * Renders one candidate's outcome. Every candidate gets a line whether or not it landed:
 * a rollback that quietly restored half of what it was asked for reads as a success and
 * is not one.
 *
 * @param outcome What the restore did with one candidate.
 * @returns The rendered line.
 */
const restoreLine = (outcome: RestoreOutcome): string => {
  const detail = outcome.detail === undefined ? "" : ` (${outcome.detail})`
  return `  ${outcome.state.padEnd(13)}${padCount(outcome.redactionId, 6)}  ${outcome.path}${detail}`
}

/**
 * Says when the restored secrets will be redacted again. Rollback puts a live credential
 * back on disk, and the scan that removed it is still installed and still matches it.
 *
 * @param schedule The schedule service.
 * @returns The warning to print after a restore.
 */
const reRedactionWarning = (
  schedule: Context.Tag.Service<ScheduleService>
): Effect.Effect<string> =>
  schedule.status().pipe(
    Effect.map((at) =>
      Option.match(at, {
        onNone: () =>
          `no scan is scheduled, but the next "scrbddy scan" redacts them again`,
        onSome: (time) => `the next scheduled scan runs at ${clockText(time)} and redacts them again`
      })),
    Effect.catchTag("ScheduleFailure", (error) =>
      Effect.succeed(
        `the schedule could not be read (${error.reason}); assume the next scan redacts them again`
      ))
  )

/**
 * Undoes the selected redactions and reports each one.
 *
 * The audit trail is marked only for the rows that actually landed, so a restore that
 * missed can be retried. Each restored file's `files` row is then dropped: it describes
 * the file as it stood before the restore, and nothing outside a run that applies may
 * write a new one.
 *
 * @param candidates The redactions to undo.
 * @returns An effect that completes once every outcome is reported.
 */
const applyRollback = Effect.fn("applyRollback")(function* (
  candidates: readonly RollbackCandidate[]
) {
  const restore = yield* Restore
  const audit = yield* Audit
  const state = yield* ScanState
  const schedule = yield* ScheduleService
  if (candidates.length === 0) {
    yield* Console.log(`nothing matched; "scrbddy rollback --list" shows what is recoverable`)
    return
  }
  const outcomes = yield* restore.restore(candidates)
  yield* Console.log("ROLLBACK")
  yield* Effect.forEach(outcomes, (outcome) => Console.log(restoreLine(outcome)), {
    concurrency: 1,
    discard: true
  })
  const restored = new Set(
    outcomes.filter((outcome) => outcome.state === "restored").map((outcome) => outcome.redactionId)
  )
  const landed = candidates.filter((candidate) => restored.has(candidate.redactionId))
  yield* audit.markRolledBack(landed.map((candidate) => candidate.token))
  const paths = [...new Set(landed.map((candidate) => candidate.path))]
  yield* Effect.forEach(paths, (target) => state.forget(target), { concurrency: 1, discard: true })
  yield* Console.log("")
  yield* Console.log(`restored ${landed.length} of ${outcomes.length} across ${paths.length} file(s)`)
  if (landed.length === 0) {
    return
  }
  const warning = yield* reRedactionWarning(schedule)
  yield* Console.log(`  ${paths.length} cached scan row(s) dropped; those files are read afresh`)
  yield* Console.log(`  those secrets are plaintext on disk again, and ${warning}`)
  yield* Console.log(`  rotate the credential, or run "scrbddy uninstall", before that happens`)
})

/** Answers `scrbddy rollback`: what is recoverable, or the undo itself. */
const runRollback = Effect.fn("runRollback")(function* (input: RollbackRequest) {
  const audit = yield* Audit
  const vault = yield* Vault
  const scope = yield* rollbackScope(input)
  const candidates = yield* audit.rollbackCandidates(scope)
  if (input.list) {
    yield* renderRollbackList(vault, candidates)
    return
  }
  yield* applyRollback(candidates)
})

/** Adds or re-kinds a custom path. */
const pathAdd = Effect.fn("pathAdd")(function* (input: {
  readonly path: string
  readonly kind: SourceKind
}) {
  const sql = yield* SqlClient.SqlClient
  const target = yield* normalisePath(input.path)
  yield* sql`
    INSERT INTO custom_paths (path, kind) VALUES (${target}, ${input.kind})
    ON CONFLICT(path) DO UPDATE SET kind = excluded.kind
  `
  yield* Console.log(`custom path ${target} will be scanned as ${input.kind}`)
})

/** Removes a custom path, refusing when it was never added. */
const pathRemove = Effect.fn("pathRemove")(function* (raw: string) {
  const sql = yield* SqlClient.SqlClient
  const target = yield* normalisePath(raw)
  const existing = yield* loadCustomPaths()
  if (!existing.some((row) => row.path === target)) {
    return yield* new InputInvalid({ what: raw, reason: `${target} is not a custom path` })
  }
  yield* sql`DELETE FROM custom_paths WHERE path = ${target}`
  yield* Console.log(`custom path ${target} removed`)
})

/** Lists the custom paths. */
const pathList = Effect.fn("pathList")(function* () {
  const custom = yield* loadCustomPaths()
  if (custom.length === 0) {
    yield* Console.log("no custom paths")
    return
  }
  yield* Effect.forEach(custom, (row) => Console.log(`  ${row.kind.padEnd(6)}${row.path}`), {
    concurrency: 1,
    discard: true
  })
})

/** Enables or disables one source, refusing an id the registry does not know. */
const setSourceEnabled = Effect.fn("setSourceEnabled")(function* (id: string, enabled: boolean) {
  const sql = yield* SqlClient.SqlClient
  const known = yield* requireKnownSource(id)
  const value = enabled ? "enabled" : "disabled"
  yield* sql`
    INSERT INTO settings (key, value) VALUES (${sourceKey(known)}, ${value})
    ON CONFLICT(key) DO UPDATE SET value = excluded.value
  `
  yield* Console.log(`source ${known} is now ${value}`)
})

/**
 * Detects the sources, installs the schedule, and ends in a dry run. The first
 * pass covers the whole corpus with no backups behind it, so the finding count is
 * shown before anything is modified — and because a dry run writes no `files`
 * rows, the first real run still sees every file.
 */
const runInstall = Effect.fn("runInstall")(function* () {
  const registry = yield* SourceRegistry
  const schedule = yield* ScheduleService
  const detected = yield* registry.detect()
  const present = detected.filter((entry) => entry.present)
  yield* Console.log(`detected ${present.length} of ${detected.length} known sources`)
  yield* Effect.forEach(
    present,
    (entry) =>
      Console.log(`  ${entry.source.id.padEnd(24)}${fileCountText(entry.files.length).padStart(10)}`),
    { concurrency: 1, discard: true }
  )
  yield* schedule.install({ hour: SCHEDULE_HOUR, minute: SCHEDULE_MINUTE })
  yield* Console.log(
    `daily scan scheduled for ${clockText({ hour: SCHEDULE_HOUR, minute: SCHEDULE_MINUTE })}`
  )
  yield* Console.log("")
  yield* Console.log("first pass runs dry; redaction is irreversible and keeps no backups")
  yield* scanAll({ dryRun: true, all: true, source: Option.none() })
})

/** Removes the schedule. */
const runUninstall = Effect.fn("runUninstall")(function* () {
  const schedule = yield* ScheduleService
  yield* schedule.uninstall()
  yield* Console.log("schedule removed; scrbddy no longer runs on its own")
})

/** The two kinds `path add --kind` accepts. */
const kindChoices: readonly SourceKind[] = ["jsonl", "text"]

const dryRunOption = Cli.Options.boolean("dry-run").pipe(
  Cli.Options.withDescription("Report what would change without writing anything")
)

const allOption = Cli.Options.boolean("all").pipe(
  Cli.Options.withDescription("Ignore the per-file cache and scan every file")
)

const sourceOption = Cli.Options.text("source").pipe(
  Cli.Options.optional,
  Cli.Options.withDescription("Scan only this source id")
)

const rotateOption = Cli.Options.boolean("rotate").pipe(
  Cli.Options.withDescription("Print the rotation list: one row per distinct secret")
)

const ruleOption = Cli.Options.text("rule").pipe(
  Cli.Options.optional,
  Cli.Options.withDescription("Show only this gitleaks rule id")
)

const sinceOption = Cli.Options.date("since").pipe(
  Cli.Options.optional,
  Cli.Options.withDescription("Show only rows recorded on or after this date")
)

const pruneOption = Cli.Options.integer("prune").pipe(
  Cli.Options.optional,
  Cli.Options.withDescription("Delete audit rows older than this many days")
)

const listOption = Cli.Options.boolean("list").pipe(
  Cli.Options.withDescription("Show what is recoverable, and until when, without changing anything")
)

const runIdOption = Cli.Options.integer("run").pipe(
  Cli.Options.optional,
  Cli.Options.withDescription("Undo every redaction one run applied")
)

const rollbackPathOption = Cli.Options.text("path").pipe(
  Cli.Options.optional,
  Cli.Options.withDescription("Undo every redaction recorded against one file")
)

const redactionIdOption = Cli.Options.integer("id").pipe(
  Cli.Options.optional,
  Cli.Options.withDescription(`Undo one redaction, by the id "rollback --list" prints`)
)

const kindOption = Cli.Options.choice("kind", kindChoices).pipe(
  Cli.Options.withDescription("How the file is parsed and rewritten")
)

const pathArg = Cli.Args.text({ name: "path" })

const sourceIdArg = Cli.Args.text({ name: "id" })

const statusCommand = Cli.Command.make("status", {}, () => runStatus()).pipe(
  Cli.Command.withDescription(
    "Show detected sources, per-source coverage, the last run, and the rotation summary"
  )
)

const scanCommand = Cli.Command.make(
  "scan",
  { dryRun: dryRunOption, all: allOption, source: sourceOption },
  (config) => scanAll(config)
).pipe(Cli.Command.withDescription("Scan the enabled sources and redact what the ruleset allows"))

const auditCommand = Cli.Command.make(
  "audit",
  { rotate: rotateOption, rule: ruleOption, since: sinceOption, prune: pruneOption },
  (config) => runAudit(config)
).pipe(Cli.Command.withDescription("Query the redaction history"))

const rollbackCommand = Cli.Command.make(
  "rollback",
  { list: listOption, run: runIdOption, path: rollbackPathOption, id: redactionIdOption },
  (config) => withScanLock(runRollback(config))
).pipe(
  Cli.Command.withDescription(
    "Put a redacted secret back, while its sealed copy still exists"
  )
)

const installCommand = Cli.Command.make("install", {}, () => runInstall()).pipe(
  Cli.Command.withDescription("Install the daily schedule, then run the first scan as a dry run")
)

const uninstallCommand = Cli.Command.make("uninstall", {}, () => runUninstall()).pipe(
  Cli.Command.withDescription("Remove the daily schedule")
)

const pathAddCommand = Cli.Command.make("add", { path: pathArg, kind: kindOption }, (config) =>
  pathAdd(config)).pipe(Cli.Command.withDescription("Add a path outside the source registry"))

const pathRemoveCommand = Cli.Command.make("rm", { path: pathArg }, (config) =>
  pathRemove(config.path)).pipe(Cli.Command.withDescription("Stop scanning a custom path"))

const pathListCommand = Cli.Command.make("list", {}, () => pathList()).pipe(
  Cli.Command.withDescription("List the custom paths")
)

const pathCommand = Cli.Command.make("path").pipe(
  Cli.Command.withDescription("Manage paths outside the source registry"),
  Cli.Command.withSubcommands([pathAddCommand, pathRemoveCommand, pathListCommand])
)

const sourceEnableCommand = Cli.Command.make("enable", { id: sourceIdArg }, (config) =>
  setSourceEnabled(config.id, true)).pipe(Cli.Command.withDescription("Scan this source again"))

const sourceDisableCommand = Cli.Command.make("disable", { id: sourceIdArg }, (config) =>
  setSourceEnabled(config.id, false)).pipe(Cli.Command.withDescription("Stop scanning this source"))

const sourceCommand = Cli.Command.make("source").pipe(
  Cli.Command.withDescription("Enable or disable a registry source"),
  Cli.Command.withSubcommands([sourceEnableCommand, sourceDisableCommand])
)

const root = Cli.Command.make("scrbddy").pipe(
  Cli.Command.withDescription(
    "Scan coding-agent transcripts and shell history for credentials, redact them, and record what to rotate"
  ),
  Cli.Command.withSubcommands([
    statusCommand,
    scanCommand,
    auditCommand,
    rollbackCommand,
    installCommand,
    uninstallCommand,
    pathCommand,
    sourceCommand
  ])
)

/** Parses argv and dispatches to a subcommand. */
const cli = Cli.Command.run(root, { name: "scrbddy", version: VERSION })

/**
 * Composed application layer. `provideMerge` rather than `mergeAll`: merging
 * places layers side by side, so databaseLive would never reach Audit and
 * NodeContext would never reach the layers that need a filesystem. Each step
 * feeds the layers above it and stays in the output.
 *
 * Order follows dependency, not alphabet: `vaultLive` sits below the redactor and the
 * restore that both seal and open through it, and above the platform layer it takes its
 * command executor and filesystem from.
 */
const appLayer = scheduleLive.pipe(
  Layer.provideMerge(restoreLive),
  Layer.provideMerge(redactorLive),
  Layer.provideMerge(scannerLive),
  Layer.provideMerge(sourceRegistryLive),
  Layer.provideMerge(scanStateLive),
  Layer.provideMerge(vaultLive),
  Layer.provideMerge(auditLive),
  Layer.provideMerge(databaseLive),
  Layer.provideMerge(NodeContext.layer)
)

cli(process.argv).pipe(Effect.provide(appLayer), NodeRuntime.runMain)
