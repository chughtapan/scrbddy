/**
 * SQLite storage. Provides the client over `~/.scrbddy/scrbddy.db` and applies the
 * forward-only schema migrations before the layer is ready, so every other module
 * receives a database whose tables already exist.
 */

import { FileSystem, Path } from "@effect/platform"
import type { PlatformError } from "@effect/platform/Error"
import { SqlClient } from "@effect/sql"
import { SqliteClient } from "@effect/sql-sqlite-node"
import { Config, DateTime, Effect, Layer, Schema } from "effect"

/** Environment variable naming the user's home directory. */
const HOME_VARIABLE = "HOME"

/** Directory under the home directory holding every piece of scrbddy state. */
const STATE_DIRECTORY = ".scrbddy"

/** Database file name inside the state directory. */
const DATABASE_FILE = "scrbddy.db"

/** Owner-only directory bits, because findings about real credentials live here. */
const DIRECTORY_MODE = 0o700

/** Owner-only file bits for the database itself. */
const FILE_MODE = 0o600

/** Ledger of applied migrations, owned by this module. */
const MIGRATION_LEDGER = `CREATE TABLE IF NOT EXISTS migrations (
  id          INTEGER PRIMARY KEY,
  applied_at  TEXT NOT NULL
)`

/** Foreign keys are a per-connection setting in SQLite, so the pragma is issued on open. */
const PRAGMA_FOREIGN_KEYS = "PRAGMA foreign_keys = ON"

/** WAL keeps a reader from blocking the scheduled writer. */
const PRAGMA_JOURNAL_MODE = "PRAGMA journal_mode = WAL"

/** A ledger row, decoded rather than trusted as it comes off the driver. */
const appliedMigration = Schema.Struct({ id: Schema.Number })

/** Decodes the migration ledger. */
const decodeApplied = Schema.decodeUnknown(Schema.Array(appliedMigration))

/** The one field of a `PRAGMA table_info` row this module reads. */
const tableColumn = Schema.Struct({ name: Schema.String })

/** Decodes a `PRAGMA table_info` result. */
const decodeColumns = Schema.decodeUnknown(Schema.Array(tableColumn))

/** A column a migration adds to an existing table. */
interface ColumnAddition {
  readonly table: string
  readonly column: string
  readonly statement: string
}

/** One forward-only migration, applied as a single transaction. */
interface Migration {
  readonly id: number
  readonly statements: readonly string[]
  readonly columns?: readonly ColumnAddition[]
}

/**
 * Schema migrations in application order. Statements are written `IF NOT EXISTS` so a
 * ledger disagreeing with the database converges instead of failing. Column additions
 * have no such form in SQLite, so they are listed separately in `columns` and guarded
 * by a column-list check before they run.
 */
const MIGRATIONS: readonly Migration[] = [
  {
    id: 1,
    statements: [
      `CREATE TABLE IF NOT EXISTS runs (
         id             INTEGER PRIMARY KEY,
         started_at     TEXT    NOT NULL,
         finished_at    TEXT,
         dry_run        INTEGER NOT NULL,
         ruleset_hash   TEXT    NOT NULL,
         files_scanned  INTEGER NOT NULL DEFAULT 0,
         files_changed  INTEGER NOT NULL DEFAULT 0,
         error          TEXT
       )`,
      `CREATE TABLE IF NOT EXISTS redactions (
         id           INTEGER PRIMARY KEY,
         run_id       INTEGER NOT NULL REFERENCES runs(id),
         ts           TEXT    NOT NULL,
         path         TEXT    NOT NULL,
         source_id    TEXT    NOT NULL,
         line         INTEGER,
         rule         TEXT    NOT NULL,
         secret_hash  TEXT    NOT NULL,
         hint         TEXT    NOT NULL,
         context      TEXT    NOT NULL,
         dry_run      INTEGER NOT NULL,
         state        TEXT    NOT NULL DEFAULT 'pending'
       )`,
      `CREATE INDEX IF NOT EXISTS idx_redactions_hash ON redactions(secret_hash)`,
      `CREATE INDEX IF NOT EXISTS idx_redactions_ts ON redactions(ts)`,
      `CREATE INDEX IF NOT EXISTS idx_redactions_rule ON redactions(rule)`,
      `CREATE TABLE IF NOT EXISTS settings (
         key    TEXT PRIMARY KEY,
         value  TEXT NOT NULL
       )`,
      `CREATE TABLE IF NOT EXISTS custom_paths (
         path  TEXT PRIMARY KEY,
         kind  TEXT NOT NULL CHECK (kind IN ('jsonl','text'))
       )`,
      `CREATE TABLE IF NOT EXISTS file_errors (
         id      INTEGER PRIMARY KEY,
         run_id  INTEGER NOT NULL REFERENCES runs(id),
         path    TEXT    NOT NULL,
         reason  TEXT    NOT NULL,
         detail  TEXT,
         ts      TEXT    NOT NULL
       )`,
      `CREATE INDEX IF NOT EXISTS idx_file_errors_run ON file_errors(run_id)`,
      `CREATE TABLE IF NOT EXISTS files (
         path          TEXT PRIMARY KEY,
         source_id     TEXT    NOT NULL,
         mtime_ms      INTEGER NOT NULL,
         size          INTEGER NOT NULL,
         ruleset_hash  TEXT    NOT NULL,
         scanned_at    TEXT    NOT NULL
       )`
    ]
  },
  {
    id: 2,
    columns: [
      {
        table: "redactions",
        column: "token",
        statement: `ALTER TABLE redactions ADD COLUMN token TEXT`
      }
    ],
    statements: [
      // No foreign key from token to redactions, deliberately. `audit --prune` deletes
      // from redactions first, and with `PRAGMA foreign_keys = ON` a reference held here
      // would make that delete fail for as long as the vault row survived — turning a
      // routine prune into a permanent failure.
      `CREATE TABLE IF NOT EXISTS secret_vault (
         token        TEXT PRIMARY KEY,
         ciphertext   BLOB NOT NULL,
         iv           BLOB NOT NULL,
         tag          BLOB NOT NULL,
         key_id       TEXT NOT NULL,
         key_fp       TEXT NOT NULL,
         expires_at   TEXT NOT NULL
       )`,
      `CREATE INDEX IF NOT EXISTS idx_vault_expires ON secret_vault(expires_at)`,
      `CREATE INDEX IF NOT EXISTS idx_vault_key ON secret_vault(key_id)`
    ]
  }
]

/**
 * Converts an unrecoverable filesystem failure into a defect. Each PlatformError
 * variant is handled by its own tag so the reason survives into the message; nothing
 * downstream can proceed without state storage, so there is no typed failure to model.
 *
 * @param operation Description of what was attempted, used in the defect message.
 * @param effect The filesystem effect to run.
 * @returns The same effect with both PlatformError variants turned into defects.
 */
const dieOnPlatformError = <A>(
  operation: string,
  effect: Effect.Effect<A, PlatformError>
): Effect.Effect<A> =>
  effect.pipe(
    Effect.catchTags({
      BadArgument: (error) => Effect.dieMessage(`${operation}: bad argument: ${error.message}`),
      SystemError: (error) => Effect.dieMessage(`${operation}: ${error.reason}: ${error.message}`)
    })
  )

/**
 * Creates the state directory at 0700 and the database file at 0600 before any
 * connection opens, then answers the database path.
 */
const prepareStorage = Effect.fn("prepareStorage")(function* () {
  const fs = yield* FileSystem.FileSystem
  const path = yield* Path.Path
  const home = yield* Effect.orDie(Config.string(HOME_VARIABLE))
  const directory = path.join(home, STATE_DIRECTORY)
  const filename = path.join(directory, DATABASE_FILE)
  yield* dieOnPlatformError(
    `create ${directory}`,
    fs.makeDirectory(directory, { recursive: true, mode: DIRECTORY_MODE })
  )
  yield* dieOnPlatformError(`chmod ${directory}`, fs.chmod(directory, DIRECTORY_MODE))
  yield* dieOnPlatformError(
    `create ${filename}`,
    fs.writeFileString(filename, "", { flag: "a", mode: FILE_MODE })
  )
  yield* dieOnPlatformError(`chmod ${filename}`, fs.chmod(filename, FILE_MODE))
  return filename
})

/**
 * Adds a column unless the table already has it.
 *
 * SQLite has no `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`, so re-running a migration
 * against a database whose ledger disagrees with its schema would fail outright. The
 * column list is read first, which keeps the addition idempotent without matching on
 * driver error text.
 */
const addColumn = Effect.fn("addColumn")(function* (addition: ColumnAddition) {
  const sql = yield* SqlClient.SqlClient
  const rows = yield* sql.unsafe(`PRAGMA table_info(${addition.table})`)
  const columns = yield* decodeColumns(rows)
  if (columns.some((column) => column.name === addition.column)) {
    return
  }
  yield* sql.unsafe(addition.statement)
})

/** Runs one migration's column additions and statements, and records it in the ledger. */
const applyMigration = Effect.fn("applyMigration")(function* (migration: Migration) {
  const sql = yield* SqlClient.SqlClient
  const appliedAt = DateTime.formatIso(yield* DateTime.now)
  yield* sql.withTransaction(
    Effect.gen(function* () {
      yield* Effect.forEach(migration.columns ?? [], addColumn, {
        concurrency: 1,
        discard: true
      })
      yield* Effect.forEach(migration.statements, (statement) => sql.unsafe(statement), {
        concurrency: 1,
        discard: true
      })
      yield* sql`INSERT INTO migrations (id, applied_at) VALUES (${migration.id}, ${appliedAt})`
    })
  )
})

/**
 * Sets the connection pragmas, then applies every migration the ledger does not
 * already list. Forward-only and idempotent: a second run applies nothing.
 */
const runMigrations = Effect.fn("runMigrations")(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql.unsafe(PRAGMA_FOREIGN_KEYS)
  yield* sql.unsafe(PRAGMA_JOURNAL_MODE)
  yield* sql.unsafe(MIGRATION_LEDGER)
  const rows = yield* sql.unsafe<{ readonly id: number }>("SELECT id FROM migrations")
  const applied = yield* decodeApplied(rows)
  const done = new Set(applied.map((row) => row.id))
  const pending = MIGRATIONS.filter((migration) => !done.has(migration.id))
  yield* Effect.forEach(pending, applyMigration, { concurrency: 1, discard: true })
})

/**
 * SQLite client for `~/.scrbddy/scrbddy.db`, migrated forward before the layer
 * completes. A database that cannot be created, opened, or migrated is a defect
 * rather than a typed failure, because no command can run without it.
 */
export const databaseLive: Layer.Layer<
  SqlClient.SqlClient,
  never,
  FileSystem.FileSystem | Path.Path
> = Layer.unwrapEffect(
  Effect.gen(function* () {
    const filename = yield* prepareStorage()
    return Layer.effectDiscard(runMigrations()).pipe(
      Layer.provideMerge(SqliteClient.layer({ filename }))
    )
  })
).pipe(Layer.orDie, Layer.withSpan("databaseLive"))
