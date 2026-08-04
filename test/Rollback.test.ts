/**
 * Rollback behaviour: the migration that introduced the vault, the gates deciding whether
 * a secret is sealed at all, the guarantee that a run which cannot seal changes no byte,
 * and the round trip that puts a redacted secret back where it came from.
 *
 * Every database is created beneath a throwaway home directory and every fixture beneath a
 * throwaway temp directory, so no test can reach the real `$HOME`. The vault is a layer
 * that encrypts in memory: `vaultLive` picks its backend by platform and would reach the
 * developer's own login keychain on darwin.
 *
 * Every secret here is synthetic — the shape of an allowed rule, none of the bytes of a
 * working credential.
 */

import { FileSystem, Path } from "@effect/platform"
import { NodeContext } from "@effect/platform-node"
import { SqlClient } from "@effect/sql"
import { describe, expect, it } from "@effect/vitest"
import { Context, Effect, Layer, Option, Schema } from "effect"
import { Audit, auditLive } from "../src/Audit.js"
import { databaseLive } from "../src/Database.js"
import { Redactor, redactorLive } from "../src/Redactor.js"
import { Restore, restoreLive } from "../src/Restore.js"
import { scanStateLive } from "../src/ScanState.js"
import type { Vault } from "../src/Vault.js"
import { VaultUnavailable } from "../src/domain/errors.js"
import { mintToken, redactionPlaceholder, type Redaction } from "../src/domain/findings.js"
import {
  ANTHROPIC_HASH,
  ANTHROPIC_RULE,
  FIXTURE_ROOT,
  FRESHNESS_SECONDS,
  JSONL_KIND,
  JSONL_NAME,
  RULESET_HASH,
  SOURCE_ID,
  backdate,
  findingFor,
  writeAged
} from "./support/fixtures.js"
import { buildAt, homeEnv, openAt, temporaryDirectory } from "./support/harness.js"
import { brokenVault, opaqueSealed, testVault } from "./support/vault.js"

/** Directory `Database` creates beneath the home directory. */
const STATE_DIRECTORY = ".scrbddy"

/** Prefix for the throwaway home directory each database is created beneath. */
const HOME_PREFIX = "scrbddy-rollback-"

/** Prefix for the throwaway directory each fixture file is written into. */
const FIXTURE_PREFIX = "scrbddy-rollback-fixture-"

/** The migration ledger after any number of opens: the base schema and the vault. */
const EXPECTED_MIGRATION_IDS = [1, 2] as const

/** Table migration 2 adds. */
const VAULT_TABLE = "secret_vault"

/** Column migration 2 adds to `redactions`, binding a row to its placeholder. */
const TOKEN_COLUMN = "token"

/**
 * A credential-shaped fixture. Structurally an allowed rule's match and nothing else: no
 * part of it has ever been a working key.
 */
const ANTHROPIC_FIXTURE =
  "sk-ant-api03-Um9sbGJhY2tGaXh0dXJlTm90QVJlYWxLZXlfMDEyMzQ1Njc4OUFCQ0RFRkdISUpLTE1OT1BRUlNU"

/** Body of the fixture, which no stored column and no database byte may contain. */
const ANTHROPIC_BODY = ANTHROPIC_FIXTURE.slice("sk-ant-".length)

/** Instant the prune cutoff is set to, comfortably after the test clock's epoch. */
const PRUNE_CUTOFF = "2000-01-01T00:00:00.000Z"

/** Instant sealed fixtures expire at, so no expiry pass ever claims them. */
const FAR_FUTURE = "2999-01-01T00:00:00.000Z"

/** Row shape of the `sqlite_master` table listing. */
const tableName = Schema.Struct({ name: Schema.String })

/** Row shape of the migration ledger. */
const ledgerEntry = Schema.Struct({ id: Schema.Number })

/** Row shape of a `PRAGMA table_info` result. */
const tableColumn = Schema.Struct({ name: Schema.String })

/** Row shape of `PRAGMA foreign_keys`, whose column carries the pragma's own name. */
const foreignKeysPragma = Schema.Struct({ foreign_keys: Schema.Number })

/** Row shape of a single aggregate count. */
const countRow = Schema.Struct({ count: Schema.Number })

/** Row shape of a stored redaction's state and token. */
const stateRow = Schema.Struct({ state: Schema.String, token: Schema.String })

/** Row shape of a bare vault key. */
const tokenRow = Schema.Struct({ token: Schema.String })

const decodeTableNames = Schema.decodeUnknown(Schema.Array(tableName))
const decodeLedger = Schema.decodeUnknown(Schema.Array(ledgerEntry))
const decodeColumns = Schema.decodeUnknown(Schema.Array(tableColumn))
const decodeForeignKeysPragma = Schema.decodeUnknown(Schema.Array(foreignKeysPragma))
const decodeCounts = Schema.decodeUnknown(Schema.Array(countRow))
const decodeStates = Schema.decodeUnknown(Schema.Array(stateRow))
const decodeTokens = Schema.decodeUnknown(Schema.Array(tokenRow))

/**
 * Reads the single number out of a `SELECT COUNT(*) AS count` result.
 *
 * @param rows The rows the driver returned.
 * @returns The count, or zero when the query produced no row at all.
 */
const countFrom = (rows: unknown): Effect.Effect<number> =>
  decodeCounts(rows).pipe(
    Effect.map((counts) => counts[0]?.count ?? 0),
    Effect.orDie
  )

/**
 * A redaction row bound to one placeholder token.
 *
 * @param token The token binding the row to the site it describes.
 * @returns A row carrying a hash and a hint, never a secret.
 */
const redactionFor = (token: string): Redaction => ({
  path: `${FIXTURE_ROOT}/session-a.jsonl`,
  sourceId: SOURCE_ID,
  line: 12,
  rule: ANTHROPIC_RULE,
  secretHash: ANTHROPIC_HASH,
  hint: "sk-ant-…RSVQ",
  context: `export ANTHROPIC_API_KEY=${redactionPlaceholder(ANTHROPIC_RULE, token)} && run`,
  token
})

/** Everything a rollback test needs over one throwaway database. */
type RollbackServices = Redactor | Restore | Audit | SqlClient.SqlClient | Vault

/**
 * The full stack over a freshly migrated database, with the vault swapped per test.
 *
 * @param vault The key store the redactor and the restore both seal and open through.
 * @returns A layer providing every service a rollback test reaches for.
 */
const rollbackStack = (
  vault: Layer.Layer<Vault>
): Layer.Layer<RollbackServices, never, FileSystem.FileSystem | Path.Path> =>
  Layer.mergeAll(redactorLive, restoreLive).pipe(
    Layer.provideMerge(
      Layer.mergeAll(auditLive, scanStateLive).pipe(Layer.provideMerge(databaseLive))
    ),
    Layer.provideMerge(vault)
  )

/** A throwaway directory the fixture files of one test are written into. */
const temporaryFixtures = temporaryDirectory(FIXTURE_PREFIX)

/**
 * Opens the whole stack over a fresh database beneath a fresh throwaway home.
 *
 * @param vault The key store to build the stack against.
 * @returns The home directory and every service the tests call.
 */
const openStack = Effect.fn("openStack")(function* (vault: Layer.Layer<Vault>) {
  const { context, home } = yield* openAt(HOME_PREFIX, rollbackStack(vault))
  return {
    home,
    sql: Context.get(context, SqlClient.SqlClient),
    audit: Context.get(context, Audit),
    redactor: Context.get(context, Redactor),
    restore: Context.get(context, Restore)
  }
})

/**
 * The delete order `audit --prune` runs, issued against the real migrated schema.
 *
 * `pruneOlderThan` lives in `main.ts`, which runs the CLI the moment it is imported and so
 * cannot be called from a test. Its statements are reproduced here because what is under
 * test is whether the schema lets them run at all: a foreign key from `secret_vault.token`
 * to `redactions` would make the second delete fail for as long as a sealed secret
 * survived, which turns a routine prune into a permanent failure.
 *
 * @param sql The client over the migrated database.
 * @param cutoff The ISO-8601 instant rows are pruned before.
 * @returns An effect that completes once the prune has committed.
 */
const prune = Effect.fn("prune")(function* (sql: SqlClient.SqlClient, cutoff: string) {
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
})

/**
 * Reads every file directly under the state directory.
 *
 * The database is opened in WAL mode, so a freshly written row may still live only in
 * `scrbddy.db-wal`. Checking the directory rather than the one file keeps the no-plaintext
 * claim honest instead of depending on when SQLite happens to checkpoint.
 *
 * @param home The throwaway home directory the state lives beneath.
 * @returns The bytes of every file in the state directory.
 */
const stateFileBytes = Effect.fn("stateFileBytes")(function* (home: string) {
  const fs = yield* FileSystem.FileSystem
  const path = yield* Path.Path
  const directory = path.join(home, STATE_DIRECTORY)
  const entries = yield* fs.readDirectory(directory)
  const files = yield* Effect.forEach(
    entries,
    (entry) => {
      const target = path.join(directory, entry)
      return Effect.flatMap(fs.stat(target), (info) =>
        info.type === "File"
          ? Effect.map(fs.readFile(target), Option.some)
          : Effect.succeed(Option.none<Uint8Array>())
      )
    },
    { concurrency: 1 }
  )
  return files.flatMap(Option.toArray)
})

describe("the vault migration", () => {
  it.scoped("adds the vault table and the token column to an empty database", () =>
    Effect.gen(function* () {
      const { context } = yield* openAt(HOME_PREFIX, databaseLive)
      const sql = Context.get(context, SqlClient.SqlClient)

      const tables = yield* decodeTableNames(
        yield* sql`SELECT name FROM sqlite_master WHERE type = 'table'`
      )
      expect(tables.map((row) => row.name)).toContain(VAULT_TABLE)

      const columns = yield* decodeColumns(yield* sql.unsafe("PRAGMA table_info(redactions)"))
      expect(columns.map((row) => row.name)).toContain(TOKEN_COLUMN)
    }).pipe(Effect.provide(NodeContext.layer))
  )

  it.scoped("applies exactly once when the same database is opened twice", () =>
    Effect.gen(function* () {
      const home = yield* temporaryDirectory(HOME_PREFIX)
      yield* buildAt(homeEnv(home), databaseLive)
      const context = yield* buildAt(homeEnv(home), databaseLive)
      const sql = Context.get(context, SqlClient.SqlClient)

      const applied = yield* decodeLedger(yield* sql`SELECT id FROM migrations ORDER BY id`)
      expect(applied.map((row) => row.id)).toEqual(EXPECTED_MIGRATION_IDS)

      const columns = yield* decodeColumns(yield* sql.unsafe("PRAGMA table_info(redactions)"))
      const tokenColumns = columns.filter((row) => row.name === TOKEN_COLUMN)
      expect(tokenColumns).toHaveLength(1)
    }).pipe(Effect.provide(NodeContext.layer))
  )

  it.scoped("leaves the vault free of foreign keys while enforcement is on", () =>
    Effect.gen(function* () {
      const { context } = yield* openAt(HOME_PREFIX, databaseLive)
      const sql = Context.get(context, SqlClient.SqlClient)

      // Both halves matter: no reference out of the vault, and enforcement actually on.
      // Either one alone would let the prune below pass for the wrong reason.
      const pragma = yield* decodeForeignKeysPragma(yield* sql.unsafe("PRAGMA foreign_keys"))
      expect(pragma[0]?.foreign_keys).toBe(1)

      const references = yield* countFrom(
        yield* sql.unsafe(
          "SELECT COUNT(*) AS count FROM pragma_foreign_key_list('secret_vault')"
        )
      )
      expect(references).toBe(0)
    }).pipe(Effect.provide(NodeContext.layer))
  )
})

describe("audit --prune", () => {
  it.scoped("deletes redactions whose sealed secrets are still stored", () =>
    Effect.gen(function* () {
      const { context } = yield* openAt(HOME_PREFIX, rollbackStack(testVault))
      const sql = Context.get(context, SqlClient.SqlClient)
      const audit = Context.get(context, Audit)

      const runId = yield* audit.startRun({ dryRun: false, rulesetHash: RULESET_HASH })
      const tokens = [mintToken(), mintToken()]
      yield* Effect.forEach(
        tokens,
        (token) =>
          Effect.gen(function* () {
            yield* audit.sealSecret({ token, sealed: opaqueSealed, expiresAt: FAR_FUTURE })
            const id = yield* audit.recordPending(runId, redactionFor(token), false)
            yield* audit.promote([id])
          }),
        { concurrency: 1, discard: true }
      )
      expect(yield* audit.vaultCount()).toBe(tokens.length)

      yield* prune(sql, PRUNE_CUTOFF)

      expect(yield* audit.vaultCount()).toBe(0)
      expect(yield* countFrom(yield* sql`SELECT COUNT(*) AS count FROM redactions`)).toBe(0)
      expect(yield* countFrom(yield* sql`SELECT COUNT(*) AS count FROM runs`)).toBe(0)
    }).pipe(Effect.provide(NodeContext.layer))
  )
})

describe("sealing", () => {
  it.scopedLive("a dry run records the finding and seals nothing", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      const path = yield* Path.Path
      const { audit, redactor, sql } = yield* openStack(testVault)
      const directory = yield* temporaryFixtures
      const target = path.join(directory, JSONL_NAME)
      const before = `{"role":"user","content":"token ${ANTHROPIC_FIXTURE} ok"}\n`

      yield* writeAged(target, before)
      const runId = yield* audit.startRun({ dryRun: true, rulesetHash: RULESET_HASH })
      const outcome = yield* redactor.redactFile({
        runId,
        path: target,
        kind: JSONL_KIND,
        sourceId: SOURCE_ID,
        findings: [findingFor(target, ANTHROPIC_RULE, ANTHROPIC_FIXTURE, 1)],
        dryRun: true,
        freshnessSeconds: FRESHNESS_SECONDS
      })

      // The run really did find something, so an empty vault is the gate working rather
      // than a fixture that never matched.
      expect(outcome.refusal).toBeUndefined()
      expect(outcome.redactions).toHaveLength(1)
      expect(yield* countFrom(yield* sql`SELECT COUNT(*) AS count FROM redactions`)).toBe(1)

      expect(yield* countFrom(yield* sql`SELECT COUNT(*) AS count FROM secret_vault`)).toBe(0)
      expect(yield* audit.vaultCount()).toBe(0)
      expect(yield* fs.readFileString(target)).toEqual(before)
    }).pipe(Effect.provide(NodeContext.layer))
  )

  it.scopedLive("a run whose vault is unavailable changes no byte of the file", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      const path = yield* Path.Path
      const { audit, redactor, sql } = yield* openStack(brokenVault)
      const directory = yield* temporaryFixtures
      const target = path.join(directory, JSONL_NAME)
      const before = `{"role":"user","content":"token ${ANTHROPIC_FIXTURE} ok"}\n`

      yield* writeAged(target, before)
      const runId = yield* audit.startRun({ dryRun: false, rulesetHash: RULESET_HASH })
      const error = yield* redactor
        .redactFile({
          runId,
          path: target,
          kind: JSONL_KIND,
          sourceId: SOURCE_ID,
          findings: [findingFor(target, ANTHROPIC_RULE, ANTHROPIC_FIXTURE, 1)],
          dryRun: false,
          freshnessSeconds: FRESHNESS_SECONDS
        })
        .pipe(Effect.flip)

      expect(error).toBeInstanceOf(VaultUnavailable)
      expect(yield* fs.readFileString(target)).toEqual(before)
      // The temp file the swap opened is gone too, so the directory holds only the fixture.
      expect(yield* fs.readDirectory(directory)).toEqual([JSONL_NAME])
      expect(yield* countFrom(yield* sql`SELECT COUNT(*) AS count FROM redactions`)).toBe(0)
      expect(yield* audit.vaultCount()).toBe(0)
    }).pipe(Effect.provide(NodeContext.layer))
  )

  it.scopedLive("stores no plaintext secret anywhere under the state directory", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      const path = yield* Path.Path
      const { audit, home, redactor } = yield* openStack(testVault)
      const directory = yield* temporaryFixtures
      const target = path.join(directory, JSONL_NAME)

      yield* writeAged(
        target,
        `{"role":"user","content":"token ${ANTHROPIC_FIXTURE} ok"}\n`
      )
      const runId = yield* audit.startRun({ dryRun: false, rulesetHash: RULESET_HASH })
      const outcome = yield* redactor.redactFile({
        runId,
        path: target,
        kind: JSONL_KIND,
        sourceId: SOURCE_ID,
        findings: [findingFor(target, ANTHROPIC_RULE, ANTHROPIC_FIXTURE, 1)],
        dryRun: false,
        freshnessSeconds: FRESHNESS_SECONDS
      })

      expect(outcome.redactions).toHaveLength(1)
      expect(yield* audit.vaultCount()).toBe(1)
      expect(yield* fs.readFileString(target)).not.toContain(ANTHROPIC_BODY)

      const needle = Buffer.from(ANTHROPIC_FIXTURE, "utf8")
      const body = Buffer.from(ANTHROPIC_BODY, "utf8")
      const contents = yield* stateFileBytes(home)
      expect(contents).not.toHaveLength(0)
      for (const bytes of contents) {
        const buffer = Buffer.from(bytes)
        expect(buffer.includes(needle)).toBe(false)
        expect(buffer.includes(body)).toBe(false)
      }
    }).pipe(Effect.provide(NodeContext.layer))
  )
})

describe("crash reconciliation", () => {
  it.scoped("drops ciphertext left by a pending redaction from an earlier run", () =>
    Effect.gen(function* () {
      const { context } = yield* openAt(HOME_PREFIX, rollbackStack(testVault))
      const sql = Context.get(context, SqlClient.SqlClient)
      const audit = Context.get(context, Audit)

      const staleToken = mintToken()
      const appliedToken = mintToken()
      const currentToken = mintToken()

      // An earlier run that sealed and then died before the rename, an earlier run that
      // finished, and the run doing the reconciling.
      const earlier = yield* audit.startRun({ dryRun: false, rulesetHash: RULESET_HASH })
      yield* audit.sealSecret({ token: staleToken, sealed: opaqueSealed, expiresAt: FAR_FUTURE })
      yield* audit.recordPending(earlier, redactionFor(staleToken), false)
      yield* audit.sealSecret({
        token: appliedToken,
        sealed: opaqueSealed,
        expiresAt: FAR_FUTURE
      })
      const appliedId = yield* audit.recordPending(earlier, redactionFor(appliedToken), false)
      yield* audit.promote([appliedId])

      const current = yield* audit.startRun({ dryRun: false, rulesetHash: RULESET_HASH })
      yield* audit.sealSecret({
        token: currentToken,
        sealed: opaqueSealed,
        expiresAt: FAR_FUTURE
      })
      yield* audit.recordPending(current, redactionFor(currentToken), false)

      yield* audit.reconcileStalePending(current)

      const surviving = yield* decodeTokens(
        yield* sql`SELECT token FROM secret_vault ORDER BY token`
      )
      const tokens = surviving.map((row) => row.token)
      expect(tokens).not.toContain(staleToken)
      expect(tokens).toContain(appliedToken)
      expect(tokens).toContain(currentToken)
      expect(yield* audit.vaultCount()).toBe(2)
    }).pipe(Effect.provide(NodeContext.layer))
  )
})

describe("rollback", () => {
  it.scopedLive("puts the secret back at the site its placeholder marks", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      const path = yield* Path.Path
      const { audit, redactor, restore, sql } = yield* openStack(testVault)
      const directory = yield* temporaryFixtures
      const target = path.join(directory, JSONL_NAME)
      const before = [
        `{"role":"user","content":"hello"}`,
        `{"role":"assistant","content":"use ${ANTHROPIC_FIXTURE} for now"}`,
        `{"role":"user","content":"thanks"}`
      ].join("\n")

      yield* writeAged(target, `${before}\n`)
      const runId = yield* audit.startRun({ dryRun: false, rulesetHash: RULESET_HASH })
      const outcome = yield* redactor.redactFile({
        runId,
        path: target,
        kind: JSONL_KIND,
        sourceId: SOURCE_ID,
        findings: [findingFor(target, ANTHROPIC_RULE, ANTHROPIC_FIXTURE, 2)],
        dryRun: false,
        freshnessSeconds: FRESHNESS_SECONDS
      })

      const redaction = yield* Effect.fromNullable(outcome.redactions[0])
      const placeholder = redactionPlaceholder(ANTHROPIC_RULE, redaction.token)
      expect(yield* fs.readFileString(target)).toEqual(`${before.replace(ANTHROPIC_FIXTURE, placeholder)}\n`)

      // The redaction just rewrote the file, which puts it inside the restore's own
      // freshness window; backdating stands in for the time a real rollback happens after.
      yield* backdate(target)

      const candidates = yield* audit.rollbackCandidates({})
      expect(candidates).toHaveLength(1)
      expect(candidates.map((candidate) => candidate.token)).toEqual([redaction.token])

      const restored = yield* restore.restore({ candidates, freshnessSeconds: FRESHNESS_SECONDS })
      expect(restored.map((entry) => entry.state)).toEqual(["restored"])
      expect(yield* fs.readFileString(target)).toEqual(`${before}\n`)

      yield* audit.markRolledBack([redaction.token])
      expect(yield* audit.vaultCount()).toBe(0)
      const states = yield* decodeStates(
        yield* sql`SELECT state, COALESCE(token, '') AS token FROM redactions`
      )
      expect(states.map((row) => row.state)).toEqual(["rolled-back"])
      expect(yield* audit.rollbackCandidates({})).toHaveLength(0)
    }).pipe(Effect.provide(NodeContext.layer))
  )
})
