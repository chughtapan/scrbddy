/**
 * Records every run, redaction, and refusal, and answers the rotation query —
 * the tool's primary output. Rows carry a truncated hash and an elided hint,
 * never a raw secret.
 *
 * `secret_vault` is the one exception, and only in the narrow sense that it holds
 * ciphertext: the key lives outside the database entirely, in the store `Vault` owns.
 */

import { SqlClient, SqlError } from "@effect/sql"
import { Clock, Context, Effect, Layer, Option, Schema } from "effect"
import type { ParseError } from "effect/ParseResult"
import type { Sealed } from "./Vault.js"
import type { Redaction, Refusal } from "./domain/findings.js"
import type { RotationEntry } from "./domain/state.js"

/** Name of the vault table, used in row-decode failure messages. */
const VAULT_TABLE = "secret_vault"

/**
 * A redaction that can still be undone: the row that recorded the edit, joined to the
 * sealed secret it removed. The bytes are opened by `Vault`, never here.
 */
export interface RollbackCandidate {
  readonly redactionId: number
  readonly token: string
  readonly path: string
  readonly rule: string
  readonly line: number
  readonly hint: string
  readonly ciphertext: Uint8Array
  readonly iv: Uint8Array
  readonly tag: Uint8Array
  readonly keyId: string
  readonly keyFingerprint: string
  readonly expiresAt: string
}

/** Row returned by an insert that yields its new primary key. */
const idRow = Schema.Struct({ id: Schema.Number })

/** Row shape of the rotation query, aliased to the domain's field names. */
const rotationRow = Schema.Struct({
  rule: Schema.String,
  hint: Schema.String,
  secretHash: Schema.String,
  hits: Schema.Number,
  lastSeen: Schema.String
})

/** Row shape of a recorded redaction, aliased to the domain's field names. */
const redactionRow = Schema.Struct({
  path: Schema.String,
  sourceId: Schema.String,
  line: Schema.Number,
  rule: Schema.String,
  secretHash: Schema.String,
  hint: Schema.String,
  context: Schema.String,
  token: Schema.String
})

/** Row shape of the most recent finished run. */
const runSummaryRow = Schema.Struct({
  startedAt: Schema.String,
  filesScanned: Schema.Number,
  filesChanged: Schema.Number
})

/**
 * Row shape of a rollback candidate, aliased to `RollbackCandidate`'s field names.
 *
 * The three BLOB columns are decoded with `Uint8ArrayFromSelf`, which refines the
 * driver's value in place rather than transforming it. That is what this boundary
 * needs: the SQLite driver hands back a `Buffer`, which is a `Uint8Array`, and the
 * bytes must reach `Vault.open` unaltered — any transcoding here would break the
 * authentication tag.
 */
const rollbackCandidateRow = Schema.Struct({
  redactionId: Schema.Number,
  token: Schema.String,
  path: Schema.String,
  rule: Schema.String,
  line: Schema.Number,
  hint: Schema.String,
  ciphertext: Schema.Uint8ArrayFromSelf,
  iv: Schema.Uint8ArrayFromSelf,
  tag: Schema.Uint8ArrayFromSelf,
  keyId: Schema.String,
  keyFingerprint: Schema.String,
  expiresAt: Schema.String
})

/** Row shape of a bare epoch identifier. */
const keyIdRow = Schema.Struct({ keyId: Schema.String })

/** Row shape of a single aggregate count. */
const countRow = Schema.Struct({ count: Schema.Number })

const decodeIds = Schema.decodeUnknown(Schema.Array(idRow))
const decodeRotations = Schema.decodeUnknown(Schema.Array(rotationRow))
const decodeRedactions = Schema.decodeUnknown(Schema.Array(redactionRow))
const decodeRunSummaries = Schema.decodeUnknown(Schema.Array(runSummaryRow))
const decodeRollbackCandidates = Schema.decodeUnknown(Schema.Array(rollbackCandidateRow))
const decodeKeyIds = Schema.decodeUnknown(Schema.Array(keyIdRow))
const decodeCounts = Schema.decodeUnknown(Schema.Array(countRow))

/**
 * Turns a row-decode failure into this module's error type, keeping the parse
 * issue as the cause so the offending column is still recoverable.
 *
 * @param table The table whose row failed to decode.
 * @returns A handler producing a SqlError that carries the parse issue.
 */
const undecodableRow =
  (table: string) => (cause: ParseError): Effect.Effect<never, SqlError.SqlError> =>
    Effect.fail(new SqlError.SqlError({ cause, message: `Undecodable ${table} row` }))

/**
 * Reads the primary key produced by an `INSERT ... RETURNING id`.
 *
 * @param table The table inserted into, named in the failure message.
 * @returns A function decoding the returned rows into the new row's key.
 */
const insertedId =
  (table: string) => (rows: unknown): Effect.Effect<number, SqlError.SqlError> =>
    decodeIds(rows).pipe(
      Effect.catchTag("ParseError", undecodableRow(table)),
      Effect.flatMap((ids) => {
        const first = ids[0]
        return first === undefined
          ? Effect.fail(new SqlError.SqlError({ message: `${table} insert returned no id` }))
          : Effect.succeed(first.id)
      })
    )

/** The current instant as an ISO-8601 string, read through the Clock. */
const nowIso = Effect.map(Clock.currentTimeMillis, (ms) => new Date(ms).toISOString())

/**
 * The audit trail. Every method writes or reads `~/.scrbddy/scrbddy.db`; none of
 * them ever receives or stores a raw secret.
 */
export class Audit extends Context.Tag("Audit")<
  Audit,
  {
    readonly startRun: (input: {
      readonly dryRun: boolean
      readonly rulesetHash: string
    }) => Effect.Effect<number, SqlError.SqlError>
    readonly finishRun: (input: {
      readonly runId: number
      readonly filesScanned: number
      readonly filesChanged: number
      readonly error?: string
    }) => Effect.Effect<void, SqlError.SqlError>
    readonly recordPending: (
      runId: number,
      r: Redaction,
      dryRun: boolean
    ) => Effect.Effect<number, SqlError.SqlError>
    readonly promote: (
      redactionIds: readonly number[]
    ) => Effect.Effect<void, SqlError.SqlError>
    readonly recordRefusal: (
      runId: number,
      refusal: Refusal
    ) => Effect.Effect<void, SqlError.SqlError>
    readonly rotationList: () => Effect.Effect<readonly RotationEntry[], SqlError.SqlError>
    readonly recentRedactions: (
      limit: number
    ) => Effect.Effect<readonly Redaction[], SqlError.SqlError>
    readonly lastRun: () => Effect.Effect<
      Option.Option<{
        readonly startedAt: string
        readonly filesScanned: number
        readonly filesChanged: number
      }>,
      SqlError.SqlError
    >
    readonly sealSecret: (input: {
      readonly token: string
      readonly sealed: Sealed
      readonly expiresAt: string
    }) => Effect.Effect<void, SqlError.SqlError>
    readonly rollbackCandidates: (filter: {
      readonly runId?: number
      readonly path?: string
      readonly redactionId?: number
    }) => Effect.Effect<readonly RollbackCandidate[], SqlError.SqlError>
    readonly markRolledBack: (
      tokens: readonly string[]
    ) => Effect.Effect<void, SqlError.SqlError>
    readonly purgeExpiredVault: (
      nowIso: string
    ) => Effect.Effect<readonly string[], SqlError.SqlError>
    readonly reconcileStalePending: (
      currentRunId: number
    ) => Effect.Effect<void, SqlError.SqlError>
    readonly vaultCount: () => Effect.Effect<number, SqlError.SqlError>
  }
>() {}

/**
 * Live audit trail over the project's SqlClient. Redaction rows are inserted
 * `pending` and promoted to `applied` only once the rename has succeeded, so a
 * crash between the two over-reports rather than losing the record (§6.5).
 */
export const auditLive: Layer.Layer<Audit, never, SqlClient.SqlClient> = Layer.effect(
  Audit,
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient

    const startRun = Effect.fn("Audit.startRun")(function* (input: {
      readonly dryRun: boolean
      readonly rulesetHash: string
    }) {
      const startedAt = yield* nowIso
      const rows = yield* sql`
        INSERT INTO runs (started_at, dry_run, ruleset_hash)
        VALUES (${startedAt}, ${input.dryRun ? 1 : 0}, ${input.rulesetHash})
        RETURNING id
      `
      return yield* insertedId("runs")(rows)
    })

    const finishRun = Effect.fn("Audit.finishRun")(function* (input: {
      readonly runId: number
      readonly filesScanned: number
      readonly filesChanged: number
      readonly error?: string
    }) {
      const finishedAt = yield* nowIso
      const error = input.error ?? null
      yield* sql`
        UPDATE runs
        SET finished_at = ${finishedAt},
            files_scanned = ${input.filesScanned},
            files_changed = ${input.filesChanged},
            error = ${error}
        WHERE id = ${input.runId}
      `
    })

    const recordPending = Effect.fn("Audit.recordPending")(function* (
      runId: number,
      r: Redaction,
      dryRun: boolean
    ) {
      const ts = yield* nowIso
      const rows = yield* sql`
        INSERT INTO redactions
          (run_id, ts, path, source_id, line, rule, secret_hash, hint, context,
           dry_run, state, token)
        VALUES
          (${runId}, ${ts}, ${r.path}, ${r.sourceId}, ${r.line}, ${r.rule},
           ${r.secretHash}, ${r.hint}, ${r.context}, ${dryRun ? 1 : 0}, 'pending',
           ${r.token})
        RETURNING id
      `
      return yield* insertedId("redactions")(rows)
    })

    const promote = Effect.fn("Audit.promote")(function* (redactionIds: readonly number[]) {
      // One statement, so a file's rows leave `pending` in a single commit rather than
      // one fsync-bearing transaction per redaction.
      if (redactionIds.length === 0) {
        return
      }
      yield* sql`UPDATE redactions SET state = 'applied' WHERE ${sql.in("id", redactionIds)}`
    })

    const recordRefusal = Effect.fn("Audit.recordRefusal")(function* (
      runId: number,
      refusal: Refusal
    ) {
      const ts = yield* nowIso
      const detail = refusal.detail ?? null
      yield* sql`
        INSERT INTO file_errors (run_id, path, reason, detail, ts)
        VALUES (${runId}, ${refusal.path}, ${refusal.reason}, ${detail}, ${ts})
      `
    })

    const rotationList = Effect.fn("Audit.rotationList")(function* () {
      const rows = yield* sql`
        SELECT rule, hint, secret_hash AS secretHash, COUNT(*) AS hits, MAX(ts) AS lastSeen
        FROM redactions
        WHERE dry_run = 0 AND state = 'applied'
        GROUP BY rule, secret_hash
        ORDER BY lastSeen DESC
      `
      return yield* decodeRotations(rows).pipe(
        Effect.catchTag("ParseError", undecodableRow("redactions"))
      )
    })

    /**
     * The most recent redactions. Rows written before the vault existed carry no token;
     * they surface as an empty string, which is how the rest of the tool spells "not
     * rollback-eligible".
     */
    const recentRedactions = Effect.fn("Audit.recentRedactions")(function* (limit: number) {
      const rows = yield* sql`
        SELECT path, source_id AS sourceId, line, rule,
               secret_hash AS secretHash, hint, context, COALESCE(token, '') AS token
        FROM redactions
        WHERE dry_run = 0
        ORDER BY ts DESC, id DESC
        LIMIT ${limit}
      `
      return yield* decodeRedactions(rows).pipe(
        Effect.catchTag("ParseError", undecodableRow("redactions"))
      )
    })

    const lastRun = Effect.fn("Audit.lastRun")(function* () {
      const rows = yield* sql`
        SELECT started_at AS startedAt,
               files_scanned AS filesScanned,
               files_changed AS filesChanged
        FROM runs
        WHERE finished_at IS NOT NULL
        ORDER BY id DESC
        LIMIT 1
      `
      const summaries = yield* decodeRunSummaries(rows).pipe(
        Effect.catchTag("ParseError", undecodableRow("runs"))
      )
      return Option.fromNullable(summaries[0])
    })

    /**
     * Stores the ciphertext for one redaction.
     *
     * A plain insert rather than an upsert: a token is 128 bits minted per site, so a
     * conflict is a collision, and overwriting would silently drop another site's secret
     * and make its rollback write the wrong plaintext.
     */
    const sealSecret = Effect.fn("Audit.sealSecret")(function* (input: {
      readonly token: string
      readonly sealed: Sealed
      readonly expiresAt: string
    }) {
      yield* sql`
        INSERT INTO secret_vault (token, ciphertext, iv, tag, key_id, key_fp, expires_at)
        VALUES (${input.token}, ${input.sealed.ciphertext}, ${input.sealed.iv},
                ${input.sealed.tag}, ${input.sealed.keyId}, ${input.sealed.keyFingerprint},
                ${input.expiresAt})
      `
    })

    /**
     * Redactions that still have recoverable ciphertext, newest first.
     *
     * Only applied, non-dry-run rows qualify: a pending row describes an edit that may
     * never have reached disk, a dry-run row describes an edit that certainly did not,
     * and a rolled-back row has already been restored.
     */
    const rollbackCandidates = Effect.fn("Audit.rollbackCandidates")(function* (filter: {
      readonly runId?: number
      readonly path?: string
      readonly redactionId?: number
    }) {
      const runId = filter.runId ?? null
      const path = filter.path ?? null
      const redactionId = filter.redactionId ?? null
      const rows = yield* sql`
        SELECT r.id AS redactionId, r.token AS token, r.path AS path, r.rule AS rule,
               r.line AS line, r.hint AS hint, v.ciphertext AS ciphertext, v.iv AS iv,
               v.tag AS tag, v.key_id AS keyId, v.key_fp AS keyFingerprint,
               v.expires_at AS expiresAt
        FROM redactions r
        JOIN secret_vault v ON v.token = r.token
        WHERE r.dry_run = 0
          AND r.state = 'applied'
          AND r.token IS NOT NULL
          AND (${runId} IS NULL OR r.run_id = ${runId})
          AND (${path} IS NULL OR r.path = ${path})
          AND (${redactionId} IS NULL OR r.id = ${redactionId})
        ORDER BY r.id DESC
      `
      return yield* decodeRollbackCandidates(rows).pipe(
        Effect.catchTag("ParseError", undecodableRow(VAULT_TABLE))
      )
    })

    /**
     * Marks restored redactions and drops their ciphertext.
     *
     * The secret is back in the file the moment a rollback succeeds, so keeping a sealed
     * copy adds no recovery and only extends how long the database carries it.
     */
    const markRolledBack = Effect.fn("Audit.markRolledBack")(function* (
      tokens: readonly string[]
    ) {
      if (tokens.length === 0) {
        return
      }
      yield* sql.withTransaction(
        Effect.gen(function* () {
          yield* sql`
            UPDATE redactions SET state = 'rolled-back' WHERE ${sql.in("token", tokens)}
          `
          yield* sql`DELETE FROM secret_vault WHERE ${sql.in("token", tokens)}`
        })
      )
    })

    /** Deletes expired ciphertext and answers the epochs nothing is sealed under any more. */
    const purgeExpired = Effect.fn("Audit.purgeExpired")(function* (cutoff: string) {
      const expiring = yield* sql`
        SELECT DISTINCT key_id AS keyId FROM secret_vault WHERE expires_at <= ${cutoff}
      `
      const candidates = yield* decodeKeyIds(expiring).pipe(
        Effect.catchTag("ParseError", undecodableRow(VAULT_TABLE))
      )
      if (candidates.length === 0) {
        return []
      }
      const keyIds = candidates.map((row) => row.keyId)
      yield* sql`DELETE FROM secret_vault WHERE expires_at <= ${cutoff}`
      const remaining = yield* sql`
        SELECT DISTINCT key_id AS keyId FROM secret_vault WHERE ${sql.in("key_id", keyIds)}
      `
      const live = yield* decodeKeyIds(remaining).pipe(
        Effect.catchTag("ParseError", undecodableRow(VAULT_TABLE))
      )
      const stillSealed = new Set(live.map((row) => row.keyId))
      return keyIds.filter((keyId) => !stillSealed.has(keyId))
    })

    /**
     * Expiry, as one transaction. Deleting rows and reading what survives have to see the
     * same database, or a key still holding ciphertext could be reported as destroyable
     * and then destroyed.
     */
    const purgeExpiredVault = Effect.fn("Audit.purgeExpiredVault")(function* (cutoff: string) {
      return yield* sql.withTransaction(purgeExpired(cutoff))
    })

    /**
     * Drops ciphertext left behind by a crash between sealing and renaming.
     *
     * A redaction still `pending` from an earlier run names a secret that was sealed but
     * may never have left the file. Keeping the ciphertext would store a secret that is
     * also still in plaintext on disk, which the database exists to avoid.
     */
    const reconcileStalePending = Effect.fn("Audit.reconcileStalePending")(function* (
      currentRunId: number
    ) {
      yield* sql`
        DELETE FROM secret_vault
        WHERE token IN (
          SELECT token FROM redactions
          WHERE state = 'pending' AND token IS NOT NULL AND run_id <> ${currentRunId}
        )
      `
    })

    /** How many secrets are currently sealed, which `status` reports. */
    const vaultCount = Effect.fn("Audit.vaultCount")(function* () {
      const rows = yield* sql`SELECT COUNT(*) AS count FROM secret_vault`
      const counts = yield* decodeCounts(rows).pipe(
        Effect.catchTag("ParseError", undecodableRow(VAULT_TABLE))
      )
      const first = counts[0]
      return first === undefined ? 0 : first.count
    })

    return {
      startRun,
      finishRun,
      recordPending,
      promote,
      recordRefusal,
      rotationList,
      recentRedactions,
      lastRun,
      sealSecret,
      rollbackCandidates,
      markRolledBack,
      purgeExpiredVault,
      reconcileStalePending,
      vaultCount
    }
  })
).pipe(Layer.withSpan("auditLive"))
