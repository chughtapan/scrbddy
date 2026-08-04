/**
 * Records every run, redaction, and refusal, and answers the rotation query —
 * the tool's primary output. Rows carry a truncated hash and an elided hint,
 * never a raw secret.
 */

import { SqlClient, SqlError } from "@effect/sql"
import { Clock, Context, Effect, Layer, Option, Schema } from "effect"
import type { ParseError } from "effect/ParseResult"
import type { Redaction, Refusal } from "./domain/findings.js"
import type { RotationEntry } from "./domain/state.js"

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
  context: Schema.String
})

/** Row shape of the most recent finished run. */
const runSummaryRow = Schema.Struct({
  startedAt: Schema.String,
  filesScanned: Schema.Number,
  filesChanged: Schema.Number
})

const decodeIds = Schema.decodeUnknown(Schema.Array(idRow))
const decodeRotations = Schema.decodeUnknown(Schema.Array(rotationRow))
const decodeRedactions = Schema.decodeUnknown(Schema.Array(redactionRow))
const decodeRunSummaries = Schema.decodeUnknown(Schema.Array(runSummaryRow))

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
    readonly promote: (redactionId: number) => Effect.Effect<void, SqlError.SqlError>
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
          (run_id, ts, path, source_id, line, rule, secret_hash, hint, context, dry_run, state)
        VALUES
          (${runId}, ${ts}, ${r.path}, ${r.sourceId}, ${r.line}, ${r.rule},
           ${r.secretHash}, ${r.hint}, ${r.context}, ${dryRun ? 1 : 0}, 'pending')
        RETURNING id
      `
      return yield* insertedId("redactions")(rows)
    })

    const promote = Effect.fn("Audit.promote")(function* (redactionId: number) {
      yield* sql`UPDATE redactions SET state = 'applied' WHERE id = ${redactionId}`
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

    const recentRedactions = Effect.fn("Audit.recentRedactions")(function* (limit: number) {
      const rows = yield* sql`
        SELECT path, source_id AS sourceId, line, rule,
               secret_hash AS secretHash, hint, context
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

    return {
      startRun,
      finishRun,
      recordPending,
      promote,
      recordRefusal,
      rotationList,
      recentRedactions,
      lastRun
    }
  })
).pipe(Layer.withSpan("auditLive"))
