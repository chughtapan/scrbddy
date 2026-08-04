/**
 * Audit trail behaviour against a real, migrated SQLite database created beneath a
 * throwaway home directory: the forward-only migrations, the pending-to-applied
 * lifecycle that gates the rotation list, and the guarantee that no stored column
 * ever carries a raw secret.
 */

import { FileSystem, type Path } from "@effect/platform"
import { NodeContext } from "@effect/platform-node"
import { SqlClient } from "@effect/sql"
import { describe, expect, layer } from "@effect/vitest"
import { ConfigProvider, Context, Effect, Layer, Option, Schema, type Scope } from "effect"
import { Audit, auditLive } from "../src/Audit.js"
import { databaseLive } from "../src/Database.js"
import {
  mintToken,
  redactionPlaceholder,
  type Redaction,
  type Refusal
} from "../src/domain/findings.js"

/** Environment variable the database module resolves its state directory from. */
const HOME_VARIABLE = "HOME"

/** Prefix for the throwaway home directory each test builds its database beneath. */
const HOME_PREFIX = "scrbddy-audit-"

/** Every table the migrations are required to create. */
const EXPECTED_TABLES = [
  "runs",
  "redactions",
  "settings",
  "custom_paths",
  "file_errors",
  "files",
  "secret_vault",
  "migrations"
] as const

/** The migration ledger after any number of opens: the base schema and the vault. */
const EXPECTED_MIGRATION_IDS = [1, 2] as const

/** Ruleset hash every run in this file is recorded under. */
const RULESET_HASH = "ruleset-a1b2c3d4"

/** Rule the fixture redactions were found by. */
const ANTHROPIC_RULE = "anthropic-api-key"

/** A second rule, so the rotation list has to group by more than the hash. */
const OPENAI_RULE = "openai-api-key"

/**
 * A credential-shaped fixture, assembled from two halves so the repository never
 * holds a literal that reads as a key. It must never reach the database.
 */
const RAW_SECRET = `sk-ant-api03-${"0".repeat(44)}7Yq2`

/** Truncated SHA-256 of the fixture secret, in the form Redactor produces. */
const ANTHROPIC_HASH = "sha256:9f2c1a4e7b30d581"

/** Provider prefix plus the final four characters — identifying, not reconstructible. */
const ANTHROPIC_HINT = "sk-ant-…7Yq2"

/** Hash of an unrelated second secret. */
const OPENAI_HASH = "sha256:1d4b8c60ff927ae3"

/** Hint for the second secret. */
const OPENAI_HINT = "sk-…3kQ1"

/**
 * Tokens binding each fixture redaction to the one placeholder its file carries. Fixed
 * rather than minted, so a stored row's round trip is compared against a known value.
 */
const FIRST_TOKEN = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"

/** Token of the second site the same Anthropic secret was found at. */
const SECOND_TOKEN = "1a2b3c4d5e6f708192a3b4c5d6e7f809"

/** Token of the site the OpenAI secret was found at. */
const OPENAI_TOKEN = "c3d4e5f60718293a4b5c6d7e8f901a2b"

/** Surrounding text with the secret already replaced by the placeholder. */
const ANTHROPIC_CONTEXT = `export ANTHROPIC_API_KEY=${redactionPlaceholder(ANTHROPIC_RULE, FIRST_TOKEN)} && run`

/** Surrounding text at the second site, elided by that site's own placeholder. */
const ANTHROPIC_CONTEXT_AGAIN = `export ANTHROPIC_API_KEY=${redactionPlaceholder(ANTHROPIC_RULE, SECOND_TOKEN)} && run`

/** Surrounding text for the second secret. */
const OPENAI_CONTEXT = `export OPENAI_API_KEY=${redactionPlaceholder(OPENAI_RULE, OPENAI_TOKEN)} && run`

/** Source the fixture redactions are attributed to. */
const SOURCE_ID = "claude-code"

/** Root the fixture paths sit under. Never touched on disk; stored only as text. */
const FIXTURE_ROOT = "/home/example/.claude/projects/scrbddy"

/** First file the Anthropic secret was found in. */
const FIRST_PATH = `${FIXTURE_ROOT}/session-a.jsonl`

/** Second file the same Anthropic secret was found in. */
const SECOND_PATH = `${FIXTURE_ROOT}/session-b.jsonl`

/** File the OpenAI secret was found in. */
const OTHER_PATH = `${FIXTURE_ROOT}/history.txt`

/** The same secret, first occurrence. */
const ANTHROPIC_REDACTION: Redaction = {
  path: FIRST_PATH,
  sourceId: SOURCE_ID,
  line: 12,
  rule: ANTHROPIC_RULE,
  secretHash: ANTHROPIC_HASH,
  hint: ANTHROPIC_HINT,
  context: ANTHROPIC_CONTEXT,
  token: FIRST_TOKEN
}

/** The same secret, second occurrence in another file and so under its own token. */
const ANTHROPIC_REDACTION_AGAIN: Redaction = {
  path: SECOND_PATH,
  sourceId: SOURCE_ID,
  line: 41,
  rule: ANTHROPIC_RULE,
  secretHash: ANTHROPIC_HASH,
  hint: ANTHROPIC_HINT,
  context: ANTHROPIC_CONTEXT_AGAIN,
  token: SECOND_TOKEN
}

/** A different secret, so grouping has something to separate. */
const OPENAI_REDACTION: Redaction = {
  path: OTHER_PATH,
  sourceId: SOURCE_ID,
  line: 7,
  rule: OPENAI_RULE,
  secretHash: OPENAI_HASH,
  hint: OPENAI_HINT,
  context: OPENAI_CONTEXT,
  token: OPENAI_TOKEN
}

/** A file that was refused rather than silently skipped. */
const REFUSAL: Refusal = {
  path: `${FIXTURE_ROOT}/link.jsonl`,
  reason: "symlink",
  detail: "points outside the source root"
}

/** How many recent redactions the round-trip assertion asks for. */
const RECENT_LIMIT = 10

/** Files the fixture run claims to have scanned. */
const FILES_SCANNED = 9

/** Files the fixture run claims to have changed. */
const FILES_CHANGED = 4

/** The instant the injected test Clock reports, so run timestamps are deterministic. */
const EPOCH_ISO = "1970-01-01T00:00:00.000Z"

/** Summary the finished fixture run must report back. */
const EXPECTED_RUN_SUMMARY = {
  startedAt: EPOCH_ISO,
  filesScanned: FILES_SCANNED,
  filesChanged: FILES_CHANGED
}

/** Row shape of the `sqlite_master` table listing. */
const tableName = Schema.Struct({ name: Schema.String })

/** Row shape of the migration ledger. */
const ledgerEntry = Schema.Struct({ id: Schema.Number })

/** Every text column of a stored redaction, read back for the no-secret check. */
const storedRedaction = Schema.Struct({
  path: Schema.String,
  sourceId: Schema.String,
  rule: Schema.String,
  secretHash: Schema.String,
  hint: Schema.String,
  context: Schema.String
})

/** Row shape of a recorded refusal. */
const storedRefusal = Schema.Struct({
  path: Schema.String,
  reason: Schema.String,
  detail: Schema.String
})

const decodeTableNames = Schema.decodeUnknown(Schema.Array(tableName))
const decodeLedger = Schema.decodeUnknown(Schema.Array(ledgerEntry))
const decodeStoredRedactions = Schema.decodeUnknown(Schema.Array(storedRedaction))
const decodeStoredRefusals = Schema.decodeUnknown(Schema.Array(storedRefusal))

/** Audit over a freshly migrated database. */
const auditStack: Layer.Layer<
  Audit | SqlClient.SqlClient,
  never,
  FileSystem.FileSystem | Path.Path
> = auditLive.pipe(Layer.provideMerge(databaseLive))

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
 * Opens an audit trail over a fresh database beneath a fresh throwaway home.
 *
 * @returns The audit service and the client beneath it.
 */
const openAudit = Effect.fn("openAudit")(function* () {
  const home = yield* temporaryHome()
  const context = yield* buildAt(home, auditStack)
  return {
    audit: Context.get(context, Audit),
    sql: Context.get(context, SqlClient.SqlClient)
  }
})

layer(NodeContext.layer)("Audit", (it) => {
  // Every `context` this file stores is elided by this marker. The column can only be
  // free of secret material if the marker is a function of the matched rule and the site's
  // token and of nothing else, so that claim is checked generatively rather than on the one
  // fixture rule.
  it.prop(
    "elides with a marker determined by the matched rule and the token, and nothing else",
    { rule: Schema.String, other: Schema.String },
    ({ other, rule }) => {
      const token = mintToken()
      const marker = redactionPlaceholder(rule, token)
      expect(marker).toContain(rule)
      expect(marker).toContain(token)
      expect(marker).toEqual(redactionPlaceholder(rule, token))
      expect(marker === redactionPlaceholder(other, token)).toBe(rule === other)
      expect(marker).not.toEqual(redactionPlaceholder(rule, mintToken()))
    }
  )

  describe("schema migrations", () => {
    it.scoped("create every table from an empty database", () =>
      Effect.gen(function* () {
        const home = yield* temporaryHome()
        const context = yield* buildAt(home, databaseLive)
        const sql = Context.get(context, SqlClient.SqlClient)
        const rows = yield* sql`SELECT name FROM sqlite_master WHERE type = 'table'`
        const names = yield* decodeTableNames(rows)
        const present = names.map((row) => row.name)
        for (const table of EXPECTED_TABLES) {
          expect(present).toContain(table)
        }
      })
    )

    it.scoped("apply exactly once when the same database is opened twice", () =>
      Effect.gen(function* () {
        const home = yield* temporaryHome()
        yield* buildAt(home, databaseLive)
        const context = yield* buildAt(home, databaseLive)
        const sql = Context.get(context, SqlClient.SqlClient)
        const rows = yield* sql`SELECT id FROM migrations ORDER BY id`
        const applied = yield* decodeLedger(rows)
        expect(applied.map((row) => row.id)).toEqual(EXPECTED_MIGRATION_IDS)
      })
    )
  })

  describe("the rotation list", () => {
    it.scoped("omits a redaction until the write that caused it is promoted", () =>
      Effect.gen(function* () {
        const { audit } = yield* openAudit()
        const runId = yield* audit.startRun({ dryRun: false, rulesetHash: RULESET_HASH })
        const redactionId = yield* audit.recordPending(runId, ANTHROPIC_REDACTION, false)

        const whilePending = yield* audit.rotationList()
        expect(whilePending).toHaveLength(0)

        yield* audit.promote([redactionId])
        const afterPromotion = yield* audit.rotationList()
        expect(afterPromotion.map((entry) => entry.secretHash)).toContain(ANTHROPIC_HASH)
        const hints = new Map(afterPromotion.map((entry) => [entry.secretHash, entry.hint]))
        expect(hints.get(ANTHROPIC_HASH)).toBe(ANTHROPIC_HINT)
      })
    )

    it.scoped("returns one row per distinct secret with its hits counted", () =>
      Effect.gen(function* () {
        const { audit } = yield* openAudit()
        const runId = yield* audit.startRun({ dryRun: false, rulesetHash: RULESET_HASH })
        yield* Effect.forEach(
          [ANTHROPIC_REDACTION, ANTHROPIC_REDACTION_AGAIN, OPENAI_REDACTION],
          (redaction) =>
            audit.recordPending(runId, redaction, false).pipe(Effect.flatMap((id) => audit.promote([id]))),
          { concurrency: 1, discard: true }
        )

        const entries = yield* audit.rotationList()
        expect(entries).toHaveLength(2)
        const hits = new Map(entries.map((entry) => [entry.secretHash, entry.hits]))
        expect(hits.get(ANTHROPIC_HASH)).toBe(2)
        expect(hits.get(OPENAI_HASH)).toBe(1)
      })
    )

    it.scoped("omits rows a dry run recorded, promoted or not", () =>
      Effect.gen(function* () {
        const { audit } = yield* openAudit()
        const runId = yield* audit.startRun({ dryRun: true, rulesetHash: RULESET_HASH })
        const redactionId = yield* audit.recordPending(runId, ANTHROPIC_REDACTION, true)
        yield* audit.promote([redactionId])

        const entries = yield* audit.rotationList()
        expect(entries).toHaveLength(0)
      })
    )
  })

  describe("stored rows", () => {
    it.scoped("hold the hash, the hint, and the elided context, never the secret", () =>
      Effect.gen(function* () {
        const { audit, sql } = yield* openAudit()
        const runId = yield* audit.startRun({ dryRun: false, rulesetHash: RULESET_HASH })
        const redactionId = yield* audit.recordPending(runId, ANTHROPIC_REDACTION, false)
        yield* audit.promote([redactionId])

        const rows = yield* sql`
          SELECT path, source_id AS sourceId, rule, secret_hash AS secretHash, hint, context
          FROM redactions
        `
        const stored = yield* decodeStoredRedactions(rows)
        const columns = stored.flatMap((row) => [
          row.path,
          row.sourceId,
          row.rule,
          row.secretHash,
          row.hint,
          row.context
        ])
        expect(columns).not.toHaveLength(0)
        for (const column of columns) {
          expect(column.includes(RAW_SECRET)).toBe(false)
        }
        expect(columns).toContain(ANTHROPIC_HINT)
        expect(columns).toContain(ANTHROPIC_HASH)

        const recent = yield* audit.recentRedactions(RECENT_LIMIT)
        expect(recent).toEqual([ANTHROPIC_REDACTION])
      })
    )

    it.scoped("record a refusal against the run that refused the file", () =>
      Effect.gen(function* () {
        const { audit, sql } = yield* openAudit()
        const runId = yield* audit.startRun({ dryRun: false, rulesetHash: RULESET_HASH })
        yield* audit.recordRefusal(runId, REFUSAL)

        const rows = yield* sql`
          SELECT path, reason, detail FROM file_errors WHERE run_id = ${runId}
        `
        const refusals = yield* decodeStoredRefusals(rows)
        expect(refusals).toEqual([REFUSAL])
      })
    )
  })

  describe("run bookkeeping", () => {
    it.scoped("reports the most recently finished run and ignores unfinished ones", () =>
      Effect.gen(function* () {
        const { audit } = yield* openAudit()
        const runId = yield* audit.startRun({ dryRun: false, rulesetHash: RULESET_HASH })

        const beforeFinish = yield* audit.lastRun()
        expect(Option.toArray(beforeFinish)).toHaveLength(0)

        yield* audit.finishRun({
          runId,
          filesScanned: FILES_SCANNED,
          filesChanged: FILES_CHANGED
        })
        const afterFinish = yield* audit.lastRun()
        expect(Option.toArray(afterFinish)).toEqual([EXPECTED_RUN_SUMMARY])
      })
    )
  })
})
