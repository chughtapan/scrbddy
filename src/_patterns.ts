/**
 * Reference patterns for this codebase, verified against effect@3.22.1 under the
 * agent-code-guard lint floor. Every construct here typechecks and lints clean.
 * Copy from it rather than guessing an API.
 */

import * as Cli from "@effect/cli"
import { Command as PlatformCommand, CommandExecutor, FileSystem } from "@effect/platform"
import { NodeContext, NodeRuntime } from "@effect/platform-node"
import { SqlClient } from "@effect/sql"
import { SqliteClient } from "@effect/sql-sqlite-node"
import { Context, Effect, Layer, Schema } from "effect"

/** A typed domain error. Never throw; put these in the error channel. */
export class ProbeFailure extends Schema.TaggedError<ProbeFailure>()("ProbeFailure", {
  path: Schema.String,
  reason: Schema.String
}) {}

/** Shape of one gitleaks finding, decoded at the process boundary. */
export const ProbeFinding = Schema.Struct({
  RuleID: Schema.String,
  File: Schema.String,
  StartLine: Schema.Number,
  Secret: Schema.String
})

/** Inferred type of a decoded finding. */
export type ProbeFinding = typeof ProbeFinding.Type

/** Decodes an unknown JSON payload into findings, failing with ParseError. */
export const decodeFindings = Schema.decodeUnknown(Schema.Array(ProbeFinding))

/** Service interface, carried by a Context.Tag. */
export class Prober extends Context.Tag("Prober")<
  Prober,
  { readonly probe: (path: string) => Effect.Effect<number, ProbeFailure> }
>() {}

/** Reads a file's size through the platform FileSystem rather than node:fs. */
export const readSize = Effect.fn("readSize")(function* (path: string) {
  const fs = yield* FileSystem.FileSystem
  const info = yield* fs.stat(path)
  return Number(info.size)
})

/**
 * Reports whether a path is a symlink without leaving Effect. `readLink` succeeds
 * only on a symlink, so its failure is the negative answer rather than an error.
 */
export const isSymlink = Effect.fn("isSymlink")(function* (path: string) {
  const fs = yield* FileSystem.FileSystem
  return yield* fs.readLink(path).pipe(
    Effect.as(true),
    Effect.catchTags({
      BadArgument: () => Effect.succeed(false),
      SystemError: () => Effect.succeed(false)
    })
  )
})

/**
 * Layer construction. Each PlatformError variant is handled by tag; collapsing
 * them with a single mapError would erase which failure actually occurred.
 */
export const ProberLive = Layer.effect(
  Prober,
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    return {
      probe: (path: string) =>
        fs.stat(path).pipe(
          Effect.map((info) => Number(info.size)),
          Effect.catchTags({
            BadArgument: (e) => new ProbeFailure({ path, reason: `bad argument: ${e.message}` }),
            SystemError: (e) => new ProbeFailure({ path, reason: `${e.reason}: ${e.message}` })
          })
        )
    }
  })
).pipe(Layer.withSpan("ProberLive"))

/**
 * Runs a subprocess. A nonzero exit is returned for the caller to interpret,
 * because gitleaks exits nonzero precisely when it finds something.
 */
export const runGitleaks = Effect.fn("runGitleaks")(function* (target: string) {
  const executor = yield* CommandExecutor.CommandExecutor
  const process = yield* executor.start(
    PlatformCommand.make("gitleaks", "dir", target, "--report-format", "json")
  )
  return Number(yield* process.exitCode)
})

/** The SQLite client layer. */
export const DatabaseLive = SqliteClient.layer({ filename: "scrbddy.db" })

/** Runs a query whose rows are typed at the call site. */
export const countRows = Effect.fn("countRows")(function* () {
  const sql = yield* SqlClient.SqlClient
  return yield* sql<{ readonly n: number }>`SELECT count(*) AS n FROM sqlite_master`
})

const dryRun = Cli.Options.boolean("dry-run").pipe(
  Cli.Options.withDescription("Report what would change without writing")
)

const scan = Cli.Command.make("scan", { dryRun }, ({ dryRun }) =>
  Effect.log(`scan dryRun=${dryRun}`)
)

const root = Cli.Command.make("scrbddy", {}).pipe(Cli.Command.withSubcommands([scan]))

/** Parses argv and dispatches to a subcommand. */
export const cli = Cli.Command.run(root, { name: "scrbddy", version: "0.1.0" })

/**
 * Composed application layer. Use `provideMerge`, not `mergeAll`. `mergeAll` places
 * layers side by side, so a layer needing FileSystem never receives it and the
 * requirement escapes to the caller. `provideMerge` feeds NodeContext into
 * ProberLive and keeps it in the output.
 */
export const AppLayer = ProberLive.pipe(Layer.provideMerge(NodeContext.layer))

/**
 * Entry point. Layers are provided once, here, never inside a module.
 *
 * @param argv Process arguments, including node and script paths.
 */
export const runMain = (argv: readonly string[]): void => {
  cli(argv).pipe(Effect.provide(AppLayer), NodeRuntime.runMain)
}
