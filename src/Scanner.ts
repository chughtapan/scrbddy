/**
 * Detection. Runs gitleaks over one path, decodes its JSON report, and keeps only
 * the findings whose rule sits in `ALLOWED_RULES`. The shipped gitleaks config is a
 * performance filter; this module's allowlist is the gate that decides what may be
 * irreversibly rewritten.
 */

import { Command as PlatformCommand, CommandExecutor, FileSystem, Path } from "@effect/platform"
import type { PlatformError } from "@effect/platform/Error"
import { Config, Context, Effect, Layer, Schema, type Scope, Stream } from "effect"
import { createHash } from "node:crypto"
import { ScanFailure } from "./domain/errors.js"
import { REDACTOR_VERSION, finding, type Finding  } from "./domain/findings.js"
import type { SourceKind } from "./domain/sources.js"

/**
 * Rule ids scrbddy acts on. Every entry is a structurally unambiguous,
 * provider-prefixed credential. Generic and entropy-based rules are absent on
 * purpose: transcripts are dense with base64 blobs, UUIDs and invented example keys,
 * and a misfire is a permanent, undiffable edit to the user's own history. Widening
 * this set widens what gets rewritten forever.
 */
export const ALLOWED_RULES: ReadonlySet<string> = new Set([
  "anthropic-admin-api-key",
  "anthropic-api-key",
  "openai-api-key",
  "github-pat",
  "github-fine-grained-pat",
  "aws-access-token",
  "slack-app-token",
  "slack-bot-token",
  "slack-config-access-token",
  "slack-config-refresh-token",
  "slack-user-token",
  "slack-legacy-bot-token",
  "slack-legacy-token",
  "slack-legacy-workspace-token",
  "gcp-api-key",
  "stripe-access-token",
  "sendgrid-api-token",
  "twilio-api-key",
  "npm-access-token",
  "pypi-upload-token",
  "github-app-token",
  "github-oauth",
  "github-refresh-token",
  "gitlab-pat",
  "gitlab-ptt",
  "gitlab-rrt",
  "huggingface-access-token",
  "huggingface-organization-api-token",
  "slack-webhook-url",
  "private-key"
])

/** Bytes of gitleaks' stderr kept for diagnostics when a run produces no usable report. */
const STDERR_TAIL_BYTES = 2048

/** The environment variable the report directory is resolved against. */
const HOME_VARIABLE = "HOME"

/** The state directory holding the report file, relative to home. */
const STATE_DIRECTORY = ".scrbddy"

/**
 * The shipped gitleaks config, resolved relative to this module so it is found from
 * both `src` and the built `dist`.
 */
const CONFIG_URL = new URL("../rules/scrbddy.toml", import.meta.url)

/** The gitleaks subcommand every scan runs. */
const SCAN_SUBCOMMAND = "dir"

/**
 * The part of the gitleaks argument vector that is identical on every scan. It is held
 * apart from the per-scan paths so the ruleset hash can cover how gitleaks is invoked
 * without varying with the file being scanned.
 */
const SCAN_FLAGS: readonly string[] = [
  "--report-format",
  "json",
  "--no-banner",
  "--no-color",
  "--log-level",
  "error"
]

/** What one gitleaks invocation reported about itself, before the report is read. */
interface GitleaksOutcome {
  readonly exitCode: number
  readonly stderr: string
}

/** Decodes the report's JSON text; `JSON.parse` never runs outside this boundary. */
const decodeFindings = Schema.decodeUnknown(Schema.parseJson(Schema.Array(finding)))

/**
 * Orders rule ids by code unit. The ruleset hash must be identical on every machine,
 * so the comparison cannot depend on a locale or an ICU version.
 *
 * @param left The first rule id.
 * @param right The second rule id.
 * @returns A negative number, zero, or a positive number in ascending order.
 */
const byCodeUnit = (left: string, right: string): number => {
  if (left < right) {
    return -1
  }
  return left > right ? 1 : 0
}

/**
 * Rewrites a platform failure as a ScanFailure. Each variant is handled by tag so the
 * reason names what actually went wrong rather than "io error".
 *
 * @param target The path or executable the failure is about.
 * @param step What the scanner was doing when it failed.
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

/**
 * Creates the report file at mode 0600 under `~/.scrbddy/tmp` and registers its
 * deletion as a scope finaliser. The report holds raw plaintext secrets, so it must
 * not survive a crash and must never live in a world-readable temp directory. Its
 * private 0700 directory is what protects it while gitleaks runs: gitleaks recreates
 * the file at its own umask, so the 0600 mode set here does not survive the run.
 *
 * @param fs The platform filesystem.
 * @param path The platform path service.
 * @param target The path being scanned, used only in failure messages.
 * @returns The absolute path of the report file.
 */
const acquireReport = (
  fs: FileSystem.FileSystem,
  path: Path.Path,
  target: string
): Effect.Effect<string, ScanFailure, Scope.Scope> =>
  Effect.gen(function* () {
    const home = yield* Effect.mapError(
      Config.string(HOME_VARIABLE),
      () => new ScanFailure({ target, reason: `${HOME_VARIABLE} is not set` })
    )
    const root = path.join(home, STATE_DIRECTORY, "tmp")
    yield* asScanFailure(target, "create report root", fs.makeDirectory(root, { recursive: true, mode: 0o700 }))
    const directory = yield* asScanFailure(
      target,
      "create report directory",
      fs.makeTempDirectoryScoped({ directory: root, prefix: "scan-" })
    )
    const report = path.join(directory, "report.json")
    yield* asScanFailure(
      target,
      "create report file",
      Effect.acquireRelease(fs.writeFileString(report, "", { mode: 0o600 }), () =>
        fs.remove(report, { force: true }).pipe(
          Effect.catchTags({
            BadArgument: () => Effect.void,
            SystemError: () => Effect.void
          })
        ))
    )
    return report
  })

/**
 * Resolves the shipped gitleaks config to an absolute path.
 *
 * @param path The platform path service.
 * @param target The path being scanned, used only in failure messages.
 * @returns The absolute path of the config file.
 */
const resolveConfig = (path: Path.Path, target: string): Effect.Effect<string, ScanFailure> =>
  path.fromFileUrl(CONFIG_URL).pipe(
    Effect.catchTag(
      "BadArgument",
      (error) => new ScanFailure({ target, reason: `resolve gitleaks config: ${error.message}` })
    )
  )

/**
 * Runs gitleaks and reports its exit code. Both output streams are consumed while the
 * process runs: an unread pipe fills at 64 KiB and would stall the scan on any corpus
 * that produces sustained warnings.
 *
 * @param executor The platform command executor.
 * @param target The file or directory to scan.
 * @param configPath The shipped gitleaks config.
 * @param reportPath Where gitleaks writes its JSON report.
 * @returns The exit code and the tail of stderr.
 */
const runGitleaks = (
  executor: CommandExecutor.CommandExecutor,
  target: string,
  configPath: string,
  reportPath: string
): Effect.Effect<GitleaksOutcome, ScanFailure, Scope.Scope> =>
  asScanFailure(
    target,
    "run gitleaks",
    Effect.gen(function* () {
      const process = yield* executor.start(
        PlatformCommand.make(
          "gitleaks",
          SCAN_SUBCOMMAND,
          target,
          "--config",
          configPath,
          "--report-path",
          reportPath,
          ...SCAN_FLAGS
        )
      )
      const [, stderr, code] = yield* Effect.all(
        [
          Stream.runDrain(process.stdout),
          Stream.runFold(Stream.decodeText(process.stderr), "", (tail, chunk) =>
            `${tail}${chunk}`.slice(-STDERR_TAIL_BYTES)),
          process.exitCode
        ],
        { concurrency: 3 }
      )
      return { exitCode: Number(code), stderr: stderr.trim() }
    })
  )

/**
 * Interprets a report that gitleaks left empty. Exit 0 with nothing written is a clean
 * scan; any other code means gitleaks died before it could write, which is the one
 * shape of nonzero exit that is a real failure.
 *
 * @param target The path that was scanned.
 * @param outcome What the gitleaks process reported.
 * @returns No findings, or a ScanFailure carrying the stderr tail.
 */
const emptyReport = (target: string, outcome: GitleaksOutcome): Effect.Effect<readonly Finding[], ScanFailure> =>
  outcome.exitCode === 0
    ? Effect.succeed<readonly Finding[]>([])
    : new ScanFailure({
      target,
      reason: `gitleaks exited ${outcome.exitCode} without writing a report: ${outcome.stderr}`
    })

/**
 * Decodes the report. A malformed report fails the path outright rather than yielding
 * partially-typed findings, because these values drive irreversible edits.
 *
 * @param target The path that was scanned.
 * @param outcome What the gitleaks process reported.
 * @param raw The report file's contents.
 * @returns Every finding gitleaks reported, before the allowlist is applied.
 */
const decodeReport = (
  target: string,
  outcome: GitleaksOutcome,
  raw: string
): Effect.Effect<readonly Finding[], ScanFailure> =>
  raw.trim().length === 0
    ? emptyReport(target, outcome)
    : decodeFindings(raw).pipe(
      Effect.catchTag(
        "ParseError",
        (error) =>
          new ScanFailure({
            target,
            reason: `undecodable report (gitleaks exit ${outcome.exitCode}): ${error.message}`
          })
      )
    )

/**
 * One scan, end to end. A nonzero exit accompanied by a readable report is a
 * detection, not a failure — gitleaks exits nonzero precisely when it finds leaks.
 *
 * @param fs The platform filesystem.
 * @param path The platform path service.
 * @param executor The platform command executor.
 * @param target The file or directory to scan.
 * @returns The findings whose rule is in the allowlist.
 */
const scanTarget = (
  fs: FileSystem.FileSystem,
  path: Path.Path,
  executor: CommandExecutor.CommandExecutor,
  target: string
): Effect.Effect<readonly Finding[], ScanFailure, Scope.Scope> =>
  Effect.gen(function* () {
    // gitleaks exits 0 on a path that is not there, which would render a missing
    // target as a clean scan.
    const present = yield* asScanFailure(target, "stat target", fs.exists(target))
    if (!present) {
      return yield* new ScanFailure({ target, reason: "target does not exist" })
    }
    const configPath = yield* resolveConfig(path, target)
    const reportPath = yield* acquireReport(fs, path, target)
    const outcome = yield* runGitleaks(executor, target, configPath, reportPath)
    // Best effort: the 0700 directory is what denies other users, and the read below
    // reports anything actually wrong with the file.
    yield* fs.chmod(reportPath, 0o600).pipe(
      Effect.catchTags({
        BadArgument: () => Effect.void,
        SystemError: () => Effect.void
      })
    )
    const raw = yield* asScanFailure(target, "read report", fs.readFileString(reportPath))
    const findings = yield* decodeReport(target, outcome, raw)
    return findings.filter((finding) => ALLOWED_RULES.has(finding.RuleID))
  })

/**
 * Reads the installed gitleaks version, the first input to the ruleset hash.
 *
 * @param executor The platform command executor.
 * @returns The version string gitleaks prints.
 */
const gitleaksVersion = (executor: CommandExecutor.CommandExecutor): Effect.Effect<string, ScanFailure> =>
  asScanFailure("gitleaks", "read version", executor.string(PlatformCommand.make("gitleaks", "version"))).pipe(
    Effect.map((output) => output.trim())
  )

/**
 * Hashes everything that determines what a scan can find: the gitleaks version, the
 * bytes of the shipped config, the allowlist, the invariant argument vector, and the
 * redactor version. A `files` row carrying a different hash is stale whatever its mtime
 * says, so any of these moving re-scans the whole corpus instead of silently finding
 * nothing. Each input is length-prefixed by its own line so no two different rulesets
 * can flatten to the same string.
 *
 * @param fs The platform filesystem.
 * @param path The platform path service.
 * @param executor The platform command executor.
 * @returns The hex-encoded SHA-256 of the current ruleset.
 */
const computeRulesetHash = (
  fs: FileSystem.FileSystem,
  path: Path.Path,
  executor: CommandExecutor.CommandExecutor
): Effect.Effect<string, ScanFailure> =>
  Effect.gen(function* () {
    const version = yield* gitleaksVersion(executor)
    const configPath = yield* resolveConfig(path, "ruleset")
    const config = yield* asScanFailure("ruleset", "read gitleaks config", fs.readFileString(configPath))
    const rules = [...ALLOWED_RULES].toSorted(byCodeUnit).join(",")
    const invocation = [SCAN_SUBCOMMAND, ...SCAN_FLAGS].join(" ")
    return createHash("sha256")
      .update(
        [
          `gitleaks:${version}`,
          `redactor:${REDACTOR_VERSION}`,
          `rules:${rules}`,
          `args:${invocation}`,
          `config:${createHash("sha256").update(config).digest("hex")}`
        ].join("\n")
      )
      .digest("hex")
  })

/**
 * Detection service. `scanPath` returns the allowed findings for one file or
 * directory; paths outside the caller's resolved glob set are the caller's to
 * discard, since a directory scan walks more than the registry matched.
 */
export class Scanner extends Context.Tag("Scanner")<
  Scanner,
  {
    readonly scanPath: (target: string) => Effect.Effect<readonly Finding[], ScanFailure>
    readonly rulesetHash: (kind: SourceKind) => Effect.Effect<string, ScanFailure>
  }
>() {}

/**
 * The live scanner. The ruleset hash is computed once per process because it costs a
 * subprocess and cannot change while scrbddy runs.
 */
export const scannerLive: Layer.Layer<
  Scanner,
  never,
  CommandExecutor.CommandExecutor | FileSystem.FileSystem | Path.Path
> = Layer.effect(
  Scanner,
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const executor = yield* CommandExecutor.CommandExecutor
    const baseHash = yield* Effect.cached(
      computeRulesetHash(fs, path, executor).pipe(Effect.withSpan("Scanner.rulesetHash"))
    )
    return {
      scanPath: (target: string) =>
        Effect.scoped(scanTarget(fs, path, executor, target)).pipe(
          Effect.withSpan("Scanner.scanPath", { attributes: { target } })
        ),
      rulesetHash: (kind: SourceKind) =>
        baseHash.pipe(
          Effect.map((base) =>
            createHash("sha256").update(base).update("\nkind:").update(kind).digest("hex")
          )
        )
    }
  })
).pipe(Layer.withSpan("scannerLive"))
