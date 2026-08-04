/**
 * Scanner tests. Gitleaks is replaced by a scripted CommandExecutor layer, and HOME
 * resolves to a throwaway directory under the OS temp dir, so no scan can reach the
 * developer's own transcripts.
 */

import { CommandExecutor, FileSystem, Path } from "@effect/platform"
import type { Command as PlatformCommand } from "@effect/platform/Command"
import type { PlatformError } from "@effect/platform/Error"
import { NodeContext } from "@effect/platform-node"
import { describe, expect, it } from "@effect/vitest"
import { ConfigProvider, Effect, FastCheck as fc, Inspectable, Layer, Ref, Sink, Stream } from "effect"
import { ALLOWED_RULES, Scanner, scannerLive } from "../src/Scanner.js"
import { ScanFailure } from "../src/domain/errors.js"

/** The environment variable the scanner resolves its report directory against. */
const homeVariable = "HOME"

/** Prefix of the throwaway home each test runs against. */
const tempPrefix = "scrbddy-scanner-"

/** Directory under the throwaway home standing in for a scanned corpus. */
const corpusDirectory = "corpus"

/** The one file the fake corpus holds. Only its existence matters. */
const corpusFile = "session.jsonl"

/** Contents of the fake corpus file. */
const corpusBody = "{\"role\":\"user\"}\n"

/** State directory the scanner writes its report under, relative to home. */
const stateDirectory = ".scrbddy"

/** Report directory under the state directory. */
const stateTempDirectory = "tmp"

/** The gitleaks flag naming the report file. */
const reportPathFlag = "--report-path"

/** The gitleaks subcommand that prints a version. */
const versionArgument = "version"

/** Version string the stubbed gitleaks reports. */
const stubVersion = "8.30.1"

/** A second version, proving the ruleset hash tracks the gitleaks build. */
const otherStubVersion = "8.29.0"

/** Exit code gitleaks uses when it found leaks. A detection, not a failure. */
const leaksFoundExit = 1

/** Exit code standing in for gitleaks dying before it wrote a report. */
const crashExit = 2

/** Exit code gitleaks uses for a clean scan. */
const cleanExit = 0

/** A rule id inside the allowlist. */
const anthropicRule = "anthropic-api-key"

/** A second rule id inside the allowlist. */
const openaiRule = "openai-api-key"

/** A third rule id inside the allowlist. */
const githubRule = "github-pat"

/** The only multi-line rule inside the allowlist. */
const privateKeyRule = "private-key"

/** A rule gitleaks can emit that scrbddy must never act on. */
const genericRule = "generic-api-key"

/** A second rule gitleaks can emit that scrbddy must never act on. */
const entropyRule = "high-entropy-string"

/** Rule ids the scan property draws from, mixing both sides of the gate. */
const rulePool: readonly string[] = [
  anthropicRule,
  openaiRule,
  githubRule,
  privateKeyRule,
  genericRule,
  entropyRule
]

/**
 * Substrings that mark a gitleaks rule as generic or entropy-based. A rule matching
 * any of them decides what gets permanently rewritten on evidence no stronger than
 * "this looks random", which is how a transcript's base64 blobs become corruption.
 */
const bannedRuleFragments: readonly string[] = ["generic", "entropy", "jwt", "curl"]

/** Every allowlisted rule names a provider in lowercase kebab case. */
const providerRulePattern = /^[a-z0-9]+(-[a-z0-9]+)+$/

/** Fragment of the reason a report that is not JSON produces. */
const undecodableFragment = "undecodable report"

/** Fragment of the reason a report that cannot be opened produces. */
const unreadableFragment = "read report"

/** Fragment of the reason a crashed gitleaks produces. */
const noReportFragment = "without writing a report"

/** Fragment of the reason a missing scan target produces. */
const missingTargetFragment = "does not exist"

/** A report body no JSON decoder accepts. */
const undecodableReport = "<html>proxy error</html>"

/** Diagnostic text the crashed gitleaks writes to stderr. */
const crashStderr = "fatal: cannot open source"

/** Name under the throwaway home that is never created. */
const absentTarget = "absent"

/** A ruleset hash is a hex-encoded SHA-256. */
const rulesetHashPattern = /^[0-9a-f]{64}$/

/** Label the stubbed process inspects as. */
const stubProcessLabel = "StubProcess"

/** Encodes stub stream payloads. */
const encoder = new TextEncoder()

/**
 * What the stubbed gitleaks leaves at the report path. The scanner creates the file
 * before the run, so leaving it untouched is how a real gitleaks reports nothing,
 * and removing it is how the read that follows fails.
 */
type ReportOutcome =
  | { readonly _tag: "Written"; readonly body: string }
  | { readonly _tag: "Untouched" }
  | { readonly _tag: "Removed" }

/**
 * Builds a report outcome that writes the given text.
 *
 * @param body The report text gitleaks writes.
 * @returns The outcome.
 */
const wrote = (body: string): ReportOutcome => ({ _tag: "Written", body })

/** Leaves the empty report file the scanner created. */
const untouched: ReportOutcome = { _tag: "Untouched" }

/** Deletes the report file, so the scanner's read of it fails. */
const removed: ReportOutcome = { _tag: "Removed" }

/** How one stubbed gitleaks invocation behaves. */
interface GitleaksScript {
  readonly version: string
  readonly exitCode: number
  readonly stderr: string
  readonly report: ReportOutcome
}

/** What a test needs to reach into the throwaway home the scanner ran against. */
interface ScannerFixture {
  readonly home: string
  readonly target: string
  readonly reportRoot: string
  readonly reportPaths: Ref.Ref<readonly string[]>
}

/**
 * Builds the report JSON gitleaks would leave behind for the given rule ids.
 *
 * @param rules The rule ids to emit one finding each for.
 * @returns The report text, in the shape gitleaks writes it.
 */
const reportOf = (rules: readonly string[]): string =>
  JSON.stringify(
    rules.map((rule, index) => ({
      RuleID: rule,
      File: corpusFile,
      StartLine: index + 1,
      StartColumn: 1,
      EndColumn: rule.length,
      Match: `key = ${rule}-value`,
      Secret: `${rule}-value`
    }))
  )

/**
 * Reads the arguments of a command. Only the standard form is ever built here, and
 * a piped command carries none of its own.
 *
 * @param command The command the executor was handed.
 * @returns The argument list.
 */
const commandArguments = (command: PlatformCommand): readonly string[] =>
  command._tag === "StandardCommand" ? command.args : []

/**
 * Reads the value following a flag.
 *
 * @param args The argument list.
 * @param flag The flag whose value is wanted.
 * @returns The value, or an empty string when the flag is absent.
 */
const argumentValue = (args: readonly string[], flag: string): string => {
  const index = args.indexOf(flag)
  return index < 0 ? "" : (args[index + 1] ?? "")
}

/**
 * Appends one report path to the recorded list.
 *
 * @param report The report path the scanner asked gitleaks to write.
 * @returns An update function over the recorded paths.
 */
const appending = (report: string) => (seen: readonly string[]): readonly string[] => [...seen, report]

/**
 * A process that has already exited, with fixed streams.
 *
 * @param exitCode The code the process exited with.
 * @param stderr Everything the process wrote to stderr.
 * @param stdout Everything the process wrote to stdout.
 * @returns The finished process.
 */
const stubProcess = (exitCode: number, stderr: string, stdout: string): CommandExecutor.Process => ({
  [CommandExecutor.ProcessTypeId]: CommandExecutor.ProcessTypeId,
  pid: CommandExecutor.ProcessId(1),
  exitCode: Effect.succeed(CommandExecutor.ExitCode(exitCode)),
  isRunning: Effect.succeed(false),
  kill: () => Effect.void,
  stderr: Stream.make(encoder.encode(stderr)),
  stdin: Sink.drain,
  stdout: Stream.make(encoder.encode(stdout)),
  toString: () => stubProcessLabel,
  toJSON: () => ({ _tag: stubProcessLabel }),
  [Inspectable.NodeInspectSymbol]: () => ({ _tag: stubProcessLabel })
})

/**
 * Leaves the report path in the state the script calls for.
 *
 * @param fs The platform filesystem.
 * @param reportPath The file the scanner asked gitleaks to write.
 * @param outcome What the stubbed gitleaks leaves behind.
 * @returns Nothing.
 */
const applyReport = (fs: FileSystem.FileSystem, reportPath: string, outcome: ReportOutcome) => {
  switch (outcome._tag) {
    case "Written":
      return fs.writeFileString(reportPath, outcome.body)
    case "Untouched":
      return Effect.void
    case "Removed":
      return fs.remove(reportPath, { force: true })
    // no default
  }
}

/**
 * Answers one stubbed gitleaks invocation. A version query prints the scripted
 * version; a scan writes the scripted report to whatever path the scanner named and
 * records that path, so a test can prove the file did not outlive the scan.
 *
 * @param fs The platform filesystem.
 * @param script How the stubbed gitleaks behaves.
 * @param reportPaths Collects each report path the scanner requested.
 * @param command The command the executor was handed.
 * @returns The finished process.
 */
const startStub = (
  fs: FileSystem.FileSystem,
  script: GitleaksScript,
  reportPaths: Ref.Ref<readonly string[]>,
  command: PlatformCommand
): Effect.Effect<CommandExecutor.Process, PlatformError> =>
  Effect.gen(function* () {
    const args = commandArguments(command)
    if (args[0] === versionArgument) {
      return stubProcess(cleanExit, "", script.version)
    }
    const reportPath = argumentValue(args, reportPathFlag)
    yield* Ref.update(reportPaths, appending(reportPath))
    yield* applyReport(fs, reportPath, script.report)
    return stubProcess(script.exitCode, script.stderr, "")
  })

/**
 * A CommandExecutor standing in for the gitleaks binary.
 *
 * @param script How the stubbed gitleaks behaves.
 * @param reportPaths Collects each report path the scanner requested.
 * @returns A layer providing the stubbed executor.
 */
const stubGitleaks = (
  script: GitleaksScript,
  reportPaths: Ref.Ref<readonly string[]>
): Layer.Layer<CommandExecutor.CommandExecutor, never, FileSystem.FileSystem> =>
  Layer.effect(
    CommandExecutor.CommandExecutor,
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      return CommandExecutor.makeExecutor((command) => startStub(fs, script, reportPaths, command))
    })
  )

/**
 * Runs a test body against a live Scanner whose gitleaks is the script and whose
 * HOME is a fresh temp directory, removed when the test scope closes.
 *
 * @param script How the stubbed gitleaks behaves.
 * @param body The test body, given the throwaway home it runs against.
 * @returns Whatever the body returns.
 */
const withScanner = <A, E>(
  script: GitleaksScript,
  body: (fixture: ScannerFixture) => Effect.Effect<A, E, Scanner | FileSystem.FileSystem | Path.Path>
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const home = yield* fs.makeTempDirectoryScoped({ prefix: tempPrefix })
    const target = path.join(home, corpusDirectory)
    yield* fs.makeDirectory(target, { recursive: true })
    yield* fs.writeFileString(path.join(target, corpusFile), corpusBody)
    const reportPaths = yield* Ref.make<readonly string[]>([])
    const reportRoot = path.join(home, stateDirectory, stateTempDirectory)
    return yield* body({ home, target, reportRoot, reportPaths }).pipe(
      Effect.provide(scannerLive.pipe(Layer.provide(stubGitleaks(script, reportPaths)))),
      Effect.withConfigProvider(ConfigProvider.fromMap(new Map([[homeVariable, home]])))
    )
  }).pipe(Effect.provide(NodeContext.layer))

describe("Scanner", () => {
  it("gates on provider-named rules and admits nothing generic or entropy-based", () => {
    const allowed = [...ALLOWED_RULES]
    fc.assert(
      fc.property(fc.constantFrom(...bannedRuleFragments), (fragment) => {
        expect(allowed.filter((rule) => rule.includes(fragment))).toHaveLength(0)
      })
    )
    fc.assert(
      fc.property(fc.constantFrom(...allowed), (rule) => {
        expect(rule).toMatch(providerRulePattern)
      })
    )
  })

  it.scoped("treats a nonzero gitleaks exit carrying a readable report as a detection", () =>
    withScanner(
      {
        version: stubVersion,
        exitCode: leaksFoundExit,
        stderr: "",
        report: wrote(reportOf([anthropicRule]))
      },
      ({ target }) =>
        Effect.gen(function* () {
          const scanner = yield* Scanner
          const findings = yield* scanner.scanPath(target)
          expect(findings).toHaveLength(1)
          expect(findings[0]?.RuleID).toBe(anthropicRule)
        })
    ))

  it.scoped("drops a finding whose rule is outside the allowlist", () =>
    withScanner(
      {
        version: stubVersion,
        exitCode: leaksFoundExit,
        stderr: "",
        report: wrote(reportOf([genericRule, anthropicRule, entropyRule, privateKeyRule]))
      },
      ({ target }) =>
        Effect.gen(function* () {
          const scanner = yield* Scanner
          const findings = yield* scanner.scanPath(target)
          const kept = [anthropicRule, privateKeyRule]
          expect(findings.map((finding) => finding.RuleID)).toEqual(kept)
        })
    ))

  it.scoped("fails with ScanFailure when the report cannot be decoded", () =>
    withScanner(
      {
        version: stubVersion,
        exitCode: leaksFoundExit,
        stderr: "",
        report: wrote(undecodableReport)
      },
      ({ target }) =>
        Effect.gen(function* () {
          const scanner = yield* Scanner
          const failure = yield* Effect.flip(scanner.scanPath(target))
          expect(failure).toBeInstanceOf(ScanFailure)
          expect(failure.target).toBe(target)
          expect(failure.reason).toContain(undecodableFragment)
        })
    ))

  it.scoped("fails with ScanFailure when the report cannot be read back", () =>
    withScanner(
      { version: stubVersion, exitCode: leaksFoundExit, stderr: "", report: removed },
      ({ target }) =>
        Effect.gen(function* () {
          const scanner = yield* Scanner
          const failure = yield* Effect.flip(scanner.scanPath(target))
          expect(failure).toBeInstanceOf(ScanFailure)
          expect(failure.target).toBe(target)
          expect(failure.reason).toContain(unreadableFragment)
        })
    ))

  it.scoped("fails with ScanFailure when gitleaks exits nonzero without a report", () =>
    withScanner(
      { version: stubVersion, exitCode: crashExit, stderr: crashStderr, report: untouched },
      ({ target }) =>
        Effect.gen(function* () {
          const scanner = yield* Scanner
          const failure = yield* Effect.flip(scanner.scanPath(target))
          expect(failure).toBeInstanceOf(ScanFailure)
          expect(failure.reason).toContain(noReportFragment)
          expect(failure.reason).toContain(crashStderr)
        })
    ))

  it.scoped("reports no findings when gitleaks exits clean without a report", () =>
    withScanner(
      { version: stubVersion, exitCode: cleanExit, stderr: "", report: untouched },
      ({ target }) =>
        Effect.gen(function* () {
          const scanner = yield* Scanner
          const findings = yield* scanner.scanPath(target)
          expect(findings).toHaveLength(0)
        })
    ))

  it.scoped("fails rather than reporting a missing target as clean", () =>
    withScanner(
      { version: stubVersion, exitCode: cleanExit, stderr: "", report: untouched },
      ({ home }) =>
        Effect.gen(function* () {
          const path = yield* Path.Path
          const scanner = yield* Scanner
          const failure = yield* Effect.flip(scanner.scanPath(path.join(home, absentTarget)))
          expect(failure).toBeInstanceOf(ScanFailure)
          expect(failure.reason).toContain(missingTargetFragment)
        })
    ))

  it.scoped("deletes the report, which holds plaintext secrets, once the scan ends", () =>
    withScanner(
      {
        version: stubVersion,
        exitCode: leaksFoundExit,
        stderr: "",
        report: wrote(reportOf([anthropicRule]))
      },
      ({ reportPaths, reportRoot, target }) =>
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem
          const scanner = yield* Scanner
          yield* scanner.scanPath(target)
          const requested = yield* Ref.get(reportPaths)
          expect(requested).toHaveLength(1)
          const survivors = yield* Effect.forEach(requested, (report) => fs.exists(report), {
            concurrency: 1
          })
          expect(survivors).toEqual(requested.map(() => false))
          const leftovers = yield* fs.readDirectory(reportRoot)
          expect(leftovers).toHaveLength(0)
        })
    ))

  it.scoped("derives a ruleset hash that changes with the gitleaks build", () =>
    Effect.gen(function* () {
      const readHash = (version: string) =>
        withScanner({ version, exitCode: cleanExit, stderr: "", report: untouched }, () =>
          Effect.gen(function* () {
            const scanner = yield* Scanner
            const first = yield* scanner.rulesetHash("jsonl")
            const second = yield* scanner.rulesetHash("jsonl")
            expect(second).toBe(first)
            return first
          }))
      const current = yield* readHash(stubVersion)
      const upgraded = yield* readHash(otherStubVersion)
      expect(current).toMatch(rulesetHashPattern)
      expect(upgraded).toMatch(rulesetHashPattern)
      expect(upgraded).not.toBe(current)
    }))

  it.scoped("derives a different ruleset hash per file kind", () =>
    withScanner({ version: stubVersion, exitCode: cleanExit, stderr: "", report: untouched }, () =>
      Effect.gen(function* () {
        const scanner = yield* Scanner
        const jsonl = yield* scanner.rulesetHash("jsonl")
        const text = yield* scanner.rulesetHash("text")
        expect(jsonl).toMatch(rulesetHashPattern)
        expect(text).toMatch(rulesetHashPattern)
        // A source's kind decides which parser and rewrite path a file goes through, so
        // it belongs in the staleness identity: a file cached as clean under one kind
        // must not read as covered under the other.
        expect(text).not.toBe(jsonl)
      })))

  it.scoped.prop(
    "keeps exactly the reported findings whose rule is allowlisted, in order",
    { reported: fc.array(fc.constantFrom(...rulePool), { maxLength: 8 }) },
    ({ reported }) =>
      withScanner(
        {
          version: stubVersion,
          exitCode: reported.length > 0 ? leaksFoundExit : cleanExit,
          stderr: "",
          report: wrote(reportOf(reported))
        },
        ({ target }) =>
          Effect.gen(function* () {
            const scanner = yield* Scanner
            const findings = yield* scanner.scanPath(target)
            const allowed = reported.filter((rule) => ALLOWED_RULES.has(rule))
            expect(findings.map((finding) => finding.RuleID)).toEqual(allowed)
          })
      ),
    { fastCheck: { numRuns: 25 } }
  )
})
