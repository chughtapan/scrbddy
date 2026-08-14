/**
 * Schedule behaviour against a throwaway home, a stubbed subprocess executor, and a
 * pinned `process.platform`. Nothing here reaches the developer's own launchd domain or
 * user crontab: every `launchctl` and `crontab` invocation is answered from a script and
 * recorded, and the "installed" crontab is a `Ref` the stub reads and replaces.
 *
 * The built entrypoint the resolver looks for is a sibling of the module under test, so
 * a stat substitution stands a real temporary file in for it. That is the only piece of
 * the filesystem these tests fake; everything else is the real platform filesystem
 * beneath a temporary directory removed when the test scope closes, apart from one
 * read-only look at the package manifest.
 */

import { CommandExecutor, FileSystem, Path } from "@effect/platform"
import type { Command as PlatformCommand, CommandInput } from "@effect/platform/Command"
import type { PlatformError } from "@effect/platform/Error"
import { NodeContext } from "@effect/platform-node"
import { describe, expect, it } from "@effect/vitest"
import {
  ConfigProvider,
  Effect,
  FastCheck as fc,
  Inspectable,
  Layer,
  Option,
  Ref,
  Schema,
  Sink,
  Stream,
  type Scope
} from "effect"
import { ScheduleService, scheduleLive } from "../src/Schedule.js"
import { ExecutableMissing, ScheduleFailure } from "../src/domain/errors.js"

/** Environment variable every schedule path derives from. */
const homeVariable = "HOME"

/** Environment variable the executables are resolved against. */
const pathVariable = "PATH"

/** Prefix of the throwaway directory tree each test runs against. */
const tempPrefix = "scrbddy-schedule-"

/** The launchd job label, which is also the plist's basename. */
const jobLabel = "com.scrbddy.scan"

/** Basename of the LaunchAgent plist. */
const plistName = `${jobLabel}.plist`

/** Directory under the home holding LaunchAgents, as its two segments. */
const launchAgentsSegments: readonly string[] = ["Library", "LaunchAgents"]

/** Segments under the home holding the scan's log files. */
const logSegments: readonly string[] = [".scrbddy", "log"]

/** Basename of the standard-output log. */
const outLogName = "scan.out.log"

/** Basename of the standard-error log. */
const errorLogName = "scan.err.log"

/** Opening delimiter of the crontab block scrbddy owns. */
const blockBegin = "# BEGIN scrbddy"

/** Closing delimiter of the crontab block scrbddy owns. */
const blockEnd = "# END scrbddy"

/** Name of the detection binary a schedule entry must resolve. */
const gitleaksName = "gitleaks"

/** Name of the interpreter a schedule entry must resolve. */
const nodeName = "node"

/** Name the built entrypoint is reported missing under, since it is the tool itself. */
const scrbddyName = "scrbddy"

/** A directory every schedule entry's PATH falls back to, whatever resolved where. */
const fallbackPathEntry = "/usr/bin"

/** The subprocess darwin schedules through. */
const launchctlCommand = "launchctl"

/** The subprocess linux schedules through. */
const crontabCommand = "crontab"

/** The launchctl subcommand that unloads a job. */
const bootoutArgument = "bootout"

/** The launchctl subcommand that loads a job. */
const bootstrapArgument = "bootstrap"

/** The crontab flag that prints the user crontab. */
const listFlag = "-l"

/** The crontab argument that replaces the user crontab with stdin. */
const stdinFlag = "-"

/** The exit code launchctl uses when the job was not loaded. */
const notLoadedExit = 3

/** A generic failing exit code. */
const failureExit = 1

/** A successful exit code. */
const successExit = 0

/** The exit code the stub reports for a command no test scripted. */
const unknownCommandExit = 127

/** What launchctl prints when the job it was asked to unload is not loaded. */
const noSuchProcessStderr = "Boot-out failed: 3: No such process"

/** What launchctl prints when it refuses for a reason that is not absence. */
const notPermittedStderr = "Boot-out failed: 1: Operation not permitted"

/** What launchctl prints when it refuses to load the plist. */
const bootstrapStderr = "Bootstrap failed: 5: Input/output error"

/** What crontab prints for a user who has no crontab. */
const noCrontabStderr = "no crontab for tester"

/** What crontab prints when it will not read the user crontab at all. */
const listRefusedStderr = "crontab: you are not allowed to use this program"

/** What crontab prints when it rejects the crontab it was handed. */
const writeRefusedStderr = "crontab: installing new crontab failed"

/** Platform whose backend is launchd. */
const darwinPlatform = "darwin"

/** Platform whose backend is crontab. */
const linuxPlatform = "linux"

/** A platform scrbddy does not schedule on. */
const unsupportedPlatform = "win32"

/** Mode carrying an execute bit, which is what the resolver reads a candidate for. */
const executableMode = 0o700

/** Mode carrying no execute bit at all. */
const plainMode = 0o600

/** Mode the plist must carry, since it names the paths a background job rewrites. */
const plistMode = 0o600

/** Mode the log directory must carry, since scan output names the files scrbddy touched. */
const logDirectoryMode = 0o700

/** Permission bits of a stat mode, without the file-type bits above them. */
const permissionBits = 0o777

/** Directory on the search path, holding whatever a test wants found second. */
const binName = "bin"

/** Directory ahead of `bin` on the search path, holding whatever must not be chosen. */
const shadowName = "shadow-bin"

/** Directory used as the throwaway home. */
const homeName = "home"

/** A home directory name carrying every character a plist has to escape. */
const markupHomeName = "amp & lt< gt> home"

/** A home directory name carrying every character a crontab line has to quote or escape. */
const shellHomeName = "it's 100% here"

/** A directory name carrying a control character, which no schedule entry can represent. */
const controlBinName = `bin${String.fromCodePoint(1)}x`

/** File standing in for the built entrypoint the resolver expects beside the module. */
const standInName = "stand-in-bin.js"

/** File standing in for a running interpreter that is no longer executable. */
const replacedNodeName = "replaced-node"

/** Contents of every stand-in binary the fixture creates. None of them is ever run. */
const stubScript = "#!/bin/sh\nexit 0\n"

/** A neighbouring crontab comment that must survive an install and an uninstall. */
const neighbourComment = "# nightly backup"

/** A neighbouring crontab entry that must survive an install and an uninstall. */
const neighbourEntry = "0 3 * * * /usr/bin/backup"

/** A crontab holding entries scrbddy does not own. */
const neighbourCrontab = `${neighbourComment}\n${neighbourEntry}\n`

/** A crontab whose block was opened and never closed. */
const unterminatedCrontab = `${neighbourComment}\n${blockBegin}\n30 2 * * * /bin/true\n`

/** Crontab lines a neighbour may own, none of them inside scrbddy's block. */
const neighbourPool: readonly string[] = [
  neighbourComment,
  neighbourEntry,
  "MAILTO=ops@example.invalid",
  "@reboot /usr/bin/warm-cache",
  "*/5 * * * * /usr/bin/probe"
]

/**
 * The shell-quoted, cron-escaped form of the awkward home directory name. An apostrophe
 * has to end the quoted word and reopen it, and a percent sign has to be escaped before
 * cron turns it into a newline the shell never sees.
 */
const quotedShellHome = "it'\\''s 100\\% here"

/** The plist fragment that keeps installing a schedule from starting a scan of its own. */
const runAtLoadFalse = "<key>RunAtLoad</key>\n\t<false/>"

/** A plist with no calendar interval in it. */
const intervalFreePlist = "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict/></plist>"

/** Label the stubbed process inspects as. */
const stubProcessLabel = "StubProcess"

/** Label recorded for a piped command, which no schedule operation builds. */
const pipedLabel = "piped"

/** Encodes stub stream payloads. */
const encoder = new TextEncoder()

/** A time of day a test asks for. */
interface RequestedTime {
  readonly hour: number
  readonly minute: number
}

/** The time every install in this file asks for unless it is testing a change. */
const scanTime: RequestedTime = { hour: 2, minute: 30 }

/** A second time, so a reinstall has something to move to. */
const otherTime: RequestedTime = { hour: 21, minute: 5 }

/** A time no schedule can hold, since the hour is out of range. */
const impossibleTime: RequestedTime = { hour: 24, minute: 0 }

/** Fragment of the reason a requested time outside the valid range produces. */
const unreadableTimeFragment = "unreadable schedule time in the requested time"

/** Fragment of the reason a control character in a resolved path produces. */
const controlCharacterFragment = "control character"

/** Fragment of the reason an unterminated crontab block produces. */
const noMatchingEndFragment = `with no matching "${blockEnd}"`

/** Fragment of the reason a plist without an interval produces. */
const noIntervalFragment = "no readable StartCalendarInterval"

/** Fragment of the reason an unset home produces. */
const noHomeFragment = "HOME is not set"

/** How a fixture file exists on disk, if it exists at all. */
type FilePresence = "executable" | "plain" | "absent"

/** Every way a fixture binary can exist, for the properties that vary one. */
const presencePool: readonly FilePresence[] = ["executable", "plain", "absent"]

/** The hours a generated time is drawn from. */
const hourRange = { min: 0, max: 23 }

/** The minutes a generated time is drawn from. */
const minuteRange = { min: 0, max: 59 }

/** Neighbouring lines a generated crontab holds at most. */
const maxNeighbours = 5

/** How many cases each property runs, kept low because every case builds a temp tree. */
const propertyRuns = 20

/** What one stubbed subprocess reports. */
interface ProcessResult {
  readonly exitCode: number
  readonly stdout: string
  readonly stderr: string
}

/** How the stubbed subprocesses behave. */
interface ExecutorScript {
  readonly bootout: ProcessResult
  readonly bootstrap: ProcessResult
  readonly list: Option.Option<ProcessResult>
  readonly write: ProcessResult
}

/** One subprocess the schedule asked for, with whatever it was fed on stdin. */
interface Invocation {
  readonly command: string
  readonly args: readonly string[]
  readonly stdin: string
}

/** What a test may vary about the world the schedule runs in. */
interface FixtureOptions {
  readonly platform: string
  readonly homeName: string
  readonly binName: string
  readonly gitleaks: FilePresence
  readonly shadowGitleaks: FilePresence
  readonly nodeOnPath: FilePresence
  readonly runningNodeUsable: boolean
  readonly entrypointPresent: boolean
  readonly exportHome: boolean
  readonly crontab: Option.Option<string>
  readonly script: ExecutorScript
}

/** What a test needs to reach into the world the schedule ran against. */
interface ScheduleFixture {
  readonly home: string
  readonly bin: string
  readonly shadow: string
  readonly entrypoint: string
  readonly agentsDirectory: string
  readonly plistPath: string
  readonly outLog: string
  readonly errorLog: string
  readonly logDirectory: string
  readonly commands: Ref.Ref<readonly Invocation[]>
  readonly crontab: Ref.Ref<Option.Option<string>>
}

/**
 * The entrypoint the resolver derives from the module's own location. `Schedule.ts` sits
 * beside `bin.js` once built, so the path it looks for is this file's sibling directory.
 * The repository holds `src/bin.ts` and never `src/bin.js`, so the path is absent until
 * a test substitutes a stand-in for it.
 */
const expectedEntrypoint = decodeURIComponent(new URL("../src/bin.js", import.meta.url).pathname)

/** Path of the package manifest the scheduled entrypoint must agree with. */
const manifestPath = decodeURIComponent(new URL("../package.json", import.meta.url).pathname)

/** The `bin` field naming the executable a schedule entry has to run. */
const decodeManifest = Schema.decodeUnknownSync(
  Schema.Struct({ bin: Schema.Struct({ scrbddy: Schema.String }) })
)

/**
 * Builds a subprocess result.
 *
 * @param exitCode The code the process exits with.
 * @param stderr Everything it writes to stderr.
 * @param stdout Everything it writes to stdout.
 * @returns The exit code and both streams as one value.
 */
const resultOf = (exitCode: number, stderr: string, stdout: string): ProcessResult => ({
  exitCode,
  stderr,
  stdout
})

/** A process that succeeded silently. */
const succeeded: ProcessResult = resultOf(successExit, "", "")

/** The script every test starts from: a job that was not loaded, and a crontab that takes. */
const defaultScript: ExecutorScript = {
  bootout: resultOf(notLoadedExit, noSuchProcessStderr, ""),
  bootstrap: succeeded,
  list: Option.none(),
  write: succeeded
}

/**
 * Overrides part of the default script.
 *
 * @param overrides The parts to replace.
 * @returns The complete script.
 */
const scriptWith = (overrides: Partial<ExecutorScript>): ExecutorScript => ({ ...defaultScript, ...overrides })

/** The world every test starts from: darwin, both executables present, no crontab. */
const defaultOptions: FixtureOptions = {
  platform: darwinPlatform,
  homeName,
  binName,
  gitleaks: "executable",
  shadowGitleaks: "absent",
  nodeOnPath: "absent",
  runningNodeUsable: true,
  entrypointPresent: true,
  exportHome: true,
  crontab: Option.none(),
  script: defaultScript
}

/**
 * A process that has already exited, with fixed streams.
 *
 * @param result What the process reports about itself.
 * @returns The finished process.
 */
const stubProcess = (result: ProcessResult): CommandExecutor.Process => ({
  [CommandExecutor.ProcessTypeId]: CommandExecutor.ProcessTypeId,
  pid: CommandExecutor.ProcessId(1),
  exitCode: Effect.succeed(CommandExecutor.ExitCode(result.exitCode)),
  isRunning: Effect.succeed(false),
  kill: () => Effect.void,
  stderr: Stream.make(encoder.encode(result.stderr)),
  stdin: Sink.drain,
  stdout: Stream.make(encoder.encode(result.stdout)),
  toString: () => stubProcessLabel,
  toJSON: () => ({ _tag: stubProcessLabel }),
  [Inspectable.NodeInspectSymbol]: () => ({ _tag: stubProcessLabel })
})

/**
 * Collects whatever a command was fed on stdin. A command configured to inherit or pipe
 * carries nothing of its own; only `crontab -` is fed, and its content is the crontab the
 * schedule wants installed.
 *
 * @param input The command's stdin configuration.
 * @returns The text the command was fed, empty when it was fed nothing.
 */
const readInput = (input: CommandInput): Effect.Effect<string, PlatformError> =>
  typeof input === "string"
    ? Effect.succeed("")
    : Stream.runFold(Stream.decodeText(input), "", (text, chunk) => `${text}${chunk}`)

/**
 * Reads a command into the form the tests assert against.
 *
 * @param command The command the executor was handed.
 * @returns The command name, its arguments, and whatever it was fed on stdin.
 */
const invocationOf = (command: PlatformCommand): Effect.Effect<Invocation, PlatformError> =>
  command._tag === "PipedCommand"
    ? Effect.succeed({ command: pipedLabel, args: [], stdin: "" })
    : Effect.map(readInput(command.stdin), (stdin) => ({
      command: command.command,
      args: command.args,
      stdin
    }))

/**
 * Appends one invocation to the recorded list.
 *
 * @param invocation The subprocess the schedule asked for.
 * @returns An update function over the recorded invocations.
 */
const appending = (invocation: Invocation) => (seen: readonly Invocation[]): readonly Invocation[] => [
  ...seen,
  invocation
]

/**
 * Answers `crontab -l` from the installed crontab, unless the script forces a failure. A
 * user with no crontab is the one nonzero exit that is not a failure.
 *
 * @param script How the stubbed subprocesses behave.
 * @param installed The crontab currently installed, if any.
 * @returns What crontab reports.
 */
const listResult = (script: ExecutorScript, installed: Option.Option<string>): ProcessResult =>
  Option.getOrElse(script.list, () =>
    Option.match(installed, {
      onNone: () => resultOf(failureExit, noCrontabStderr, ""),
      onSome: (text) => resultOf(successExit, "", text)
    }))

/**
 * Answers one launchctl invocation.
 *
 * @param script How the stubbed subprocesses behave.
 * @param invocation The launchctl call.
 * @returns What launchctl reports.
 */
const launchctlResult = (script: ExecutorScript, invocation: Invocation): ProcessResult =>
  invocation.args[0] === bootoutArgument ? script.bootout : script.bootstrap

/**
 * Answers one stubbed subprocess. A crontab write replaces the installed crontab, so a
 * later read sees what the previous install left, which is what makes reinstalling and
 * uninstalling testable at all.
 *
 * @param script How the stubbed subprocesses behave.
 * @param crontab The installed crontab.
 * @param commands Collects every invocation, in order.
 * @param command The command the executor was handed.
 * @returns The finished process.
 */
const startStub = (
  script: ExecutorScript,
  crontab: Ref.Ref<Option.Option<string>>,
  commands: Ref.Ref<readonly Invocation[]>,
  command: PlatformCommand
): Effect.Effect<CommandExecutor.Process, PlatformError> =>
  Effect.gen(function* () {
    const invocation = yield* invocationOf(command)
    yield* Ref.update(commands, appending(invocation))
    if (invocation.command === crontabCommand && invocation.args[0] === stdinFlag) {
      if (script.write.exitCode === successExit) {
        yield* Ref.set(crontab, Option.some(invocation.stdin))
      }
      return stubProcess(script.write)
    }
    if (invocation.command === crontabCommand) {
      return stubProcess(listResult(script, yield* Ref.get(crontab)))
    }
    if (invocation.command === launchctlCommand) {
      return stubProcess(launchctlResult(script, invocation))
    }
    return stubProcess(resultOf(unknownCommandExit, `${invocation.command}: not found`, ""))
  })

/**
 * A CommandExecutor standing in for launchd and crontab.
 *
 * @param script How the stubbed subprocesses behave.
 * @param crontab The installed crontab.
 * @param commands Collects every invocation, in order.
 * @returns A layer providing the stubbed executor.
 */
const stubExecutor = (
  script: ExecutorScript,
  crontab: Ref.Ref<Option.Option<string>>,
  commands: Ref.Ref<readonly Invocation[]>
): Layer.Layer<CommandExecutor.CommandExecutor> =>
  Layer.succeed(
    CommandExecutor.CommandExecutor,
    CommandExecutor.makeExecutor((command) => startStub(script, crontab, commands, command))
  )

/**
 * The platform filesystem with a few paths redirected. Only `stat` is redirected, which is
 * what the resolver reads: it lets a temporary file stand in for the built entrypoint, and
 * for a running interpreter that has since been replaced by something unexecutable.
 *
 * @param substitutes The path each redirected path is stat'd through instead.
 * @returns A layer providing the redirected filesystem.
 */
const fixtureFileSystem = (
  substitutes: ReadonlyMap<string, string>
): Layer.Layer<FileSystem.FileSystem, never, FileSystem.FileSystem> =>
  Layer.effect(
    FileSystem.FileSystem,
    Effect.map(FileSystem.FileSystem, (fs): FileSystem.FileSystem => ({
      ...fs,
      stat: (target: string) => fs.stat(substitutes.get(target) ?? target)
    }))
  )

/**
 * Pins `process.platform` for the enclosing scope, restoring it on the way out. The module
 * reads the platform from the process rather than from a service, so a test that wants the
 * other backend has to say so here.
 *
 * @param name The platform to report while the scope is open.
 * @returns Nothing.
 */
const pinPlatform = (name: string): Effect.Effect<void, never, Scope.Scope> =>
  Effect.asVoid(
    Effect.acquireRelease(
      Effect.sync(() => {
        const original = process.platform
        Object.defineProperty(process, "platform", { configurable: true, value: name })
        return original
      }),
      (original) =>
        Effect.sync(() => {
          Object.defineProperty(process, "platform", { configurable: true, value: original })
        })
    )
  )

/**
 * Creates one fixture file in the state the options call for.
 *
 * @param fs The platform filesystem.
 * @param target Where the file goes.
 * @param presence How the file exists, if it exists at all.
 * @returns Nothing.
 */
const placeFile = (
  fs: FileSystem.FileSystem,
  target: string,
  presence: FilePresence
): Effect.Effect<void, PlatformError> => {
  switch (presence) {
    case "absent":
      return Effect.void
    case "plain":
      return Effect.andThen(fs.writeFileString(target, stubScript), fs.chmod(target, plainMode))
    case "executable":
      return Effect.andThen(fs.writeFileString(target, stubScript), fs.chmod(target, executableMode))
    // no default
  }
}

/**
 * The environment the schedule resolves its paths from.
 *
 * @param options What the test varied.
 * @param home The throwaway home.
 * @param search The search path executables are resolved against.
 * @returns The configuration map.
 */
const configurationOf = (options: FixtureOptions, home: string, search: string): Map<string, string> => {
  const entries = new Map<string, string>([[pathVariable, search]])
  if (options.exportHome) {
    entries.set(homeVariable, home)
  }
  return entries
}

/**
 * Runs a test body against a live ScheduleService whose subprocesses are the script, whose
 * home is a fresh temporary directory, and whose search path holds only fixture binaries.
 *
 * @param overrides What the test varies about the world.
 * @param body The test body, given the world it runs against.
 * @returns Whatever the body returns.
 */
const withSchedule = <A, E>(
  overrides: Partial<FixtureOptions>,
  body: (fixture: ScheduleFixture) => Effect.Effect<A, E, ScheduleService | FileSystem.FileSystem | Path.Path>
) =>
  Effect.gen(function* () {
    const options: FixtureOptions = { ...defaultOptions, ...overrides }
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    yield* pinPlatform(options.platform)
    const root = yield* fs.makeTempDirectoryScoped({ prefix: tempPrefix })
    const home = path.join(root, options.homeName)
    const bin = path.join(root, options.binName)
    const shadow = path.join(root, shadowName)
    yield* Effect.forEach([home, bin, shadow], (directory) => fs.makeDirectory(directory, { recursive: true }), {
      concurrency: 1,
      discard: true
    })
    yield* placeFile(fs, path.join(bin, gitleaksName), options.gitleaks)
    yield* placeFile(fs, path.join(shadow, gitleaksName), options.shadowGitleaks)
    yield* placeFile(fs, path.join(bin, nodeName), options.nodeOnPath)
    const standIn = path.join(root, standInName)
    const replacedNode = path.join(root, replacedNodeName)
    yield* placeFile(fs, standIn, "plain")
    yield* placeFile(fs, replacedNode, "plain")
    const substitutes = new Map<string, string>()
    if (options.entrypointPresent) {
      substitutes.set(expectedEntrypoint, standIn)
    }
    if (!options.runningNodeUsable) {
      substitutes.set(process.execPath, replacedNode)
    }
    const commands = yield* Ref.make<readonly Invocation[]>([])
    const crontab = yield* Ref.make(options.crontab)
    const logDirectory = path.join(home, ...logSegments)
    const agentsDirectory = path.join(home, ...launchAgentsSegments)
    const fixture: ScheduleFixture = {
      home,
      bin,
      shadow,
      entrypoint: expectedEntrypoint,
      agentsDirectory,
      plistPath: path.join(agentsDirectory, plistName),
      outLog: path.join(logDirectory, outLogName),
      errorLog: path.join(logDirectory, errorLogName),
      logDirectory,
      commands,
      crontab
    }
    return yield* body(fixture).pipe(
      Effect.provide(
        scheduleLive.pipe(
          Layer.provide(Layer.merge(fixtureFileSystem(substitutes), stubExecutor(options.script, crontab, commands)))
        )
      ),
      Effect.withConfigProvider(ConfigProvider.fromMap(configurationOf(options, home, `${shadow}:${bin}`)))
    )
  }).pipe(Effect.provide(NodeContext.layer))

/**
 * Escapes markup the way a plist string has to be escaped. Written out again here rather
 * than imported, so the expected encoding is stated by the test and not by the code.
 *
 * @param value The text to escape.
 * @returns The escaped text.
 */
const escapeMarkup = (value: string): string =>
  value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")

/**
 * Reads the program arguments out of a plist.
 *
 * @param document The plist's contents.
 * @returns The arguments, in order.
 */
const programArguments = (document: string): readonly string[] => {
  const array = /<key>ProgramArguments<\/key>\s*<array>(.*?)<\/array>/s.exec(document)
  const body = array === null ? "" : array[1] ?? ""
  return Array.from(body.matchAll(/<string>(.*?)<\/string>/g), (match) => match[1] ?? "")
}

/**
 * Reads a named string value out of a plist.
 *
 * @param document The plist's contents.
 * @param key The key whose string value is wanted.
 * @returns The value, or an empty string when the key is absent.
 */
const plistString = (document: string, key: string): string => {
  const found = new RegExp(`<key>${key}</key>\\s*<string>(.*?)</string>`, "s").exec(document)
  return found === null ? "" : found[1] ?? ""
}

/**
 * Renders the plist fragment recording the hour a scan runs, at the indentation the
 * module writes it under.
 *
 * @param hour The hour the entry names.
 * @returns The fragment the document has to contain.
 */
const hourFragment = (hour: number): string => `<key>Hour</key>\n\t\t<integer>${hour}</integer>`

/**
 * Renders the plist fragment recording the minute a scan runs.
 *
 * @param minute The minute the entry names.
 * @returns The fragment the document has to contain.
 */
const minuteFragment = (minute: number): string => `<key>Minute</key>\n\t\t<integer>${minute}</integer>`

/**
 * Reads the plist the launchd backend wrote.
 *
 * @param fixture The world the schedule ran against.
 * @returns The plist's contents.
 */
const readPlist = (fixture: ScheduleFixture): Effect.Effect<string, PlatformError, FileSystem.FileSystem> =>
  Effect.flatMap(FileSystem.FileSystem, (fs) => fs.readFileString(fixture.plistPath))

/**
 * Reads the crontab the cron backend last installed.
 *
 * @param fixture The world the schedule ran against.
 * @returns The installed crontab, empty when the user has none.
 */
const readCrontab = (fixture: ScheduleFixture): Effect.Effect<string> =>
  Effect.map(Ref.get(fixture.crontab), Option.getOrElse(() => ""))

/**
 * Splits crontab text into lines.
 *
 * @param text The crontab contents.
 * @returns The lines, without their terminators.
 */
const crontabLines = (text: string): readonly string[] => (text.length === 0 ? [] : text.split("\n"))

/**
 * Reads the entry line out of the managed block.
 *
 * @param text The crontab contents.
 * @returns The first non-comment line inside the block, or an empty string.
 */
const blockEntry = (text: string): string => {
  const lines = crontabLines(text)
  const begin = lines.indexOf(blockBegin)
  const end = lines.indexOf(blockEnd)
  const body = begin < 0 || end < 0 ? [] : lines.slice(begin + 1, end)
  return body.find((line) => !line.startsWith("#")) ?? ""
}

/**
 * Counts how often a line appears in a crontab.
 *
 * @param text The crontab contents.
 * @param line The line to count.
 * @returns The number of matching lines.
 */
const lineCount = (text: string, line: string): number =>
  crontabLines(text).filter((candidate) => candidate === line).length

/**
 * Reads the reason out of a schedule failure. A failure of the other kind is rendered as
 * text rather than narrowed away, so an assertion that gets the wrong one says which.
 *
 * @param failure The failure an operation produced.
 * @returns The reason, or a description of the failure that was not a ScheduleFailure.
 */
const reasonOf = (failure: ScheduleFailure | ExecutableMissing): string =>
  failure._tag === "ScheduleFailure" ? failure.reason : `ExecutableMissing: ${failure.name}`

/**
 * Reads the executable name out of a resolution failure.
 *
 * @param failure The failure an operation produced.
 * @returns The name, or a description of the failure that was not an ExecutableMissing.
 */
const missingOf = (failure: ScheduleFailure | ExecutableMissing): string =>
  failure._tag === "ExecutableMissing" ? failure.name : `ScheduleFailure: ${failure.reason}`

/**
 * Names the executable an install refuses on. Resolution runs in order — the interpreter,
 * then gitleaks, then the built entrypoint — so the first one that cannot be named is the
 * one the refusal carries.
 *
 * @param nodeResolves Whether an interpreter could be resolved.
 * @param gitleaksResolves Whether gitleaks could be resolved.
 * @returns The name reported missing.
 */
const firstUnresolved = (nodeResolves: boolean, gitleaksResolves: boolean): string => {
  if (!nodeResolves) {
    return nodeName
  }
  return gitleaksResolves ? scrbddyName : gitleaksName
}

/**
 * Names the launchctl domain the job is loaded into.
 *
 * @returns The GUI domain of the user running the tests.
 */
const guiDomain = (): string => `gui/${process.getuid?.() ?? 0}`

/**
 * Reads the permission bits of a path.
 *
 * @param target The path to stat.
 * @returns The mode without its file-type bits.
 */
const permissionsOf = (target: string): Effect.Effect<number, PlatformError, FileSystem.FileSystem> =>
  Effect.flatMap(FileSystem.FileSystem, (fs) => Effect.map(fs.stat(target), (info) => info.mode & permissionBits))

describe("Schedule executable resolution", () => {
  it.scoped("names the running interpreter, the resolved gitleaks and the built entrypoint", () =>
    withSchedule({}, (fixture) =>
      Effect.gen(function* () {
        const path = yield* Path.Path
        const schedule = yield* ScheduleService
        yield* schedule.install(scanTime)
        const document = yield* readPlist(fixture)
        const args = programArguments(document)
        expect(args).toEqual([process.execPath, fixture.entrypoint, "scan"])
        expect(args.slice(0, 2).every((argument) => argument.startsWith("/"))).toBe(true)
        // The entry carries its own PATH because launchd starts with almost none, and it
        // leads with the directories the resolved executables were actually found in.
        const entryPath = plistString(document, pathVariable).split(":")
        expect(entryPath[0]).toBe(path.dirname(process.execPath))
        expect(entryPath[1]).toBe(fixture.bin)
        expect(entryPath).toContain(fallbackPathEntry)
        expect(new Set(entryPath).size).toBe(entryPath.length)
      })))

  it.scoped("falls back to a node on the search path when the running interpreter is gone", () =>
    withSchedule({ runningNodeUsable: false, nodeOnPath: "executable" }, (fixture) =>
      Effect.gen(function* () {
        const path = yield* Path.Path
        const schedule = yield* ScheduleService
        yield* schedule.install(scanTime)
        const args = programArguments(yield* readPlist(fixture))
        expect(args[0]).toBe(path.join(fixture.bin, nodeName))
      })))

  it.scoped("fails with ExecutableMissing when no node can be resolved", () =>
    withSchedule({ runningNodeUsable: false, nodeOnPath: "absent" }, (fixture) =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem
        const schedule = yield* ScheduleService
        const failure = yield* Effect.flip(schedule.install(scanTime))
        expect(failure).toBeInstanceOf(ExecutableMissing)
        expect(missingOf(failure)).toBe(nodeName)
        // A schedule that cannot name its interpreter must leave nothing behind: a plist
        // written now would be a silent no-op every night after it.
        expect(yield* fs.exists(fixture.plistPath)).toBe(false)
        expect(yield* Ref.get(fixture.commands)).toHaveLength(0)
      })))

  it.scoped("fails with ExecutableMissing when gitleaks is not on the search path", () =>
    withSchedule({ gitleaks: "absent" }, () =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        const failure = yield* Effect.flip(schedule.install(scanTime))
        expect(failure).toBeInstanceOf(ExecutableMissing)
        expect(missingOf(failure)).toBe(gitleaksName)
      })))

  it.scoped("refuses a match on the search path that carries no execute bit", () =>
    withSchedule({ gitleaks: "plain" }, () =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        const failure = yield* Effect.flip(schedule.install(scanTime))
        expect(failure).toBeInstanceOf(ExecutableMissing)
        expect(missingOf(failure)).toBe(gitleaksName)
      })))

  it.scoped("passes over an earlier, non-executable match for the executable one behind it", () =>
    withSchedule({ shadowGitleaks: "plain" }, (fixture) =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        yield* schedule.install(scanTime)
        const entryPath = plistString(yield* readPlist(fixture), pathVariable).split(":")
        expect(entryPath).toContain(fixture.bin)
        expect(entryPath).not.toContain(fixture.shadow)
      })))

  it.effect("targets the entrypoint the package manifest publishes as `scrbddy`", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      const path = yield* Path.Path
      const manifest = decodeManifest(JSON.parse(yield* fs.readFileString(manifestPath)))
      // Nothing but this ties the resolver's sibling filename to the published binary.
      // Comparing the resolver against a constant this file also owns passes for any
      // filename, including a module that defines the command tree without running it.
      expect(path.basename(expectedEntrypoint)).toBe(path.basename(manifest.bin.scrbddy))
    }).pipe(Effect.provide(NodeContext.layer)))

  it.scoped("fails with ExecutableMissing when the built entrypoint is absent", () =>
    withSchedule({ entrypointPresent: false }, () =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        const failure = yield* Effect.flip(schedule.install(scanTime))
        expect(failure).toBeInstanceOf(ExecutableMissing)
        expect(missingOf(failure)).toBe(scrbddyName)
      })))

  it.scoped("refuses a resolved path holding a control character", () =>
    withSchedule({ binName: controlBinName }, () =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        const failure = yield* Effect.flip(schedule.install(scanTime))
        expect(failure).toBeInstanceOf(ScheduleFailure)
        expect(reasonOf(failure)).toContain(controlCharacterFragment)
        expect(reasonOf(failure)).toContain(gitleaksName)
      })))

  it.scoped("refuses a requested time that is not a time of day", () =>
    withSchedule({}, (fixture) =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        const failure = yield* Effect.flip(schedule.install(impossibleTime))
        expect(failure).toBeInstanceOf(ScheduleFailure)
        expect(reasonOf(failure)).toContain(unreadableTimeFragment)
        expect(yield* Ref.get(fixture.commands)).toHaveLength(0)
      })))

  it.scoped.prop(
    "installs only when the interpreter, gitleaks and the entrypoint all resolve",
    {
      runningNodeUsable: fc.boolean(),
      nodeOnPath: fc.constantFrom(...presencePool),
      gitleaks: fc.constantFrom(...presencePool),
      entrypointPresent: fc.boolean()
    },
    (world) =>
      withSchedule(world, (fixture) =>
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem
          const schedule = yield* ScheduleService
          const nodeResolves = world.runningNodeUsable || world.nodeOnPath === "executable"
          const gitleaksResolves = world.gitleaks === "executable"
          if (nodeResolves && gitleaksResolves && world.entrypointPresent) {
            yield* schedule.install(scanTime)
            expect(yield* fs.exists(fixture.plistPath)).toBe(true)
            return
          }
          // Resolution runs in order — interpreter, then gitleaks, then the built
          // entrypoint — and anything it cannot name refuses the whole install: an entry
          // written now would be a silent no-op every night after it.
          const unresolved = firstUnresolved(nodeResolves, gitleaksResolves)
          const failure = yield* Effect.flip(schedule.install(scanTime))
          expect(failure).toBeInstanceOf(ExecutableMissing)
          expect(missingOf(failure)).toBe(unresolved)
          expect(yield* fs.exists(fixture.plistPath)).toBe(false)
        })),
    { fastCheck: { numRuns: propertyRuns } }
  )

  it.scoped("refuses every operation when HOME is not set", () =>
    withSchedule({ exportHome: false }, () =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        const failure = yield* Effect.flip(schedule.install(scanTime))
        expect(failure).toBeInstanceOf(ScheduleFailure)
        expect(reasonOf(failure)).toContain(noHomeFragment)
        expect(reasonOf(yield* Effect.flip(schedule.uninstall()))).toContain(noHomeFragment)
        expect(reasonOf(yield* Effect.flip(schedule.status()))).toContain(noHomeFragment)
      })))
})

describe("Schedule on darwin", () => {
  it.scoped("writes a launch agent naming the interval, the log paths and no run at load", () =>
    withSchedule({}, (fixture) =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        yield* schedule.install(scanTime)
        const document = yield* readPlist(fixture)
        expect(document).toContain(`<key>Label</key>\n\t<string>${jobLabel}</string>`)
        expect(document).toContain(hourFragment(scanTime.hour))
        expect(document).toContain(minuteFragment(scanTime.minute))
        // Installing a schedule must not start a scan of its own; `install` ends in an
        // explicit dry run instead.
        expect(document).toContain(runAtLoadFalse)
        expect(plistString(document, "StandardOutPath")).toBe(fixture.outLog)
        expect(plistString(document, "StandardErrorPath")).toBe(fixture.errorLog)
        expect(plistString(document, homeVariable)).toBe(fixture.home)
      })))

  it.scoped("writes the plist at 0600 and the log directory at 0700", () =>
    withSchedule({}, (fixture) =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        yield* schedule.install(scanTime)
        expect(yield* permissionsOf(fixture.plistPath)).toBe(plistMode)
        expect(yield* permissionsOf(fixture.logDirectory)).toBe(logDirectoryMode)
      })))

  it.scoped("boots the job out before bootstrapping the plist it just wrote", () =>
    withSchedule({}, (fixture) =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        yield* schedule.install(scanTime)
        const invocations = yield* Ref.get(fixture.commands)
        expect(invocations.map((invocation) => invocation.command)).toEqual([
          launchctlCommand,
          launchctlCommand
        ])
        expect(invocations[0]?.args).toEqual([bootoutArgument, `${guiDomain()}/${jobLabel}`])
        expect(invocations[1]?.args).toEqual([bootstrapArgument, guiDomain(), fixture.plistPath])
      })))

  it.scoped("escapes markup in every path it writes into the plist", () =>
    withSchedule({ homeName: markupHomeName }, (fixture) =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        yield* schedule.install(scanTime)
        const document = yield* readPlist(fixture)
        expect(document).toContain(`<string>${escapeMarkup(fixture.outLog)}</string>`)
        expect(document).toContain(`<string>${escapeMarkup(fixture.home)}</string>`)
        expect(document.includes(fixture.home)).toBe(false)
        // Reading the value back through the same parser the module uses proves the
        // escaping is reversible rather than merely different.
        expect(plistString(document, "StandardErrorPath")).toBe(escapeMarkup(fixture.errorLog))
      })))

  it.scoped("reads the installed interval back, and reports the new one after a reinstall", () =>
    withSchedule({}, (fixture) =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem
        const schedule = yield* ScheduleService
        yield* schedule.install(scanTime)
        expect(Option.toArray(yield* schedule.status())).toEqual([scanTime])
        yield* schedule.install(otherTime)
        expect(Option.toArray(yield* schedule.status())).toEqual([otherTime])
        const agents = yield* fs.readDirectory(fixture.agentsDirectory)
        expect(agents).toEqual([plistName])
      })))

  it.scoped("reports no schedule, and runs no subprocess, when no launch agent is installed", () =>
    withSchedule({}, (fixture) =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        expect(Option.toArray(yield* schedule.status())).toHaveLength(0)
        expect(yield* Ref.get(fixture.commands)).toHaveLength(0)
      })))

  it.scoped("refuses a launch agent whose calendar interval cannot be read", () =>
    withSchedule({}, (fixture) =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem
        const schedule = yield* ScheduleService
        yield* fs.makeDirectory(fixture.agentsDirectory, { recursive: true })
        yield* fs.writeFileString(fixture.plistPath, intervalFreePlist)
        const failure = yield* Effect.flip(schedule.status())
        expect(failure).toBeInstanceOf(ScheduleFailure)
        expect(reasonOf(failure)).toContain(noIntervalFragment)
      })))

  it.scoped("tolerates a bootout reporting the job was never loaded", () =>
    withSchedule({ script: scriptWith({ bootout: resultOf(failureExit, noSuchProcessStderr, "") }) }, (fixture) =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem
        const schedule = yield* ScheduleService
        yield* schedule.install(scanTime)
        expect(yield* fs.exists(fixture.plistPath)).toBe(true)
      })))

  it.scoped("surfaces a bootout that failed for any other reason", () =>
    withSchedule({ script: scriptWith({ bootout: resultOf(failureExit, notPermittedStderr, "") }) }, () =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        const failure = yield* Effect.flip(schedule.install(scanTime))
        expect(failure).toBeInstanceOf(ScheduleFailure)
        expect(reasonOf(failure)).toContain(`${bootoutArgument} exited ${failureExit}`)
        expect(reasonOf(failure)).toContain(notPermittedStderr)
      })))

  it.scoped("surfaces a bootstrap that the loader refused", () =>
    withSchedule({ script: scriptWith({ bootstrap: resultOf(failureExit, bootstrapStderr, "") }) }, () =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        const failure = yield* Effect.flip(schedule.install(scanTime))
        expect(failure).toBeInstanceOf(ScheduleFailure)
        expect(reasonOf(failure)).toContain(`${bootstrapArgument} exited ${failureExit}`)
        expect(reasonOf(failure)).toContain(bootstrapStderr)
      })))

  it.scoped("boots the job out and removes the plist on uninstall", () =>
    withSchedule({}, (fixture) =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem
        const schedule = yield* ScheduleService
        yield* schedule.install(scanTime)
        yield* Ref.set(fixture.commands, [])
        yield* schedule.uninstall()
        expect(yield* fs.exists(fixture.plistPath)).toBe(false)
        const invocations = yield* Ref.get(fixture.commands)
        expect(invocations.map((invocation) => invocation.args[0])).toEqual([bootoutArgument])
        expect(Option.toArray(yield* schedule.status())).toHaveLength(0)
      })))

  it.scoped.prop(
    "reports back exactly the interval it was installed for, for any time of day",
    { hour: fc.integer(hourRange), minute: fc.integer(minuteRange) },
    (time) =>
      withSchedule({}, (fixture) =>
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem
          const schedule = yield* ScheduleService
          yield* schedule.install(time)
          const document = yield* readPlist(fixture)
          expect(document).toContain(hourFragment(time.hour))
          expect(document).toContain(minuteFragment(time.minute))
          // The installed entry is the schedule's own source of truth, so what `status`
          // reports has to be what the plist holds rather than what the caller asked for.
          expect(Option.toArray(yield* schedule.status())).toEqual([time])
          expect(yield* fs.readDirectory(fixture.agentsDirectory)).toEqual([plistName])
        })),
    { fastCheck: { numRuns: propertyRuns } }
  )

  it.scoped("succeeds and runs no subprocess when uninstalling what was never installed", () =>
    withSchedule({}, (fixture) =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        yield* schedule.uninstall()
        expect(yield* Ref.get(fixture.commands)).toHaveLength(0)
      })))
})

describe("Schedule on linux", () => {
  it.scoped("appends one delimited block and leaves neighbouring entries alone", () =>
    withSchedule({ platform: linuxPlatform, crontab: Option.some(neighbourCrontab) }, (fixture) =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        yield* schedule.install(scanTime)
        const installed = yield* readCrontab(fixture)
        const lines = crontabLines(installed)
        expect(lines.slice(0, 2)).toEqual([neighbourComment, neighbourEntry])
        expect(lineCount(installed, blockBegin)).toBe(1)
        expect(lineCount(installed, blockEnd)).toBe(1)
        const entry = blockEntry(installed)
        expect(entry.startsWith("30 2 * * * ")).toBe(true)
        expect(entry).toContain(`'${process.execPath}'`)
        expect(entry).toContain(`'${fixture.entrypoint}'`)
        expect(entry).toContain(`scan >> '${fixture.outLog}' 2>> '${fixture.errorLog}'`)
      })))

  it.scoped("rewrites its own block in place on reinstall, still leaving neighbours alone", () =>
    withSchedule({ platform: linuxPlatform, crontab: Option.some(neighbourCrontab) }, (fixture) =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        yield* schedule.install(scanTime)
        yield* schedule.install(otherTime)
        const installed = yield* readCrontab(fixture)
        expect(lineCount(installed, blockBegin)).toBe(1)
        expect(lineCount(installed, neighbourEntry)).toBe(1)
        expect(blockEntry(installed).startsWith("5 21 * * * ")).toBe(true)
        expect(Option.toArray(yield* schedule.status())).toEqual([otherTime])
      })))

  it.scoped("removes only its own block on uninstall", () =>
    withSchedule({ platform: linuxPlatform, crontab: Option.some(neighbourCrontab) }, (fixture) =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        yield* schedule.install(scanTime)
        yield* schedule.uninstall()
        expect(yield* readCrontab(fixture)).toBe(neighbourCrontab)
        expect(Option.toArray(yield* schedule.status())).toHaveLength(0)
      })))

  it.scoped("writes an empty crontab when its own block was the only entry", () =>
    withSchedule({ platform: linuxPlatform }, (fixture) =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        yield* schedule.install(scanTime)
        yield* schedule.uninstall()
        expect(yield* readCrontab(fixture)).toBe("")
      })))

  it.scoped("leaves a crontab holding no block of its own completely untouched", () =>
    withSchedule({ platform: linuxPlatform, crontab: Option.some(neighbourCrontab) }, (fixture) =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        yield* schedule.uninstall()
        expect(yield* readCrontab(fixture)).toBe(neighbourCrontab)
        const invocations = yield* Ref.get(fixture.commands)
        expect(invocations.map((invocation) => invocation.args[0])).toEqual([listFlag])
      })))

  it.scoped("refuses a block opened and never closed rather than guessing where it ends", () =>
    withSchedule({ platform: linuxPlatform, crontab: Option.some(unterminatedCrontab) }, (fixture) =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        const failed = yield* Effect.flip(schedule.install(scanTime))
        expect(failed).toBeInstanceOf(ScheduleFailure)
        expect(reasonOf(failed)).toContain(noMatchingEndFragment)
        expect(reasonOf(yield* Effect.flip(schedule.uninstall()))).toContain(noMatchingEndFragment)
        expect(reasonOf(yield* Effect.flip(schedule.status()))).toContain(noMatchingEndFragment)
        // Guessing at the missing delimiter means deleting a neighbour's entries, so the
        // crontab has to come through the refusal exactly as it went in.
        expect(yield* readCrontab(fixture)).toBe(unterminatedCrontab)
      })))

  it.scoped("reports no schedule for a user who has no crontab at all", () =>
    withSchedule({ platform: linuxPlatform }, () =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        expect(Option.toArray(yield* schedule.status())).toHaveLength(0)
      })))

  it.scoped("quotes the shell words and escapes the percent signs in the entry it writes", () =>
    withSchedule({ platform: linuxPlatform, homeName: shellHomeName }, (fixture) =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        yield* schedule.install(scanTime)
        const entry = blockEntry(yield* readCrontab(fixture))
        // cron turns an unescaped percent into a newline before the shell sees the
        // command, and a bare apostrophe would end the quoted word early.
        expect(entry).toContain(quotedShellHome)
        expect(entry.includes(fixture.outLog)).toBe(false)
        expect(entry.startsWith(`30 2 * * * ${pathVariable}='`)).toBe(true)
      })))

  it.scoped.prop(
    "adds exactly one block and hands every neighbouring line back untouched",
    {
      neighbours: fc.array(fc.constantFrom(...neighbourPool), { maxLength: maxNeighbours }),
      hour: fc.integer(hourRange),
      minute: fc.integer(minuteRange)
    },
    ({ hour, minute, neighbours }) =>
      withSchedule(
        { platform: linuxPlatform, crontab: Option.some(`${neighbours.join("\n")}\n`) },
        (fixture) =>
          Effect.gen(function* () {
            const time: RequestedTime = { hour, minute }
            const schedule = yield* ScheduleService
            yield* schedule.install(time)
            const installed = yield* readCrontab(fixture)
            expect(crontabLines(installed).slice(0, neighbours.length)).toEqual(neighbours)
            expect(lineCount(installed, blockBegin)).toBe(1)
            expect(lineCount(installed, blockEnd)).toBe(1)
            expect(blockEntry(installed).startsWith(`${minute} ${hour} * * * `)).toBe(true)
            expect(Option.toArray(yield* schedule.status())).toEqual([time])
            // The delimiters exist so the block can be found again and removed without
            // taking a neighbour's entries with it.
            yield* schedule.uninstall()
            const remaining = crontabLines(yield* readCrontab(fixture)).filter((line) => line.length > 0)
            expect(remaining).toEqual(neighbours)
          })
      ),
    { fastCheck: { numRuns: propertyRuns } }
  )

  it.scoped("surfaces a crontab that refuses to be read", () =>
    withSchedule(
      {
        platform: linuxPlatform,
        script: scriptWith({ list: Option.some(resultOf(failureExit, listRefusedStderr, "")) })
      },
      () =>
        Effect.gen(function* () {
          const schedule = yield* ScheduleService
          const failure = yield* Effect.flip(schedule.install(scanTime))
          expect(failure).toBeInstanceOf(ScheduleFailure)
          expect(reasonOf(failure)).toContain(`${crontabCommand} ${listFlag} exited ${failureExit}`)
          expect(reasonOf(failure)).toContain(listRefusedStderr)
        })
    ))

  it.scoped("surfaces a crontab that refuses to be written", () =>
    withSchedule(
      {
        platform: linuxPlatform,
        crontab: Option.some(neighbourCrontab),
        script: scriptWith({ write: resultOf(failureExit, writeRefusedStderr, "") })
      },
      (fixture) =>
        Effect.gen(function* () {
          const schedule = yield* ScheduleService
          const failure = yield* Effect.flip(schedule.install(scanTime))
          expect(failure).toBeInstanceOf(ScheduleFailure)
          expect(reasonOf(failure)).toContain(`${crontabCommand} ${stdinFlag} exited ${failureExit}`)
          expect(yield* readCrontab(fixture)).toBe(neighbourCrontab)
        })
    ))
})

describe("Schedule platform dispatch", () => {
  it.scoped("fails on an unsupported platform rather than reporting an absent schedule", () =>
    withSchedule({ platform: unsupportedPlatform }, (fixture) =>
      Effect.gen(function* () {
        const schedule = yield* ScheduleService
        const expected = `does not schedule on ${unsupportedPlatform}`
        expect(reasonOf(yield* Effect.flip(schedule.install(scanTime)))).toContain(expected)
        expect(reasonOf(yield* Effect.flip(schedule.uninstall()))).toContain(expected)
        expect(reasonOf(yield* Effect.flip(schedule.status()))).toContain(expected)
        expect(yield* Ref.get(fixture.commands)).toHaveLength(0)
      })))
})
