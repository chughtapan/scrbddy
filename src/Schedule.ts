/**
 * Schedule management. Writes and loads a launchd LaunchAgent on darwin, and
 * maintains one delimited block in the user crontab on linux. Every executable a
 * schedule entry names is written as an absolute path, and the entry carries its
 * own PATH: launchd and cron start with almost no environment, and an entry that
 * cannot find its interpreter is a silent overnight no-op indistinguishable from
 * a clean run.
 */

import { Command as PlatformCommand, CommandExecutor, FileSystem, Path } from "@effect/platform"
import type { PlatformError } from "@effect/platform/Error"
import { Config, Context, Effect, Layer, Option, Schema, type Scope, Stream } from "effect"
import { ExecutableMissing, ScheduleFailure } from "./domain/errors.js"
import { platform, type Platform  } from "./domain/sources.js"

/** The launchd job label, which is also the LaunchAgent plist's basename. */
const jobLabel = "com.scrbddy.scan"

/** Opening delimiter of the crontab block scrbddy owns. */
const blockBegin = "# BEGIN scrbddy"

/** Closing delimiter of the crontab block scrbddy owns. */
const blockEnd = "# END scrbddy"

/** Mode bits that make a file executable by its owner, group, or others. */
const executeBits = 0o111

/** The `launchctl bootout` exit code meaning the job was not loaded. */
const notLoadedExitCode = 3

/** Bytes of a subprocess' stderr kept for diagnostics. */
const stderrTailBytes = 2048

/** Highest code point treated as a control character. */
const lastControlCode = 0x1f

/** Code point of the delete character, which is also a control character. */
const deleteCode = 0x7f

/** Ends a single-quoted shell word, emits one literal quote, and reopens it. */
const quoteEscape = "'\\''"

/**
 * Directories appended to every schedule entry's PATH. The scanner invokes
 * gitleaks by name, so the scheduled process needs a PATH that still finds it if
 * the resolved location moves after installation.
 */
const fallbackSearchPath: readonly string[] = [
  "/opt/homebrew/bin",
  "/usr/local/bin",
  "/usr/bin",
  "/bin",
  "/usr/sbin",
  "/sbin"
]

/** The time of day a scan runs. */
const scheduleTime = Schema.Struct({
  hour: Schema.Number.pipe(Schema.int(), Schema.between(0, 23)),
  minute: Schema.Number.pipe(Schema.int(), Schema.between(0, 59))
})

/** Inferred schedule-time type. */
type ScheduleTime = typeof scheduleTime.Type

/** A time of day as the caller supplied it, before validation. */
interface RequestedTime {
  readonly hour: number
  readonly minute: number
}

/** Decodes a schedule time from caller input or from an installed entry. */
const decodeScheduleTime = Schema.decodeUnknown(scheduleTime)

/** Reads the platform name, which decides which backend runs. */
const decodePlatform = Schema.decodeUnknownOption(platform)

/** The absolute paths a schedule entry names, plus the PATH it runs under. */
interface Resolved {
  readonly node: string
  readonly entrypoint: string
  readonly gitleaks: string
  readonly entryPath: string
}

/** Services and process-wide values every backend operation needs. */
interface Deps {
  readonly fs: FileSystem.FileSystem
  readonly path: Path.Path
  readonly executor: CommandExecutor.CommandExecutor
  readonly home: string
  readonly searchPath: string
}

/** What one subprocess reported about itself. */
interface ProcessOutcome {
  readonly exitCode: number
  readonly stdout: string
  readonly stderr: string
}

/** The two log files a scheduled scan writes. */
interface LogPaths {
  readonly directory: string
  readonly out: string
  readonly error: string
}

// Rewrites a platform failure as a ScheduleFailure. Each variant is handled by tag so
// the reason names what actually went wrong rather than "io error".
const asScheduleFailure = <A, R>(
  step: string,
  effect: Effect.Effect<A, PlatformError, R>
): Effect.Effect<A, ScheduleFailure, R> =>
  effect.pipe(
    Effect.catchTags({
      BadArgument: (error) => new ScheduleFailure({ reason: `${step}: bad argument: ${error.message}` }),
      SystemError: (error) => new ScheduleFailure({ reason: `${step}: ${error.reason}: ${error.message}` })
    })
  )

// Runs a subprocess to completion, collecting both output streams. They are read while
// the process runs because an unread pipe fills at 64 KiB and would stall a command that
// writes more than that.
const runProcess = (
  executor: CommandExecutor.CommandExecutor,
  label: string,
  command: PlatformCommand.Command
): Effect.Effect<ProcessOutcome, ScheduleFailure, Scope.Scope> =>
  asScheduleFailure(
    `run ${label}`,
    Effect.gen(function* () {
      const child = yield* executor.start(command)
      const [stdout, stderr, code] = yield* Effect.all(
        [
          Stream.runFold(Stream.decodeText(child.stdout), "", (text, chunk) => `${text}${chunk}`),
          Stream.runFold(
            Stream.decodeText(child.stderr),
            "",
            (tail, chunk) => `${tail}${chunk}`.slice(-stderrTailBytes)
          ),
          child.exitCode
        ],
        { concurrency: 3 }
      )
      return { exitCode: Number(code), stdout, stderr: stderr.trim() }
    })
  )

// A path that cannot be stat'd is an absent one rather than an error, because PATH
// entries routinely name directories that do not exist.
const statInfo = (
  fs: FileSystem.FileSystem,
  target: string
): Effect.Effect<Option.Option<FileSystem.File.Info>> =>
  Effect.orElseSucceed(Effect.map(fs.stat(target), Option.some), () => Option.none())

const isExecutableFile = (fs: FileSystem.FileSystem, target: string): Effect.Effect<boolean> =>
  Effect.map(
    statInfo(fs, target),
    Option.exists((info) => info.type === "File" && (info.mode & executeBits) !== 0)
  )

const isRegularFile = (fs: FileSystem.FileSystem, target: string): Effect.Effect<boolean> =>
  Effect.map(statInfo(fs, target), Option.exists((info) => info.type === "File"))

const searchForExecutable = (deps: Deps, name: string): Effect.Effect<Option.Option<string>> =>
  Effect.findFirst(
    deps.searchPath
      .split(":")
      .filter((entry) => entry.length > 0)
      .map((directory) => deps.path.join(directory, name)),
    (candidate) => isExecutableFile(deps.fs, candidate)
  )

const requireExecutable = (
  name: string,
  candidate: Option.Option<string>
): Effect.Effect<string, ExecutableMissing> =>
  Option.isNone(candidate) ? new ExecutableMissing({ name }) : Effect.succeed(candidate.value)

// The running interpreter is preferred because it is already an absolute path to the
// binary this process started under; a search of PATH is the fallback for when that
// binary has since been replaced.
const resolveNode = (deps: Deps): Effect.Effect<string, ExecutableMissing> =>
  Effect.gen(function* () {
    const running = process.execPath
    const usable = yield* isExecutableFile(deps.fs, running)
    if (usable) {
      return running
    }
    return yield* requireExecutable("node", yield* searchForExecutable(deps, "node"))
  })

// The module a schedule entry hands to node is derived from this module's own location
// rather than from how the process was launched, so the entry names the installed build
// and never the npm shim, which a later install may relink. An absent sibling build
// refuses the install rather than writing an entry that would fail every night.
const resolveEntrypoint = (deps: Deps): Effect.Effect<string, ExecutableMissing> =>
  Effect.gen(function* () {
    const here = decodeURIComponent(new URL(import.meta.url).pathname)
    const candidate = deps.path.join(deps.path.dirname(here), "main.js")
    const present = yield* isRegularFile(deps.fs, candidate)
    if (!present) {
      return yield* Effect.fail(new ExecutableMissing({ name: "scrbddy" }))
    }
    return candidate
  })

// The PATH a schedule entry runs under leads with the directories the resolved
// executables actually live in. Duplicates are dropped.
const entryPathFor = (deps: Deps, node: string, gitleaks: string): string =>
  Array.from(
    new Set([deps.path.dirname(node), deps.path.dirname(gitleaks), ...fallbackSearchPath])
  ).join(":")

// A control character cannot be written into a plist or a crontab line without
// changing what the entry means, so a path carrying one is refused outright.
const hasControlCharacter = (value: string): boolean =>
  Array.from(value, (character) => character.codePointAt(0) ?? 0)
    .some((code) => code <= lastControlCode || code === deleteCode)

const requirePlainPath = (label: string, value: string): Effect.Effect<void, ScheduleFailure> =>
  hasControlCharacter(value)
    ? new ScheduleFailure({
      reason: `${label} holds a control character and cannot be written into a schedule entry: ${
        JSON.stringify(value)
      }`
    })
    : Effect.void

// Resolving all three executables up front is the point of the module: a schedule
// installed against an unresolvable interpreter reports success now and finds nothing
// forever, so anything missing refuses the whole install.
const resolveAll = (deps: Deps): Effect.Effect<Resolved, ScheduleFailure | ExecutableMissing> =>
  Effect.gen(function* () {
    const node = yield* resolveNode(deps)
    const gitleaks = yield* requireExecutable("gitleaks", yield* searchForExecutable(deps, "gitleaks"))
    const entrypoint = yield* resolveEntrypoint(deps)
    yield* requirePlainPath("the node interpreter path", node)
    yield* requirePlainPath("the gitleaks path", gitleaks)
    yield* requirePlainPath("the scrbddy entrypoint path", entrypoint)
    return { node, entrypoint, gitleaks, entryPath: entryPathFor(deps, node, gitleaks) }
  })

const logPathsFor = (deps: Deps): LogPaths => {
  const directory = deps.path.join(deps.home, ".scrbddy", "log")
  return {
    directory,
    out: deps.path.join(directory, "scan.out.log"),
    error: deps.path.join(directory, "scan.err.log")
  }
}

// The log directory is created at 0700, since scan output names the files scrbddy
// touched.
const ensureLogDirectory = (deps: Deps) =>
  asScheduleFailure(
    "create log directory",
    deps.fs.makeDirectory(logPathsFor(deps).directory, { recursive: true, mode: 0o700 })
  )

const escapeXml = (value: string): string =>
  value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")

// `RunAtLoad` is false because installing a schedule must not start a scan of its own;
// `install` ends in an explicit dry run instead.
const plistDocument = (deps: Deps, time: ScheduleTime, resolved: Resolved): string => {
  const logs = logPathsFor(deps)
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
\t<key>Label</key>
\t<string>${jobLabel}</string>
\t<key>ProgramArguments</key>
\t<array>
\t\t<string>${escapeXml(resolved.node)}</string>
\t\t<string>${escapeXml(resolved.entrypoint)}</string>
\t\t<string>scan</string>
\t</array>
\t<key>EnvironmentVariables</key>
\t<dict>
\t\t<key>HOME</key>
\t\t<string>${escapeXml(deps.home)}</string>
\t\t<key>PATH</key>
\t\t<string>${escapeXml(resolved.entryPath)}</string>
\t</dict>
\t<key>StartCalendarInterval</key>
\t<dict>
\t\t<key>Hour</key>
\t\t<integer>${time.hour}</integer>
\t\t<key>Minute</key>
\t\t<integer>${time.minute}</integer>
\t</dict>
\t<key>RunAtLoad</key>
\t<false/>
\t<key>ProcessType</key>
\t<string>Background</string>
\t<key>StandardOutPath</key>
\t<string>${escapeXml(logs.out)}</string>
\t<key>StandardErrorPath</key>
\t<string>${escapeXml(logs.error)}</string>
</dict>
</plist>
`
}

// The GUI domain the LaunchAgent is loaded into is named by the numeric user id.
const currentUserId = (): Effect.Effect<number, ScheduleFailure> => {
  const readUid = process.getuid
  if (readUid === undefined) {
    return new ScheduleFailure({ reason: "this platform does not expose a numeric user id" })
  }
  return Effect.sync(() => readUid())
}

const plistPathFor = (deps: Deps): string =>
  deps.path.join(deps.home, "Library", "LaunchAgents", `${jobLabel}.plist`)

// Unloading tolerates the case where the job was never loaded. Any other failure is
// surfaced, because a job that stays loaded keeps running.
const bootout = (deps: Deps, uid: number) =>
  Effect.gen(function* () {
    const command = PlatformCommand.make("launchctl", "bootout", `gui/${uid}/${jobLabel}`)
    const outcome = yield* Effect.scoped(runProcess(deps.executor, "launchctl bootout", command))
    const absent = outcome.exitCode === notLoadedExitCode || outcome.stderr.includes("No such process")
    if (outcome.exitCode !== 0 && !absent) {
      yield* Effect.fail(
        new ScheduleFailure({ reason: `launchctl bootout exited ${outcome.exitCode}: ${outcome.stderr}` })
      )
    }
  })

// The job is booted out before the plist is loaded, so reinstalling at a new time
// replaces the running job rather than colliding with it.
const installLaunchd = (deps: Deps, time: ScheduleTime, resolved: Resolved) =>
  Effect.gen(function* () {
    const uid = yield* currentUserId()
    const agents = deps.path.join(deps.home, "Library", "LaunchAgents")
    yield* asScheduleFailure("create LaunchAgents directory", deps.fs.makeDirectory(agents, { recursive: true }))
    yield* ensureLogDirectory(deps)
    const plistPath = plistPathFor(deps)
    yield* asScheduleFailure(
      "write launch agent",
      deps.fs.writeFileString(plistPath, plistDocument(deps, time, resolved), { mode: 0o600 })
    )
    yield* bootout(deps, uid)
    const command = PlatformCommand.make("launchctl", "bootstrap", `gui/${uid}`, plistPath)
    const outcome = yield* Effect.scoped(runProcess(deps.executor, "launchctl bootstrap", command))
    if (outcome.exitCode !== 0) {
      yield* Effect.fail(
        new ScheduleFailure({ reason: `launchctl bootstrap exited ${outcome.exitCode}: ${outcome.stderr}` })
      )
    }
  })

// An absent plist is already the desired state, so uninstalling twice succeeds.
const uninstallLaunchd = (deps: Deps) =>
  Effect.gen(function* () {
    const plistPath = plistPathFor(deps)
    const present = yield* asScheduleFailure("stat launch agent", deps.fs.exists(plistPath))
    if (!present) {
      return
    }
    yield* bootout(deps, yield* currentUserId())
    yield* asScheduleFailure("remove launch agent", deps.fs.remove(plistPath, { force: true }))
  })

/** Matches the calendar-interval dictionary of a plist scrbddy wrote. */
const intervalPattern = /<key>StartCalendarInterval<\/key>\s*<dict>(.*?)<\/dict>/s

/** Matches the hour entry inside a calendar-interval dictionary. */
const hourPattern = /<key>Hour<\/key>\s*<integer>(\d+)<\/integer>/

/** Matches the minute entry inside a calendar-interval dictionary. */
const minutePattern = /<key>Minute<\/key>\s*<integer>(\d+)<\/integer>/

const readScheduleTime = (source: string, candidate: unknown): Effect.Effect<ScheduleTime, ScheduleFailure> =>
  decodeScheduleTime(candidate).pipe(
    Effect.catchTag(
      "ParseError",
      (error) => new ScheduleFailure({ reason: `unreadable schedule time in ${source}: ${error.message}` })
    )
  )

const parsePlistTime = (plistPath: string, document: string): Effect.Effect<ScheduleTime, ScheduleFailure> => {
  const interval = intervalPattern.exec(document)
  const block = interval === null ? "" : interval[1] ?? ""
  const hour = hourPattern.exec(block)
  const minute = minutePattern.exec(block)
  if (hour === null || minute === null) {
    return new ScheduleFailure({ reason: `${plistPath} has no readable StartCalendarInterval` })
  }
  return readScheduleTime(plistPath, { hour: Number(hour[1]), minute: Number(minute[1]) })
}

const statusLaunchd = (deps: Deps): Effect.Effect<Option.Option<ScheduleTime>, ScheduleFailure> =>
  Effect.gen(function* () {
    const plistPath = plistPathFor(deps)
    const present = yield* asScheduleFailure("stat launch agent", deps.fs.exists(plistPath))
    if (!present) {
      return Option.none()
    }
    const document = yield* asScheduleFailure("read launch agent", deps.fs.readFileString(plistPath))
    return Option.some(yield* parsePlistTime(plistPath, document))
  })

// A single word for `/bin/sh`, the shell cron runs a command under.
const shellQuote = (value: string): string => `'${value.replaceAll("'", quoteEscape)}'`

// The percent sign has to be escaped, since cron turns it into a newline before the
// shell ever sees the command.
const cronEscape = (value: string): string => value.replaceAll("%", "\\%")

// PATH is set inline on the command rather than as a crontab assignment line, because a
// crontab assignment applies to every entry below it and would silently change how a
// neighbour runs.
const cronBlock = (deps: Deps, time: ScheduleTime, resolved: Resolved): readonly string[] => {
  const logs = logPathsFor(deps)
  const command = [
    `PATH=${shellQuote(resolved.entryPath)}`,
    shellQuote(resolved.node),
    shellQuote(resolved.entrypoint),
    `scan >> ${shellQuote(logs.out)} 2>> ${shellQuote(logs.error)}`
  ].join(" ")
  return [blockBegin, `${time.minute} ${time.hour} * * * ${cronEscape(command)}`, blockEnd]
}

/** Matches the block's begin delimiter on a line of its own. */
const beginPattern = /^[ \t]*# BEGIN scrbddy[ \t]*$/m

/** Matches the managed block, from its begin delimiter through its end delimiter. */
const blockPattern = /^[ \t]*# BEGIN scrbddy[ \t]*\n[\s\S]*?^[ \t]*# END scrbddy[ \t]*\n?/m

// Drops the blank lines at the end of a crontab so a reinstall does not accumulate them.
// The last line holding anything keeps its own trailing whitespace, since that line may
// belong to a neighbour.
const withoutTrailingBlanks = (text: string): string => {
  const content = text.trimEnd()
  if (content.length === 0) {
    return ""
  }
  const cut = text.indexOf("\n", content.length)
  return cut < 0 ? text : text.slice(0, cut)
}

// A begin delimiter with no matching end is refused rather than guessed at, because
// guessing means deleting a neighbour's entries.
const locateBlock = (text: string): Effect.Effect<Option.Option<string>, ScheduleFailure> => {
  const found = blockPattern.exec(text)
  if (found !== null) {
    return Effect.succeed(Option.some(found[0]))
  }
  return beginPattern.test(text)
    ? new ScheduleFailure({
      reason: `the crontab has "${blockBegin}" with no matching "${blockEnd}"; repair it by hand before installing`
    })
    : Effect.succeed(Option.none())
}

// Every line outside the managed block comes through untouched, less the blank lines
// that trailed what is left.
const withoutBlock = (text: string): string => withoutTrailingBlanks(text.replace(blockPattern, ""))

// A user with no crontab has an empty crontab, which is the one nonzero exit that is not
// a failure. Carriage returns are normalised on the way in, so the block is located and
// rewritten against one line ending whatever the crontab arrived with.
const readCrontab = (deps: Deps): Effect.Effect<string, ScheduleFailure> =>
  Effect.gen(function* () {
    const command = PlatformCommand.make("crontab", "-l")
    const outcome = yield* Effect.scoped(runProcess(deps.executor, "crontab -l", command))
    if (outcome.exitCode === 0) {
      return outcome.stdout.replaceAll("\r\n", "\n")
    }
    if (outcome.stderr.toLowerCase().includes("no crontab")) {
      return ""
    }
    return yield* Effect.fail(
      new ScheduleFailure({ reason: `crontab -l exited ${outcome.exitCode}: ${outcome.stderr}` })
    )
  })

const writeCrontab = (deps: Deps, content: string) =>
  Effect.gen(function* () {
    const command = PlatformCommand.feed(PlatformCommand.make("crontab", "-"), content)
    const outcome = yield* Effect.scoped(runProcess(deps.executor, "crontab -", command))
    if (outcome.exitCode !== 0) {
      yield* Effect.fail(
        new ScheduleFailure({ reason: `crontab - exited ${outcome.exitCode}: ${outcome.stderr}` })
      )
    }
  })

// The managed block is rewritten in place, preserving every other crontab entry.
const installCron = (deps: Deps, time: ScheduleTime, resolved: Resolved) =>
  Effect.gen(function* () {
    yield* ensureLogDirectory(deps)
    const existing = yield* readCrontab(deps)
    // Locating the block is what refuses a crontab whose block was opened and never
    // closed; the removal below cannot tell that case from having no block at all.
    yield* locateBlock(existing)
    const kept = withoutBlock(existing)
    const block = cronBlock(deps, time, resolved).join("\n")
    yield* writeCrontab(deps, kept.length === 0 ? `${block}\n` : `${kept}\n${block}\n`)
  })

// A crontab holding no managed block is left exactly as it is, so uninstalling never
// creates an empty crontab for a user who had none.
const uninstallCron = (deps: Deps) =>
  Effect.gen(function* () {
    const existing = yield* readCrontab(deps)
    if (Option.isNone(yield* locateBlock(existing))) {
      return
    }
    const kept = withoutBlock(existing)
    yield* writeCrontab(deps, kept.length === 0 ? "" : `${kept}\n`)
  })

const parseCronTime = (block: string): Effect.Effect<ScheduleTime, ScheduleFailure> => {
  const entry = block.split("\n").find((line) => {
    const text = line.trim()
    return text.length > 0 && !text.startsWith("#")
  })
  const fields = entry === undefined ? [] : entry.trim().split(/\s+/)
  const minute = fields[0]
  const hour = fields[1]
  if (fields.length < 5 || minute === undefined || hour === undefined) {
    return new ScheduleFailure({ reason: "the crontab block holds no readable scrbddy entry" })
  }
  return readScheduleTime("the crontab block", { hour: Number(hour), minute: Number(minute) })
}

const statusCron = (deps: Deps): Effect.Effect<Option.Option<ScheduleTime>, ScheduleFailure> =>
  Effect.gen(function* () {
    const block = yield* locateBlock(yield* readCrontab(deps))
    return Option.isNone(block) ? Option.none() : Option.some(yield* parseCronTime(block.value))
  })

/** One platform's implementation of the three schedule operations. */
interface Backend {
  readonly install: typeof installLaunchd
  readonly uninstall: typeof uninstallLaunchd
  readonly status: typeof statusLaunchd
}

/**
 * The per-platform implementations. Keying the table by `platform` is what makes
 * the selection exhaustive: adding a supported platform to the domain fails to
 * compile until a backend exists for it.
 */
const backends: Record<Platform, Backend> = {
  darwin: { install: installLaunchd, uninstall: uninstallLaunchd, status: statusLaunchd },
  linux: { install: installCron, uninstall: uninstallCron, status: statusCron }
}

// The home directory has to be known, since every path a schedule entry names derives
// from it. An unsupported platform is a failure rather than a no-op, because a silently
// absent schedule reads downstream as an installed one.
const withBackend = <A, E>(
  deps: Deps,
  use: (backend: Backend) => Effect.Effect<A, E>
): Effect.Effect<A, E | ScheduleFailure> =>
  Effect.gen(function* () {
    if (deps.home.length === 0) {
      return yield* new ScheduleFailure({ reason: "HOME is not set, so the schedule's paths cannot be resolved" })
    }
    const name = decodePlatform(process.platform)
    if (Option.isNone(name)) {
      return yield* new ScheduleFailure({ reason: `scrbddy does not schedule on ${process.platform}` })
    }
    return yield* use(backends[name.value])
  })

const install = (deps: Deps, at: RequestedTime) =>
  withBackend(deps, (backend) =>
    Effect.gen(function* () {
      const time = yield* readScheduleTime("the requested time", at)
      const resolved = yield* resolveAll(deps)
      yield* backend.install(deps, time, resolved)
    }))

const uninstall = (deps: Deps) => withBackend(deps, (backend) => backend.uninstall(deps))

const status = (deps: Deps) => withBackend(deps, (backend) => backend.status(deps))

/**
 * The home directory every schedule path derives from. An unset HOME yields an
 * empty string, which each operation refuses with a reason rather than a stack.
 */
const homeDirectory: Effect.Effect<string> = Effect.orElseSucceed(Config.string("HOME"), () => "")

/**
 * The PATH executables are resolved against. It is read once here rather than at
 * each lookup, so one process resolves every executable consistently.
 */
const searchPath: Effect.Effect<string> = Effect.orElseSucceed(Config.string("PATH"), () => "")

/**
 * Installation and removal of the daily scan schedule: a launchd LaunchAgent on
 * darwin, one delimited crontab block on linux. `status` reports the time the
 * installed entry names, which is the schedule's own source of truth.
 */
export class ScheduleService extends Context.Tag("ScheduleService")<
  ScheduleService,
  {
    readonly install: (
      at: { readonly hour: number; readonly minute: number }
    ) => Effect.Effect<void, ScheduleFailure | ExecutableMissing>
    readonly uninstall: () => Effect.Effect<void, ScheduleFailure>
    readonly status: () => Effect.Effect<
      Option.Option<{ readonly hour: number; readonly minute: number }>,
      ScheduleFailure
    >
  }
>() {}

/** The live schedule service, reading HOME and PATH once at construction. */
export const scheduleLive: Layer.Layer<
  ScheduleService,
  never,
  FileSystem.FileSystem | Path.Path | CommandExecutor.CommandExecutor
> = Layer.effect(
  ScheduleService,
  Effect.gen(function* () {
    const deps: Deps = {
      fs: yield* FileSystem.FileSystem,
      path: yield* Path.Path,
      executor: yield* CommandExecutor.CommandExecutor,
      home: yield* homeDirectory,
      searchPath: yield* searchPath
    }
    return {
      install: (at: RequestedTime) => install(deps, at).pipe(Effect.withSpan("Schedule.install")),
      uninstall: () => uninstall(deps).pipe(Effect.withSpan("Schedule.uninstall")),
      status: () => status(deps).pipe(Effect.withSpan("Schedule.status"))
    }
  })
).pipe(Layer.withSpan("scheduleLive"))
