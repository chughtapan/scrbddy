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

/** A located crontab block, as inclusive line indices of its two delimiters. */
interface BlockRange {
  readonly begin: number
  readonly end: number
}

/**
 * Rewrites a platform failure as a ScheduleFailure. Each variant is handled by
 * tag so the reason names what actually went wrong rather than "io error".
 *
 * @param step What the schedule was doing when it failed.
 * @param effect The platform effect to rewrite.
 * @returns The same effect with a ScheduleFailure error channel.
 */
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

/**
 * Runs a subprocess to completion and collects both output streams. They are
 * read while the process runs because an unread pipe fills at 64 KiB and would
 * stall a command that writes more than that.
 *
 * @param executor The platform command executor.
 * @param label How the command is named in a failure reason.
 * @param command The command to run.
 * @returns The exit code and both captured streams.
 */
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

/**
 * Reports whether a path is a regular file carrying an execute bit. A path that
 * cannot be stat'd is not executable rather than an error, because PATH entries
 * routinely name directories that do not exist.
 *
 * @param fs The platform filesystem.
 * @param target An absolute path.
 * @returns True when the path is an executable regular file.
 */
const isExecutableFile = (fs: FileSystem.FileSystem, target: string): Effect.Effect<boolean> =>
  fs.stat(target).pipe(
    Effect.map((info) => info.type === "File" && (info.mode & executeBits) !== 0),
    Effect.catchTags({
      BadArgument: () => Effect.succeed(false),
      SystemError: () => Effect.succeed(false)
    })
  )

/**
 * Reports whether a path is a regular file.
 *
 * @param fs The platform filesystem.
 * @param target An absolute path.
 * @returns True when the path is a regular file.
 */
const isRegularFile = (fs: FileSystem.FileSystem, target: string): Effect.Effect<boolean> =>
  fs.stat(target).pipe(
    Effect.map((info) => info.type === "File"),
    Effect.catchTags({
      BadArgument: () => Effect.succeed(false),
      SystemError: () => Effect.succeed(false)
    })
  )

/**
 * Finds the first executable named `name` on the search path.
 *
 * @param deps The services and process-wide values.
 * @param name The bare executable name to look for.
 * @returns The absolute path of the first match, or none.
 */
const searchForExecutable = (deps: Deps, name: string): Effect.Effect<Option.Option<string>> =>
  Effect.findFirst(
    deps.searchPath
      .split(":")
      .filter((entry) => entry.length > 0)
      .map((directory) => deps.path.join(directory, name)),
    (candidate) => isExecutableFile(deps.fs, candidate)
  )

/**
 * Turns an optional resolution into a required one.
 *
 * @param name The executable that had to resolve.
 * @param candidate The resolution result.
 * @returns The absolute path, or ExecutableMissing.
 */
const requireExecutable = (
  name: string,
  candidate: Option.Option<string>
): Effect.Effect<string, ExecutableMissing> =>
  Option.match(candidate, {
    onNone: (): Effect.Effect<string, ExecutableMissing> => Effect.fail(new ExecutableMissing({ name })),
    onSome: (resolved): Effect.Effect<string, ExecutableMissing> => Effect.succeed(resolved)
  })

/**
 * Resolves the node interpreter. The running interpreter is preferred because it
 * is already an absolute path to the binary this process started under; a search
 * of PATH is the fallback for when that binary has since been replaced.
 *
 * @param deps The services and process-wide values.
 * @returns The absolute path of a usable node binary.
 */
const resolveNode = (deps: Deps): Effect.Effect<string, ExecutableMissing> =>
  Effect.gen(function* () {
    const running = process.execPath
    const usable = yield* isExecutableFile(deps.fs, running)
    if (usable) {
      return running
    }
    return yield* requireExecutable("node", yield* searchForExecutable(deps, "node"))
  })

/**
 * Resolves the module a schedule entry hands to node. It is derived from this
 * module's own location rather than from how the process was launched, so the
 * entry names the installed build and never the npm shim, which a later install
 * may relink. An absent sibling build refuses the install rather than writing an
 * entry that would fail every night.
 *
 * @param deps The services and process-wide values.
 * @returns The absolute path of the built scrbddy entrypoint.
 */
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

/**
 * Builds the PATH a schedule entry runs under, leading with the directories the
 * resolved executables actually live in.
 *
 * @param deps The services and process-wide values.
 * @param node The absolute node path.
 * @param gitleaks The absolute gitleaks path.
 * @returns A colon-separated PATH with no duplicate entries.
 */
const entryPathFor = (deps: Deps, node: string, gitleaks: string): string =>
  Array.from(
    new Set([deps.path.dirname(node), deps.path.dirname(gitleaks), ...fallbackSearchPath])
  ).join(":")

/**
 * Reports whether a string carries a control character. Such a path cannot be
 * written into a plist or a crontab line without changing what the entry means.
 *
 * @param value The string to inspect.
 * @returns True when any code point is a control character.
 */
const hasControlCharacter = (value: string): boolean =>
  Array.from(value).some((character) => {
    const code = character.codePointAt(0) ?? 0
    return code <= lastControlCode || code === deleteCode
  })

/**
 * Refuses a resolved path that cannot be represented in a schedule entry.
 *
 * @param label What the path is, named in the failure reason.
 * @param value The path to check.
 * @returns Nothing, or a ScheduleFailure naming the offending path.
 */
const requirePlainPath = (label: string, value: string) =>
  Effect.gen(function* () {
    if (hasControlCharacter(value)) {
      yield* Effect.fail(
        new ScheduleFailure({
          reason: `${label} holds a control character and cannot be written into a schedule entry: ${
            JSON.stringify(value)
          }`
        })
      )
    }
  })

/**
 * Resolves every executable a schedule entry depends on, refusing to proceed if
 * any is missing. Resolving all three up front is the point of the module: a
 * schedule installed against an unresolvable interpreter reports success now and
 * finds nothing forever.
 *
 * @param deps The services and process-wide values.
 * @returns The absolute paths and the PATH the entry will run under.
 */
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

/**
 * Names the log files a scheduled scan writes.
 *
 * @param deps The services and process-wide values.
 * @returns The log directory and the two log file paths.
 */
const logPathsFor = (deps: Deps): LogPaths => {
  const directory = deps.path.join(deps.home, ".scrbddy", "log")
  return {
    directory,
    out: deps.path.join(directory, "scan.out.log"),
    error: deps.path.join(directory, "scan.err.log")
  }
}

/**
 * Creates the log directory at 0700, since scan output names the files scrbddy
 * touched.
 *
 * @param deps The services and process-wide values.
 * @returns Nothing, or a ScheduleFailure.
 */
const ensureLogDirectory = (deps: Deps) =>
  asScheduleFailure(
    "create log directory",
    deps.fs.makeDirectory(logPathsFor(deps).directory, { recursive: true, mode: 0o700 })
  )

/**
 * Escapes the characters that would otherwise be markup inside a plist string.
 *
 * @param value The text to escape.
 * @returns The text safe to place between plist string tags.
 */
const escapeXml = (value: string): string =>
  value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")

/**
 * Renders the LaunchAgent property list. `RunAtLoad` is false because installing
 * a schedule must not start a scan of its own; `install` ends in an explicit dry
 * run instead.
 *
 * @param deps The services and process-wide values.
 * @param time When the scan runs each day.
 * @param resolved The absolute paths the entry names.
 * @returns The complete plist document.
 */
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

/**
 * Reads the numeric user id whose GUI domain owns the LaunchAgent.
 *
 * @returns The current user id, or a ScheduleFailure.
 */
const currentUserId = (): Effect.Effect<number, ScheduleFailure> => {
  const readUid = process.getuid
  if (readUid === undefined) {
    return new ScheduleFailure({ reason: "this platform does not expose a numeric user id" })
  }
  return Effect.sync(() => readUid())
}

/**
 * Names the LaunchAgent plist.
 *
 * @param deps The services and process-wide values.
 * @returns The absolute plist path.
 */
const plistPathFor = (deps: Deps): string =>
  deps.path.join(deps.home, "Library", "LaunchAgents", `${jobLabel}.plist`)

/**
 * Unloads the job, tolerating the case where it was never loaded. Any other
 * failure is surfaced, because a job that stays loaded keeps running.
 *
 * @param deps The services and process-wide values.
 * @param uid The user id whose GUI domain holds the job.
 * @returns Nothing, or a ScheduleFailure.
 */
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

/**
 * Writes the plist and loads it. The job is booted out first so reinstalling at
 * a new time replaces the running job rather than colliding with it.
 *
 * @param deps The services and process-wide values.
 * @param time When the scan runs each day.
 * @param resolved The absolute paths the entry names.
 * @returns Nothing, or a ScheduleFailure.
 */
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

/**
 * Unloads the job and deletes its plist. An absent plist is already the desired
 * state, so uninstalling twice succeeds.
 *
 * @param deps The services and process-wide values.
 * @returns Nothing, or a ScheduleFailure.
 */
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

/**
 * Validates an hour and minute read from an installed entry or from a caller.
 *
 * @param source Where the time was read from, named in the failure reason.
 * @param candidate The hour and minute as read.
 * @returns The validated schedule time, or a ScheduleFailure.
 */
const readScheduleTime = (source: string, candidate: unknown): Effect.Effect<ScheduleTime, ScheduleFailure> =>
  decodeScheduleTime(candidate).pipe(
    Effect.catchTag(
      "ParseError",
      (error) => new ScheduleFailure({ reason: `unreadable schedule time in ${source}: ${error.message}` })
    )
  )

/**
 * Extracts the installed time from a LaunchAgent plist.
 *
 * @param plistPath The plist that was read, named in failure reasons.
 * @param document The plist's contents.
 * @returns The installed time, or a ScheduleFailure.
 */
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

/**
 * Reports the time the LaunchAgent is installed for.
 *
 * @param deps The services and process-wide values.
 * @returns The installed time, or none when no plist exists.
 */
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

/**
 * Quotes a value for `/bin/sh`, the shell cron runs a command under.
 *
 * @param value The text to quote.
 * @returns The value as a single shell word.
 */
const shellQuote = (value: string): string => `'${value.replaceAll("'", quoteEscape)}'`

/**
 * Escapes the percent sign, which cron turns into a newline before the shell
 * ever sees the command.
 *
 * @param value The command text to escape.
 * @returns The command text safe to place in a crontab line.
 */
const cronEscape = (value: string): string => value.replaceAll("%", "\\%")

/**
 * Renders the crontab block scrbddy owns. PATH is set inline on the command
 * rather than as a crontab assignment line, because a crontab assignment applies
 * to every entry below it and would silently change how a neighbour runs.
 *
 * @param deps The services and process-wide values.
 * @param time When the scan runs each day.
 * @param resolved The absolute paths the entry names.
 * @returns The three lines of the managed block.
 */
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

/**
 * Splits crontab text into lines, tolerating carriage returns.
 *
 * @param text The crontab contents.
 * @returns The lines, without their terminators.
 */
const splitLines = (text: string): readonly string[] =>
  text.length === 0 ? [] : text.replaceAll("\r\n", "\n").split("\n")

/**
 * Drops trailing blank lines so repeated installs do not accumulate them.
 *
 * @param lines The lines to trim.
 * @returns The lines with trailing blanks removed.
 */
const trimTrailingBlanks = (lines: readonly string[]): readonly string[] => {
  const kept = [...lines]
  while (kept.length > 0 && (kept[kept.length - 1] ?? "").trim().length === 0) {
    kept.pop()
  }
  return kept
}

/**
 * Locates the managed block. A begin delimiter with no matching end is refused
 * rather than guessed at, because guessing means deleting a neighbour's entries.
 *
 * @param lines The crontab lines.
 * @returns The block's delimiter indices, or none when no block is present.
 */
const locateBlock = (lines: readonly string[]): Effect.Effect<Option.Option<BlockRange>, ScheduleFailure> => {
  const begin = lines.findIndex((line) => line.trim() === blockBegin)
  if (begin === -1) {
    return Effect.succeed(Option.none())
  }
  const offset = lines.slice(begin + 1).findIndex((line) => line.trim() === blockEnd)
  if (offset === -1) {
    return new ScheduleFailure({
      reason: `the crontab has "${blockBegin}" with no matching "${blockEnd}"; repair it by hand before installing`
    })
  }
  return Effect.succeed(Option.some({ begin, end: begin + 1 + offset }))
}

/**
 * Removes the managed block, leaving every neighbouring entry untouched.
 *
 * @param lines The crontab lines.
 * @param range The block's delimiter indices.
 * @returns The lines outside the block.
 */
const withoutBlock = (lines: readonly string[], range: BlockRange): readonly string[] => [
  ...lines.slice(0, range.begin),
  ...lines.slice(range.end + 1)
]

/**
 * Reads the user crontab. A user with no crontab has an empty crontab, which is
 * the one nonzero exit that is not a failure.
 *
 * @param deps The services and process-wide values.
 * @returns The crontab contents, possibly empty.
 */
const readCrontab = (deps: Deps): Effect.Effect<string, ScheduleFailure> =>
  Effect.gen(function* () {
    const command = PlatformCommand.make("crontab", "-l")
    const outcome = yield* Effect.scoped(runProcess(deps.executor, "crontab -l", command))
    if (outcome.exitCode === 0) {
      return outcome.stdout
    }
    if (outcome.stderr.toLowerCase().includes("no crontab")) {
      return ""
    }
    return yield* Effect.fail(
      new ScheduleFailure({ reason: `crontab -l exited ${outcome.exitCode}: ${outcome.stderr}` })
    )
  })

/**
 * Replaces the user crontab with the given contents.
 *
 * @param deps The services and process-wide values.
 * @param content The complete crontab to install.
 * @returns Nothing, or a ScheduleFailure.
 */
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

/**
 * Rewrites the managed block in place, preserving every other crontab entry.
 *
 * @param deps The services and process-wide values.
 * @param time When the scan runs each day.
 * @param resolved The absolute paths the entry names.
 * @returns Nothing, or a ScheduleFailure.
 */
const installCron = (deps: Deps, time: ScheduleTime, resolved: Resolved) =>
  Effect.gen(function* () {
    yield* ensureLogDirectory(deps)
    const lines = splitLines(yield* readCrontab(deps))
    const located = yield* locateBlock(lines)
    const kept = Option.match(located, {
      onNone: () => lines,
      onSome: (range) => withoutBlock(lines, range)
    })
    const next = [...trimTrailingBlanks(kept), ...cronBlock(deps, time, resolved)]
    yield* writeCrontab(deps, `${next.join("\n")}\n`)
  })

/**
 * Removes the managed block. A crontab without one is left exactly as it is, so
 * uninstalling never creates an empty crontab for a user who had none.
 *
 * @param deps The services and process-wide values.
 * @returns Nothing, or a ScheduleFailure.
 */
const uninstallCron = (deps: Deps) =>
  Effect.gen(function* () {
    const lines = splitLines(yield* readCrontab(deps))
    const located = yield* locateBlock(lines)
    const remaining = Option.map(located, (range) => trimTrailingBlanks(withoutBlock(lines, range)))
    yield* Option.match(remaining, {
      onNone: () => Effect.void,
      onSome: (kept) => writeCrontab(deps, kept.length === 0 ? "" : `${kept.join("\n")}\n`)
    })
  })

/**
 * Extracts the installed time from the managed block's entry line.
 *
 * @param body The block's lines, between its delimiters.
 * @returns The installed time, or a ScheduleFailure.
 */
const parseCronTime = (body: readonly string[]): Effect.Effect<ScheduleTime, ScheduleFailure> => {
  const entry = body.find((line) => line.trim().length > 0 && !line.trim().startsWith("#"))
  const fields = entry === undefined ? [] : entry.trim().split(/\s+/)
  const minute = fields[0]
  const hour = fields[1]
  if (fields.length < 5 || minute === undefined || hour === undefined) {
    return new ScheduleFailure({ reason: "the crontab block holds no readable scrbddy entry" })
  }
  return readScheduleTime("the crontab block", { hour: Number(hour), minute: Number(minute) })
}

/**
 * Reports the time the crontab block is installed for.
 *
 * @param deps The services and process-wide values.
 * @returns The installed time, or none when no block is present.
 */
const statusCron = (deps: Deps): Effect.Effect<Option.Option<ScheduleTime>, ScheduleFailure> =>
  Effect.gen(function* () {
    const lines = splitLines(yield* readCrontab(deps))
    const located = yield* locateBlock(lines)
    return yield* Option.match(located, {
      onNone: (): Effect.Effect<Option.Option<ScheduleTime>, ScheduleFailure> =>
        Effect.succeed(Option.none()),
      onSome: (range): Effect.Effect<Option.Option<ScheduleTime>, ScheduleFailure> =>
        parseCronTime(lines.slice(range.begin + 1, range.end)).pipe(Effect.map(Option.some))
    })
  })

/**
 * The per-platform implementations. Keying the table by `platform` is what makes
 * the selection exhaustive: adding a supported platform to the domain fails to
 * compile until a backend exists for it.
 */
const backends: Record<Platform, {
  readonly install: typeof installLaunchd
  readonly uninstall: typeof uninstallLaunchd
  readonly status: typeof statusLaunchd
}> = {
  darwin: { install: installLaunchd, uninstall: uninstallLaunchd, status: statusLaunchd },
  linux: { install: installCron, uninstall: uninstallCron, status: statusCron }
}

/**
 * Reports which backend this platform uses. An unsupported platform is a failure
 * rather than a no-op, because a silently absent schedule reads downstream as an
 * installed one.
 *
 * @returns The platform, or a ScheduleFailure naming it.
 */
const requirePlatform = (): Effect.Effect<Platform, ScheduleFailure> =>
  Option.match(decodePlatform(process.platform), {
    onNone: (): Effect.Effect<Platform, ScheduleFailure> =>
      Effect.fail(new ScheduleFailure({ reason: `scrbddy does not schedule on ${process.platform}` })),
    onSome: (platform): Effect.Effect<Platform, ScheduleFailure> => Effect.succeed(platform)
  })

/**
 * Refuses to touch a schedule when the home directory is unknown, since every
 * path the entry names derives from it.
 *
 * @param deps The services and process-wide values.
 * @returns Nothing, or a ScheduleFailure.
 */
const requireHome = (deps: Deps) =>
  Effect.gen(function* () {
    if (deps.home.length === 0) {
      yield* Effect.fail(
        new ScheduleFailure({ reason: "HOME is not set, so the schedule's paths cannot be resolved" })
      )
    }
  })

/**
 * Installs the schedule through this platform's backend.
 *
 * @param deps The services and process-wide values.
 * @param at When the scan should run each day.
 * @returns Nothing, or the first failure encountered.
 */
const install = (deps: Deps, at: RequestedTime) =>
  Effect.gen(function* () {
    yield* requireHome(deps)
    const platform = yield* requirePlatform()
    const time = yield* readScheduleTime("the requested time", at)
    const resolved = yield* resolveAll(deps)
    yield* backends[platform].install(deps, time, resolved)
  })

/**
 * Removes the schedule through this platform's backend.
 *
 * @param deps The services and process-wide values.
 * @returns Nothing, or a ScheduleFailure.
 */
const uninstall = (deps: Deps) =>
  Effect.gen(function* () {
    yield* requireHome(deps)
    const platform = yield* requirePlatform()
    yield* backends[platform].uninstall(deps)
  })

/**
 * Reads the installed schedule through this platform's backend.
 *
 * @param deps The services and process-wide values.
 * @returns The installed time, or none when nothing is installed.
 */
const status = (deps: Deps) =>
  Effect.gen(function* () {
    yield* requireHome(deps)
    const platform = yield* requirePlatform()
    return yield* backends[platform].status(deps)
  })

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
