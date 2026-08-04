/**
 * Platform-conditional source registry and filesystem detection. Expands the
 * registry's tilde-prefixed globs, walks them through the platform FileSystem,
 * and reports which sources are present on this machine.
 */

import { FileSystem, Path } from "@effect/platform"
import { Config, Context, Effect, Layer } from "effect"
import type { DetectedSource, Source } from "./domain/sources.js"

/**
 * The full source registry. A source carrying `platforms` is visible only on
 * those platforms; one without it applies to every supported platform.
 */
export const sources: readonly Source[] = [
  {
    id: "claude",
    label: "Claude Code",
    kind: "jsonl",
    paths: ["~/.claude/projects/**/*.jsonl", "~/.claude/history.jsonl"]
  },
  {
    id: "claude-shell",
    label: "Claude Code shell snapshots",
    kind: "text",
    paths: ["~/.claude/shell-snapshots/**"]
  },
  {
    id: "codex",
    label: "Codex",
    kind: "jsonl",
    paths: [
      "~/.codex/sessions/**/*.jsonl",
      "~/.codex/archived_sessions/**/*.jsonl",
      "~/.codex/history.jsonl",
      "~/.codex/session_index.jsonl"
    ]
  },
  {
    id: "codex-shell",
    label: "Codex shell snapshots",
    kind: "text",
    paths: ["~/.codex/shell_snapshots/**"]
  },
  {
    id: "cursor",
    label: "Cursor",
    kind: "text",
    paths: ["~/.cursor/projects/**", "~/.cursor/ai-tracking/**"]
  },
  {
    id: "cursor-linux",
    label: "Cursor workspace storage",
    kind: "text",
    paths: ["~/.config/Cursor/User/workspaceStorage/**"],
    platforms: ["linux"]
  },
  {
    id: "opencode",
    label: "OpenCode",
    kind: "jsonl",
    paths: ["~/.local/share/opencode/**", "~/.config/opencode/**"]
  },
  {
    id: "copilot",
    label: "GitHub Copilot CLI",
    kind: "jsonl",
    paths: ["~/.copilot/**"]
  },
  {
    id: "aider",
    label: "Aider",
    kind: "text",
    paths: ["~/.aider.chat.history.md", "~/.aider.input.history"]
  },
  {
    id: "gemini",
    label: "Gemini CLI",
    kind: "jsonl",
    paths: ["~/.gemini/tmp/**"]
  },
  {
    id: "zsh",
    label: "zsh history",
    kind: "text",
    paths: ["~/.zsh_history"]
  },
  {
    id: "zsh-sessions",
    label: "zsh per-session history",
    kind: "text",
    paths: ["~/.zsh_sessions/*.history"],
    platforms: ["darwin"]
  },
  {
    id: "bash",
    label: "bash history",
    kind: "text",
    paths: ["~/.bash_history", "~/.sh_history"]
  },
  {
    id: "fish",
    label: "fish history",
    kind: "text",
    paths: ["~/.local/share/fish/fish_history"]
  },
  {
    id: "repl",
    label: "REPL histories",
    kind: "text",
    paths: [
      "~/.python_history",
      "~/.node_repl_history",
      "~/.psql_history",
      "~/.sqlite_history",
      "~/.mysql_history",
      "~/.irb_history"
    ]
  }
]

/**
 * Detection of the sources present on this machine.
 *
 * `detect` omits wrong-platform sources entirely rather than reporting them as
 * absent. Neither method fails: an unreadable directory contributes no files.
 */
export class SourceRegistry extends Context.Tag("SourceRegistry")<
  SourceRegistry,
  {
    readonly detect: () => Effect.Effect<readonly DetectedSource[]>
    readonly resolve: (source: Source) => Effect.Effect<readonly string[]>
  }
>() {}

/** Directory levels a `**` pattern descends, bounding a pathologically deep tree. */
const maxWalkDepth = 24

/**
 * Stat fan-out within one directory. Recursion into subdirectories stays
 * sequential, so this is also the ceiling on descriptors held at once.
 */
const statConcurrency = 8

/** Shared empty result, returned wherever a path contributes nothing. */
const noPaths: readonly string[] = []

/** How a directory entry is treated by the walker. */
type EntryKind = "file" | "directory" | "other"

/** A directory entry paired with the treatment the walker gives it. */
interface ClassifiedEntry {
  readonly target: string
  readonly kind: EntryKind
}

/**
 * A registry path after tilde expansion, reduced to the two shapes the walker
 * understands: an exact path, or a directory scanned to `depth` levels keeping
 * files that end in `suffix`.
 */
type PathPattern =
  | { readonly _tag: "Literal"; readonly path: string }
  | { readonly _tag: "Walk"; readonly root: string; readonly suffix: string; readonly depth: number }

/**
 * The home directory the registry's tilde-prefixed patterns resolve against.
 * An unset `HOME` yields an empty string, which expands to paths that do not
 * exist, so detection reports every source as absent rather than failing.
 */
const homeDirectory: Effect.Effect<string> = Effect.orElseSucceed(
  Config.string("HOME"),
  () => ""
)

/**
 * Rewrites a leading `~/` to the home directory, leaving other patterns alone.
 *
 * @param path The platform Path service.
 * @param home The absolute home directory.
 * @param pattern A registry path pattern.
 * @returns The pattern with its tilde resolved.
 */
const expandHome = (path: Path.Path, home: string, pattern: string): string => {
  if (pattern.startsWith("~/")) {
    return path.join(home, pattern.slice(2))
  }
  return pattern
}

/**
 * Reduces an expanded pattern to a walker instruction. The registry uses three
 * literal forms: an exact path, a trailing `**` that recurses, and a trailing
 * `*.ext` that filters by extension at whatever depth the pattern reaches.
 *
 * @param expanded A pattern whose tilde is already resolved.
 * @returns The instruction describing which paths the pattern selects.
 */
const parsePattern = (expanded: string): PathPattern => {
  const segments = expanded.split("/")
  const wildcardIndex = segments.findIndex((segment) => segment.includes("*"))
  if (wildcardIndex === -1) {
    return { _tag: "Literal", path: expanded }
  }
  const rest = segments.slice(wildcardIndex)
  const last = rest[rest.length - 1] ?? ""
  return {
    _tag: "Walk",
    root: segments.slice(0, wildcardIndex).join("/"),
    suffix: last.startsWith("*.") ? last.slice(1) : "",
    depth: rest.includes("**") ? maxWalkDepth : 0
  }
}

/**
 * Maps a stat file type onto the walker's three-way treatment.
 *
 * @param type The file type reported by the platform FileSystem.
 * @returns Whether the entry is a file, a directory, or neither.
 */
const entryKindOf = (type: FileSystem.File.Type): EntryKind => {
  if (type === "File") {
    return "file"
  }
  if (type === "Directory") {
    return "directory"
  }
  return "other"
}

/**
 * Stats one path. A path that cannot be stat'd is treated as neither a file nor
 * a directory, so detection stays total.
 *
 * @param fs The platform FileSystem service.
 * @param target An absolute path.
 * @returns The treatment the path's stat implies.
 */
const statKind = (fs: FileSystem.FileSystem, target: string): Effect.Effect<EntryKind> =>
  fs.stat(target).pipe(
    Effect.map((info) => entryKindOf(info.type)),
    Effect.catchTags({
      BadArgument: () => Effect.succeed<EntryKind>("other"),
      SystemError: () => Effect.succeed<EntryKind>("other")
    })
  )

/**
 * Reports whether a path is a symbolic link. `readLink` succeeds only on a
 * symlink, so its failure is the negative answer rather than an error.
 *
 * @param fs The platform FileSystem service.
 * @param target An absolute path.
 * @returns True when the path itself is a symbolic link.
 */
const isSymlink = (fs: FileSystem.FileSystem, target: string): Effect.Effect<boolean> =>
  fs.readLink(target).pipe(
    Effect.as(true),
    Effect.catchTags({
      BadArgument: () => Effect.succeed(false),
      SystemError: () => Effect.succeed(false)
    })
  )

/**
 * Decides how one directory entry is treated. A symlinked directory is demoted
 * so the walk neither cycles through it nor escapes the pattern's root; a
 * symlinked file is kept, because the redactor refuses it loudly and a silent
 * drop here would render it clean in `status` instead.
 *
 * @param fs The platform FileSystem service.
 * @param target An absolute path.
 * @returns The path with the treatment the walker gives it.
 */
const classifyEntry = (
  fs: FileSystem.FileSystem,
  target: string
): Effect.Effect<ClassifiedEntry> =>
  Effect.gen(function* () {
    const stated = yield* statKind(fs, target)
    if (stated !== "directory") {
      return { target, kind: stated }
    }
    const linked = yield* isSymlink(fs, target)
    const kind: EntryKind = linked ? "other" : "directory"
    return { target, kind }
  })

/**
 * Lists one directory, yielding nothing when it cannot be read. Isolating the
 * failure here keeps one unreadable subdirectory from discarding a whole source.
 *
 * @param fs The platform FileSystem service.
 * @param target An absolute directory path.
 * @returns The entry names, or an empty list when the directory is unreadable.
 */
const readDirectorySafely = (
  fs: FileSystem.FileSystem,
  target: string
): Effect.Effect<readonly string[]> =>
  fs.readDirectory(target).pipe(
    Effect.catchTags({
      BadArgument: () => Effect.succeed(noPaths),
      SystemError: () => Effect.succeed(noPaths)
    })
  )

/**
 * Selects an exact path, keeping it only when it is a regular file.
 *
 * @param fs The platform FileSystem service.
 * @param target An absolute path.
 * @returns A single-element list, or an empty one.
 */
const literalFile = (
  fs: FileSystem.FileSystem,
  target: string
): Effect.Effect<readonly string[]> =>
  classifyEntry(fs, target).pipe(
    Effect.map((entry) => (entry.kind === "file" ? [entry.target] : noPaths))
  )

/**
 * Collects files under a directory, descending at most `depth` further levels.
 * The depth bound is what makes a symlinked directory cycle terminate.
 *
 * @param fs The platform FileSystem service.
 * @param path The platform Path service.
 * @param root An absolute directory path.
 * @param suffix An extension such as `.jsonl`, or an empty string for any file.
 * @param depth Remaining levels to descend below `root`.
 * @returns The matching absolute file paths.
 */
const walkDirectory = (
  fs: FileSystem.FileSystem,
  path: Path.Path,
  root: string,
  suffix: string,
  depth: number
): Effect.Effect<readonly string[]> =>
  Effect.gen(function* () {
    const entries = yield* readDirectorySafely(fs, root)
    const classified = yield* Effect.forEach(
      entries,
      (entry) => classifyEntry(fs, path.join(root, entry)),
      { concurrency: statConcurrency }
    )
    const files = classified
      .filter((entry) => entry.kind === "file" && entry.target.endsWith(suffix))
      .map((entry) => entry.target)
    if (depth <= 0) {
      return files
    }
    const directories = classified
      .filter((entry) => entry.kind === "directory")
      .map((entry) => entry.target)
    const nested = yield* Effect.forEach(
      directories,
      (directory) => walkDirectory(fs, path, directory, suffix, depth - 1),
      { concurrency: 1 }
    )
    return [...files, ...nested.flat()]
  })

/**
 * Expands one parsed pattern into the files it selects.
 *
 * @param fs The platform FileSystem service.
 * @param path The platform Path service.
 * @param pattern The walker instruction for one registry path.
 * @returns The matching absolute file paths.
 */
const collectPattern = (
  fs: FileSystem.FileSystem,
  path: Path.Path,
  pattern: PathPattern
): Effect.Effect<readonly string[]> => {
  if (pattern._tag === "Literal") {
    return literalFile(fs, pattern.path)
  }
  return walkDirectory(fs, path, pattern.root, pattern.suffix, pattern.depth)
}

/**
 * Expands every pattern of one source. Results are deduplicated and sorted so
 * overlapping globs cannot queue the same file twice.
 *
 * @param fs The platform FileSystem service.
 * @param path The platform Path service.
 * @param home The absolute home directory.
 * @param source The source to expand.
 * @returns The distinct absolute file paths belonging to the source.
 */
const resolveSource = (
  fs: FileSystem.FileSystem,
  path: Path.Path,
  home: string,
  source: Source
): Effect.Effect<readonly string[]> =>
  Effect.forEach(
    source.paths,
    (pattern) => collectPattern(fs, path, parsePattern(expandHome(path, home, pattern))),
    { concurrency: 1 }
  ).pipe(
    Effect.map((groups) =>
      Array.from(new Set(groups.flat())).sort((left, right) => left.localeCompare(right))
    )
  )

/**
 * Reports whether a source applies to the platform this process runs on.
 *
 * @param source The registry entry to test.
 * @returns True when the source has no platform restriction or names this one.
 */
const supportsCurrentPlatform = (source: Source): boolean => {
  const platforms = source.platforms
  if (platforms === undefined) {
    return true
  }
  return platforms.some((platform) => platform === process.platform)
}

/**
 * Resolves every source that applies to this platform. Wrong-platform sources
 * are absent from the result rather than reported as missing.
 *
 * @param fs The platform FileSystem service.
 * @param path The platform Path service.
 * @param home The absolute home directory.
 * @returns One entry per applicable source, with its files and presence.
 */
const detectSources = (
  fs: FileSystem.FileSystem,
  path: Path.Path,
  home: string
): Effect.Effect<readonly DetectedSource[]> =>
  Effect.forEach(
    sources.filter(supportsCurrentPlatform),
    (source) =>
      resolveSource(fs, path, home, source).pipe(
        Effect.map((files) => ({ source, files, present: files.length > 0 }))
      ),
    { concurrency: 1 }
  )

/** The live registry, reading the filesystem through the platform services. */
export const sourceRegistryLive: Layer.Layer<
  SourceRegistry,
  never,
  FileSystem.FileSystem | Path.Path
> = Layer.effect(
  SourceRegistry,
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const home = yield* homeDirectory
    return {
      detect: () => detectSources(fs, path, home),
      resolve: (source: Source) => resolveSource(fs, path, home, source)
    }
  })
).pipe(Layer.withSpan("sourceRegistryLive"))
