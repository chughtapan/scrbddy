/**
 * Source registry tests. HOME resolves to a throwaway directory under the OS temp
 * dir, so detection walks a fixture tree and never the developer's own transcripts.
 */

import { FileSystem, Path } from "@effect/platform"
import type { PlatformError } from "@effect/platform/Error"
import { NodeContext } from "@effect/platform-node"
import { describe, expect, it } from "@effect/vitest"
import { ConfigProvider, Effect, FastCheck as fc } from "effect"
import type * as Scope from "effect/Scope"
import { SourceRegistry, sourceRegistryLive, sources } from "../src/Sources.js"
import type { Platform, Source } from "../src/domain/sources.js"

/** The environment variable the registry expands its tilde patterns against. */
const homeVariable = "HOME"

/** Prefix of the throwaway home each test runs against. */
const tempPrefix = "scrbddy-sources-"

/** Directory the fixture sources point at, relative to the throwaway home. */
const probeDirectory = ".probe"

/** Contents written to every fixture file. Nothing reads it. */
const fixtureBody = "line\n"

/** Extension the nested-glob fixtures use. */
const transcriptExtension = ".jsonl"

/** Registry id of the source whose real globs the nesting test exercises. */
const claudeSourceId = "claude"

/** Subdirectory of the Claude source that holds per-project transcripts. */
const claudeProjectsPath: readonly string[] = [".claude", "projects"]

/** Nested directories the transcript fixture is buried under. */
const nestedPath: readonly string[] = ["alpha", "beta"]

/** Transcript filenames the nesting test writes. */
const deepTranscript = "deep.jsonl"
const shallowTranscript = "shallow.jsonl"

/** A neighbouring file the `*.jsonl` filter must leave alone. */
const decoyFile = "notes.txt"

/** Directory the walker is denied access to. */
const lockedDirectory = "locked"

/** A file inside the locked directory, which must never surface. */
const lockedFile = "buried.txt"

/** A readable sibling of the locked directory. */
const visibleFile = "visible.txt"

/** A directory reached only through a symbolic link. */
const linkTargetDirectory = "elsewhere"

/** A file inside the link target, reachable only by following the link. */
const linkTargetFile = "offlimits.txt"

/** Name of the symbolic link pointing at a directory. */
const directoryLink = "shortcut"

/** Name of the symbolic link pointing at a regular file. */
const fileLink = "alias.txt"

/** Permissions that deny the owner every access to a directory. */
const noAccessMode = 0o000

/** Permissions that restore owner access so the fixture tree can be removed. */
const ownerOnlyMode = 0o700

/** Basename template for the files the walk property writes. */
const propertyFilePrefix = "seed-"

/**
 * Orders paths the way the registry does.
 *
 * @param left The first path.
 * @param right The second path.
 * @returns A negative number, zero, or a positive number in ascending order.
 */
const byLocale = (left: string, right: string): number => left.localeCompare(right)

/**
 * Reports whether a registry entry applies to the platform this process runs on.
 * The registry decides this from `process.platform`, which is not injectable, so
 * the expectation is derived the same way rather than pinned to one OS.
 *
 * @param source The registry entry to test.
 * @returns True when the source has no platform restriction or names this one.
 */
const appliesHere = (source: Source): boolean => {
  const platforms: readonly Platform[] | undefined = source.platforms
  if (platforms === undefined) {
    return true
  }
  return platforms.some((platform) => platform === process.platform)
}

/**
 * Builds a fixture source rooted under the throwaway home.
 *
 * @param id Identifier the fixture reports itself under.
 * @param paths Tilde-prefixed patterns the walker is asked to expand.
 * @returns A text-kind source over those patterns.
 */
const probeSource = (id: string, paths: readonly string[]): Source => ({
  id,
  label: id,
  kind: "text",
  paths
})

/**
 * Runs a test body against a live SourceRegistry whose HOME is a fresh temp
 * directory, removed when the test scope closes.
 *
 * @param body The test body, given the throwaway home it runs against.
 * @returns Whatever the body returns.
 */
const withRegistry = <A, E>(
  body: (
    home: string
  ) => Effect.Effect<A, E, SourceRegistry | FileSystem.FileSystem | Path.Path | Scope.Scope>
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const home = yield* fs.makeTempDirectoryScoped({ prefix: tempPrefix })
    return yield* Effect.provide(body(home), sourceRegistryLive).pipe(
      Effect.withConfigProvider(ConfigProvider.fromMap(new Map([[homeVariable, home]])))
    )
  }).pipe(Effect.provide(NodeContext.layer))

/**
 * Resolves the named registry entry. Filtering rather than indexing keeps the
 * lookup total, and the length assertion is what proves the id still exists.
 *
 * @param id The registry id to resolve.
 * @returns The files the registry entry expands to.
 */
const resolveRegistered = (id: string) =>
  Effect.gen(function* () {
    const registry = yield* SourceRegistry
    const matched = sources.filter((source) => source.id === id)
    expect(matched).toHaveLength(1)
    const groups = yield* Effect.forEach(matched, (source) => registry.resolve(source), {
      concurrency: 1
    })
    return groups.flat()
  })

/**
 * Writes one fixture transcript at a depth derived from its seed.
 *
 * @param fs The platform FileSystem service.
 * @param path The platform Path service.
 * @param root The directory the recursive pattern is rooted at.
 * @param seed The value naming the file and choosing its depth.
 * @returns The absolute path written.
 */
const writeSeedFile = (
  fs: FileSystem.FileSystem,
  path: Path.Path,
  root: string,
  seed: number
): Effect.Effect<string, PlatformError> =>
  Effect.gen(function* () {
    const directory = path.join(root, ...nestedPath.slice(0, seed % (nestedPath.length + 1)))
    yield* fs.makeDirectory(directory, { recursive: true })
    const file = path.join(directory, `${propertyFilePrefix}${seed}${transcriptExtension}`)
    yield* fs.writeFileString(file, fixtureBody)
    return file
  })

describe("Sources", () => {
  it("restricts platform-conditional entries to the platforms they name", () => {
    const restricted = sources.filter((source) => source.platforms !== undefined)
    fc.assert(
      fc.property(fc.constantFrom(...restricted), (source) => {
        const platforms = source.platforms ?? []
        expect(platforms).not.toHaveLength(0)
        expect(appliesHere(source)).toBe(platforms.some((name) => name === process.platform))
      })
    )
  })

  it.scoped("omits wrong-platform sources from detection instead of reporting them absent", () =>
    withRegistry(() =>
      Effect.gen(function* () {
        const registry = yield* SourceRegistry
        const detected = yield* registry.detect()
        const detectedIds = detected.map((entry) => entry.source.id)
        const restricted = sources.filter((source) => source.platforms !== undefined)
        const excluded = restricted.filter((source) => !appliesHere(source)).map((source) => source.id)
        const included = restricted.filter(appliesHere).map((source) => source.id)
        expect(excluded.length).toBeGreaterThan(0)
        expect(included.length).toBeGreaterThan(0)
        for (const id of excluded) {
          expect(detectedIds).not.toContain(id)
        }
        for (const id of included) {
          expect(detectedIds).toContain(id)
        }
        expect(detectedIds).toEqual(sources.filter(appliesHere).map((source) => source.id))
      })
    ))

  it.scoped("expands a nested glob to files at every depth and skips other extensions", () =>
    withRegistry((home) =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem
        const path = yield* Path.Path
        const projects = path.join(home, ...claudeProjectsPath)
        const nested = path.join(projects, ...nestedPath)
        yield* fs.makeDirectory(nested, { recursive: true })
        const deep = path.join(nested, deepTranscript)
        const shallow = path.join(projects, shallowTranscript)
        yield* fs.writeFileString(deep, fixtureBody)
        yield* fs.writeFileString(shallow, fixtureBody)
        yield* fs.writeFileString(path.join(nested, decoyFile), fixtureBody)
        const resolved = yield* resolveRegistered(claudeSourceId)
        expect(resolved).toEqual([deep, shallow].sort(byLocale))
      })
    ))

  it.scoped("reports a source present once one of its patterns matches a file", () =>
    withRegistry((home) =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem
        const path = yield* Path.Path
        const projects = path.join(home, ...claudeProjectsPath)
        yield* fs.makeDirectory(projects, { recursive: true })
        const registry = yield* SourceRegistry
        const before = yield* registry.detect()
        expect(before.filter((entry) => entry.source.id === claudeSourceId && entry.present)).toHaveLength(0)
        yield* fs.writeFileString(path.join(projects, shallowTranscript), fixtureBody)
        const after = yield* registry.detect()
        expect(after.filter((entry) => entry.source.id === claudeSourceId && entry.present)).toHaveLength(1)
      })
    ))

  it.scoped("yields an empty list for an unreadable directory instead of failing", () =>
    withRegistry((home) =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem
        const path = yield* Path.Path
        const root = path.join(home, probeDirectory)
        const locked = path.join(root, lockedDirectory)
        yield* fs.makeDirectory(locked, { recursive: true })
        yield* fs.writeFileString(path.join(locked, lockedFile), fixtureBody)
        const visible = path.join(root, visibleFile)
        yield* fs.writeFileString(visible, fixtureBody)
        yield* Effect.acquireRelease(fs.chmod(locked, noAccessMode), () =>
          fs.chmod(locked, ownerOnlyMode).pipe(
            Effect.catchTags({
              BadArgument: () => Effect.void,
              SystemError: () => Effect.void
            })
          ))
        const registry = yield* SourceRegistry
        const resolved = yield* registry.resolve(
          probeSource(lockedDirectory, [`~/${probeDirectory}/**`])
        )
        expect(resolved).toEqual([visible])
      })
    ))

  it.scoped("treats a path that is not a directory as contributing nothing", () =>
    withRegistry((home) =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem
        const path = yield* Path.Path
        yield* fs.writeFileString(path.join(home, probeDirectory), fixtureBody)
        const registry = yield* SourceRegistry
        const resolved = yield* registry.resolve(
          probeSource(probeDirectory, [`~/${probeDirectory}/**`])
        )
        expect(resolved).toHaveLength(0)
      })
    ))

  it.scoped("keeps a symlinked file but does not walk through a symlinked directory", () =>
    withRegistry((home) =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem
        const path = yield* Path.Path
        const root = path.join(home, probeDirectory)
        const elsewhere = path.join(home, linkTargetDirectory)
        yield* fs.makeDirectory(root, { recursive: true })
        yield* fs.makeDirectory(elsewhere, { recursive: true })
        const hidden = path.join(elsewhere, linkTargetFile)
        yield* fs.writeFileString(hidden, fixtureBody)
        yield* fs.symlink(elsewhere, path.join(root, directoryLink))
        const alias = path.join(root, fileLink)
        yield* fs.symlink(hidden, alias)
        const registry = yield* SourceRegistry
        const resolved = yield* registry.resolve(
          probeSource(directoryLink, [`~/${probeDirectory}/**`])
        )
        expect(resolved).toEqual([alias])
      })
    ))

  it.scoped("deduplicates files matched by more than one pattern", () =>
    withRegistry((home) =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem
        const path = yield* Path.Path
        const root = path.join(home, probeDirectory)
        yield* fs.makeDirectory(root, { recursive: true })
        const only = path.join(root, visibleFile)
        yield* fs.writeFileString(only, fixtureBody)
        const registry = yield* SourceRegistry
        const resolved = yield* registry.resolve(
          probeSource(probeDirectory, [
            `~/${probeDirectory}/**`,
            `~/${probeDirectory}/*`,
            `~/${probeDirectory}/${visibleFile}`
          ])
        )
        expect(resolved).toEqual([only])
      })
    ))

  it.scoped.prop(
    "returns exactly the files written beneath a recursive pattern, sorted and distinct",
    { seeds: fc.uniqueArray(fc.integer({ min: 0, max: 999 }), { maxLength: 6 }) },
    ({ seeds }) =>
      withRegistry((home) =>
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem
          const path = yield* Path.Path
          const root = path.join(home, probeDirectory)
          yield* fs.makeDirectory(root, { recursive: true })
          const written = yield* Effect.forEach(
            seeds,
            (seed) => writeSeedFile(fs, path, root, seed),
            { concurrency: 1 }
          )
          const registry = yield* SourceRegistry
          const resolved = yield* registry.resolve(
            probeSource(probeDirectory, [`~/${probeDirectory}/**/*${transcriptExtension}`])
          )
          expect(resolved).toEqual([...written].sort(byLocale))
        })
      ),
    { fastCheck: { numRuns: 25 } }
  )
})
