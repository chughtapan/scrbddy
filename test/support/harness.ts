/**
 * Building a layer against a throwaway environment, so no test reaches the real `$HOME`.
 *
 * CLAUDE.md makes that an invariant rather than a convention: a test that scans the
 * developer's actual `~/.claude` irreversibly redacts real transcripts. Routing every
 * build through `buildAt` makes the guarantee a property of one function instead of one
 * every author has to remember to write.
 */

import { FileSystem } from "@effect/platform"
import type { PlatformError } from "@effect/platform/Error"
import { ConfigProvider, Effect, Layer, type Context, type Scope } from "effect"

/** Environment variable every module resolves the user's home directory from. */
const HOME_VARIABLE = "HOME"

/** What a layer reads beyond `HOME`, for the callers that read nothing else. */
const NO_EXTRA_ENV: ReadonlyMap<string, string> = new Map()

/**
 * Creates a throwaway directory, removed when the enclosing test scope closes.
 *
 * @param prefix Names the directory, so a leaked one says which file made it.
 * @returns The absolute path of the temporary directory.
 */
export const temporaryDirectory = Effect.fn("temporaryDirectory")(function* (prefix: string) {
  const fs = yield* FileSystem.FileSystem
  return yield* fs.makeTempDirectoryScoped({ prefix })
})

/**
 * A configuration provider answering from a fixture map alone, so nothing a module
 * reads can fall through to the process environment.
 *
 * @param env The configuration to answer from.
 * @returns A provider over a copy of that map.
 */
const providerFor = (env: ReadonlyMap<string, string>): ConfigProvider.ConfigProvider =>
  ConfigProvider.fromMap(new Map(env))

/**
 * Builds a layer into the enclosing scope against a fixed configuration map, so every
 * environment variable a module reads is the fixture's rather than the process's. The
 * services stay alive until the test scope closes, which is what lets a database
 * connection be closed before its directory is removed.
 *
 * @param env The configuration the built layer resolves against.
 * @param target The layer to build.
 * @returns The built context.
 */
export const buildAt = <A, E, RIn>(
  env: ReadonlyMap<string, string>,
  target: Layer.Layer<A, E, RIn>
): Effect.Effect<Context.Context<A>, E, RIn | Scope.Scope> =>
  Layer.build(target).pipe(Effect.withConfigProvider(providerFor(env)))

/**
 * The configuration a layer built beneath a throwaway home resolves against.
 *
 * @param home The throwaway home directory.
 * @param extra Anything else the layer reads, `HOME` aside.
 * @returns The configuration map.
 */
export const homeEnv = (
  home: string,
  extra: ReadonlyMap<string, string> = NO_EXTRA_ENV
): ReadonlyMap<string, string> => {
  const merged = new Map(extra)
  merged.set(HOME_VARIABLE, home)
  return merged
}

/**
 * Runs an effect with `HOME` resolved to a throwaway directory. For the tests that
 * provide their layers inside the body rather than building them into the scope.
 *
 * @param home The throwaway home directory.
 * @param effect The effect to run against it.
 * @returns The same effect, reading its configuration from that home alone.
 */
export const withHome = <A, E, R>(
  home: string,
  effect: Effect.Effect<A, E, R>
): Effect.Effect<A, E, R> => Effect.withConfigProvider(effect, providerFor(homeEnv(home)))

/**
 * Builds a layer beneath a throwaway home directory created for it.
 *
 * @param prefix Names the throwaway home directory.
 * @param target The layer to build.
 * @param env Anything else the layer reads from configuration, `HOME` aside.
 * @returns The home directory and the built context.
 */
export const openAt = <A, E, RIn>(
  prefix: string,
  target: Layer.Layer<A, E, RIn>,
  env: ReadonlyMap<string, string> = NO_EXTRA_ENV
): Effect.Effect<
  { readonly home: string; readonly context: Context.Context<A> },
  E | PlatformError,
  RIn | FileSystem.FileSystem | Scope.Scope
> =>
  Effect.gen(function* () {
    const home = yield* temporaryDirectory(prefix)
    const context = yield* buildAt(homeEnv(home, env), target)
    return { context, home }
  }).pipe(Effect.withSpan("openAt"))
