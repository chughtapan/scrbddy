/**
 * Encrypted storage for the secrets redaction removes, so a redaction can be undone.
 *
 * The key never lives beside the ciphertext. On darwin it is a login-keychain item; on
 * linux it is a 0600 file under the XDG state directory, deliberately not under
 * `~/.scrbddy/`, which is the directory people archive and sync. A key travelling with
 * the database would make this obfuscation rather than encryption.
 *
 * Keys are per epoch rather than one long-lived key. Expiry destroys an epoch's key,
 * which erases every secret sealed under it — including copies already carried into a
 * backup, and including ciphertext still sitting in SQLite's freelist or write-ahead log
 * after a DELETE. Row deletion alone cannot make that claim.
 */

import { Command as PlatformCommand, CommandExecutor, FileSystem, Path } from "@effect/platform"
import { Config, Context, Duration, Effect, Layer, Option, Ref, Stream } from "effect"
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  timingSafeEqual
} from "node:crypto"
import { VaultUnavailable } from "./domain/errors.js"

/** Which store the key came from. Rendered by `status`, because they differ in strength. */
export type VaultBackend = "keychain" | "file"

/** A secret at rest, plus what is needed to open it again. */
export interface Sealed {
  readonly ciphertext: Uint8Array
  readonly iv: Uint8Array
  readonly tag: Uint8Array
  readonly keyId: string
  readonly keyFingerprint: string
}

/** What a seal or open is bound to. Mismatched context fails the open. */
export interface SealContext {
  readonly token: string
  readonly path: string
  readonly rule: string
}

const CIPHER = "aes-256-gcm"
const KEY_BYTES = 32
const IV_BYTES = 12
const FINGERPRINT_LENGTH = 16
const EPOCH_DAYS = 30
const MILLISECONDS_PER_DAY = 86_400_000
const KEYCHAIN_SERVICE = "scrbddy"
const STATE_SUBDIRECTORY = ".local/state/scrbddy"
const KEY_FILE_MODE = 0o600
const KEY_DIRECTORY_MODE = 0o700
const HOME_VARIABLE = "HOME"

/**
 * Environment variable naming the key store, overriding the platform default.
 *
 * A machine with no login session has no keychain to prompt against, and a test must
 * never create a real keychain item; both need the file backend on darwin. Accepts
 * `keychain` or `file`; anything else is refused rather than quietly ignored, because
 * silently falling back would put keys somewhere the user did not choose.
 */
const BACKEND_VARIABLE = "SCRBDDY_VAULT_BACKEND"

/** The key store the environment names, when it names one. */
const backendOverride = Config.option(Config.literal("keychain", "file")(BACKEND_VARIABLE))

/**
 * The key store a platform uses when nothing overrides it.
 *
 * @returns The login keychain on darwin, a key file elsewhere.
 */
const defaultBackend = (): VaultBackend => (process.platform === "darwin" ? "keychain" : "file")

/**
 * How long a keychain call may take before it counts as unavailable.
 *
 * `security` renders a GUI prompt when an item's access control does not match the
 * calling binary, and blocks until someone clicks it. A scheduled run holds the scan
 * lock while it waits, so an unbounded call turns one stale prompt into a tool that
 * never runs again.
 */
const KEYCHAIN_TIMEOUT = Duration.seconds(5)

/**
 * Identifies the retention window a key belongs to.
 *
 * @param nowMs Current wall-clock milliseconds.
 * @returns The epoch identifier.
 */
const epochFor = (nowMs: number): string =>
  `e${Math.floor(nowMs / MILLISECONDS_PER_DAY / EPOCH_DAYS)}`

/**
 * The keychain account name and key filename for an epoch.
 *
 * @param keyId The epoch identifier.
 * @returns The keychain account name.
 */
const accountFor = (keyId: string): string => `vault-key-${keyId}`

/**
 * Fingerprints a key so a row can report whether its key still exists without attempting
 * a decrypt. Distinguishes "expired, epoch destroyed" from "key missing" in `rollback
 * --list`.
 *
 * Exported so a test's in-memory key store produces the same digest this one does,
 * rather than transcribing the recipe and drifting from it.
 *
 * @param key The raw key bytes.
 * @returns A truncated hex digest.
 */
export const fingerprint = (key: Uint8Array): string =>
  createHash("sha256").update(key).digest("hex").slice(0, FINGERPRINT_LENGTH)

/**
 * Binds ciphertext to the row it belongs to, so a mismatched pairing fails to open.
 *
 * Exported so a test's in-memory key store binds through this function rather than a
 * copy of it. A copy stays self-consistent when the format here changes, and the drift
 * is invisible until a real seal cannot be opened.
 *
 * @param context What the seal is bound to.
 * @param keyId The epoch identifier.
 * @returns The associated data bytes.
 */
export const associatedData = (context: SealContext, keyId: string): Uint8Array =>
  new TextEncoder().encode(`${context.token}|${context.path}|${context.rule}|${keyId}`)

/**
 * Runs a keychain command, bounded by a timeout.
 *
 * @param executor The platform command executor.
 * @param command The command to run.
 * @returns Exit code and stdout, or none when the call timed out.
 */
const runKeychain = (
  executor: CommandExecutor.CommandExecutor,
  command: PlatformCommand.Command
): Effect.Effect<Option.Option<{ readonly exitCode: number; readonly stdout: string }>> =>
  Effect.scoped(
    Effect.gen(function* () {
      const child = yield* executor.start(command)
      // Both streams are drained while the process runs. An unread pipe fills at 64 KiB
      // and stalls the writer, so leaving stderr unread would hang a `security` call that
      // logged more than that. Its content is discarded; only the exit code is consulted.
      const [stdout, code] = yield* Effect.all(
        [
          Stream.runFold(Stream.decodeText(child.stdout), "", (text, chunk) => `${text}${chunk}`),
          Stream.runDrain(child.stderr),
          child.exitCode
        ],
        { concurrency: 3 }
      ).pipe(Effect.map(([out, , exit]) => [out, exit] as const))
      return { exitCode: Number(code), stdout }
    })
  ).pipe(
    Effect.timeoutOption(KEYCHAIN_TIMEOUT),
    Effect.catchAll(() => Effect.succeed(Option.none()))
  )

/** Reads an epoch key from the login keychain, or none when the item does not exist. */
const readKeychainKey = Effect.fn("Vault.readKeychainKey")(function* (
  executor: CommandExecutor.CommandExecutor,
  keyId: string
) {
  const outcome = yield* runKeychain(
    executor,
    PlatformCommand.make(
      "security",
      "find-generic-password",
      "-s",
      KEYCHAIN_SERVICE,
      "-a",
      accountFor(keyId),
      "-w"
    )
  )
  if (Option.isNone(outcome) || outcome.value.exitCode !== 0) {
    return Option.none<Uint8Array>()
  }
  const hex = outcome.value.stdout.trim()
  return hex.length === KEY_BYTES * 2
    ? Option.some(Uint8Array.from(Buffer.from(hex, "hex")))
    : Option.none<Uint8Array>()
})

/**
 * Creates an epoch key in the login keychain.
 *
 * `-A` grants every application access rather than binding the item to the calling
 * binary. A path-bound ACL breaks on every `nvm install`, turning the schedule into a
 * blocked prompt, and it defends against an adversary the threat model already concedes:
 * anyone running as this user can read `~/.aws/credentials` anyway.
 */
const writeKeychainKey = Effect.fn("Vault.writeKeychainKey")(function* (
  executor: CommandExecutor.CommandExecutor,
  keyId: string,
  key: Uint8Array
) {
  const outcome = yield* runKeychain(
    executor,
    PlatformCommand.make(
      "security",
      "add-generic-password",
      "-s",
      KEYCHAIN_SERVICE,
      "-a",
      accountFor(keyId),
      "-w",
      Buffer.from(key).toString("hex"),
      "-A",
      "-U"
    )
  )
  return Option.isSome(outcome) && outcome.value.exitCode === 0
})

/** Removes an epoch key from the login keychain, erasing everything sealed under it. */
const deleteKeychainKey = Effect.fn("Vault.deleteKeychainKey")(function* (
  executor: CommandExecutor.CommandExecutor,
  keyId: string
) {
  yield* runKeychain(
    executor,
    PlatformCommand.make(
      "security",
      "delete-generic-password",
      "-s",
      KEYCHAIN_SERVICE,
      "-a",
      accountFor(keyId)
    )
  )
})

/**
 * The key file for an epoch, outside the state directory that gets archived.
 *
 * @param path The platform path service.
 * @param home The user's home directory.
 * @param keyId The epoch identifier.
 * @returns The absolute key path.
 */
const keyFilePath = (path: Path.Path, home: string, keyId: string): string =>
  path.join(home, STATE_SUBDIRECTORY, `${accountFor(keyId)}.key`)

/** Reads an epoch key from disk, or none when absent or the wrong length. */
const readFileKey = Effect.fn("Vault.readFileKey")(function* (
  fs: FileSystem.FileSystem,
  path: Path.Path,
  home: string,
  keyId: string
) {
  const target = keyFilePath(path, home, keyId)
  return yield* fs.readFile(target).pipe(
    Effect.map((bytes) =>
      bytes.length === KEY_BYTES ? Option.some(bytes) : Option.none<Uint8Array>()
    ),
    Effect.catchTags({
      BadArgument: () => Effect.succeed(Option.none<Uint8Array>()),
      SystemError: () => Effect.succeed(Option.none<Uint8Array>())
    })
  )
})

/** Writes an epoch key to disk at 0600 inside a 0700 directory. */
const writeFileKey = Effect.fn("Vault.writeFileKey")(function* (
  fs: FileSystem.FileSystem,
  path: Path.Path,
  home: string,
  keyId: string,
  key: Uint8Array
) {
  const target = keyFilePath(path, home, keyId)
  const directory = path.dirname(target)
  return yield* Effect.gen(function* () {
    yield* fs.makeDirectory(directory, { recursive: true, mode: KEY_DIRECTORY_MODE })
    yield* fs.chmod(directory, KEY_DIRECTORY_MODE)
    yield* fs.writeFile(target, key, { flag: "wx", mode: KEY_FILE_MODE })
    yield* fs.chmod(target, KEY_FILE_MODE)
    return true
  }).pipe(
    Effect.catchTags({
      BadArgument: () => Effect.succeed(false),
      SystemError: () => Effect.succeed(false)
    })
  )
})

/** Removes an epoch key file, erasing everything sealed under it. */
const deleteFileKey = Effect.fn("Vault.deleteFileKey")(function* (
  fs: FileSystem.FileSystem,
  path: Path.Path,
  home: string,
  keyId: string
) {
  const target = keyFilePath(path, home, keyId)
  yield* fs.remove(target).pipe(
    Effect.catchTags({
      BadArgument: () => Effect.void,
      SystemError: () => Effect.void
    })
  )
})

/**
 * Seals and opens the secrets behind redactions.
 *
 * A key is minted on first use in an epoch and reused for that window. `probe` exists so
 * a run can establish once, before touching any file, that sealing will work; redaction
 * refuses the whole run rather than producing edits it cannot undo.
 */
export class Vault extends Context.Tag("Vault")<
  Vault,
  {
    readonly probe: () => Effect.Effect<VaultBackend, VaultUnavailable>
    readonly currentEpoch: () => Effect.Effect<string>
    readonly seal: (
      secret: string,
      context: SealContext
    ) => Effect.Effect<Sealed, VaultUnavailable>
    readonly open: (
      sealed: Sealed,
      context: SealContext
    ) => Effect.Effect<Option.Option<string>, VaultUnavailable>
    readonly hasKey: (keyId: string, keyFingerprint: string) => Effect.Effect<boolean>
    readonly destroyEpoch: (keyId: string) => Effect.Effect<void>
  }
>() {}

/**
 * The live vault. Backend is chosen by platform: the login keychain on darwin, a 0600
 * file elsewhere, unless `SCRBDDY_VAULT_BACKEND` names one.
 *
 * `secret-tool` is deliberately not used on linux. It speaks D-Bus, and the crontab line
 * this project installs carries only `PATH`, so every scheduled run would fail to reach
 * the session bus.
 */
export const vaultLive: Layer.Layer<
  Vault,
  never,
  CommandExecutor.CommandExecutor | FileSystem.FileSystem | Path.Path
> = Layer.effect(
  Vault,
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const executor = yield* CommandExecutor.CommandExecutor
    const home = yield* Effect.orDie(Config.string(HOME_VARIABLE))
    const backend: VaultBackend = Option.getOrElse(
      yield* Effect.orDie(backendOverride),
      defaultBackend
    )

    /**
     * Keys already fetched in this process, by epoch.
     *
     * A key is identical for every secret in an epoch, and on darwin each read is a
     * `security` subprocess: without this, a run that redacts N secrets pays N forks
     * serialized inside the scan lock, and `rollback --list` pays one per row it renders.
     * Bounded by the number of live epochs, which retention keeps at two.
     */
    const cache = yield* Ref.make(new Map<string, Uint8Array>())

    const readUncached = (keyId: string): Effect.Effect<Option.Option<Uint8Array>> =>
      backend === "keychain"
        ? readKeychainKey(executor, keyId)
        : readFileKey(fs, path, home, keyId)

    const readKey = (keyId: string): Effect.Effect<Option.Option<Uint8Array>> =>
      Effect.gen(function* () {
        const held = yield* Ref.get(cache)
        const hit = held.get(keyId)
        if (hit !== undefined) {
          return Option.some(hit)
        }
        const fetched = yield* readUncached(keyId)
        if (Option.isSome(fetched)) {
          yield* Ref.update(cache, (map) => new Map(map).set(keyId, fetched.value))
        }
        return fetched
      })

    /**
     * Drops an epoch from the cache so a destroyed key is not answered from memory.
     *
     * @param keyId The epoch identifier.
     * @returns An effect that completes once the entry is gone.
     */
    const evict = (keyId: string): Effect.Effect<void> =>
      Ref.update(cache, (map) => {
        const next = new Map(map)
        next.delete(keyId)
        return next
      })

    const writeKey = (keyId: string, key: Uint8Array): Effect.Effect<boolean> =>
      backend === "keychain"
        ? writeKeychainKey(executor, keyId, key)
        : writeFileKey(fs, path, home, keyId, key)

    /**
     * The epoch's key, minted on first use.
     *
     * Always full-entropy random, never derived from a passphrase. The audit database
     * already stores a secret's last four characters, 32 bits of its SHA-256, and its
     * rule shape, which together are a free oracle for testing candidate decryptions
     * offline. Against 256 random bits that is irrelevant; against a passphrase it is
     * fatal.
     */
    const keyFor = Effect.fn("Vault.keyFor")(function* (keyId: string) {
      const existing = yield* readKey(keyId)
      if (Option.isSome(existing)) {
        return existing.value
      }
      const minted = new Uint8Array(randomBytes(KEY_BYTES))
      const stored = yield* writeKey(keyId, minted)
      if (stored) {
        yield* Ref.update(cache, (map) => new Map(map).set(keyId, minted))
      }
      if (!stored) {
        // A racing process may have created it between the read and the write.
        const raced = yield* readKey(keyId)
        return yield* Option.match(raced, {
          onNone: () =>
            Effect.fail(
              new VaultUnavailable({ backend, reason: `could not store a key for ${keyId}` })
            ),
          onSome: Effect.succeed
        })
      }
      return minted
    })

    const currentEpoch = () => Effect.map(Effect.clockWith((c) => c.currentTimeMillis), epochFor)

    return {
      probe: () =>
        Effect.gen(function* () {
          const keyId = yield* currentEpoch()
          yield* keyFor(keyId)
          return backend
        }),

      currentEpoch,

      seal: (secret: string, context: SealContext) =>
        Effect.gen(function* () {
          const keyId = yield* currentEpoch()
          const key = yield* keyFor(keyId)
          const iv = new Uint8Array(randomBytes(IV_BYTES))
          const cipher = createCipheriv(CIPHER, key, iv)
          cipher.setAAD(associatedData(context, keyId))
          const ciphertext = Buffer.concat([cipher.update(secret, "utf8"), cipher.final()])
          return {
            ciphertext: new Uint8Array(ciphertext),
            iv,
            tag: new Uint8Array(cipher.getAuthTag()),
            keyId,
            keyFingerprint: fingerprint(key)
          }
        }),

      /**
       * Opens a sealed secret. A missing key or a failed authentication tag yields none
       * rather than an error: both mean "not recoverable", and the caller reports that
       * per row instead of failing the whole command.
       *
       * @param sealed The stored ciphertext and its metadata.
       * @param context What the seal was bound to.
       * @returns The plaintext, or none when it cannot be recovered.
       */
      open: (sealed: Sealed, context: SealContext) =>
        Effect.gen(function* () {
          const key = yield* readKey(sealed.keyId)
          if (Option.isNone(key)) {
            return Option.none<string>()
          }
          return yield* Effect.try({
            try: () => {
              const decipher = createDecipheriv(CIPHER, key.value, sealed.iv)
              decipher.setAAD(associatedData(context, sealed.keyId))
              decipher.setAuthTag(sealed.tag)
              const plain = Buffer.concat([decipher.update(sealed.ciphertext), decipher.final()])
              return Option.some(plain.toString("utf8"))
            },
            catch: () => new Error("authentication failed")
          }).pipe(Effect.catchAll(() => Effect.succeed(Option.none<string>())))
        }),

      hasKey: (keyId: string, keyFingerprint: string) =>
        Effect.map(readKey(keyId), (key) => {
          if (Option.isNone(key)) {
            return false
          }
          const expected = Buffer.from(keyFingerprint, "hex")
          const actual = Buffer.from(fingerprint(key.value), "hex")
          return expected.length === actual.length && timingSafeEqual(expected, actual)
        }),

      destroyEpoch: (keyId: string): Effect.Effect<void> =>
        Effect.zipRight(
          backend === "keychain"
            ? deleteKeychainKey(executor, keyId)
            : deleteFileKey(fs, path, home, keyId),
          evict(keyId)
        )
    }
  })
).pipe(Layer.withSpan("vaultLive"))
