/**
 * Vault behaviour against a real key store rooted in a throwaway home directory: the
 * seal-and-open round trip, the bindings that make a mismatched pairing fail to open,
 * and the epoch lifetime that turns destroying one key into erasing every secret sealed
 * under it.
 *
 * Every test forces the file backend. The keychain backend shells out to `security`,
 * and a test that exercised it would leave a real item in the developer's login
 * keychain, outside any temporary directory and surviving the run.
 *
 * Every secret here is synthetic: the shape of an allowed rule, none of the bytes of a
 * working credential.
 */

import { FileSystem, Path, type CommandExecutor } from "@effect/platform"
import { NodeContext } from "@effect/platform-node"
import { describe, expect, layer } from "@effect/vitest"
import { ConfigProvider, Context, Effect, FastCheck, Layer, Option, type Scope } from "effect"
import { Vault, vaultLive, type SealContext, type Sealed, type VaultBackend } from "../src/Vault.js"
import { mintToken } from "../src/domain/findings.js"

/** Environment variable the vault resolves its key directory from. */
const HOME_VARIABLE = "HOME"

/** Environment variable the vault reads its backend from. */
const BACKEND_VARIABLE = "SCRBDDY_VAULT_BACKEND"

/** The only backend these tests run against. */
const FILE_BACKEND: VaultBackend = "file"

/** Prefix for the throwaway home directory each test keeps its key beneath. */
const HOME_PREFIX = "scrbddy-vault-"

/** Directory the key file must sit in, deliberately not the one people archive. */
const KEY_DIRECTORY = ".local/state/scrbddy"

/** Directory holding the database and everything else people archive or sync. */
const ARCHIVED_DIRECTORY = ".scrbddy"

/** Permission bits of a stat mode, without the file-type bits above them. */
const PERMISSION_BITS = 0o777

/** Mode the key file must carry. */
const KEY_FILE_MODE = 0o600

/** Mode the key directory must carry. */
const KEY_DIRECTORY_MODE = 0o700

/** Rule the fixture secret was found by. */
const ANTHROPIC_RULE = "anthropic-api-key"

/** A second allowed rule, so a rule mismatch has something to be mismatched against. */
const OPENAI_RULE = "openai-api-key"

/**
 * An Anthropic-shaped fixture, assembled from a repeated filler so the repository never
 * holds a literal that reads as a working key.
 */
const SECRET = `sk-ant-api03-${"A1b2C3d4E5f6G7h8".repeat(3)}_x9Yz`

/** A second secret, so a round trip cannot pass by returning a constant. */
const OTHER_SECRET = `sk-${"Z9y8X7w6V5u4T3s2".repeat(3)}R1q0`

/** File the fixture secret was redacted from. */
const FIXTURE_PATH = "/home/example/.claude/projects/scrbddy/session-a.jsonl"

/** A second file, so a path mismatch has something to be mismatched against. */
const OTHER_PATH = "/home/example/.claude/projects/scrbddy/session-b.jsonl"

/** The token binding the fixture redaction site to its vault row. */
const TOKEN = mintToken()

/** A second token, standing for another redaction of the same rule in the same file. */
const OTHER_TOKEN = mintToken()

/** What the fixture secret is sealed under. */
const SEAL_CONTEXT: SealContext = { token: TOKEN, path: FIXTURE_PATH, rule: ANTHROPIC_RULE }

/**
 * Contexts differing from the sealing context in exactly one field. Each stands for a
 * real confusion a restore could make: the wrong site in the same file, the same token
 * carried to another file, the same site attributed to another rule.
 */
const WRONG_CONTEXTS: readonly SealContext[] = [
  { ...SEAL_CONTEXT, token: OTHER_TOKEN },
  { ...SEAL_CONTEXT, path: OTHER_PATH },
  { ...SEAL_CONTEXT, rule: OPENAI_RULE }
]

/** Byte the tamper test flips, enough to fail authentication. */
const FLIP_MASK = 0xff

/** A fingerprint of the right length that belongs to no key. */
const WRONG_FINGERPRINT = "0".repeat(16)

/** A fingerprint of the wrong length, which must be refused rather than compared. */
const SHORT_FINGERPRINT = "00"

/**
 * Credential-shaped bodies. Restricted to characters a provider-prefixed key actually
 * contains, so the generator cannot emit a lone surrogate — UTF-8 encoding replaces one,
 * and the round trip would then fail for a reason that has nothing to do with the vault.
 */
const anySecret = FastCheck.stringMatching(/^[0-9A-Za-z_-]{8,64}$/)

/** The shape `mintToken` produces: 128 bits, hex encoded. */
const TOKEN_SHAPE = /^[0-9a-f]{32}$/

/** Tokens in the shape `mintToken` produces. */
const anyToken = FastCheck.stringMatching(TOKEN_SHAPE)

/** Largest number of redaction sites the token-uniqueness property mints at once. */
const MAX_SITES = 64

/** How many samples the binding property is checked over; each builds its own vault. */
const PROPERTY_RUNS = 20

/**
 * Creates a throwaway home directory, removed when the test scope closes. Every key in
 * this file lives beneath one, so no test can reach the real `$HOME`.
 *
 * @returns The absolute path of the temporary home directory.
 */
const temporaryHome = Effect.fn("temporaryHome")(function* () {
  const fs = yield* FileSystem.FileSystem
  return yield* fs.makeTempDirectoryScoped({ prefix: HOME_PREFIX })
})

/**
 * Builds a layer into the enclosing scope with `HOME` resolved to a throwaway directory
 * and the backend pinned to the key file, so no test reaches the login keychain.
 *
 * @param home The temporary home directory the key is written beneath.
 * @param target The layer to build.
 * @returns The built context.
 */
const buildAt = <A, E>(
  home: string,
  target: Layer.Layer<A, E, CommandExecutor.CommandExecutor | FileSystem.FileSystem | Path.Path>
): Effect.Effect<
  Context.Context<A>,
  E,
  CommandExecutor.CommandExecutor | FileSystem.FileSystem | Path.Path | Scope.Scope
> =>
  Layer.build(target).pipe(
    Effect.withConfigProvider(
      ConfigProvider.fromMap(
        new Map([
          [HOME_VARIABLE, home],
          [BACKEND_VARIABLE, FILE_BACKEND]
        ])
      )
    )
  )

/**
 * Opens a vault over a fresh throwaway home.
 *
 * @returns The home directory and the vault rooted in it.
 */
const openVault = Effect.fn("openVault")(function* () {
  const home = yield* temporaryHome()
  const context = yield* buildAt(home, vaultLive)
  return { home, vault: Context.get(context, Vault) }
})

/**
 * Corrupts a sealed secret's authentication tag, leaving everything else intact.
 *
 * @param sealed The sealed secret to damage.
 * @returns The same secret with one tag byte flipped.
 */
const tamper = (sealed: Sealed): Sealed => ({
  ...sealed,
  tag: Uint8Array.from(sealed.tag, (byte, index) => (index === 0 ? byte ^ FLIP_MASK : byte))
})

layer(NodeContext.layer)("Vault", (it) => {
  // Everything below binds a sealed secret to the token of the site it came from, which
  // is worth nothing if two sites can share a token. Token uniqueness is a precondition
  // of the vault's binding, so it is checked here rather than assumed.
  it.prop(
    "binds each site to a token no other site was minted",
    { sites: FastCheck.integer({ min: 2, max: MAX_SITES }) },
    ({ sites }) => {
      const tokens = Array.from({ length: sites }, mintToken)
      for (const token of tokens) {
        expect(token).toMatch(TOKEN_SHAPE)
      }
      expect(new Set(tokens).size).toBe(sites)
    }
  )

  // The token is what binds a sealed secret to one redaction site. Restore substitutes
  // by token, so a seal that opened under any token but its own would let one secret be
  // written over another's site. That has to hold for every token, not for one fixture.
  it.scoped.prop(
    "opens a secret under its own token and under no other",
    { other: anyToken, secret: anySecret, token: anyToken },
    ({ other, secret, token }) =>
      Effect.gen(function* () {
        const { vault } = yield* openVault()
        const context: SealContext = { token, path: FIXTURE_PATH, rule: ANTHROPIC_RULE }
        const sealed = yield* vault.seal(secret, context)

        const own = yield* vault.open(sealed, context)
        expect(Option.toArray(own)).toEqual([secret])

        const elsewhere = yield* vault.open(sealed, { ...context, token: other })
        expect(Option.toArray(elsewhere)).toEqual(other === token ? [secret] : [])
      }),
    { fastCheck: { numRuns: PROPERTY_RUNS } }
  )

  describe("sealing", () => {
    it.scoped("returns the secret it was handed, and never stores it in the clear", () =>
      Effect.gen(function* () {
        const { vault } = yield* openVault()
        const sealed = yield* vault.seal(SECRET, SEAL_CONTEXT)

        const atRest = new TextDecoder().decode(sealed.ciphertext)
        expect(atRest.includes(SECRET)).toBe(false)

        const opened = yield* vault.open(sealed, SEAL_CONTEXT)
        expect(Option.toArray(opened)).toEqual([SECRET])
      })
    )

    it.scoped("keeps two secrets apart under the same key", () =>
      Effect.gen(function* () {
        const { vault } = yield* openVault()
        const first = yield* vault.seal(SECRET, SEAL_CONTEXT)
        const second = yield* vault.seal(OTHER_SECRET, { ...SEAL_CONTEXT, token: OTHER_TOKEN })

        expect(first.keyId).toBe(second.keyId)
        expect(first.keyFingerprint).toBe(second.keyFingerprint)
        // A repeated nonce under one GCM key leaks the plaintexts outright, so a fresh
        // one per seal is the property, not an implementation detail.
        expect(first.iv).not.toEqual(second.iv)

        const opened = yield* vault.open(second, { ...SEAL_CONTEXT, token: OTHER_TOKEN })
        expect(Option.toArray(opened)).toEqual([OTHER_SECRET])
      })
    )
  })

  describe("opening", () => {
    it.scoped("opens under a vault rebuilt over the same home", () =>
      Effect.gen(function* () {
        const home = yield* temporaryHome()
        const first = yield* buildAt(home, vaultLive)
        const sealed = yield* Context.get(first, Vault).seal(SECRET, SEAL_CONTEXT)

        const second = yield* buildAt(home, vaultLive)
        const opened = yield* Context.get(second, Vault).open(sealed, SEAL_CONTEXT)
        expect(Option.toArray(opened)).toEqual([SECRET])
      })
    )

    it.scoped("yields nothing when the authentication tag has been tampered with", () =>
      Effect.gen(function* () {
        const { vault } = yield* openVault()
        const sealed = yield* vault.seal(SECRET, SEAL_CONTEXT)

        const opened = yield* vault.open(tamper(sealed), SEAL_CONTEXT)
        expect(Option.toArray(opened)).toHaveLength(0)
      })
    )

    it.scoped("yields nothing when the context differs from the one sealed under", () =>
      Effect.gen(function* () {
        const { vault } = yield* openVault()
        const sealed = yield* vault.seal(SECRET, SEAL_CONTEXT)

        const outcomes = yield* Effect.forEach(
          WRONG_CONTEXTS,
          (context) => vault.open(sealed, context),
          { concurrency: 1 }
        )
        for (const outcome of outcomes) {
          expect(Option.toArray(outcome)).toHaveLength(0)
        }

        const opened = yield* vault.open(sealed, SEAL_CONTEXT)
        expect(Option.toArray(opened)).toEqual([SECRET])
      })
    )
  })

  describe("epoch lifetime", () => {
    it.scoped("reports a key present for the epoch it sealed under", () =>
      Effect.gen(function* () {
        const { vault } = yield* openVault()
        const epoch = yield* vault.currentEpoch()
        const sealed = yield* vault.seal(SECRET, SEAL_CONTEXT)
        expect(sealed.keyId).toBe(epoch)

        expect(yield* vault.hasKey(sealed.keyId, sealed.keyFingerprint)).toBe(true)
        expect(yield* vault.hasKey(sealed.keyId, WRONG_FINGERPRINT)).toBe(false)
        // A shorter fingerprint must be refused rather than fed to a constant-time
        // comparison, which rejects mismatched lengths by raising.
        expect(yield* vault.hasKey(sealed.keyId, SHORT_FINGERPRINT)).toBe(false)
      })
    )

    it.scoped("erases everything sealed under an epoch when its key is destroyed", () =>
      Effect.gen(function* () {
        const { vault } = yield* openVault()
        const sealed = yield* vault.seal(SECRET, SEAL_CONTEXT)

        yield* vault.destroyEpoch(sealed.keyId)

        expect(yield* vault.hasKey(sealed.keyId, sealed.keyFingerprint)).toBe(false)
        const opened = yield* vault.open(sealed, SEAL_CONTEXT)
        expect(Option.toArray(opened)).toHaveLength(0)
      })
    )

    it.scoped("destroys an epoch that has no key without failing", () =>
      Effect.gen(function* () {
        const { vault } = yield* openVault()
        const epoch = yield* vault.currentEpoch()

        yield* vault.destroyEpoch(epoch)
        expect(yield* vault.hasKey(epoch, WRONG_FINGERPRINT)).toBe(false)
      })
    )
  })

  describe("the file backend", () => {
    it.scoped("keeps its key outside the directory that gets archived", () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem
        const path = yield* Path.Path
        const { home, vault } = yield* openVault()

        const backend = yield* vault.probe()
        expect(backend).toBe(FILE_BACKEND)

        const epoch = yield* vault.currentEpoch()
        const directory = path.join(home, KEY_DIRECTORY)
        const keyFile = path.join(directory, `vault-key-${epoch}.key`)
        expect(yield* fs.exists(keyFile)).toBe(true)

        const archived = path.join(home, ARCHIVED_DIRECTORY)
        expect(keyFile.startsWith(archived)).toBe(false)
        expect(yield* fs.exists(archived)).toBe(false)

        const key = yield* fs.stat(keyFile)
        expect(key.mode & PERMISSION_BITS).toBe(KEY_FILE_MODE)
        const holder = yield* fs.stat(directory)
        expect(holder.mode & PERMISSION_BITS).toBe(KEY_DIRECTORY_MODE)
      })
    )

    it.scoped("removes the key file when the epoch is destroyed", () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem
        const path = yield* Path.Path
        const { home, vault } = yield* openVault()
        const sealed = yield* vault.seal(SECRET, SEAL_CONTEXT)

        const keyFile = path.join(home, KEY_DIRECTORY, `vault-key-${sealed.keyId}.key`)
        expect(yield* fs.exists(keyFile)).toBe(true)

        yield* vault.destroyEpoch(sealed.keyId)
        expect(yield* fs.exists(keyFile)).toBe(false)
      })
    )
  })
})
