/**
 * The key store every test that seals or opens a secret runs against.
 *
 * `vaultLive` picks its backend by platform, so on darwin it would write a real item
 * into the developer's login keychain — outside any temporary directory and surviving
 * the run. These layers hold their key in memory instead.
 *
 * Everything else is the real thing. The cipher is real AES-256-GCM, the context binding
 * comes from `Vault`'s own `associatedData`, and the digest from its own `fingerprint`.
 * Both matter: a stub that stored its input would put every fixture secret into the audit
 * database as plaintext, which is the one thing that database exists to avoid, and a
 * transcribed copy of either recipe would stay self-consistent while the live vault
 * changed underneath it.
 */

import { Effect, Layer, Option, Ref } from "effect"
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto"
import {
  associatedData,
  fingerprint,
  Vault,
  type SealContext,
  type Sealed,
  type VaultBackend
} from "../../src/Vault.js"
import { VaultUnavailable } from "../../src/domain/errors.js"

/** Cipher the fixture vault seals with, matching the live one. */
const CIPHER = "aes-256-gcm"

/** Key length AES-256-GCM requires. */
const KEY_BYTES = 32

/** Nonce length AES-256-GCM requires. */
const IV_BYTES = 12

/** Authentication tag length AES-256-GCM produces. */
const TAG_BYTES = 16

/** Backend the fixture vaults report, since they hold their key in memory. */
const TEST_BACKEND: VaultBackend = "file"

/** Why `brokenVault` refuses, echoed into the error a refused run fails with. */
const BROKEN_VAULT_REASON = "the test vault refuses to supply a key"

/** The single epoch every fixture secret is sealed under. */
const TEST_EPOCH = "test-epoch"

/**
 * A vault holding one epoch key in memory, minted per layer build.
 *
 * `destroyEpoch` genuinely erases that key rather than being a no-op, so a test can watch
 * a sealed secret become unrecoverable the way expiry makes it.
 */
export const testVault: Layer.Layer<Vault> = Layer.effect(
  Vault,
  Effect.gen(function* () {
    const held = yield* Ref.make(Option.some(new Uint8Array(randomBytes(KEY_BYTES))))

    /**
     * The key an epoch was sealed under, while it still exists.
     *
     * @param keyId The epoch identifier.
     * @returns The key, or none for another epoch or a destroyed one.
     */
    const readKey = (keyId: string): Effect.Effect<Option.Option<Uint8Array>> =>
      keyId === TEST_EPOCH ? Ref.get(held) : Effect.succeed(Option.none<Uint8Array>())

    return {
      probe: () => Effect.succeed(TEST_BACKEND),

      currentEpoch: () => Effect.succeed(TEST_EPOCH),

      seal: (secret: string, context: SealContext) =>
        Effect.gen(function* () {
          const key = yield* Ref.get(held)
          if (Option.isNone(key)) {
            return yield* Effect.fail(
              new VaultUnavailable({
                backend: TEST_BACKEND,
                reason: "the epoch key was destroyed"
              })
            )
          }
          const iv = new Uint8Array(randomBytes(IV_BYTES))
          const cipher = createCipheriv(CIPHER, key.value, iv)
          cipher.setAAD(associatedData(context, TEST_EPOCH))
          const ciphertext = Buffer.concat([cipher.update(secret, "utf8"), cipher.final()])
          return {
            ciphertext: new Uint8Array(ciphertext),
            iv,
            tag: new Uint8Array(cipher.getAuthTag()),
            keyId: TEST_EPOCH,
            keyFingerprint: fingerprint(key.value)
          }
        }),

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
        Effect.map(
          readKey(keyId),
          (key) => Option.isSome(key) && fingerprint(key.value) === keyFingerprint
        ),

      destroyEpoch: (keyId: string): Effect.Effect<void> =>
        keyId === TEST_EPOCH ? Ref.set(held, Option.none()) : Effect.void
    }
  })
).pipe(Layer.withSpan("testVault"))

/**
 * A vault that cannot supply a key, which is what an unusable keychain looks like from
 * the redactor's side.
 */
export const brokenVault: Layer.Layer<Vault> = Layer.succeed(Vault, {
  probe: () =>
    Effect.fail(new VaultUnavailable({ backend: TEST_BACKEND, reason: BROKEN_VAULT_REASON })),

  currentEpoch: () => Effect.succeed(TEST_EPOCH),

  seal: () =>
    Effect.fail(new VaultUnavailable({ backend: TEST_BACKEND, reason: BROKEN_VAULT_REASON })),

  open: () =>
    Effect.fail(new VaultUnavailable({ backend: TEST_BACKEND, reason: BROKEN_VAULT_REASON })),

  hasKey: () => Effect.succeed(false),

  destroyEpoch: () => Effect.void
})

/** A stored secret nothing can open, for tests that only exercise SQL. */
export const opaqueSealed: Sealed = {
  ciphertext: Uint8Array.from([0x9f, 0x2c, 0x1a, 0x4e, 0x7b, 0x30, 0xd5, 0x81]),
  iv: new Uint8Array(IV_BYTES),
  tag: new Uint8Array(TAG_BYTES),
  keyId: TEST_EPOCH,
  keyFingerprint: fingerprint(new Uint8Array(KEY_BYTES))
}
