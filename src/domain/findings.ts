/**
 * What a scan finds and what redaction does about it. Shared by the scanner that
 * produces findings, the redactor that acts on them, and the audit that records them.
 */

import { Schema } from "effect"
import { randomBytes } from "node:crypto"

/** A gitleaks finding, decoded at the process boundary. */
export const finding = Schema.Struct({
  RuleID: Schema.String,
  File: Schema.String,
  StartLine: Schema.Number,
  StartColumn: Schema.Number,
  EndColumn: Schema.Number,
  Match: Schema.String,
  Secret: Schema.String
})

/** Inferred finding type. */
export type Finding = typeof finding.Type

/** Why a file was refused. Each becomes a file_errors row and a partial status. */
export const refusalReason = Schema.Literal(
  "symlink",
  "non-utf8",
  "functional-secret",
  "oversize",
  "fresh",
  "parse",
  "io"
)

/** Inferred refusal type. */
export type RefusalReason = typeof refusalReason.Type

/** A file that was not examined, and why. */
export interface Refusal {
  readonly path: string
  readonly reason: RefusalReason
  readonly detail?: string
}

/**
 * One secret replaced in one file.
 *
 * `token` binds this row to the exact placeholder text written into the file, so a
 * restore can substitute the right plaintext at the right site even when two different
 * secrets of the same rule appear in one file. Null on rows written before the vault
 * existed; those are not rollback-eligible.
 */
export interface Redaction {
  readonly path: string
  readonly sourceId: string
  readonly line: number
  readonly rule: string
  readonly secretHash: string
  readonly hint: string
  readonly context: string
  readonly token: string
}

/** Outcome of redacting a single file. */
export interface RedactionOutcome {
  readonly path: string
  readonly redactions: readonly Redaction[]
  readonly refusal?: Refusal
}

/**
 * Identity of the current redaction and parsing behaviour. `Scanner` folds it into the
 * ruleset hash, so bumping it marks every previously clean file stale and re-scans the
 * corpus. Bump it whenever how a file is parsed or rewritten changes, even if the rule
 * allowlist does not — otherwise an upgrade that changes redaction silently finds
 * nothing, because every file is still cached as clean.
 */
export const REDACTOR_VERSION = 2

/** Bytes of randomness behind a placeholder token. */
const TOKEN_BYTES = 16

/**
 * Mints a placeholder token. Uses `node:crypto` rather than Effect's `Random`, which is
 * a seeded PCG generator: two processes seeded alike would mint identical tokens, and a
 * token collision means a restore writes one secret over another one's site.
 *
 * @returns 128 bits of randomness, hex encoded.
 */
export const mintToken = (): string => randomBytes(TOKEN_BYTES).toString("hex")

/**
 * Replacement text written in place of a secret.
 *
 * The token makes the placeholder unique. Without it two different secrets of the same
 * rule produce byte-identical text, and a restore cannot tell which plaintext belongs
 * where.
 *
 * @param rule The gitleaks RuleID that matched.
 * @param token The token binding this site to its vault row.
 * @returns The placeholder written into the file.
 */
export const redactionPlaceholder = (rule: string, token: string): string =>
  `[REDACTED:${rule}#${token}]`
