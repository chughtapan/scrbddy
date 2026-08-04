/**
 * Shared domain types and errors. Every module composes through these; no module
 * defines its own variant of a type that appears here.
 */

import { Schema } from "effect"

/** How a file is parsed and rewritten. Drives redaction strategy entirely. */
export const sourceKind = Schema.Literal("jsonl", "text")

/** Inferred file-kind type. */
export type SourceKind = typeof sourceKind.Type

/** Platforms this tool supports. */
export const platform = Schema.Literal("darwin", "linux")

/** Inferred platform type. */
export type Platform = typeof platform.Type

/** One harness or shell whose history may hold credentials. */
export interface Source {
  readonly id: string
  readonly label: string
  readonly kind: SourceKind
  readonly paths: readonly string[]
  readonly platforms?: readonly Platform[]
}

/** A source resolved against the filesystem. */
export interface DetectedSource {
  readonly source: Source
  readonly files: readonly string[]
  readonly present: boolean
}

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

/** One secret replaced in one file. */
export interface Redaction {
  readonly path: string
  readonly sourceId: string
  readonly line: number
  readonly rule: string
  readonly secretHash: string
  readonly hint: string
  readonly context: string
}

/** Outcome of redacting a single file. */
export interface RedactionOutcome {
  readonly path: string
  readonly redactions: readonly Redaction[]
  readonly refusal?: Refusal
}

/** Per-source rollup for the status display. */
export interface SourceStatus {
  readonly sourceId: string
  readonly state: "clean" | "findings" | "partial" | "not-found"
  readonly fileCount: number
  readonly findingCount: number
  readonly unexaminedCount: number
  readonly lastScannedAt?: string
}

/** Cached scan state for one file. */
export interface FileState {
  readonly path: string
  readonly sourceId: string
  readonly mtimeMs: number
  readonly size: number
  readonly rulesetHash: string
  readonly scannedAt: string
}

/** A row of the rotation list, the tool's primary output. */
export interface RotationEntry {
  readonly rule: string
  readonly hint: string
  readonly secretHash: string
  readonly hits: number
  readonly lastSeen: string
}

/** Gitleaks could not be run, or returned something undecodable. */
export class ScanFailure extends Schema.TaggedError<ScanFailure>()("ScanFailure", {
  target: Schema.String,
  reason: Schema.String
}) {}

/** A file could not be rewritten. */
export class RedactionFailure extends Schema.TaggedError<RedactionFailure>()("RedactionFailure", {
  path: Schema.String,
  reason: Schema.String
}) {}

/** The schedule could not be installed or removed. */
export class ScheduleFailure extends Schema.TaggedError<ScheduleFailure>()("ScheduleFailure", {
  reason: Schema.String
}) {}

/** A required executable could not be resolved to an absolute path. */
export class ExecutableMissing extends Schema.TaggedError<ExecutableMissing>()("ExecutableMissing", {
  name: Schema.String
}) {}

/**
 * Identity of the current redaction and parsing behaviour. `Scanner` folds it into the
 * ruleset hash, so bumping it marks every previously clean file stale and re-scans the
 * corpus. Bump it whenever how a file is parsed or rewritten changes, even if the rule
 * allowlist does not — otherwise an upgrade that changes redaction silently finds
 * nothing, because every file is still cached as clean.
 */
export const REDACTOR_VERSION = 1

/**
 * Replacement text written in place of a secret.
 *
 * @param rule The gitleaks RuleID that matched.
 * @returns The placeholder written into the file.
 */
export const redactionPlaceholder = (rule: string): string => `[REDACTED:${rule}]`
