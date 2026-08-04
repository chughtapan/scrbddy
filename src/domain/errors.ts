/**
 * Typed failures carried in the error channel. Every module fails with one of these
 * rather than throwing, so callers can discriminate by tag.
 */

import { Schema } from "effect"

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
 * The vault could not supply a key, so nothing can be sealed. Redaction refuses the whole
 * run on this rather than proceeding, because an unattended run that redacts without
 * sealing produces permanent edits the user believes are reversible.
 */
export class VaultUnavailable extends Schema.TaggedError<VaultUnavailable>()("VaultUnavailable", {
  backend: Schema.String,
  reason: Schema.String
}) {}

/** A redaction could not be undone. */
export class RestoreFailure extends Schema.TaggedError<RestoreFailure>()("RestoreFailure", {
  path: Schema.String,
  reason: Schema.String
}) {}
