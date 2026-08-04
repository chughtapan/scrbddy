/**
 * What a scannable source is and how its files are parsed. Consumed by the registry,
 * the scheduler's platform check, and the redactor's per-kind strategy.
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
