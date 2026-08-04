/**
 * What persists between runs: the per-file scan cache, the per-source rollup the status
 * display renders, and the rotation list the audit produces.
 */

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
