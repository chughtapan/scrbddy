/**
 * Constants and file helpers the suite shares: the identifiers a fixture redaction is
 * recorded under, the ageing that gets a file past the freshness guard, and the byte
 * comparison a filesystem assertion needs.
 *
 * Every secret-shaped literal that belongs to one test stays in that test. What lives
 * here is what several files had transcribed, where a divergent copy is a test that
 * quietly stops checking what its name says.
 */

import { FileSystem } from "@effect/platform"
import { expect } from "@effect/vitest"
import { Clock, Effect } from "effect"
import type { Finding } from "../../src/domain/findings.js"
import type { SourceKind } from "../../src/domain/sources.js"

/** Source every fixture redaction is attributed to. */
export const SOURCE_ID = "claude-code"

/** The rule every fixture secret in the suite is shaped like. */
export const ANTHROPIC_RULE = "anthropic-api-key"

/** Ruleset hash every fixture run is recorded under. */
export const RULESET_HASH = "ruleset-a1b2c3d4"

/** Truncated SHA-256 standing in for one a redaction produced. */
export const ANTHROPIC_HASH = "sha256:9f2c1a4e7b30d581"

/** Root the fixture paths sit under. Never touched on disk; stored only as text. */
export const FIXTURE_ROOT = "/home/example/.claude/projects/scrbddy"

/** Transcripts are rewritten a line at a time. */
export const JSONL_KIND: SourceKind = "jsonl"

/** Shell history is rewritten as one unit. */
export const TEXT_KIND: SourceKind = "text"

/** Name of the transcript fixture. */
export const JSONL_NAME = "session.jsonl"

/** Name of the shell-history fixture. */
export const HISTORY_NAME = "shell_history"

/** Freshness window the fixtures are asked to honour, matching the shipped default. */
export const FRESHNESS_SECONDS = 60

/** How far fixtures are backdated, so the freshness guard is exercised rather than off. */
const AGE_MS = 60 * 60 * 1000

/**
 * Pushes a file's mtime an hour into the past, so the freshness guard lets it through
 * and the scan-to-write comparison has a stable value to compare against.
 *
 * @param target The file to backdate.
 * @returns An effect that completes once the timestamps are set.
 */
export const backdate = Effect.fn("backdate")(function* (target: string) {
  const fs = yield* FileSystem.FileSystem
  const stamp = new Date((yield* Clock.currentTimeMillis) - AGE_MS)
  yield* fs.utimes(target, stamp, stamp)
})

/**
 * Writes a text fixture and backdates it in one step.
 *
 * @param target The file to write.
 * @param text The content to write.
 * @returns An effect that completes once the file is on disk and aged.
 */
export const writeAged = Effect.fn("writeAged")(function* (target: string, text: string) {
  const fs = yield* FileSystem.FileSystem
  yield* fs.writeFileString(target, text)
  yield* backdate(target)
})

/**
 * Writes a byte fixture and backdates it in one step, for content no encoder produces.
 *
 * @param target The file to write.
 * @param bytes The content to write.
 * @returns An effect that completes once the file is on disk and aged.
 */
export const writeAgedBytes = Effect.fn("writeAgedBytes")(function* (
  target: string,
  bytes: Uint8Array
) {
  const fs = yield* FileSystem.FileSystem
  yield* fs.writeFile(target, bytes)
  yield* backdate(target)
})

/**
 * Describes one secret to the redactor as gitleaks would have reported it.
 *
 * @param target The file the secret was found in.
 * @param rule The rule that matched.
 * @param secret The matched credential.
 * @param line The one-based line it starts on.
 * @returns The finding to hand to redaction.
 */
export const findingFor = (
  target: string,
  rule: string,
  secret: string,
  line: number
): Finding => ({
  RuleID: rule,
  File: target,
  StartLine: line,
  StartColumn: 1,
  EndColumn: 1 + secret.length,
  Match: secret,
  Secret: secret
})

/**
 * Asserts two byte sequences hold the same content. `readFile` hands back a Buffer, whose
 * prototype differs from a plain Uint8Array, so comparing sequences keeps the assertion
 * about content rather than class.
 *
 * @param actual The bytes read back.
 * @param expected The bytes they must match.
 */
export const expectBytes = (actual: Uint8Array, expected: Uint8Array): void => {
  expect(Array.from(actual)).toEqual(Array.from(expected))
}
