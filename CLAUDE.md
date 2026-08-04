# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`scrbddy` scans coding-agent transcripts and shell history for credentials, redacts
them in place, and logs what it changed. TypeScript CLI, scheduled via launchd, with
detection delegated to the `gitleaks` binary.

**Read `docs/superpowers/specs/2026-08-04-scrbddy-design.md` before changing anything.**
It is the source of truth for the module boundaries and, more importantly, for the
constraints below — several of which are non-obvious and load-bearing.

Status: spec approved, implementation not yet scaffolded. Build, lint, and test
commands land with the scaffold; this file is updated then.

## Why the design is shaped this way

Redaction is **irreversible** — no backups, by explicit decision. That single constraint
drives most of what follows. A false positive is not a lost secret; it is silent,
undetectable corruption of the user's own history, with no diff and no restore.

The threat model is *egress*, not local compromise: these files sit at 0600 next to
`~/.aws/credentials`, so an attacker who can read them has already won. What redaction
prevents is accidental sharing and backup/sync spread. Consequently the correct response
to a finding is **rotating the key**, and the audit log is a primary output, not a
debugging aid.

## Invariants

Breaking any of these is a correctness or safety bug, not a style question.

- **Detection is fail-closed.** `scanner.ts` drops any finding whose `RuleID` is absent
  from `ALLOWED_RULES`. The gitleaks config is only a performance filter; this set is
  the real gate. Adding a rule widens what gets permanently edited — treat it with the
  care that implies, and never enable generic or entropy-based rules.
- **Never test against the real `$HOME`.** All filesystem access goes through an
  injected root. A test that scans the developer's actual `~/.claude` will redact 6 GB
  of real transcripts with no way back.
- **Record state after the write.** `state.ts` must store post-redaction mtime and size.
  Pre-write values re-queue the file forever.
- **Ruleset changes invalidate the cache.** State is keyed by a hash of the gitleaks
  version, config bytes, and `ALLOWED_RULES`. Without this, a new rule silently finds
  nothing because every file is still marked clean.
- **Respect the freshness guard.** Files touched within `freshnessSeconds` (default 60)
  are skipped; a live session may still be flushing.
- **The audit log must never contain a secret.** It stores a truncated hash plus
  surrounding context with the secret already elided. Raw context would re-leak
  everything the tool just cleaned.
- **Redact only the matched span.** For `jsonl`, reparse and rewrite only the offending
  line so every other line stays byte-identical. A bad rule must not be able to damage a
  whole transcript.
- **Writes are atomic** — temp file, `fsync`, `rename`, preserving mode and ownership.
- **scrbddy modifies no other tool's configuration.** It installs no editor hooks and
  never edits `~/.claude/settings.json` or `~/.codex/config.toml`. Session-end hooks were
  considered and deliberately rejected.

## Things that look like bugs but are not

- **launchd, not crontab.** macOS `cron` needs Full Disk Access before it can read
  `~/.claude` at all; a per-user LaunchAgent inherits the session's TCC grants. The CLI
  still calls it cron.
- **SQLite sources are report-only.** `~/.codex/*.sqlite` and Cursor's `state.vscdb` are
  live WAL-mode databases held open by running apps. This leaves Cursor's IDE chats
  uncovered, so `status` renders `clean`, `findings`, and `report-only` as three distinct
  states — an unhandled source must never display as a covered one.
- **`install` ends in a dry run.** The first pass covers the whole corpus with no backups
  behind it, so the finding count is shown before anything is modified.
- **Rewriting a JSONL line is not byte-preserving.** `JSON.parse`/`stringify` normalizes
  unicode escapes and whitespace on that line. Accepted, and scoped to lines with findings.

## Code standards

`eslint-plugin-agent-code-guard` is the lint floor: no raw throws (typed error values),
validated boundaries, exhaustive switches — `SourceKind` in particular. Boundaries needing
schema validation: gitleaks JSON output, `config.json`, `state.json`, and any
user-supplied path.

A failure on one file is recorded and does not abort the run.
