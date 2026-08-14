# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`scrbddy` scans coding-agent transcripts and shell history for credentials, redacts
them in place, and records what it changed. TypeScript CLI built on Effect, scheduled
via launchd on darwin and crontab on linux, with detection delegated to the `gitleaks`
binary. Both platforms are supported.

**Read `docs/superpowers/specs/2026-08-04-scrbddy-design.md` before changing anything.**
It is the source of truth for module boundaries and, more importantly, for the
constraints below — several of which are non-obvious and load-bearing.

Build with `npm run build`. Verify with `npm run check`, which runs the typecheck, the
lint floor and the test suite; run it before every commit. `src/README.md` maps each
module to what it owns.

## Stack

Effect 3 (`effect@^3.22.1`), the stable line — **not** the 4.0 beta. Effect for
everything: no manual `spawn`, no `node:fs`, no hand-written argument parsing, no
`console.log`, no `try`/`catch`.

| Concern | Module |
|---|---|
| CLI | `@effect/cli` — `Command`, `Options`, `Args` |
| Database | `@effect/sql-sqlite-node` — `SqliteClient`, `SqliteMigrator` |
| SQL and migrations | `@effect/sql` — `SqlClient`, `SqlSchema` |
| Subprocess | `@effect/platform` — `Command`, `CommandExecutor` |
| Filesystem | `@effect/platform` — `FileSystem`, `Path` |
| Runtime | `@effect/platform-node` — `NodeContext`, `NodeRuntime` |
| Decoding | `Schema` from `effect` core |
| Errors | `Schema.TaggedError`, `Effect.catchTag` |
| Logging | `effect/Logger`, `Effect.log*` |
| Tests | `@effect/vitest` |

`Schema` is in core; `@effect/schema` is superseded and must not be added. Never `any`,
never `as`, never a namespace. Business logic returning an `Effect` uses `Effect.fn`.
Layers are composed in `main.ts` and provided once in `bin.ts`.

`Command` means two different things — a CLI subcommand in `@effect/cli`, a subprocess
in `@effect/platform`. `Schedule` is likewise both an Effect primitive and this
project's launchd module. Check the import.

Effect source for reference is at `.repos/effect`, cloned by
`scripts/prepare-effect.sh` on `prepare` and gitignored. **Consult it for exact
signatures before guessing.** It is pinned to the `effect@3.22.1` tag because the
repository's `main` branch is the 4.0 line, where modules live under `effect/unstable/`
and the API does not match this project. If the checkout looks like v4, the pin drifted.

## Comments

Light. A short docstring saying what a module or non-obvious function does, and that is
usually all.

Comments describe what the code does now. Never write a comment about what changed,
what was removed, what it used to be, or what was rejected — no "we no longer…", no
"removed X", no "previously this used Y". That history belongs in git and in the spec,
and in a file it is noise that goes stale.

## Why the design is shaped this way

Redaction rewrites real files, and `install` puts that on a nightly unattended schedule.
There are no whole-file backups: what the vault stores is the secret and the site it came
from, encrypted, for 30 days. So a false positive is recoverable within that window and
permanent after it, and a rewrite is still an edit no downstream gate can take back.
That is why the refusal gates are correctness requirements rather than hardening.

The threat model is *egress*, not local compromise: these files sit at 0600 next to
`~/.aws/credentials`, so an attacker who can read them has already won. What redaction
prevents is accidental sharing and backup/sync spread. Consequently the correct response
to a finding is **rotating the key**, which is why `scrbddy audit --rotate` is the
primary output and the database is a first-class feature rather than a log.

## Invariants

Breaking any of these is a correctness or safety bug, not a style question.

- **Detection is fail-closed.** `Scanner` drops any finding whose `RuleID` is absent
  from `ALLOWED_RULES`. The gitleaks config is only a performance filter; this set is
  the real gate. Adding a rule widens what gets permanently edited — treat it with the
  care that implies, and never enable generic or entropy-based rules.
- **No test may reach the real `$HOME`.** `FileSystem` comes from a fixture layer in
  tests. A test that scans the developer's actual `~/.claude` will irreversibly redact
  gigabytes of real transcripts.
- **The database must never contain a readable secret.** `redactions` stores a truncated
  hash, a `hint` (provider prefix + last four characters, enough to identify the key in a
  console and not enough to reconstruct it), and surrounding context with the secret
  already elided. `secret_vault` stores the secret itself, but only as AES-256-GCM
  ciphertext whose key lives outside the database entirely — the login keychain on
  darwin, `~/.local/state/scrbddy/` on linux, never under `~/.scrbddy/`. Putting a key
  beside the ciphertext would make a shared or synced database readable again.
- **Expiry destroys the epoch key, not just the rows.** Keys are per 30-day window.
  Deleting `secret_vault` rows leaves ciphertext in SQLite's freelist and write-ahead log,
  and cannot reach a backup taken last week. Destroying the key erases all of it at once.
- **Sealing is gated on `!dryRun`, inside the redactor.** `install` ends in a full-corpus
  dry run; sealing there would vault every credential on the machine while modifying no
  files. The gate belongs where the plaintext is, not in the caller.
- **A run that cannot seal redacts nothing.** The vault is probed once at run start; an
  unavailable vault fails the whole run rather than producing edits the user believes are
  reversible.
- **Record state after the write.** The `files` row must hold post-redaction mtime and
  size. Pre-write values re-scan the file forever.
- **Ruleset changes re-scan everything.** Each `files` row carries the `ruleset_hash` it
  was scanned under; a differing hash means stale regardless of mtime. Without this, a
  newly added rule silently finds nothing because every file is still marked clean.
- **Respect the freshness guard.** Files touched within `freshnessSeconds` (default 60)
  are skipped; a live session may still be flushing.
- **Redaction differs by kind, deliberately.** `jsonl` streams line by line and rewrites
  only the offending line, matching against **raw line bytes** — never the parsed object,
  whose escape representation differs from what gitleaks reported. `text` reads whole and
  redacts as one unit, because a PEM block spans real newlines there and a line-at-a-time
  pass silently misses it.
- **Private keys are covered in `text` sources only.** In JSONL a PEM carries literal
  backslash-n, so gitleaks' multi-line rules never match it. Never let `status` or the
  audit database imply otherwise.
- **A dry run never writes the `files` cache.** `install` ends in a dry run; if it marked
  files clean the first real run would find nothing, forever, while reporting success.
- **Refuse, loudly, rather than skip:** symlinks, non-UTF-8 files, `.env` and credential
  stores, and `text` files over 8 MB. Each becomes a `file_errors` row and a `partial`
  state in `status` — never a silent pass rendered green.
- **Writes are atomic** — exclusive temp file, permissions, `fsync` file, `rename`,
  `fsync` parent directory. ACLs, xattrs, and hardlink identity do not survive; say so
  rather than implying they do.
- **scrbddy modifies no other tool's configuration.** It installs no editor hooks and
  never edits `~/.claude/settings.json` or `~/.codex/config.toml`.

## Things that look like bugs but are not

- **launchd on darwin, crontab on linux.** macOS `cron` needs Full Disk Access before it
  can read `~/.claude` at all; a per-user LaunchAgent inherits the session's grants. No
  equivalent applies on linux. The CLI calls it cron on both.
- **SQLite-backed histories are out of scope** — not scanned, not reported, absent from
  the registry. They are live WAL-mode databases held open by running apps. This leaves
  Cursor effectively uncovered, since its IDE chats exist only in `state.vscdb`; the
  `cursor` source covers metadata files, not conversation content.
- **`install` ends in a dry run.** The first pass covers the whole corpus with no backups
  behind it, so the finding count is shown before anything is modified.
- **Rewriting a JSONL line is not byte-preserving.** `JSON.parse`/`stringify` normalizes
  unicode escapes and whitespace on that line. Accepted, and scoped to lines with findings.

## Code standards

`eslint-plugin-agent-code-guard` is the lint floor: typed errors, validated boundaries,
exhaustive switches — `SourceKind` in particular. Boundaries requiring a `Schema` decode:
the gitleaks report, every database row, and any user-supplied path. There is no config
file — settings are rows in the database.

A failure on one file is logged, recorded against the run, and does not abort the rest.
