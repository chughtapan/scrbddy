# scrbddy — design

**Status:** approved 2026-08-04

A cron-driven TypeScript CLI that scans coding-agent transcripts and shell history
for credentials, redacts what it finds in place, and records what it changed.

## Threat model

The transcripts live in the user's home directory at mode 0600. Anyone who can read
`~/.claude/projects` can also read `~/.aws/credentials`, `~/.ssh/`, and
`~/.codex/auth.json`, which hold live credentials in a more usable form. Redaction
therefore does not defend against local compromise.

What it defends against is egress:

- **Accidental sharing** — publishing a session, pasting a log into an issue, attaching a transcript.
- **Sync and backup spread** — Time Machine, iCloud, Dropbox, or a repo that picks up dotfiles.

Redaction is forward-looking only. Versioned backups and sync services retain the
pre-redaction copy, so scrubbing today does not remove a secret already captured by Time
Machine or already pushed. This is a second reason the rotation list (§8) is the real
output: it is the only part of this tool that addresses a secret which has already left.

A secret that reached a transcript also reached the model provider. The correct
response to a finding is to **rotate the key**; redaction is hygiene, not containment.
This is why the audit database (§8) is a first-class output rather than a debugging aid:
its purpose is to tell the user which keys to rotate.

## Non-goals

- No whole-file backup. The vault seals each redacted secret and the site it came from
  for 30 days, so a redaction is reversible with `scrbddy rollback` inside that window
  and permanent after it. Language elsewhere in this document calling redaction
  irreversible predates the vault; read it as "permanent once the epoch key expires".
- **SQLite-backed histories are out of scope entirely** — not scanned, not reported.
  See §6.6 for what this excludes.
- No custom detectors. Detection is delegated to gitleaks.
- No daemon, no TUI, no HTTP server.
- **No modification of any other tool's configuration.** scrbddy installs no editor
  hooks and never edits `~/.claude/settings.json` or `~/.codex/config.toml`.

## 1. Stack

Effect throughout. Nothing hand-rolled where Effect provides it — no manual `spawn`, no
`node:fs`, no hand-written argument parsing, no `console.log`, no `try`/`catch`.

Effect 3, the stable line — `effect@^3.22.1`, not the 4.0 beta.

| Concern | Module |
|---|---|
| CLI parsing, help, completions | `@effect/cli` — `Command`, `Options`, `Args` |
| Database | `@effect/sql-sqlite-node` — `SqliteClient`, `SqliteMigrator` |
| SQL, migrations, typed queries | `@effect/sql` — `SqlClient`, `SqlSchema`, `Migrator` |
| Spawning gitleaks | `@effect/platform` — `Command`, `CommandExecutor` |
| Filesystem | `@effect/platform` — `FileSystem`, `Path` |
| Node runtime and services | `@effect/platform-node` — `NodeContext`, `NodeRuntime` |
| Decoding every boundary | `Schema` from `effect` core |
| Errors | `Schema.TaggedError` |
| Logging | `effect/Logger`, `Effect.log*` |
| Tests | `@effect/vitest` |

`@effect/*` packages held at versions compatible with `effect@3.22.x`. `Schema` lives in
core; the standalone `@effect/schema` package is superseded and is not a dependency.

Two naming collisions to keep straight: `Command` is both a CLI subcommand
(`@effect/cli`) and a subprocess (`@effect/platform`), and `Schedule` is both an Effect
primitive and this project's launchd module.

Runtime prerequisites: the `gitleaks` executable, and `better-sqlite3` — a native module
pulled in by `@effect/sql-sqlite-node`. It ships prebuilt binaries for common platforms,
so installs do not normally compile, but it is a real native dependency rather than a
wrapper over the standard library.

Effect source for reference lives at `.repos/effect`, cloned by
`scripts/prepare-effect.sh` on `prepare` and excluded from version control. It is pinned
to the `effect@3.22.1` tag: the repository's `main` branch is now the 4.0 line, whose
modules live under `effect/unstable/` and do not match the API this project uses. Keep
the tag in the script in step with `package.json`.

## 2. Architecture

All state under `~/.scrbddy/`.

```
cron (launchd, daily)  ─┐
                        ├─> select changed files ─> gitleaks ─> filter ─> redact ─> audit
scrbddy scan (manual)  ─┘        (ScanState)        (Scanner)          (Redactor)  (Audit)
```

Each service is a `Context.Tag` with a `Layer`, one purpose each:

| Module | Responsibility |
|---|---|
| `Sources.ts` | Platform-conditional registry plus detection: expand globs, stat, report which sources are present. |
| `Scanner.ts` | Run gitleaks, decode its JSON, apply the rule allowlist. |
| `Redactor.ts` | Rewrite matched spans in place, per file kind. |
| `Vault.ts` | The epoch key store and the AES-256-GCM seal: login keychain on darwin, a 0600 file elsewhere. |
| `Restore.ts` | Undo a redaction: open a sealed secret and write it back at the site its placeholder marks. |
| `FileSwap.ts` | Replace a file's contents atomically, plus the byte-level reads and the symlink and freshness predicates its callers gate on. |
| `Database.ts` | `SqliteClient` layer, migrations, and settings rows (custom paths, disabled sources). |
| `Audit.ts` | Records every redaction and run; answers the rotation query. |
| `ScanState.ts` | Per-file mtime/size cache and ruleset-hash invalidation. |
| `Schedule.ts` | Install and remove the schedule: launchd on darwin, crontab on linux. |
| `main.ts` | `Command` tree, the scan pipeline, and layer composition. |
| `bin.ts` | The executable entry point: reads argv, provides `appLayer`, runs. |

`Audit` and `ScanState` depend on `SqlClient`; everything touching disk depends on
`FileSystem`. Layers are composed in `main.ts` and provided once in `bin.ts`, never locally.

## 3. Source registry

```ts
type SourceKind = 'jsonl' | 'text'

type Platform = 'darwin' | 'linux'

type Source = {
  readonly id: string
  readonly label: string
  readonly kind: SourceKind
  readonly paths: readonly string[]        // globs, ~-expanded at detect time
  readonly platforms?: readonly Platform[] // omitted means both
}
```

scrbddy supports darwin and linux, so the registry is platform-conditional rather than
one flat list. Sources for the wrong platform are absent from detection entirely, not
reported as `not found`.

Grounded in the storage locations researched and verified on this machine:

| id | kind | paths |
|---|---|---|
| `claude` | jsonl | `~/.claude/projects/**/*.jsonl`, `~/.claude/history.jsonl` |
| `claude-shell` | text | `~/.claude/shell-snapshots/**` |
| `codex` | jsonl | `~/.codex/sessions/**/*.jsonl`, `~/.codex/archived_sessions/**/*.jsonl`, `~/.codex/history.jsonl`, `~/.codex/session_index.jsonl` |
| `codex-shell` | text | `~/.codex/shell_snapshots/**` |
| `cursor` | text | `~/.cursor/projects/**`, `~/.cursor/ai-tracking/**` |
| `cursor-linux` | text | `~/.config/Cursor/User/workspaceStorage/**` (linux only) |
| `opencode` | jsonl | `~/.local/share/opencode/**`, `~/.config/opencode/**` |
| `copilot` | jsonl | `~/.copilot/**` |
| `aider` | text | `~/.aider.chat.history.md`, `~/.aider.input.history` |
| `gemini` | jsonl | `~/.gemini/tmp/**` |
| `zsh` | text | `~/.zsh_history` |
| `zsh-sessions` | text | `~/.zsh_sessions/*.history` (darwin only) |
| `bash` | text | `~/.bash_history`, `~/.sh_history` |
| `fish` | text | `~/.local/share/fish/fish_history` |
| `repl` | text | `~/.python_history`, `~/.node_repl_history`, `~/.psql_history`, `~/.sqlite_history`, `~/.mysql_history`, `~/.irb_history` |

Sources absent from the machine are reported as `not found` and cost one `stat`.
Per-project files that can appear anywhere (for example a repo-local
`.aider.chat.history.md`) are out of registry scope; users add them via
`scrbddy path add`.

## 4. Selecting files to scan

The `files` table (§8) caches `{mtime_ms, size}` per absolute path. A file is scanned
when it is new, or when either value differs. This is what makes a ~6 GB corpus (≈3,200
transcript files on the development machine) viable on a daily schedule: the first run
is full, later runs touch only what moved.

Holding this in the database rather than a JSON file matters at that row count: an
upsert per changed file replaces serializing and rewriting the entire cache on every
run.

Two correctness requirements:

1. **Post-write state.** After redacting a file, record its mtime and size *after* the
   rewrite. Recording pre-write values re-queues the file on every subsequent run.
2. **Ruleset invalidation.** Each `files` row stores the `ruleset_hash` it was scanned
   under — SHA-256 of the gitleaks version string, the bytes of the shipped gitleaks
   config, the sorted rule allowlist, the scanner argument vector, the source's `kind`,
   and a `REDACTOR_VERSION` constant bumped whenever redaction or parsing behaviour
   changes. Hashing only the gitleaks config would leave rows marked clean across a
   scrbddy upgrade that changed how files are parsed or rewritten. A row whose hash differs from the current one
   is stale regardless of mtime, so a ruleset change re-scans everything without a
   separate invalidation step. Without this, upgrading gitleaks or adding a rule
   silently finds nothing, because every file is still marked clean.

**A dry run never writes `files`.** `scrbddy install` ends in a dry run; if that pass
marked every file clean, the first scheduled run would find nothing and the tool would
redact nothing, forever, while reporting success. State is written only by a run that
applies.

mtime is a heuristic. Restores and `rsync` can reinstate old timestamps, so a file can
be missed; `scrbddy scan --all` bypasses the cache.

**Freshness guard.** Files modified within `freshnessSeconds` (default 60) are skipped.
A live session may still be flushing, and rewriting a file underneath a running agent is
the most likely way for this tool to corrupt something.

## 5. Detection

gitleaks runs offline. It accepts a single path per invocation, which splits the
pipeline in two:

- **Full run** (first run, `--all`, or after ruleset invalidation): one invocation per
  source root directory. A handful of processes cover the whole corpus.
- **Incremental run**: one invocation per changed file. The changed set is normally a
  few files, so process-spawn overhead is irrelevant. The run type alone selects the
  shape; there is no tunable threshold.

```
gitleaks dir <path> --config <shipped.toml> --report-format json --report-path <tmp>
```

`Command` from `@effect/platform` runs it. **A nonzero exit is not a failure:** gitleaks
exits nonzero precisely when it finds leaks, so status is interpreted, not merely
checked — findings-present and hard-failure are distinct outcomes, and conflating them
would turn every successful detection into a `GitleaksFailure`.

The report file is itself a secret-bearing artifact: `--report-path` writes raw `Secret`
and `Match` values in plaintext. It is created inside `~/.scrbddy/` (mode 0700) with
mode 0600, read once, and deleted in a `Scope` finaliser so a crash cannot strand it in
a world-readable temp directory.

**Invocation boundary.** A full run invokes gitleaks per *source root*, which can walk
files the registry's globs never matched — including credential stores and SQLite
databases sitting in the same directory. Findings are therefore filtered back against
the resolved glob set before anything is redacted, and paths outside it are discarded. The report is decoded with
`Schema.Array(GitleaksFinding)`; the fields consumed are `RuleID`, `File`, `StartLine`,
`StartColumn`, `EndColumn`, `Match`, `Secret`. A malformed report fails the run for that
path rather than yielding partially-typed findings, because the values drive irreversible
edits.

### 5.1 Restricted ruleset

gitleaks is tuned on source code. Transcripts are model-generated prose dense with
base64 blobs, UUIDs, hashes, JWT-shaped strings, invented example keys, and quoted
documentation — material on which high-recall rules misfire. With irreversible
redaction, every misfire is a permanent edit.

Detection is therefore **fail-closed**, in two layers:

1. The shipped gitleaks config uses `[extend] useDefault = true` with the noisiest
   rules disabled, as a performance measure.
2. `scanner.ts` then **drops any finding whose `RuleID` is not in an explicit
   `ALLOWED_RULES` set.** This is the real gate. New rules introduced by a future
   gitleaks release are inert until deliberately added.

`ALLOWED_RULES` holds only structurally unambiguous, provider-prefixed credentials —
Anthropic, OpenAI, GitHub PAT and fine-grained tokens, AWS access key IDs, Slack
tokens, Google API keys, Stripe live keys, SendGrid, Twilio, npm, PyPI, and PEM private
key blocks. Generic and entropy-based rules are excluded.

This trades away the long tail of homegrown credential formats. That recall was not
safely actionable under irreversible redaction anyway; that recall is simply not covered, and
`status` does not claim otherwise. There is no relaxed-rules mode.

## 6. Redaction

Replacement text is `[REDACTED:<RuleID>]`. Within a file, every exact occurrence of a
found secret is replaced, not only the first — a credential typically recurs across a
tool call and its result.

Redaction rewrites real user files with no backup behind it, so every gate in §6.3 is a
correctness requirement rather than hardening. Several were learned from Bulwark's
redactor (Apache 2.0, `crates/bulwark-core/src/ai_scan/redact.rs`), which hit them in
production; see §14.

### 6.1 jsonl — streamed, line-scoped

Read the file **one line at a time**, never whole. Lines without a finding are copied
through byte-identical. A line with a finding is parsed as JSON, its string values
walked and replaced, re-serialized, and written in place of the original.

Peak memory is the longest line, measured at 0.5 MB across a corpus whose largest file
is 115 MB. Coverage stays 100% — every byte is examined. This is deliberately *not*
Bulwark's fixed scan window, which bounds memory by never inspecting past a cutoff and
therefore silently under-reports on exactly the long sessions most likely to hold a
secret.

Line-scoping also keeps the blast radius at one line: a misfiring rule cannot damage a
whole transcript.

**Multi-line secrets are a known gap in JSONL, not a solved case.** A PEM stored in JSON
is serialised with literal backslash-n; the file contains no real newline byte
(verified). gitleaks' multi-line rules expect real newlines, so they do not match, and
such a key is never detected in a transcript at all. Compounding it, `JSON.parse`
converts those escapes to real newlines, so gitleaks' reported `Secret` — taken from raw
bytes — would not appear in the decoded string.

Two consequences, both binding:

1. Matching is performed against **the raw line text**, not the parsed object, so the
   reported `Secret` is compared against the same bytes gitleaks saw.
2. `status` and the audit database must not imply private keys are covered in `jsonl`
   sources. They are covered in `text` sources only.

`JSON.parse` → `JSON.stringify` is not byte-preserving: it normalizes unicode escapes
and insignificant whitespace on the rewritten line. Consumers reading these files
line-by-line are unaffected; anything holding byte offsets is not. Accepted, and scoped
to lines that actually contain a finding.

A line that fails to parse as JSON is left untouched and recorded as an error against
the run.

### 6.2 text — whole file, one unit

Read the whole file and redact it as a single unit. Registry `text` sources are small —
the largest shell history on the development machine is 48 KB — and a file larger than
**8 MB** is refused and reported rather than loaded.

Whole-unit redaction is required here, not a shortcut: in a plaintext file a PEM private
key spans real newlines, and a line-at-a-time pass matches none of them. Bulwark's
comment on the bug it replaced (`redact.rs:143-146`): *"multi-line secrets … can never
match a line-at-a-time pass — the previous line-oriented redactor reported those files
'redactable' and then left the secret on disk."* Silent non-redaction is the worst
outcome available, because the audit database then asserts a file is clean when it is
not.

The blast-radius guarantee therefore differs by kind, and `scrbddy status` says so
rather than implying one rule.

### 6.3 Refusal gates

Each gate refuses loudly — an error recorded against the run and shown in `status` —
never a silent skip.

| Gate | Rule |
|---|---|
| **Symlink** | `readLink` succeeds exactly when the path is a symlink; if it does, refuse. `realPath` is compared against the resolved path to catch symlinked ancestors. Paths come from globbing `$HOME`, and without this a planted symlink redirects the overwrite onto any file the user can write. **Residual risk, accepted:** Effect's `FileSystem` exposes only plain open flags, so `O_NOFOLLOW` is unavailable and a symlink swapped in between the check and the open still redirects the write. This stops accidents, not an adversary with local write access — who, per the threat model, has already won. |
| **Non-UTF-8** | A file that is not valid UTF-8 is refused, not decoded lossily. A lossy round-trip turns each stray byte into a 3-byte `U+FFFD` and corrupts the file. `.zsh_history` with metafied bytes is the live case. |
| **Functional secrets** | Never rewrite a file whose secrets are load-bearing: `.env` and `.env.*`, and known credential stores (`auth.json`, `.credentials.json`, `mcp-oauth-tokens.json`, `*.pem`, `*.key`). These hold working credentials; redacting one breaks the tool and destroys the only copy. The answer for these is rotation. Reachable only through `customPaths`, and refused there. |
| **Freshness** | Files modified within `freshnessSeconds` are skipped (§4). |
| **Size** | `text` files over 8 MB are refused rather than read whole. |

### 6.4 Atomicity

Write to a temp file in the same directory, created with an exclusive flag (`wx`) so a
pre-existing name is never written through. Apply the original's permission bits, then
`fsync` the file, then `rename` over the original, then `fsync` the parent directory —
without the last step the rename itself is not durable across a power loss. On any
failure the temp file is removed.

Known losses, accepted and stated rather than implied away: the rewritten file is a new
inode, so ACLs, extended attributes, BSD flags, and hardlink identity do not survive.
Permissions are applied before `fsync` so the durable copy already carries them.

### 6.5 Races this design does not close

Three, each real and each accepted with a named mitigation rather than a claim of safety.

- **Open file handles.** `rename` swaps the inode; a process still holding the old one
  keeps appending to an unlinked file, and that output is lost. The freshness guard
  (§6.3) proves nothing about open descriptors — only that nothing wrote recently. It
  reduces the window; it does not close it. The 60-second default is a trade, and
  raising it trades coverage for safety.
- **Scan-to-write.** A file can change between gitleaks reading it and the rewrite. Size
  and mtime are re-checked immediately before the swap and the file is skipped if either
  moved, which shrinks the window without eliminating it.
- **Filesystem versus database.** A rewrite and its audit row cannot commit atomically.
  The audit row is written **first**, marked `pending`, and promoted after the rename
  succeeds. A crash between the two leaves a `pending` row — a visible over-report,
  which is the safe direction: it may name a key that was not actually redacted, but it
  never destroys a secret without recording it.

### 6.6 Excluded: SQLite-backed histories

Histories stored in SQLite are **out of scope** — not scanned, not reported, absent
from the registry. They are live databases that a running Cursor or Codex holds open in
WAL mode, and an unbacked in-place `UPDATE` against one is the realistic path to a
corrupt store. Reporting on them without being able to act was a status display that
looked like coverage.

What this excludes, stated plainly so it is not rediscovered later:

- `~/.codex/state_5.sqlite`, `logs_2.sqlite`, `memories_1.sqlite`, `goals_1.sqlite`
- Cursor's `state.vscdb` under `~/Library/Application Support/Cursor/User/globalStorage/`

**Cursor is therefore effectively uncovered.** Its IDE chats live only in `state.vscdb`.
The `cursor` source scans `~/.cursor/projects/**` and `~/.cursor/ai-tracking/**`, which
are metadata rather than conversation content, so a green `cursor` line in `status`
means those files are clean — not that Cursor chats have been checked.

With SQLite gone, `SourceKind` is `'jsonl' | 'text'`. A binary clean/findings display would be
dishonest, because a source can be neither: files skipped as fresh, refused by a §6.3
gate, or failed to parse are *unexamined*, and rendering them green asserts coverage the
run never achieved. `status` renders `clean`, `findings`, `partial` (with a count of
unexamined files and why), and `not found`.

## 7. Concurrency

An **OS-held advisory lock** (`flock`) on `~/.scrbddy/lock` serialises a scheduled run
against a manual `scrbddy scan`. The kernel releases it when the holder dies, so a
crashed run never strands it.

Deliberately not a timestamp heuristic: a "stale after one hour" rule breaks the lock
underneath any legitimate full scan that runs longer than an hour — and the first pass
over a 6 GB corpus is exactly that — letting two processes rewrite the same file at
once. Age is not evidence of death.

## 8. Database

`~/.scrbddy/scrbddy.db`, mode 0600, WAL mode, `PRAGMA foreign_keys = ON`.

`Database.ts` provides `SqliteClient.layer` from `@effect/sql-sqlite-node` and applies
`SqliteMigrator` on startup. Migrations are numbered files under `migrations/`, so the
schema below is the state after migration 1 rather than a `CREATE TABLE` run at boot.
Queries go through `SqlSchema`, which decodes rows into the same `Schema` types used
everywhere else — no hand-written row mapping.

One database holds three tables: the redaction audit, run history, and the scan cache.

```sql
CREATE TABLE runs (
  id             INTEGER PRIMARY KEY,
  started_at     TEXT    NOT NULL,
  finished_at    TEXT,
  dry_run        INTEGER NOT NULL,
  ruleset_hash   TEXT    NOT NULL,
  files_scanned  INTEGER NOT NULL DEFAULT 0,
  files_changed  INTEGER NOT NULL DEFAULT 0,
  error          TEXT
);

CREATE TABLE redactions (
  id           INTEGER PRIMARY KEY,
  run_id       INTEGER NOT NULL REFERENCES runs(id),
  ts           TEXT    NOT NULL,
  path         TEXT    NOT NULL,
  source_id    TEXT    NOT NULL,
  line         INTEGER,
  rule         TEXT    NOT NULL,
  secret_hash  TEXT    NOT NULL,
  hint         TEXT    NOT NULL,   -- safe identifier, e.g. "sk-ant-…7Yq2"
  context      TEXT    NOT NULL,
  dry_run      INTEGER NOT NULL,
  state        TEXT    NOT NULL DEFAULT 'pending'   -- pending | applied; see §6.5
);
CREATE INDEX idx_redactions_hash ON redactions(secret_hash);
CREATE INDEX idx_redactions_ts   ON redactions(ts);
CREATE INDEX idx_redactions_rule ON redactions(rule);

CREATE TABLE settings (
  key    TEXT PRIMARY KEY,
  value  TEXT NOT NULL
);

CREATE TABLE custom_paths (
  path  TEXT PRIMARY KEY,
  kind  TEXT NOT NULL CHECK (kind IN ('jsonl','text'))
);

CREATE TABLE file_errors (
  id      INTEGER PRIMARY KEY,
  run_id  INTEGER NOT NULL REFERENCES runs(id),
  path    TEXT    NOT NULL,
  reason  TEXT    NOT NULL,  -- symlink | non-utf8 | functional-secret | oversize | parse | io
  detail  TEXT,
  ts      TEXT    NOT NULL
);
CREATE INDEX idx_file_errors_run ON file_errors(run_id);

CREATE TABLE files (
  path          TEXT PRIMARY KEY,
  source_id     TEXT    NOT NULL,
  mtime_ms      INTEGER NOT NULL,
  size          INTEGER NOT NULL,
  ruleset_hash  TEXT    NOT NULL,
  scanned_at    TEXT    NOT NULL
);

```

`SqliteMigrator` owns its own version table; there is no hand-rolled `meta` row.

A hash alone is not actionable: `sha256:9f2c1a4e` does not say *which* credential to
rotate, and rotation is the entire point. Each row therefore carries a **`hint`** — the
rule's provider prefix plus the final four characters, e.g. `sk-ant-…7Yq2`. Enough to
find the key in a provider console, far too little to reconstruct it.

**`secret_hash` is a truncated SHA-256; the secret itself is never stored.** `context`
carries ~40 characters either side with the secret already elided. Storing raw context
would make this database a fresh, indexed, permanent copy of everything the tool just
cleaned — a worse leak than the one being fixed. This is the single most important
constraint on the schema.

Why a database rather than an append-only log: with no backups, this is the tool's only
error-detection channel, and being able to *interrogate* it is the point.

```sql
-- keys to rotate: distinct live secrets, most recently seen first
SELECT rule, hint, secret_hash, COUNT(*) AS hits, MAX(ts) AS last_seen
FROM redactions WHERE dry_run = 0 AND state = 'applied'
GROUP BY rule, secret_hash ORDER BY last_seen DESC;
```

That query is the deliverable implied by the threat model (§Threat model): a secret in a
transcript also reached the provider, so the actionable output is a rotation list, not a
cleaned file. It also answers "did rule X start misfiring after the last upgrade" — a
`GROUP BY rule, run_id` — which under irreversible redaction is how a bad rule gets
caught before it runs again.

`scrbddy status` renders the recent tail and the rotation summary.

Retention is unbounded by default; rows are small and the history is the value. `scrbddy
audit --prune <days>` deletes older rows.

## 9. Configuration

There is no config file. Settings live in the database (§8) as rows, and the schedule
lives in the platform's own scheduler entry, which is already its source of truth.

| Setting | Home |
|---|---|
| custom paths | `settings` rows, written by `scrbddy path add` |
| disabled sources | `settings` rows, written by `scrbddy source disable` |
| `freshnessSeconds` | `settings` row, default 60 |
| schedule | the launchd plist / crontab line itself |

This removes a file format, a `Schema` boundary, and a class of drift where a
hand-edited JSON file disagrees with the installed schedule. `scrbddy status` renders
the effective settings, so they stay inspectable without being hand-editable.

## 10. Scheduling

Two backends behind one `Schedule` service, selected by platform.

**darwin — launchd.** `~/Library/LaunchAgents/com.scrbddy.scan.plist`, with
`ProgramArguments` invoking the resolved absolute path to the `scrbddy` executable,
`StartCalendarInterval` from the requested time, `RunAtLoad` false, and stdout/stderr to
`~/.scrbddy/log/`. Installed with `launchctl bootstrap`, removed with `launchctl bootout`.

launchd rather than crontab is macOS-specific reasoning: the cron daemon needs Full Disk
Access granted before it can read `~/.claude` at all, whereas a per-user LaunchAgent
inherits the session's TCC grants.

**linux — crontab.** A single managed line in the user crontab, delimited by
`# BEGIN scrbddy` / `# END scrbddy` so install and uninstall can rewrite exactly their
own block and never disturb neighbouring entries. No TCC equivalent applies.

The CLI reads as `cron` on both.

**Executable resolution.** launchd and cron run with a minimal environment and almost no
`PATH`, so resolving `scrbddy` alone is not enough: the npm shim's `#!/usr/bin/env node`
needs `node`, and the scanner needs `gitleaks`. `scrbddy install` resolves **all three**
to absolute paths, verifies each is executable, writes them into the schedule entry's
environment, and refuses to install if any is unresolvable. A schedule that cannot find
its interpreter is a silent no-op at 3 a.m., indistinguishable from a clean run. See §15.

The claim that a LaunchAgent inherits usable Full Disk Access is **unverified**. It is
the documented reason to prefer launchd over cron on macOS, but `install` does not rely
on it: it probe-reads one registry path from the schedule context and reports plainly if
that context cannot read what the interactive session can.

## 11. CLI

A `Command` tree from `@effect/cli`. Help text, `--help` on every subcommand,
and shell completions come from the command definitions; none of it is written by hand.

```
scrbddy status                       detected sources, per-source state, last run, rotation summary
scrbddy scan [--dry-run] [--all] [--source <id>]
scrbddy audit [--rotate] [--rule <id>] [--since <date>] [--prune <days>]
                                     query the redaction history
scrbddy install                      detect sources, write config, install schedule,
                                     then run the first scan with --dry-run
scrbddy uninstall                    remove the schedule
scrbddy rollback [--list] [--run <id>] [--path <path>] [--id <id>]
                                     put a sealed secret back while it still exists
scrbddy path add <path> --kind jsonl|text
scrbddy path rm|list                 custom paths; kind is required on add
scrbddy source enable|disable <id>
```

`scrbddy audit --rotate` prints the rotation list — the tool's primary output under the
threat model.

`install` deliberately ends in a dry run. The first pass covers the entire corpus, so the
finding count is shown before anything is modified.

```
$ scrbddy status

scrbddy  ● scheduled   next run 03:00

DETECTED
  ● claude        1635 files   clean        scanned 2h ago
  ● claude-shell    18 files   clean        scanned 2h ago
  ● codex         1561 files   clean        scanned 2h ago
  ● codex-shell     24 files   clean        scanned 2h ago
  ● cursor          12 files   clean        scanned 2h ago
  ● zsh              1 file    1 finding    scanned 2h ago
  ○ aider          not found

CUSTOM
  ● ~/notes/scratch.md          clean

LAST RUN  3247 files · 1 redaction · 4.1s
          ~/.zsh_history:8830  github-pat   → rotate this key
```

## 12. Errors and code standards

Errors are `Schema.TaggedError` — `GitleaksFailure`, `RedactionFailure`,
`ConfigInvalid`, `ScheduleFailure` — surfaced in the effect's error channel and handled
with `Effect.catchTag`. No raw throws, no `try`/`catch`, no `any`, no `as`. Business
logic returning an `Effect` is written with `Effect.fn` so failures carry spans.

Boundaries decoded with `Schema`: the gitleaks report, every database row, and every
path from user input. `SourceKind` matches are exhaustive.

`eslint-plugin-agent-code-guard` is the lint floor and enforces most of the above at
edit time.

A failure on one file is logged with `Effect.logWarning`, recorded against the run, and
does not abort the remaining files.

## 13. Testing

`@effect/vitest`, with dependencies swapped by layer rather than by injected paths.
`FileSystem` is provided from a fixture layer, so no test can reach the real `$HOME` —
a test that scanned it would redact several gigabytes of real transcripts irreversibly.

- `Sources` resolves platform-conditional paths for both darwin and linux, and reports
  wrong-platform sources as absent rather than `not found`.
- `Scanner` runs against recorded gitleaks reports with a stub `CommandExecutor` layer,
  covering the allowlist dropping a disallowed `RuleID` and a malformed report failing
  the path.
- `Redactor` — one case per refusal gate in §6.3, each asserting the file is unchanged
  and an error is recorded: symlink, non-UTF-8 (metafied `.zsh_history` bytes), dotenv,
  credential store, oversized `text` file, fresh file.
- `Redactor` jsonl: streaming a fixture larger than any single buffer, asserting output
  is valid JSONL, only the target line differs byte-wise, and peak memory tracks the
  longest line rather than file size.
- `Redactor` text: a PEM block spanning real newlines is fully removed — the regression
  test for the line-oriented bug described in §6.2.
- `Redactor` atomicity: a failure mid-write leaves the original intact and no temp file.
- `Audit` rows contain no raw secret; the rotation query returns one row per distinct
  secret; migrations apply cleanly from empty.
- `ScanState` records post-write mtime and size; a ruleset-hash change re-scans
  previously clean files.
- `Schedule` writes and removes its own crontab block without disturbing neighbouring
  lines, and produces a valid plist on darwin.

## 14. Prior art

[Bulwark](https://github.com/vietanhdev/bulwark) (Apache 2.0) scans and redacts AI agent
transcripts across ten agents. It is **Linux-only** — its release workflow and flatpak
manifest target linux x64/arm64, and the sole Apple reference is "a Linux VM on Apple
silicon" — so it cannot serve the darwin half of this tool. It also does not scan shell
history content; its `ShellHistoryConfigCollector` inspects shell *configuration*.

scrbddy does not depend on it. Its redactor was read and these defences adopted, each
one scar tissue from a bug it already hit (`crates/bulwark-core/src/ai_scan/redact.rs`):

| Adopted | Source |
|---|---|
| Symlink refusal, `O_NOFOLLOW` open | `redact.rs:96-103`, `:308-316` |
| Non-UTF-8 refusal rather than lossy decode | `redact.rs:222-224` |
| Whole-unit redaction for multi-line secrets | `redact.rs:143-146` |
| Dotenv / functional-secret refusal | `redact.rs:108-120` |
| `O_EXCL` temp and atomic permission-preserving swap | `redact.rs:180-187`, `:201` |

Two places scrbddy deliberately diverges:

- **Bounded memory.** Bulwark caps at `MAX_SCAN_BYTES` and copies the tail verbatim,
  which bounds memory by never inspecting past the cutoff. scrbddy streams JSONL by line
  instead: same bounded memory, full coverage.
- **Automatic redaction.** Bulwark keeps redaction manual on principle
  (`redact.rs:1-3`). scrbddy redacts on a schedule, which is a deliberate product
  choice, and the reason §6.3's gates are load-bearing rather than defensive extras.

It also keeps `0600` backups. scrbddy does not, by explicit decision; the audit database
(§8) is the compensating control.

## 15. Distribution

A scheduled agent needs an absolute path to a real executable, so packaging is part of
this design rather than a follow-up.

- `package.json` `bin` entry pointing at the built CLI; the build emits a Node-runnable
  bundle.
- Installed via `npm install -g`, which puts `scrbddy` on `PATH` at a stable location.
- `scrbddy install` resolves that absolute path, verifies it is executable, and refuses
  to write a schedule otherwise. A plist or crontab line pointing at a relative or
  temporary path fails silently overnight, which is indistinguishable from working.
- CI builds and tests on darwin and linux, since both are supported platforms and
  `better-sqlite3` resolves prebuilds per platform and arch.

## GSTACK REVIEW REPORT

| Review | Trigger | Why | Runs | Status | Findings |
|--------|---------|-----|------|--------|----------|
| CEO Review | `/plan-ceo-review` | Scope & strategy | 0 | — | — |
| Codex Review | `/codex review` | Independent 2nd opinion | 1 | issues_found | 20 findings, 15 folded, 2 rejected, 3 open |
| Eng Review | `/plan-eng-review` | Architecture & tests (required) | 1 | issues_open | 26 issues, 2 critical gaps |
| Design Review | `/plan-design-review` | UI/UX gaps | 0 | — | — |
| DX Review | `/plan-devex-review` | Developer experience gaps | 0 | — | — |

**CODEX:** Found 20 issues the four-section review missed. Two verified by direct test:
JSONL stores PEM keys with literal backslash-n so gitleaks never matches them and the
parse-then-replace step cannot work; Effect 3's `FileSystem` exposes no `O_NOFOLLOW`,
making the approved symlink gate unbuildable as written.

**CROSS-MODEL:** Both reviewers independently reached fail-closed rule allowlisting, and
both flagged unattended irreversible redaction as the core risk. Codex went further and
recommended making redaction manual; that contradicts a decision the user made twice and
was not applied.

**VERDICT:** ENG REVIEW COMPLETE — scope reduced from 10 modules to 8, 15 findings folded
into the spec, 12 implementation tasks emitted. Not CLEARED: three decisions remain open.

**UNRESOLVED DECISIONS:**
- Codex #1 — redaction should be manual, not scheduled. Rejected in favour of the user's
  standing decision; recorded because two independent reviewers reached it.
- Codex #4 — `rename` under an open file handle loses an active agent's subsequent
  writes. Mitigated by the freshness guard, not closed. No mechanism proposed.
- Codex #9 — gitleaks' nonzero-exit-on-findings behaviour is documented but unverified
  here; `gitleaks` is not installed on this machine.
