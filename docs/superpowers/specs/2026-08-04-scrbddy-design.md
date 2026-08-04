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

A secret that reached a transcript also reached the model provider. The correct
response to a finding is to **rotate the key**; redaction is hygiene, not containment.
This is why the audit database (§8) is a first-class output rather than a debugging aid:
its purpose is to tell the user which keys to rotate.

## Non-goals

- No backup or restore. Redaction is irreversible by design decision.
- **SQLite-backed histories are out of scope entirely** — not scanned, not reported.
  See §6.3 for what this excludes.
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
| `Sources.ts` | Static registry: where each harness and shell stores history. Pure data, no service. |
| `Detect.ts` | Expand globs, stat, report which sources are present on this machine. |
| `Scanner.ts` | Run gitleaks, decode its JSON, apply the rule allowlist. |
| `Redactor.ts` | Rewrite matched spans in place, per file kind. |
| `Database.ts` | `SqliteClient` layer plus migrations. |
| `Audit.ts` | Records every redaction and run; answers the rotation query. |
| `ScanState.ts` | Per-file mtime/size cache and ruleset-hash invalidation. |
| `Config.ts` | User config: disabled sources, custom paths, schedule. |
| `Schedule.ts` | Install and remove the launchd agent. |
| `main.ts` | `Command` tree, layer wiring, `NodeRuntime.runMain`. |

`Audit` and `ScanState` depend on `SqlClient`; everything touching disk depends on
`FileSystem`. Layers are provided once at the edge in `main.ts`, never locally.

## 3. Source registry

```ts
type SourceKind = 'jsonl' | 'text'

type Source = {
  readonly id: string
  readonly label: string
  readonly kind: SourceKind
  readonly paths: readonly string[]   // globs, ~-expanded at detect time
}
```

Grounded in the storage locations researched and verified on this machine:

| id | kind | paths |
|---|---|---|
| `claude` | jsonl | `~/.claude/projects/**/*.jsonl`, `~/.claude/history.jsonl` |
| `claude-shell` | text | `~/.claude/shell-snapshots/**` |
| `codex` | jsonl | `~/.codex/sessions/**/*.jsonl`, `~/.codex/archived_sessions/**/*.jsonl`, `~/.codex/history.jsonl`, `~/.codex/session_index.jsonl` |
| `codex-shell` | text | `~/.codex/shell_snapshots/**` |
| `cursor` | text | `~/.cursor/projects/**`, `~/.cursor/ai-tracking/**` |
| `opencode` | jsonl | `~/.local/share/opencode/**`, `~/.config/opencode/**` |
| `copilot` | jsonl | `~/.copilot/**` |
| `aider` | text | `~/.aider.chat.history.md`, `~/.aider.input.history` |
| `gemini` | jsonl | `~/.gemini/tmp/**` |
| `zsh` | text | `~/.zsh_history`, `~/.zsh_sessions/*.history` |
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
   config, and the sorted rule allowlist. A row whose hash differs from the current one
   is stale regardless of mtime, so a ruleset change re-scans everything without a
   separate invalidation step. Without this, upgrading gitleaks or adding a rule
   silently finds nothing, because every file is still marked clean.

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
  few files, so process-spawn overhead is irrelevant; when it is not, the full-run path
  applies instead. The switch is a size threshold on the changed set.

```
gitleaks dir <path> --config <shipped.toml> --report-format json --report-path <tmp>
```

`Command` from `@effect/platform` runs it — exit status and stderr become
typed failures rather than something to inspect by hand. The report is decoded with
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
safely actionable under irreversible redaction anyway; those cases are reported by
`--dry-run` runs with the allowlist relaxed, and handled by hand.

## 6. Redaction

Replacement text is `[REDACTED:<RuleID>]`. Within a file, every exact occurrence of a
found secret is replaced, not only the first — a credential typically recurs across a
tool call and its result.

### 6.1 jsonl

Only the offending line is touched: parse that single line as JSON, walk its string
values, replace, re-serialize, and splice it back. Every other line stays byte-identical,
so a bad rule cannot damage a whole transcript.

`JSON.parse` → `JSON.stringify` is not byte-preserving: it normalizes unicode escapes
and insignificant whitespace on the rewritten line. Consumers that read these files
line-by-line are unaffected; anything holding byte offsets into the file would not be.
Accepted, and scoped to lines that actually contain a finding.

If a line fails to parse as JSON, it is treated as `text`.

### 6.2 text

Direct replacement of the matched span. No structural parsing.

### 6.3 Excluded: SQLite-backed histories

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

With SQLite gone, `SourceKind` is `'jsonl' | 'text'` and `status` renders two states
plus absence: `clean`, `findings`, `not found`.

### 6.4 Atomicity

Write to a sibling temp file, `fsync`, then `rename` over the original. A crash
mid-redaction leaves either the old file or the new one, never a truncated one.
Original mode and ownership are preserved.

## 7. Concurrency

`~/.scrbddy/lock` is created with `O_EXCL` and holds pid and start time, so a scheduled
run and a manual `scrbddy scan` cannot rewrite the same file concurrently. A lock older
than one hour is treated as stale and broken.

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
  context      TEXT    NOT NULL,
  dry_run      INTEGER NOT NULL
);
CREATE INDEX idx_redactions_hash ON redactions(secret_hash);
CREATE INDEX idx_redactions_ts   ON redactions(ts);
CREATE INDEX idx_redactions_rule ON redactions(rule);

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

**`secret_hash` is a truncated SHA-256; the secret itself is never stored.** `context`
carries ~40 characters either side with the secret already elided. Storing raw context
would make this database a fresh, indexed, permanent copy of everything the tool just
cleaned — a worse leak than the one being fixed. This is the single most important
constraint on the schema.

Why a database rather than an append-only log: with no backups, this is the tool's only
error-detection channel, and being able to *interrogate* it is the point.

```sql
-- keys to rotate: distinct live secrets, most recently seen first
SELECT rule, secret_hash, COUNT(*) AS hits, MAX(ts) AS last_seen
FROM redactions WHERE dry_run = 0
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

`~/.scrbddy/config.json`, decoded through a `Schema.Class`. A malformed or
partially-hand-edited config fails with a `SchemaError` naming the offending field
rather than silently defaulting — a config that quietly loses `freshnessSeconds` would
disable a safety guard without saying so.

```json
{
  "version": 1,
  "disabledSources": [],
  "customPaths": ["~/notes/scratch.md"],
  "schedule": { "hour": 3, "minute": 0 },
  "freshnessSeconds": 60
}
```

## 10. Scheduling

**launchd, not crontab.** On macOS the cron daemon needs Full Disk Access granted
before it can read `~/.claude` at all; a per-user LaunchAgent runs in the user's session
and inherits existing TCC grants. The UX still reads as cron.

`~/Library/LaunchAgents/com.scrbddy.scan.plist` — `ProgramArguments` invoking
`scrbddy scan`, `StartCalendarInterval` from `config.schedule`, `RunAtLoad` false,
stdout and stderr to `~/.scrbddy/log/`. `scrbddy cron` writes the plist and
`launchctl bootstrap`s it; `scrbddy uninstall` bootouts and removes it, leaving config
and audit log intact.

On Linux the same command writes a crontab entry instead.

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
scrbddy path add|rm|list <path>      custom paths
```

`scrbddy audit --rotate` prints the rotation list — the tool's primary output under the
threat model.

`install` deliberately ends in a dry run. The first pass covers the entire corpus with
no backups behind it, so the finding count is shown before anything is modified.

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

Boundaries decoded with `Schema`: the gitleaks report, `config.json`, every database
row, and every path from user input. `SourceKind` matches are exhaustive.

`eslint-plugin-agent-code-guard` is the lint floor and enforces most of the above at
edit time.

A failure on one file is logged with `Effect.logWarning`, recorded against the run, and
does not abort the remaining files.

## 13. Testing

`@effect/vitest`, with dependencies swapped by layer rather than by injected paths.
`FileSystem` is provided from a fixture layer, so no test can reach the real `$HOME` —
a test that scanned it would redact several gigabytes of real transcripts irreversibly.

- `Detect`, `ScanState`, `Redactor`, and `Audit` run against a fixture filesystem layer.
- `Scanner` runs against recorded gitleaks reports with a stub `CommandExecutor` layer,
  covering the allowlist dropping a disallowed `RuleID` and a malformed report failing
  the path.
- Redaction fixtures plant synthetic credentials matching allowlisted rules and assert:
  the output is still valid JSONL; only the target line differs byte-wise; the audit row
  contains no raw secret; `files` records post-write mtime and size.
- A ruleset-hash change re-scans previously clean files.
- The freshness guard skips a file touched within the window.
- `Audit` migrations apply cleanly from empty, and the rotation query returns one row
  per distinct secret.
