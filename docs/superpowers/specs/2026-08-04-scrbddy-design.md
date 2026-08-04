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
This is why the audit log (§7) is a first-class output rather than a debugging aid:
its purpose is to tell the user which keys to rotate.

## Non-goals

- No backup or restore. Redaction is irreversible by design decision.
- No writes to SQLite stores (§5.3).
- No custom detectors. Detection is delegated to gitleaks.
- No daemon, no TUI, no HTTP server.
- **No modification of any other tool's configuration.** scrbddy installs no editor
  hooks and never edits `~/.claude/settings.json` or `~/.codex/config.toml`.

## 1. Architecture

Single CLI binary. One external dependency at runtime: the `gitleaks` executable.
All state under `~/.scrbddy/`.

```
cron (launchd, daily)  ─┐
                        ├─> select changed files ─> gitleaks ─> filter ─> redact ─> audit
scrbddy scan (manual)  ─┘         (state.ts)      (scanner.ts)          (redact)  (audit)
```

Modules, one purpose each:

| Module | Responsibility |
|---|---|
| `sources.ts` | Static registry: where each harness and shell stores history. Pure data. |
| `detect.ts` | Expand globs, stat, report which sources are present on this machine. |
| `scanner.ts` | Spawn gitleaks, parse and schema-validate its JSON, apply the rule allowlist. |
| `redact.ts` | Rewrite matched spans in place, per file kind. |
| `audit.ts` | Append-only record of every redaction. |
| `state.ts` | Per-file mtime/size cache and ruleset-hash invalidation. |
| `config.ts` | User config: disabled sources, custom paths, schedule. |
| `cron.ts` | Install and remove the launchd agent. |
| `cli.ts` | Subcommand dispatch and status rendering. |

## 2. Source registry

```ts
type SourceKind = 'jsonl' | 'text' | 'sqlite'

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
| `codex-db` | sqlite | `~/.codex/state_5.sqlite`, `~/.codex/logs_2.sqlite`, `~/.codex/memories_1.sqlite`, `~/.codex/goals_1.sqlite` |
| `cursor` | text | `~/.cursor/projects/**`, `~/.cursor/ai-tracking/**` |
| `cursor-db` | sqlite | `~/Library/Application Support/Cursor/User/globalStorage/state.vscdb`, `~/.config/Cursor/User/globalStorage/state.vscdb` |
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

## 3. Selecting files to scan

`state.json` caches `{mtimeMs, size}` per absolute path. A file is scanned when it is
new, or when either value differs. This is what makes a ~6 GB corpus (≈3,200 transcript
files on the development machine) viable on a daily schedule: the first run is full,
later runs touch only what moved.

Two correctness requirements:

1. **Post-write state.** After redacting a file, record its mtime and size *after* the
   rewrite. Recording pre-write values re-queues the file on every subsequent run.
2. **Ruleset invalidation.** State is keyed by `rulesetHash` = SHA-256 of the gitleaks
   version string, the bytes of the shipped gitleaks config, and the sorted rule
   allowlist. When it changes, the whole file cache is discarded and the next run is
   full. Without this, upgrading gitleaks or adding a rule silently finds nothing,
   because every file is still marked clean.

mtime is a heuristic. Restores and `rsync` can reinstate old timestamps, so a file can
be missed; `scrbddy scan --all` bypasses the cache.

**Freshness guard.** Files modified within `freshnessSeconds` (default 60) are skipped.
A live session may still be flushing, and rewriting a file underneath a running agent is
the most likely way for this tool to corrupt something.

## 4. Detection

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

Its JSON output is parsed through a schema at the boundary; the fields consumed are
`RuleID`, `File`, `StartLine`, `StartColumn`, `EndColumn`, `Match`, `Secret`.

### 4.1 Restricted ruleset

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

## 5. Redaction

Replacement text is `[REDACTED:<RuleID>]`. Within a file, every exact occurrence of a
found secret is replaced, not only the first — a credential typically recurs across a
tool call and its result.

### 5.1 jsonl

Only the offending line is touched: parse that single line as JSON, walk its string
values, replace, re-serialize, and splice it back. Every other line stays byte-identical,
so a bad rule cannot damage a whole transcript.

`JSON.parse` → `JSON.stringify` is not byte-preserving: it normalizes unicode escapes
and insignificant whitespace on the rewritten line. Consumers that read these files
line-by-line are unaffected; anything holding byte offsets into the file would not be.
Accepted, and scoped to lines that actually contain a finding.

If a line fails to parse as JSON, it is treated as `text`.

### 5.2 text

Direct replacement of the matched span. No structural parsing.

### 5.3 sqlite

**Detected and reported; never written.** These are live databases that a running
Cursor or Codex may hold open in WAL mode, where an unbacked in-place `UPDATE` is the
realistic path to a corrupt store.

This is a coverage hole, not merely a deferral: Cursor's IDE chats exist *only* in
`state.vscdb`. `scrbddy status` must therefore render three distinct states —
`clean`, `findings`, and `report-only` — so an unhandled source is never displayed as
a covered one.

### 5.4 Atomicity

Write to a sibling temp file, `fsync`, then `rename` over the original. A crash
mid-redaction leaves either the old file or the new one, never a truncated one.
Original mode and ownership are preserved.

## 6. Concurrency

`~/.scrbddy/lock` is created with `O_EXCL` and holds pid and start time, so a scheduled
run and a manual `scrbddy scan` cannot rewrite the same file concurrently. A lock older
than one hour is treated as stale and broken.

## 7. Audit log

`~/.scrbddy/audit.jsonl`, mode 0600, append-only, one line per redaction:

```json
{
  "ts": "2026-08-04T03:00:12.441Z",
  "path": "/Users/tapanc/.claude/projects/-Users-tapanc-dev-foo/abc.jsonl",
  "line": 412,
  "rule": "anthropic-api-key",
  "hash": "sha256:9f2c1a4e",
  "context": "client = Anthropic(api_key=[REDACTED:anthropic-api-key])  # prod",
  "dryRun": false
}
```

`hash` is a truncated SHA-256 of the secret, for correlating repeat occurrences.
**The secret itself is never written.** `context` carries ~40 characters either side
with the secret already elided — writing raw context would make the audit log a fresh
leak of everything the tool just cleaned.

This log is the tool's only error-detection channel. There are no backups, so a false
positive is otherwise silent and permanent: no diff, no restore, and the file is marked
clean thereafter. The log also serves the threat model directly, as the list of keys
needing rotation.

`scrbddy status` surfaces the recent tail.

## 8. Configuration

`~/.scrbddy/config.json`:

```json
{
  "version": 1,
  "disabledSources": [],
  "customPaths": ["~/notes/scratch.md"],
  "schedule": { "hour": 3, "minute": 0 },
  "freshnessSeconds": 60
}
```

## 9. Scheduling

**launchd, not crontab.** On macOS the cron daemon needs Full Disk Access granted
before it can read `~/.claude` at all; a per-user LaunchAgent runs in the user's session
and inherits existing TCC grants. The UX still reads as cron.

`~/Library/LaunchAgents/com.scrbddy.scan.plist` — `ProgramArguments` invoking
`scrbddy scan`, `StartCalendarInterval` from `config.schedule`, `RunAtLoad` false,
stdout and stderr to `~/.scrbddy/log/`. `scrbddy cron` writes the plist and
`launchctl bootstrap`s it; `scrbddy uninstall` bootouts and removes it, leaving config
and audit log intact.

On Linux the same command writes a crontab entry instead.

## 10. CLI

```
scrbddy status                       detected sources, per-source state, last run, audit tail
scrbddy scan [--dry-run] [--all] [--source <id>]
scrbddy install                      detect sources, write config, install schedule,
                                     then run the first scan with --dry-run
scrbddy uninstall                    remove the schedule
scrbddy path add|rm|list <path>      custom paths
```

`install` deliberately ends in a dry run. The first pass covers the entire corpus with
no backups behind it, so the finding count is shown before anything is modified.

```
$ scrbddy status

scrbddy  ● scheduled   next run 03:00

DETECTED
  ● claude        1635 files   clean         scanned 2h ago
  ● codex         1561 files   clean         scanned 2h ago
  ⚠ codex-db         4 files   report-only   3 findings
  ● cursor          12 files   clean         scanned 2h ago
  ⚠ cursor-db        1 file    report-only   0 findings
  ● zsh              1 file    1 finding     scanned 2h ago
  ○ aider          not found

CUSTOM
  ● ~/notes/scratch.md          clean

LAST RUN  3247 files · 1 redaction · 4.1s
          ~/.zsh_history:8830  github-pat   → rotate this key
```

## 11. Errors and code standards

TypeScript with `eslint-plugin-agent-code-guard` as the lint floor. Typed error values
rather than raw throws; `SourceKind` switches exhaustive; every boundary validated —
gitleaks JSON, `config.json`, `state.json`, and every path read from user input.

A failure on one file is recorded and does not abort the run.

## 12. Testing

- `detect`, `state`, `redact`, and `audit` are pure with respect to an injected
  filesystem root, and are tested against a fixture home directory.
- `scanner` is tested against recorded gitleaks JSON fixtures, including the
  allowlist filter dropping a disallowed `RuleID`.
- Redaction fixtures plant synthetic credentials matching allowlisted rules and assert:
  the output is still valid JSONL; only the target line differs byte-wise; the audit
  line contains no raw secret; state records post-write mtime and size.
- A ruleset-hash change discards the file cache.
- Freshness guard skips a file touched within the window.
