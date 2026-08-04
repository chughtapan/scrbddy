# scrbddy

Scans coding-agent transcripts and shell history for credentials, redacts what it finds,
and records which keys you need to rotate.

Your agent transcripts accumulate secrets. A key pasted into a prompt, printed by a tool
call, or exported in a shell you were screen-sharing all end up on disk in plaintext,
sometimes for years. `scrbddy` runs on a schedule, finds them with
[gitleaks](https://gitleaks.io), replaces them in place, and keeps a queryable record.

## The important part

**Redaction is not containment.** These files already sit in your home directory next to
`~/.aws/credentials`, so anyone who can read them has already won. What redaction
prevents is *egress* — publishing a session, pasting a log into an issue, a backup or
sync service picking up your dotfiles. And it is forward-looking only: Time Machine
still holds yesterday's un-redacted copy.

So the real output is not the cleaned file. It is this:

```
scrbddy audit --rotate
```

A secret that reached a transcript also reached the model provider. Rotate the key.

**There are no backups.** Redaction is irreversible by design. That is why detection is
fail-closed: only 27 provider-prefixed, structurally unambiguous rules are ever acted
on, and generic and entropy-based rules are excluded entirely.

## Install

Requires Node 22+ and gitleaks.

```sh
brew install gitleaks        # or see gitleaks.io for Linux
npm install -g scrbddy
scrbddy install              # detects sources, schedules a daily scan, ends in a dry run
```

`install` deliberately finishes with a dry run so you see the finding count before
anything is modified. Nothing is rewritten until you run `scrbddy scan`.

## Use

```sh
scrbddy status                       # what was detected, what was scanned, what was found
scrbddy scan --dry-run               # report without writing
scrbddy scan                         # redact
scrbddy audit --rotate               # the keys to rotate — the point of the tool
scrbddy path add ~/notes.md --kind text
scrbddy source disable cursor
scrbddy uninstall                    # removes the schedule, keeps the database
```

`status` distinguishes `clean`, `findings`, `partial`, and `not found`. **`partial`
matters**: it means files were skipped — refused as symlinks, non-UTF-8, functional
secret stores, oversized, or too recently modified. A green line never implies coverage
a run did not achieve.

## What it scans

Claude Code, Codex, Cursor, opencode, Copilot, Aider, Gemini transcripts, plus shell
histories for zsh, bash, fish, and the language REPLs. Full list in the spec.

**What it does not scan:** anything stored in SQLite. Cursor's IDE chats live only in
`state.vscdb`, which a running Cursor holds open in WAL mode — an unbacked in-place
`UPDATE` there is how you corrupt someone's chat history. Cursor is therefore
effectively uncovered, and `status` says so rather than showing green.

Private keys are detected in plaintext files only. Inside JSONL a PEM is stored with
literal `\n` escapes, so gitleaks' multi-line rules cannot match it.

## Development

```sh
npm install
npm run check      # typecheck + lint + test
npm test
```

Effect 3 throughout, with `eslint-plugin-agent-code-guard` as the lint floor. The design
document is the source of truth:

- [`docs/superpowers/specs/2026-08-04-scrbddy-design.md`](docs/superpowers/specs/2026-08-04-scrbddy-design.md) — architecture, threat model, and every decision with its reasoning
- [`CLAUDE.md`](CLAUDE.md) — invariants that are correctness bugs to break

Several redaction defences (symlink refusal, non-UTF-8 refusal, functional-secret
refusal, exclusive temp files) were adopted from
[Bulwark](https://github.com/vietanhdev/bulwark), Apache 2.0, which hit them first.
