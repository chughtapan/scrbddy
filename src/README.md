# src

One service per file. Each is a `Context.Tag` with a `Layer`; layers are composed once
in `main.ts` and never provided inside a module.

| Module | Owns |
|---|---|
| `domain/` | Shared types and typed errors, split by cohesion: `errors`, `findings`, `sources`, `state`. No logic, no dependencies. |
| `Sources.ts` | The registry of where each harness and shell stores history, and resolving it against the filesystem. |
| `Scanner.ts` | Running gitleaks, decoding its report, and applying `ALLOWED_RULES`. |
| `Redactor.ts` | Rewriting files in place, sealing what it removes, and the refusal gates that decide when not to. |
| `Vault.ts` | The epoch key store and the AES-256-GCM seal: login keychain on darwin, a 0600 file elsewhere. |
| `Restore.ts` | Undoing a redaction: opening a sealed secret and writing it back at the site its placeholder marks. |
| `FileSwap.ts` | Replacing a file's contents atomically, the byte-level reading that feeds it, and the symlink and freshness predicates its callers gate on. Knows nothing about secrets. |
| `Database.ts` | The SQLite client layer and migrations. |
| `Audit.ts` | Redaction and run history, the sealed-secret table, and the rotation query. |
| `ScanState.ts` | The per-file mtime/size cache and ruleset invalidation. |
| `Schedule.ts` | Installing and removing the scheduled run: launchd on darwin, crontab on linux. |
| `main.ts` | The CLI command tree, the scan pipeline, and layer wiring. |
| `bin.ts` | The executable entry point: reads argv, provides `appLayer`, runs. Separate from `main.ts` so importing the command tree starts nothing — a test that imported it would otherwise run the tool against the developer's real `$HOME`. |

## Boundary

Everything above `domain/` depends on it; `domain/` depends on nothing but `effect` and
`node:crypto`. `Audit` and `ScanState` require `SqlClient`. `Redactor` requires `Vault`
and `Audit`, because a secret is sealed inside the swap rather than by the caller.
`Restore` requires `Vault`. `FileSwap` requires nothing; it takes the platform services
it needs as an argument. Everything touching disk requires `FileSystem`. No module
imports another module's internals — only its exported service tag and the shared types.

`Redactor.ts` is the safety-critical one. The vault seals the secret, not the file, and
only until its epoch key is destroyed, so a rewrite is still an edit no gate downstream
can take back: the five refusal gates (symlink, non-UTF-8, functional-secret, oversize,
fresh) are correctness requirements rather than hardening. `Restore.ts` runs the gates
that still apply to it — symlink, fresh, non-UTF-8 — because it is the one path that puts
a credential back on disk. Read `CLAUDE.md` before changing either.
