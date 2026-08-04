# src

One service per file. Each is a `Context.Tag` with a `Layer`; layers are composed once
in `main.ts` and never provided inside a module.

| Module | Owns |
|---|---|
| `domain.ts` | Shared types and typed errors. No logic, no dependencies. |
| `Sources.ts` | The registry of where each harness and shell stores history, and resolving it against the filesystem. |
| `Scanner.ts` | Running gitleaks, decoding its report, and applying `ALLOWED_RULES`. |
| `Redactor.ts` | Rewriting files in place, and the refusal gates that decide when not to. |
| `Database.ts` | The SQLite client layer and migrations. |
| `Audit.ts` | Redaction and run history, and the rotation query. |
| `ScanState.ts` | The per-file mtime/size cache and ruleset invalidation. |
| `Schedule.ts` | Installing and removing the scheduled run: launchd on darwin, crontab on linux. |
| `main.ts` | The CLI command tree, the scan pipeline, and layer wiring. |

## Boundary

Everything above `domain.ts` depends on it; `domain.ts` depends on nothing but `effect`.
`Audit` and `ScanState` require `SqlClient`. Everything touching disk requires
`FileSystem`. No module imports another module's internals — only its exported service
tag and the shared types.

`Redactor.ts` is the safety-critical one. There are no backups, so its five refusal
gates (symlink, non-UTF-8, functional-secret, oversize, fresh) are correctness
requirements rather than hardening. Read `CLAUDE.md` before changing it.
