# FirebaseAuth.NET — notes for Claude

NuGet library: email + password Firebase Authentication over the Identity Toolkit REST API, for MAUI,
Blazor, console and ASP.NET apps. Targets the frameworks listed in `FirebaseAuth.NET/FirebaseAuth.NET.csproj`.
Consumers include the owner's GymGo app, so behaviour changes ripple there.

## Layout
| Path | What |
|---|---|
| `FirebaseAuth.NET/Services/` | `FirebaseAuthService` (all REST calls, token refresh, Polly retry), `IFirebaseAuthService`, `FirebaseAuthOptions`, `FirebaseUser`, `FirebaseAuthException` + `AuthErrorReason`. |
| `FirebaseAuth.NET/Storage/` | `ISecureStorage` abstraction for persisting the signed-in user. |
| `.github/workflows/` | `ci.yml` (build + test on PRs and master), `pr-check.yml` (PR title / description), `release.yml` (tag `v*` → NuGet). |

## Build / test
```
dotnet build -c Release
dotnet test -c Release
```

## MCP servers (`.mcp.json`)
- `nuget` (pinned `NuGet.Mcp.Server`; bump the version on purpose, never float it): package versions, updates, vulnerable packages.
- `microsoft-learn`: current .NET docs — check it before relying on memory for new .NET versions.

## Rules
- **Never commit secrets** (Firebase API keys, tokens, NuGet keys). README samples use placeholders.
- **Before any push or PR merge, run `/firebaseauth-review`.** Work on a branch and open a PR; direct pushes to `master` are blocked by the ruleset and by `.githooks/pre-push`.
- **Public API is a contract.** Follow semver; additive changes are minor, breaking ones are major. Keep both `ThrowOnError` modes working.
- Version bumps and releases: use `/release-version`. Never push a `v*` tag (publishes to NuGet) unless the owner asks.
- Write code comments in English.

## Commits and pull requests
Enforced by `.githooks/commit-msg`, `.githooks/pre-push` (rules in `.githooks/commit-rules.sh`) and the
`PR check` workflow. Enable the hooks once per clone: `git config core.hooksPath .githooks`.

- **Commit subject** (Conventional Commits): `<type>(<scope>): <what changed>`, imperative, 15–72 chars,
  ≥ 2 words, no trailing period. Types: `feat fix perf refactor docs test build ci chore security revert`.
  Scope = area, e.g. `auth`, `refresh`, `storage`, `errors`, `di`, `release`, `ci`.
  Good: `fix(refresh): keep the email when the token is refreshed`, `chore(release): 1.10.0`.
  Rejected: `.`, `fix`, `version`, `Update README`, `wip`.
- **Commit body** (when the why isn't obvious): what and why, wrapped at ~72 chars; `Refs #N` for the issue.
- One logical change per commit; don't mix a refactor with a behaviour change.
- **PR title** = same format as a commit subject (it becomes the squash commit on `master`).
- **PR description** = `.github/pull_request_template.md`: `## What`, `## Why` (+ `Closes #N`, or
  `No issue: <reason>`), `## How tested`. The `PR check` workflow fails on an empty section or a missing issue link.
- Merge with **squash** so `master` has one clean commit per PR.
- **Only the owner (@szucsim) merges.** The `master` ruleset requires an approval from the code owner
  (`.github/CODEOWNERS`) on the latest commit, with `CI` and `PR check` green; the owner can bypass it for
  their own PRs, since GitHub has no self-approval. Claude never merges unless the owner explicitly asks.
