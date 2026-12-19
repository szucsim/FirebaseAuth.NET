---
name: firebaseauth-review
description: Mandatory FirebaseAuth.NET review before pushing a branch, opening a PR or merging into master. Runs the built-in /code-review on the branch diff plus a library checklist (secrets, public API and semver, target frameworks, ThrowOnError parity, token safety, retries, tests, version consistency, commit subjects). Use whenever the user asks to push, open or merge a PR, or "review before push".
---

# FirebaseAuth.NET pre-push / pre-merge review

## 1. Scope the diff
- Base = `origin/master` (run `git fetch origin master` first). Diff = `git diff origin/master...HEAD`.
- If the working tree is dirty, ask the user to commit or stash first.
- If on `master` itself: stop and tell the user to create a branch (`git switch -c <name>`); pushes to master are blocked.

## 2. Run the generic review
Invoke the `code-review` skill at `high` effort on the branch diff (Skill tool, skill `code-review`, args `high`).
Collect its findings.

## 3. Library checklist (check each against the diff, report only real issues)
1. **Secrets**: no Firebase API keys, tokens, service-account JSON, NuGet keys or `.env` values in code, tests, README samples or logs. Grep the diff for `apikey|api_key|secret|password|private_key|BEGIN .*KEY|AIza`.
2. **Public API / semver**: any change to a public type or member in `FirebaseAuth.NET/` (incl. `IFirebaseAuthService`, `FirebaseAuthOptions`, `FirebaseUser`, `AuthErrorReason`, `ISecureStorage`) is classified: additive → minor, behaviour change or removal/rename/signature change → major (or a deliberate, documented exception). New public members have XML doc comments. New `AuthErrorReason` values are appended, never reordered.
3. **Target frameworks**: the library builds for every TFM in the csproj (`dotnet build -c Release`); no API used that a lower TFM lacks without `#if`.
4. **ThrowOnError parity**: every new or changed public method behaves correctly in both modes: `ThrowOnError = false` returns null/false and never throws for Firebase errors; `ThrowOnError = true` throws `FirebaseAuthException` with the right `AuthErrorReason`. Firebase error codes map to a specific reason, not `Unknown`, when one fits.
5. **Token and storage safety**: ID/refresh tokens, passwords and API keys are never logged or put in exception messages. Stored user state stays consistent after refresh, email change, logout and unregister (nothing stale left in `ISecureStorage`). Refresh handles expiry and concurrent callers.
6. **Retries**: Polly retries only idempotent or safe calls; nothing that creates accounts or sends emails is retried blindly. `CancellationToken`s are passed through; no `.Result`/`.Wait()`.
7. **HttpClient use**: no per-call `new HttpClient()`; responses disposed; JSON parsing tolerant of Firebase's nested error formats.
8. **Tests**: behaviour changes have or update tests in the test project; run `dotnet test -c Release` and report the result. If no test project exists yet, say so.
9. **Docs and version**: README updated for new or changed behaviour; if this is a release, `/release-version` was used and the csproj `<Version>`, `PackageReleaseNotes` and README "Current version" agree.
10. **Commit messages**: every new commit subject passes `sh .githooks/commit-rules.sh "<subject>"` (check `git log --no-merges --format=%s HEAD --not --remotes`; already-pushed commits are grandfathered, never ask to rewrite pushed history). Bad subjects are blocking: reword before pushing (the pre-push hook refuses them anyway).

## 4. Report and decide
- Present findings ranked most severe first, each with file:line.
- **Blocking** = any correctness bug, secret, unplanned breaking change, failing build or test.
- If blocking findings exist: offer to fix; after fixes are committed, re-run this skill.
- If none (or the user explicitly accepts the remaining ones in chat): tell the user they can push / open the PR.

## 5. Before merging a PR into master
Run this skill on the PR branch head. The PR title must pass `sh .githooks/commit-rules.sh "<title>"` and the
description must follow `.github/pull_request_template.md` (What / Why + `Closes #N` or `No issue: <reason>` / How tested);
the `PR check` workflow verifies both and `CI` must be green. The master ruleset requires the owner's (CODEOWNERS) approval
on other contributors' PRs. Only the owner merges. Merge with squash.
Never merge on the user's behalf unless they explicitly ask.
