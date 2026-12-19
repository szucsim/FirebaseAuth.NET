<!--
PR title = same format as a commit subject:
  <type>(<scope>): <what changed>        e.g.  fix(refresh): keep the email when the token is refreshed
  types: feat fix perf refactor docs test build ci chore security revert
Fill every section. The "PR check" workflow fails if a section is left empty or no issue is linked.
master requires the owner's approval (CODEOWNERS); PRs are squash-merged by the owner.
-->

## What
<!-- What changed, in a few bullets. Name public APIs / files a reviewer should look at. -->

## Why
<!-- The problem or goal. Link the issue below, or replace the line with "No issue: <reason>". -->

Closes #

## How tested
<!-- What you ran: dotnet test, a sample app against a real Firebase project, which target frameworks.
     Say what you did NOT test. -->

## Checklist
- [ ] `/firebaseauth-review` run on the final commit
- [ ] Public API change → semver bump planned, README updated
- [ ] Both `ThrowOnError` modes handled (null/false return and `FirebaseAuthException`)
- [ ] Tests added or updated
- [ ] No secrets, API keys or tokens added
