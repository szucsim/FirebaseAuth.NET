---
name: release-version
description: Bump the FirebaseAuth.NET package version consistently (csproj Version, PackageReleaseNotes, README) and prepare the v* tag that publishes to NuGet. Use when the user says "bump version", "release", "publish to NuGet" or prepares a new package version.
---

# FirebaseAuth.NET version bump

The version lives in several places. Update all of these together:

1. `FirebaseAuth.NET/FirebaseAuth.NET.csproj`
   - `<Version>` — the package version.
   - `<PackageReleaseNotes>` — add a line at the top: `x.y.z: <what changed for consumers>`.
2. `README.md` — the `Current version: x.y.z` line near the top, plus any feature or framework list the release changes.
3. The git tag `vX.Y.Z`. Pushing it runs `.github/workflows/release.yml`, which builds, tests, packs with `PackageVersion` from the tag and pushes to NuGet. The tag must match `<Version>`.

## Steps
1. Read the current values and the changes since the last tag (`git log --oneline $(git describe --tags --abbrev=0)..HEAD`); show them to the user.
2. Pick the bump by semver: breaking public API or behaviour → major, new API → minor, fixes only → patch. Confirm with the user.
3. Edit every location, then `grep -n "<Version>\|Current version" FirebaseAuth.NET/FirebaseAuth.NET.csproj README.md` and confirm they agree.
4. Commit as `chore(release): <x.y.z>` on a branch and open a PR (master is protected).
5. After the PR is merged, the tag is pushed from the merged master commit: `git tag vX.Y.Z <merge-sha> && git push origin vX.Y.Z`. Publishing to NuGet cannot be undone, so only push the tag when the user says so.
