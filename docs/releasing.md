# Releasing

stackWatch uses [Semantic Versioning](https://semver.org/) (`vMAJOR.MINOR.PATCH`), [Conventional Commits](https://www.conventionalcommits.org/), and [release-please](https://github.com/googleapis/release-please). Together they keep `CHANGELOG.md`, the package version, Git tags, and GitHub Releases in step as commits land on `main`.

## One-time repository setup

Before release-please can open its first Release PR, check Settings > Actions > General > Workflow permissions:

1. Turn on "Allow GitHub Actions to create and approve pull requests".
2. Make sure workflows may use the `contents: write` and `pull-requests: write` permissions that `.github/workflows/release.yml` asks for.

PRs opened with the default `GITHUB_TOKEN` do not trigger `pull_request` workflows (`Lint`, `CI`, `Security`); GitHub does this to prevent workflow loops. If `main` requires status checks, either close and reopen the Release PR to start them, or add a `RELEASE_PLEASE_TOKEN` repository secret (a fine-grained PAT or GitHub App token with read and write on Contents and Pull requests). The workflow uses `RELEASE_PLEASE_TOKEN` when it exists and `GITHUB_TOKEN` otherwise.

## What happens on `main`

`.github/workflows/release.yml` runs on every push to `main`, which includes merged PRs, and can also be started by hand.

1. release-please reads the Conventional Commits since the last release and opens or updates one Release PR (`chore(main): release X.Y.Z`) against `main`. The PR changes:
   - `CHANGELOG.md`
   - `.release-please-manifest.json` (last released version)
   - `pyproject.toml` (`[project].version`)
   - `src/stackwatch/__init__.py` (`__version__`, marked with `# x-release-please-version`)
   - `uv.lock` (the `stackwatch` package version)
2. When you merge the Release PR, the same workflow:
   - tags the merge commit `vX.Y.Z` and publishes the GitHub Release with the generated notes;
   - checks out that tag, runs `uv build --out-dir dist`, checks that both file names carry the released version, and writes `SHA256SUMS.txt`;
   - uploads `stackwatch-X.Y.Z.tar.gz`, `stackwatch-X.Y.Z-py3-none-any.whl`, and `SHA256SUMS.txt` with `gh release upload`. The release is visible for a short time before the files are attached.

`.release-please-manifest.json` starts as `{}` and `release-please-config.json` sets `"initial-version": "0.2.0"`, so the first push to `main` with these files opens a `chore(main): release 0.2.0` PR, and merging it publishes `v0.2.0`.

## Commit prefixes

Use these prefixes in commit messages on `main`, or in PR titles when squash-merging:

| Prefix | Changelog section | Bump before `1.0.0` | Bump from `1.0.0` |
| --- | --- | --- | --- |
| `feat:` | Features | Minor (`0.2.0` to `0.3.0`) | Minor (`1.0.0` to `1.1.0`) |
| `fix:` | Bug Fixes | Patch (`0.2.0` to `0.2.1`) | Patch (`1.0.0` to `1.0.1`) |
| `perf:` | Performance Improvements | Patch | Patch |
| `revert:` | Reverts | Patch | Patch |
| `docs:` | Documentation | Listed; can produce a patch release on its own | Same |
| `refactor:` | Code Refactoring | Listed; can produce a patch release on its own | Same |
| `build:` | Build & Dependencies | Listed; can produce a patch release on its own | Same |
| `ci:` | CI & Automation | Listed; can produce a patch release on its own | Same |
| `feat!:` / `BREAKING CHANGE:` | Breaking changes | Minor (`bump-minor-pre-major: true`) | Major (`1.x.y` to `2.0.0`) |
| `chore:`, `test:`, `style:` | Hidden | None | None |

### Asking for a specific version

With `bump-minor-pre-major` on, breaking changes stay in `0.x` until you move to `1.0.0` yourself. To set the next version, add a `Release-As` footer to a commit on `main`:

```text
chore: graduate stackWatch to 1.0.0

Release-As: 1.0.0
```

## Building and checking locally

Before merging a Release PR:

```bash
make ci
make security
make build
```

Check the files and checksums:

```bash
ls -la dist/
(cd dist && sha256sum stackwatch-*.tar.gz stackwatch-*.whl > SHA256SUMS.txt && sha256sum -c SHA256SUMS.txt)
```

Anyone downloading a release can check it the same way:

```bash
sha256sum -c SHA256SUMS.txt
```

The checksums catch corrupted downloads. They come from the same release as the files, so they do not prove who built them.

## Releasing by hand

If GitHub Actions is down, build from a clean `main` checkout that already has the version bump, and publish with the GitHub CLI:

```bash
make build
(cd dist && sha256sum stackwatch-*.tar.gz stackwatch-*.whl > SHA256SUMS.txt)
gh release create vX.Y.Z dist/stackwatch-X.Y.Z.tar.gz dist/stackwatch-X.Y.Z-py3-none-any.whl dist/SHA256SUMS.txt \
  --title "vX.Y.Z" \
  --notes-file <release-notes.md>
```
