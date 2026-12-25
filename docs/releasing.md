# Releasing

stackWatch uses [Semantic Versioning](https://semver.org/) (`vMAJOR.MINOR.PATCH`), [Conventional Commits](https://www.conventionalcommits.org/), and [release-please](https://github.com/googleapis/release-please) to keep `CHANGELOG.md`, package version files, Git tags, and GitHub Releases synchronized whenever commits land on `main`.

## One-time GitHub repository setup

Before the first automated Release PR can be opened, verify these GitHub repository settings under **Settings > Actions > General > Workflow permissions**:

1. Enable **Allow GitHub Actions to create and approve pull requests**.
2. Confirm workflows can run with the `contents: write` and `pull-requests: write` permissions declared in `.github/workflows/release.yml`.

Optional: PRs opened with the default `GITHUB_TOKEN` do not automatically trigger `pull_request` workflows (`Lint`, `CI`, `Security`) due to GitHub Actions loop protection. If `main` requires status checks on every PR, either close and reopen the Release PR to trigger checks, or add a `RELEASE_PLEASE_TOKEN` repository secret (a fine-grained PAT or GitHub App token with `Contents: Read and write` and `Pull requests: Read and write`). The workflow automatically uses `RELEASE_PLEASE_TOKEN` when present and falls back to `GITHUB_TOKEN` otherwise.

## How releases work on `main`

Every push or pull request merged into `main` triggers `.github/workflows/release.yml`:

1. **Release PR maintenance**: `release-please` reads Conventional Commits since the last release and opens or updates a single Release PR (`chore(main): release X.Y.Z`) targeting `main`. That PR updates:
   - `CHANGELOG.md` (grouped release notes)
   - `.release-please-manifest.json` (last released version tracker)
   - `pyproject.toml` (`[project].version`)
   - `src/stackwatch/__init__.py` (`__version__` via `# x-release-please-version`)
   - `uv.lock` (`stackwatch` editable package version)
2. **Release creation and asset upload**: When you review and merge the Release PR into `main`, `.github/workflows/release.yml`:
   - Tags the release commit (`vX.Y.Z`) and publishes a saved GitHub Release with the generated release notes.
   - Checks out the exact tag (`vX.Y.Z`), builds the source distribution (`.tar.gz`) and wheel (`.whl`) with `uv build --out-dir dist`, verifies both filenames match the released version, and generates `SHA256SUMS.txt`.
   - Uploads `stackwatch-X.Y.Z.tar.gz`, `stackwatch-X.Y.Z-py3-none-any.whl`, and `SHA256SUMS.txt` to the GitHub Release via `gh release upload`.

Because `.release-please-manifest.json` starts empty (`{}`) and `release-please-config.json` sets `"initial-version": "0.2.0"`, the first merge into `main` opens the initial `chore(main): release 0.2.0` Release PR and publishes `v0.2.0` once merged.

## Conventional Commit mapping

Use Conventional Commit prefixes on PR titles (when squash-merging) or commit messages landing on `main`:

| Prefix | Changelog section | Version bump (`< 1.0.0`) | Version bump (`>= 1.0.0`) |
| --- | --- | --- | --- |
| `feat:` | Features | Minor (`0.2.0` -> `0.3.0`) | Minor (`1.0.0` -> `1.1.0`) |
| `fix:` | Bug Fixes | Patch (`0.2.0` -> `0.2.1`) | Patch (`1.0.0` -> `1.0.1`) |
| `perf:` | Performance Improvements | Patch | Patch |
| `revert:` | Reverts | Patch | Patch |
| `docs:` | Documentation | Included in notes | Included in notes |
| `refactor:` | Code Refactoring | Included in notes | Included in notes |
| `build:` | Build & Dependencies | Included in notes | Included in notes |
| `ci:` | CI & Automation | Included in notes | Included in notes |
| `feat!:` / `BREAKING CHANGE:` | Breaking changes | Minor (`bump-minor-pre-major: true`) | Major (`1.x.y` -> `2.0.0`) |
| `chore:`, `test:`, `style:` | Hidden | None | None |

### Cutting a specific version (for example, `1.0.0`)

Because `bump-minor-pre-major` is enabled, breaking changes stay in `0.x` until you explicitly promote to `1.0.0`. To request a specific version on the next Release PR, include a `Release-As` footer in a commit merged to `main`:

```text
chore: graduate stackWatch to 1.0.0

Release-As: 1.0.0
```

## Local build and verification

To verify packaging locally before merging a release:

```bash
make ci
make security
make build
```

Verify the generated artifacts and checksums:

```bash
ls -la dist/
(cd dist && sha256sum stackwatch-*.tar.gz stackwatch-*.whl > SHA256SUMS.txt && sha256sum -c SHA256SUMS.txt)
```

Operators downloading a GitHub Release can verify integrity with:

```bash
sha256sum -c SHA256SUMS.txt
```

## Manual release fallback

If GitHub Actions is unavailable, you can build locally from a clean `main` checkout after merging version updates and publish with the GitHub CLI:

```bash
make build
(cd dist && sha256sum stackwatch-*.tar.gz stackwatch-*.whl > SHA256SUMS.txt)
gh release create vX.Y.Z dist/stackwatch-X.Y.Z.tar.gz dist/stackwatch-X.Y.Z-py3-none-any.whl dist/SHA256SUMS.txt \
  --title "vX.Y.Z" \
  --notes-file <release-notes.md>
```
