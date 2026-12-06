# `greatliontech/semrel-action`

GitHub Action (Node 24, zero runtime npm dependencies) that installs and SHA-256-verifies [`greatliontech/semrel`](https://github.com/greatliontech/semrel), computes semantic versions and release notes from conventional commits, optionally signs annotated tags via keyless Sigstore [`sigstore/gitsign`](https://github.com/sigstore/gitsign), optionally updates floating major tags (`v0`, `v1`, …), and publishes GitHub Releases with explicit `make_latest` control.

## Why a separate action repository?

- **Clean SemVer release discovery (`version: latest`):** Queries `GET /repos/greatliontech/semrel/releases?per_page=100` (with same-origin pagination, failing closed beyond 10 pages) and picks the highest stable SemVer tag (breaking `vX.Y.Z` vs `X.Y.Z` ties in favor of `v`-prefixed), completely ignoring GitHub's `/releases/latest` pointer so `semrel` can keep `0.7.0` marked latest for legacy callers while `semrel-action` upgrades cleanly.
- **Dual asset support & fail-closed SHA-256 verification:** Supports both raw static binaries (`semrel-<os>-<arch>[.exe]` + `checksums.txt`) and GoReleaser archives (`semrel_<OS>_<Arch>.{tar.gz,zip}` + `semrel_<ver>_checksums.txt`), inspecting `.tar.gz` entries and parsing `.zip` Central Directories in-process to reject traversal, symlinks, hardlinks, encrypted entries, and duplicate/case-colliding names.
- **Zero-side-effect calculation:** Computes `current-version` and `next-version` via `semrel release --dry-run --json` so `.semrel.yaml` `createTag: true` / `pushTag: true` never mutates Git state during dry runs or calculation steps.
- **Keyless `gitsign` tag signing:** Installs and SHA-256-verifies `sigstore/gitsign`, signs annotated Git tags using GitHub Actions OIDC (`id-token: write`), clears any persisted `actions/checkout` `http.*.extraheader`, and pushes using an ephemeral `GIT_ASKPASS` helper (cleaned up in `finally`, token never written to `.git/config` or argv).
- **Zero runtime dependencies:** Single-file ESM bundle (`dist/index.js`) built with `esbuild` running on GitHub Actions `node24`.

## Quick Start

### Standard release workflow (after CI passes on `main`)

```yaml
name: Create Release

on:
  workflow_run:
    workflows: [CI]
    types: [completed]
    branches: [main]

permissions:
  contents: write

concurrency:
  group: release
  cancel-in-progress: false

jobs:
  release:
    if: >-
      github.event.workflow_run.event == 'push' &&
      github.event.workflow_run.conclusion == 'success' &&
      github.event.workflow_run.head_branch == 'main' &&
      github.event.workflow_run.head_repository.full_name == github.repository
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          ref: ${{ github.event.workflow_run.head_sha }}
          fetch-depth: 0
          fetch-tags: true
          persist-credentials: false

      - uses: greatliontech/semrel-action@v0
        id: semrel
        with:
          release: true
          target: ${{ github.event.workflow_run.head_sha }}

      - if: steps.semrel.outputs.released == 'true'
        env:
          NEXT_VERSION: ${{ steps.semrel.outputs.next-version }}
        run: echo "Released $NEXT_VERSION"
```

### Signed annotated tags with keyless Sigstore `gitsign`

> **Requirements:**
> - `sign-tag: gitsign` requires **`semrel >= 0.7.1`** (`semrel <= 0.7.0` does not peel annotated Git tags, so `semrel-action` fails closed if paired with `semrel <= 0.7.0` or when a repository's release tag is an annotated tag under `semrel <= 0.7.0`).
> - Cannot be combined with `draft: true` (a signed tag push immediately publishes the tag and records an entry in the public Sigstore Rekor transparency log, even for private repositories).
> - Defaults `gitsign` to **offline Rekor mode** (`offline`, overriding any ambient `git config gitsign.rekorMode`) so the signed tag embeds the Rekor `TransparencyLogEntry` unsigned CMS attribute (OID `1.3.6.1.4.1.57264.3.1`) for fully offline verification (for example via `pb dep verify` / `greatliontech/provenance`). Set `GITSIGN_REKOR_MODE=online` in the step or job `env:` to opt out.
> - Recommended: set `persist-credentials: false` on `actions/checkout` (as a safeguard, `semrel-action` also clears persisted `http.*.extraheader` entries during `git push`).

```yaml
permissions:
  contents: write
  id-token: write

steps:
  - uses: actions/checkout@v7
    with:
      fetch-depth: 0
      fetch-tags: true
      persist-credentials: false

  - uses: greatliontech/semrel-action@v0
    with:
      release: true
      sign-tag: gitsign
      release-token: ${{ secrets.RELEASE_TOKEN }}
```

### Floating major tag (for GitHub Actions repos)

```yaml
- uses: greatliontech/semrel-action@v0
  with:
    release: true
    floating-major: true
    release-token: ${{ steps.app-token.outputs.token }}
```

### Setup only (install `semrel` on `PATH`)

```yaml
- uses: greatliontech/semrel-action@v0
  with:
    setup-only: true
```

## Inputs

| Input | Description | Default |
| --- | --- | --- |
| `version` | `semrel` release tag to install (`latest` selects the highest stable SemVer tag via the releases list, ignoring `/releases/latest`; or pin an explicit tag such as `0.7.0` or `v0.8.0`). | `latest` |
| `semrel-path` | Explicit path (absolute or relative to `GITHUB_WORKSPACE`) to a pre-installed `semrel` executable (skips download). | `""` |
| `setup-only` | Install `semrel` (and `gitsign` when `sign-tag` is `gitsign`) onto `PATH` without calculating versions or creating a release. | `false` |
| `working-directory` | Repository directory relative to `GITHUB_WORKSPACE` where `semrel` and `git` run. | `.` |
| `prerelease` | Optional `--prerelease` suffix passed to `semrel` (for example `rc.1`). | `""` |
| `build` | Optional `--build` metadata passed to `semrel`. | `""` |
| `current-branch-only` | Pass `--current-branch-only` to `semrel` so only tags reachable from the current branch are considered. | `false` |
| `release` | When `true` and `next-version` differs from `current-version`, create the GitHub Release (and push a signed tag when `sign-tag` is `gitsign`). | `false` |
| `target` | Target commit SHA or ref for the created tag/release (defaults to `HEAD` SHA in `working-directory`; version calculation always evaluates `HEAD`). | `""` |
| `draft` | Create the GitHub Release as a draft (cannot be combined with `sign-tag: gitsign`). | `false` |
| `mark-prerelease` | Mark the GitHub Release as a prerelease: `auto` (true when `next-version` has a SemVer prerelease segment), `true`, or `false`. | `auto` |
| `make-latest` | GitHub Releases `make_latest` flag: `auto` (`false` for draft or prerelease releases, otherwise `true`), `true`, `false`, or `legacy`. Explicitly passing `true` for a draft or prerelease fails fast. | `auto` |
| `floating-major` | When `true` and a non-draft, non-prerelease release is created, create or force-update the floating major tag (for example `v0` or `v1`). | `false` |
| `sign-tag` | Tag signing mode: `none` (GitHub Release API tag) or `gitsign` (keyless Sigstore OIDC annotated tag; defaults to offline Rekor mode overriding ambient `git config` — override via `GITSIGN_REKOR_MODE` env var; requires `id-token: write`, `semrel >= 0.7.1`, and `draft: false`). | `none` |
| `gitsign-version` | Exact `sigstore/gitsign` release tag to install and SHA-256-verify when `sign-tag` is `gitsign`. | `v0.18.0` |
| `gitsign-path` | Explicit path (absolute or relative to `GITHUB_WORKSPACE`) to a pre-installed `gitsign` executable. | `""` |
| `dry-run` | Compute versions and release notes without creating/pushing Git tags or GitHub Releases. | `false` |
| `token` | GitHub token used to download `semrel` and `gitsign` release binaries (isolated to the matching API origin). | `${{ github.token }}` |
| `release-token` | GitHub token used to push signed tags and create GitHub Releases (defaults to `token` when empty). | `""` |
| `repository` | Target GitHub repository in `owner/repo` format. | `${{ github.repository }}` |

## Outputs

| Output | Description |
| --- | --- |
| `semrel-version` | Resolved `semrel` version installed or detected. |
| `semrel-path` | Absolute path to the `semrel` executable. |
| `current-version` | Current release tag reported by `semrel` (empty in `setup-only` mode). |
| `next-version` | Next release tag calculated by `semrel` (empty in `setup-only` mode). |
| `released` | `true` if a new GitHub Release was created in this invocation, otherwise `false`. |
| `release-id` | Numeric ID of the created GitHub Release (empty when not released). |
| `release-url` | HTML URL of the created GitHub Release (empty when not released). |
| `upload-url` | Upload URL template of the created GitHub Release (empty when not released). |
| `floating-tag` | Floating major tag updated when `floating-major` is `true` and a stable release was created. |
| `tag-signed` | `true` if the created release tag was signed via `gitsign`, otherwise `false`. |
| `notes` | Generated markdown release notes when `next-version` differs from `current-version`. |

## Supported Runners

`linux/x64`, `linux/arm64`, `darwin/x64`, `darwin/arm64`, `win32/x64`, and `win32/arm64`.

## Development

Requires Node.js `>=22.2.0` (GitHub Actions executes `dist/index.js` on `node24`).

```bash
npm install
task check
```

See [docs/specs/action.md](docs/specs/action.md) for the full contract.

## License

Apache-2.0 — see [LICENSE](LICENSE).
