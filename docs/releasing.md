# Releasing VAK

A release is one pushed tag. `.github/workflows/release.yml` does the rest:
it builds the `vak` binary for five platforms, the Python wheels and sdist,
drafts a GitHub release with checksums, and publishes to each registry that
has been set up. Nothing on GitHub is public until you press **Publish** on
the draft.

## What gets published

| Where | Name | Needs |
|---|---|---|
| GitHub release (draft) | `vak-<version>-<target>.tar.gz` / `.zip`, wheels, sdist, `SHA256SUMS` | nothing |
| crates.io | `vak` (library), then `vak-cli` (the `vak` command) | `CARGO_REGISTRY_TOKEN` secret |
| PyPI | `verifiable-agent-kernel` (`import vak`) | trusted publisher + `PYPI_PUBLISH` variable |
| GitHub Container Registry | `ghcr.io/<owner>/vak:<version>` and `:latest` | `GHCR_PUBLISH` variable |

A registry that isn't set up is skipped, never half-done. You can set them up
one at a time across releases.

## One-time setup

### 1. PyPI name

The distribution is called `verifiable-agent-kernel` (`name` under
`[project]` in `pyproject.toml`), because `vak` on PyPI belongs to an
unrelated project. The import name is still `vak`:
`pip install verifiable-agent-kernel`, then `import vak`.

### 2. crates.io

1. Sign in at crates.io with GitHub and verify an email address (crates.io
   won't accept a publish without one).
2. Account settings, API Tokens, New Token: scopes `publish-new` and
   `publish-update`, crates `vak*`.
3. In the GitHub repository: Settings, Secrets and variables, Actions, New
   repository secret, named `CARGO_REGISTRY_TOKEN`.
4. Optional: Settings, Environments, `crates-io`, add yourself as a required
   reviewer, so a tag waits for your click before anything reaches crates.io.

crates.io names are permanent and versions can't be deleted, only yanked.

### 3. PyPI

1. On PyPI, Your projects, Publishing, Add a new pending publisher:
   - PyPI project name: `verifiable-agent-kernel`
   - Owner: `muzammil5539`
   - Repository name: `Verifiable-Agent-Kernel-VAK-`
   - Workflow name: `release.yml`
   - Environment name: `pypi`
2. In the GitHub repository: Settings, Secrets and variables, Actions,
   Variables, New repository variable `PYPI_PUBLISH` = `true`.

Trusted publishing means no PyPI token is stored anywhere.

### 4. Docker image (optional)

Set the repository variable `GHCR_PUBLISH` = `true`. After the first push,
the package is private: open it under your GitHub profile's Packages and set
its visibility to public.

## Each release

1. Search the docs for text that still calls shipped work unreleased, and
   fix what this release ships:

   ```bash
   grep -rniE "unreleased|next release" README.md docs cli/README.md src/lib.rs
   ```

   The changelog's own `[Unreleased]` heading and the step below are expected.
2. In `CHANGELOG.md`, rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD`
   and add a fresh empty `## [Unreleased]` above it. The section becomes the
   release notes, so put a short summary at its top.
3. Make sure `Cargo.toml` (workspace), `cli/Cargo.toml` (its `vak` dependency),
   `pyproject.toml` and `python/vak/_version.py` all say `X.Y.Z`. The workflow
   refuses a tag that doesn't match.
4. Commit, push to `main`, and wait for CI to pass.
5. Tag and push:

   ```bash
   git tag -a vX.Y.Z -m "VAK X.Y.Z"
   git push origin vX.Y.Z
   ```

6. Watch the Release workflow in the Actions tab. When it finishes, open the
   draft under Releases, read it, and press **Publish**.

## Dry run

Actions tab, Release, Run workflow, on `main`. It runs the version check and
builds every binary, wheel and the sdist, and publishes nothing. The built
files are attached to the run as artifacts.

Locally, the same checks are:

```bash
cargo package -p vak -p vak-cli --locked   # both crates, verified together
maturin build --release --locked            # the abi3 wheel for this machine
maturin sdist
```
