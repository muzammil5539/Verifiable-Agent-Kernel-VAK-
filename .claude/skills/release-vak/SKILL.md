---
name: release-vak
description: >-
  Prepare a VAK release (version bump, changelog, docs, checks) up to the point
  where the owner tags it. Use when asked to prepare, cut or ship a VAK
  version, such as "Start 0.5.2" or "get the release ready".
---

# Prepare a VAK release

`docs/releasing.md` is the source of truth. Read it first. This skill is the
order of work and the mistakes already made once.

## Steps

1. Branch from `main`: `claude/release-X.Y.Z`.
2. Check each planned item against the code before changing it. Reproduce a
   suspected bug with a test first.
3. One small Conventional Commit per item.
4. Bump the version in all five places: `Cargo.toml` (workspace),
   `cli/Cargo.toml` (its `vak` dependency), `pyproject.toml`,
   `python/vak/_version.py`, `Cargo.lock` (`cargo metadata` updates it).
5. `CHANGELOG.md`: add `## [X.Y.Z] - YYYY-MM-DD` with a short summary and the
   behavior changes to check first. It becomes the release notes.
6. Docs: `grep -rniE "unreleased|next release" README.md docs cli/README.md
   src/lib.rs`, then the old version number in `README.md`, `API.md`, `docs/`
   and `site/src/`. Add the upgrade notes to `docs/migration-guide.md`.
7. Run the checks:

   ```bash
   export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0   # full debug filled 60 GB
   cargo fmt --all -- --check
   cargo clippy --all-targets --all-features -- -D warnings
   cargo test --workspace --features full
   cargo test --doc --features full
   ```

   Python against the native module, then the release smoke test:

   ```bash
   maturin develop   # without it: build the cdylib and copy it to python/vak/_vak_native.abi3.so
   VAK_REQUIRE_NATIVE=1 PYTHONPATH=python python -m pytest python/tests
   PYTHONPATH=python python .github/release-smoke/smoke.py --wheel
   ```

8. Open a pull request. `cargo-audit` and `cargo-deny` run only there. A dry
   run of the Release workflow (`workflow_dispatch`) builds and tests every
   file and publishes nothing.

## Never

- Merge, tag, publish or make a GitHub release without the owner's yes. The
  owner pushes the tag.
- Move an existing tag.
- Use a token pasted into chat.
