## What this changes

<!-- What a user of VAK would notice, before and after. -->

## How it's tested

<!-- A feature is done when a test drives it through Kernel::execute (or the public API it adds). -->

## Checklist

- [ ] `cargo test --features full` passes
- [ ] `cargo clippy --all-targets --all-features -- -D warnings` is clean
- [ ] `cargo fmt --check` is clean
- [ ] Python tests pass, if the change touches the Python SDK (`pytest python/tests`)
- [ ] CHANGELOG.md has an entry under Unreleased
- [ ] Docs are updated where behavior changed
- [ ] Nothing that used to fail closed now fails open
