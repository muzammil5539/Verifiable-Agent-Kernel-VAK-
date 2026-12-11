# Migration Guide

VAK has not had a public release yet. Version 0.4.0 will be the first; the 0.1.0 to 1.0.0 headings in [CHANGELOG.md](https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-/blob/main/CHANGELOG.md) were internal milestones and were never tagged or published.

From 0.4.0 on, this guide will list what changes when you upgrade from one release to the next: configuration keys, API changes, and anything to do to an existing audit log. Until then, read the `[Unreleased]` section of the changelog.

## Moving to a new release, once there is one

1. Read the release's entry in [CHANGELOG.md](https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-/blob/main/CHANGELOG.md) for anything marked as breaking.
2. Rebuild against the new `vak` crate, Python wheel or Docker image.
3. Verify the existing audit log with the new binary before you start the kernel on it:

   ```bash
   vak audit verify --log /var/lib/vak/audit.jsonl
   ```

4. Check a few decisions your agents depend on with `vak check -c vak.yaml TOOL ARGS`.
