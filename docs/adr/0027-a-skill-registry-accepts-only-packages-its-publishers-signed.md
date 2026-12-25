# A skill registry accepts only packages its publishers signed

`MarketplaceClient` installs verified skills from a registry (ADR 0024), but no
registry existed: the default `registry_url` pointed at a host VAK doesn't run,
and nothing could serve the endpoints the client calls. The marketplace could
only be tested against mocks.

A registry is trusted for availability alone. Installs check every module
against its publisher's signed manifest, so a registry that serves anything
else is caught at install. The registry's own job is to keep publishers from
stepping on each other and to never hand out something that won't verify.

## Decision

### A registry is a directory

`vak::sandbox::marketplace_registry::RegistryStore` keeps a registry in plain
files: `publishers.json` (publisher ids and their Ed25519 keys) and, per skill,
`skill.json` (its owner, metadata and versions) beside each version's
`skill.yaml` and `{name}.wasm`. Writes replace whole files by renaming, so a
server reading while an operator publishes sees the old file or the new one.
There is no database and no daemon to run for publishing.

### Publishing checks what installing will check

`RegistryStore::publish` takes a package as `package_skill` (and so
`make skills` and `vak skill package`) writes it, and refuses, writing nothing:

- an unknown publisher, or a manifest not signed by that publisher's key over
  this module;
- a name that isn't a safe path component, a version that isn't semver, a
  `wasm_path` other than `{name}.wasm`, a module over 64 MiB or a manifest over
  1 MiB;
- a name another publisher owns: the first publisher of a name owns it;
- a version already published, even a yanked one: versions are immutable;
- a dependency on itself, or one the registry has no unyanked matching version
  of.

The manifest is stored byte for byte, so installs verify the publisher's own
signature. The registry never signs anything and holds no secret keys. One key
belongs to one publisher, so a signature names one owner.

### Yanking, not deleting

`set_yanked` marks a version yanked with a reason, or clears it. A yanked
version stays downloadable by exact version, so anyone who pinned it can still
audit what they ran, but `install` refuses it and dependency ranges skip it.
The latest version is the highest that isn't yanked or a prerelease.

### Serving is read-only

`marketplace_server::serve` (feature `registry-server`, on hyper) answers the
requests `MarketplaceClient` makes: skills, versions, modules, signed manifests
and search, with or without a `/v1` prefix. It has no publish endpoint:
publishing is a local action on the directory (`vak registry publish`), so the
server needs no accounts or keys and taking it over can't publish anything.
It checks a module against its published hash before serving it, caps search
bodies at 64 KiB, times out slow requests and limits open connections. Reviews
aren't kept (`GET` answers `[]`, `POST` 501), and ratings are always 0.

`publisher.verified` is false: the registry checks that every version is signed
by the publisher's key, not who holds the key. Clients decide whom to trust
with `trusted_keys`, as ADR 0024 says.

### `vak registry` and `vak skill`

The CLI's `registry` feature (default) adds `vak registry
init|add-publisher|publish|yank|unyank|check|serve` and `vak skill
package|search|install`. `vak registry check` re-verifies every stored version
and exits 5 if one no longer matches. `vak skill install` needs a key to trust,
from `--trusted-key` or a kernel config's `trusted_skill_keys`, and exits 5
when verification refuses the skill.

## Consequences

- **Anyone can run a registry.** It is a directory and a command. VAK runs no
  public registry, so `MarketplaceConfig::default()` has no `registry_url`; set
  one. (Before 0.5.1 the default named a host that didn't answer.)
- **One writer at a time.** Publishes and yanks take a lock within one
  process; two `vak registry publish` runs at once on one directory can lose
  one record update. Keep one operator, or one publishing job, per registry.
- **Plain HTTP.** Put the server behind a TLS proxy before serving beyond the
  machine. Signatures protect what is installed, not which versions a client
  is told about; that is ADR 0024's availability trust.
- **Key rotation isn't built.** A publisher's key can't be changed in place;
  `check` reports a version signed by a key that is no longer its owner's.
- **No accounts, reviews or ratings.** The client's review calls get an empty
  list or 501.
- **Tests.** `sandbox::marketplace_registry` tests every refusal, immutability,
  ownership, yanking, dependency checks, search and `check` after tampering.
  `tests/skill_marketplace.rs` publishes a signed skill, serves the registry,
  installs it with `MarketplaceClient` and runs it through `Kernel::execute`,
  and covers dependency ranges, an untrusted key, a yanked version and a module
  changed on disk. `cli/tests/registry.rs` does the same with the `vak`
  commands.
