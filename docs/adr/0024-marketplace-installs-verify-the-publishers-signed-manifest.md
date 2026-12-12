# Marketplace installs verify the publisher's signed manifest

`MarketplaceClient::install` used to write a manifest it built from the
registry's listing: unsigned, with no permissions. With `verify_signatures`, the
default, it refused every skill, since nothing it had could be verified, and a
key the registry supplies proves nothing about that registry (finding K14).

Skill signatures already exist (ADR 0005): a publisher signs the manifest and
the module's digest, `make skills` packages that manifest beside the module, and
the kernel's skill registry verifies it against `security.trusted_skill_keys`
when it loads the skill.

## Decision

### The registry delivers the signed manifest

A registry serves each version's packaged manifest at
`GET /skills/{name}/versions/{version}/manifest`, as YAML, exactly as
`package_skill` wrote it.

### `install` checks it before writing anything

With `verify_signatures`, `install`:

1. refuses at once if `MarketplaceConfig::trusted_keys` is empty
   (`SignatureUnverifiable`), and refuses a key that isn't hex Ed25519;
2. downloads the binary and checks it against its version's SHA-256, as before;
3. fetches the signed manifest, up to `MAX_MANIFEST_BYTES` (1 MiB);
4. refuses it (`InvalidSignature`, with the reason) unless it names this skill
   and version, its `wasm_path` is `{name}.wasm`, and a trusted key signed it
   over the downloaded binary's digest;
5. installs dependencies the same way, then writes the binary and the manifest,
   byte for byte as delivered.

`wasm_path` isn't signed, since it is where a deployment keeps the module. The
install puts the module beside the manifest as `{name}.wasm`, so a delivered
manifest must say so; one that points elsewhere is refused rather than
rewritten, which keeps the written file identical to the signed one.

### The kernel checks again

The kernel's registry verifies the written manifest at load with its own trust
root and pins the module's digest (ADR 0005). `trusted_keys` should be the same
list as `security.trusted_skill_keys`; a skill signed by a key only the
marketplace trusts installs and then fails to load.

## Consequences

- **Permissions come from the publisher.** A verified skill gets the
  permissions its publisher signed. The registry's `required_permissions` list
  is shown to users and granted nothing; an unverified install still grants
  none.
- **Registries must serve manifests.** A registry without the endpoint can
  serve only unverified installs (`verify_signatures: false`).
- **The registry is still trusted for availability.** It can withhold a skill
  or a version, or offer an old signed version. Signatures say who published a
  version, not that it is the latest; yanked versions are refused only on the
  registry's word.
- **`trusted_publishers` still applies,** to the registry's publisher id, as a
  filter on top of the signature check.
- **Tests.** `sandbox::marketplace` tests install a signed skill and its signed
  dependency from a local registry and load both through a strict
  `SkillRegistry`; they refuse a missing, unparseable, oversized or
  wrong-version manifest, an untrusted key, a signature over another binary or
  other permissions, a half-signed manifest and a `wasm_path` elsewhere, with
  nothing written.
