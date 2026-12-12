# Security Policy

VAK decides what AI agents may do and keeps the record of what they did, so a flaw in it can let an agent act without permission or change history without anyone noticing. Reports are very welcome.

## Reporting a vulnerability

Report it privately through GitHub: on the repository's **Security** tab, choose **Report a vulnerability**. Please don't open a public issue, pull request or discussion for it.

Include what you can of:

- the version or commit, the features you built with, and the configuration
- what an attacker can do, and the steps or a test that shows it
- whether it is already public anywhere

You should hear back within 7 days. Once a fix is ready we agree a disclosure date with you, and credit you in the advisory unless you'd rather not be named.

## What counts

In scope, for the trusted core (`src/kernel`, `src/policy`, `src/audit`, `src/secrets`), the WASM sandbox and the `vak` command:

- a tool call that runs without being decided by policy and recorded first, or runs after a deny
- an audit log or receipt that verifies after an entry was changed, removed, reordered or added out of order
- escaping the WASM sandbox, or exceeding its fuel, memory or time limits
- loading a skill that isn't signed by a trusted key
- secrets reaching logs, audit entries or responses unredacted

Out of scope: the modules the docs already mark as not sound (the zero-knowledge module and swarm voting; see [Status and roadmap](https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-/blob/main/docs/status.md)), heuristic guards missing an attack (prompt-injection detection is a heuristic, not a guarantee), and denial of service by a caller the deployment already trusts.

## Supported versions

VAK has no release yet. Until 0.4.0 is published, fixes land on `main` only. After that, the latest release gets security fixes.
