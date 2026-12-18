# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.2.x   | ✓         |
| < 0.2   | ✗         |

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Report security issues privately via [GitHub's private vulnerability reporting](https://github.com/sorocharge/sorocharge-core/security/advisories/new).
You can also email the maintainers at the address listed in `Cargo.toml` if you prefer.

Include as much of the following as possible:

- A description of the vulnerability and its potential impact.
- Steps to reproduce or a proof-of-concept.
- The affected version(s).
- Any suggested mitigations.

## Response Timeline

We aim to acknowledge receipt within **2 business days** and to provide an initial
assessment within **7 business days**. Critical vulnerabilities affecting live funds or
key material will be prioritised and patched as quickly as possible.

We will coordinate disclosure timing with you. We ask that you do not publicly disclose
the issue until a fix is available or until we have agreed on a disclosure date.

## Scope

This policy covers the Rust crates in this workspace (`sorocharge-signer`,
`sorocharge-x402`, `sorocharge-mpp`). Vulnerabilities in upstream dependencies should be
reported to their respective maintainers; please also notify us if you believe a
dependency vulnerability directly affects a user of this library.
