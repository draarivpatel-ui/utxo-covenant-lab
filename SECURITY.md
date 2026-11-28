# Security policy

## Reporting a vulnerability

Use the private GitHub Security Advisory form at [Report a vulnerability](https://github.com/draarivpatel-ui/utxo-covenant-lab/security/advisories/new). Do not open a public issue, pull request or discussion with exploit details.

Never include a live secret, token, cookie, private key, victim hostname or proprietary payload in a report. Use synthetic values and redacted transcripts.

## Supported versions

| Version | Status |
| --- | --- |
| latest `main` | Supported |

Security fixes are applied to the latest state of the default branch.

## Scope

This policy covers the offline UTXO Covenant Lab browser workbench, CashVM style interpreter, script assembler, cryptographic primitives, Taproot tree explorer, covenant templates, debugger, bookmarks and audit exports.

In scope:

- A cross-site scripting or HTML injection path through locking or unlocking scripts, fixture data, transaction fields, trace rows, tree labels, bookmarks or exported reports.
- A validation flaw that bypasses documented script-size, element-size, stack, operation, conditional, numeric or step limits.
- A cryptographic verification flaw that accepts a forged signature, Taproot inclusion proof, covenant fixture or audit digest as valid.
- An audit export or serialization flaw that makes generated output execute a formula or script when opened.

Out of scope:

- Use of this educational workbench as a production wallet, custody system or consensus implementation.
- Browser vulnerabilities, operating system compromise or physical access to the machine.
- The documented interpreter and template boundaries, unless a report shows a specific validation or output integrity failure.

## Coordinated disclosure

- Acknowledgment: within 3 business days.
- Initial triage: within 14 calendar days.
- Fix or mitigation target: within 90 calendar days for confirmed reports.
- Coordinated public disclosure: up to 90 days by default, adjusted by mutual agreement when exploitation or user risk requires a different date.
