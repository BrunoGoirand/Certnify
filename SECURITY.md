# Security policy

## Supported versions

Security fixes are made on `main` and published in the next release. Only the latest
release is supported; earlier versions do not receive separate fixes.

## Reporting a vulnerability

Do not open a public issue or pull request for a suspected vulnerability. Use
[private vulnerability reporting](https://github.com/BrunoGoirand/Certnify/security/advisories/new)
on GitHub.

Include the toolkit version (`make version`), the platform, the OpenSSL version, the
commands that reproduce the problem in a new disposable workspace, and its effect.
Never send private keys, recovery journals or data from a real authority.

## Scope

Certnify is a local tool run by a trusted administrator account. Read the
[operator security contract](specifications/guides/security-en.md) for its accepted
limits, such as unencrypted private keys and administrator shell hooks.
