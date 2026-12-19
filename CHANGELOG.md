# Changelog

Each release records user-visible changes, compatibility breaks, migrations and
validation scope. Toolkit versions are independent of OpenSSL and PKI data formats.

## Unreleased

### Added

- Unified toolkit version in `VERSION`, `make version`, and explicit
  `make version-bump LEVEL=patch|minor|major` maintenance.
- Manifest-only source archive generation and documented English/French manual
  release procedure.
- Disposable source-maintenance regression gate: `make test-versioning`, covering
  version validation/increments, literal inputs, locks and archive safety.
- GitHub Actions regression workflow running stages 0–14, smoke, versioning and
  named-PKI suites on macOS with OpenSSL 4.1.x.

### Fixed

- Stage-6 rollover handoff probe and S/MIME smoke commands, which had not followed
  the source-directory change and the ML-DSA-65 default.
- Source archives now include the logo displayed by both READMEs.
- `tools/release.py` no longer prints credentials, queries or fragments of the push
  URL, in previews or errors.
- Remote Git commands in `tools/release.py` stop after 120 seconds (`--timeout`),
  and failures after the push starts report an uncertain remote state.
- Release tests now run in CI through `make test-release`.

## 1.0.0 — Initial versioning baseline

The existing toolkit contract is the initial numbered baseline. This entry does
not assert that a Git tag or published release already exists. Earlier acceptance
records remain dated evidence, not a new qualification of this baseline.
