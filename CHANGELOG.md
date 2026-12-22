# Changelog

Each release records user-visible changes, compatibility breaks, migrations and
validation scope. Toolkit versions are independent of OpenSSL and PKI data formats.

## Unreleased

## 4.0.2 — 2026-12-22

This release changes only where scripts create their temporary files. Commands,
profiles, policies and PKI storage are unchanged. Coming from 3.x, read the 4.0.0
breaking changes and upgrade steps below first.

### Fixed

- Temporary files now follow `TMPDIR` on macOS. Scripts called `mktemp` without a
  template, which on macOS uses the per-user Darwin temporary directory even when
  `TMPDIR` is set. A caller confined by a sandbox that forbids that directory could not
  create a root, issue or revoke; the engine failed closed. The new `pki_mktemp`
  helper creates these files under `${TMPDIR:-/tmp}`. Linux behavior is unchanged.

### Validation

Stages 0 to 14 and the smoke test ran on macOS with OpenSSL 4.1.1, Bash 3.2 and
GNU Make 3.81. The continuous integration suites ran on Linux. A new stage 13 test
checks, statically and at run time, that every temporary file is created under
`TMPDIR` or inside the workspace.

## 4.0.1 — 2026-12-20

This release does not change the toolkit's behavior: scripts, profiles and the Makefile
are identical to 4.0.0. Coming from 3.x, read the 4.0.0 breaking changes and upgrade
steps below first.

### Changed

- Release tags are now signed. The `v4.0.0` tag is not signed and stays unchanged; 4.0.1
  provides the same toolkit under a signed tag.
- The release procedure, in English and French, requires a signed tag and its
  verification before the push.

### Validation

The release and versioning documentation is the only other change. The source packaging,
versioning and release suites ran on macOS with OpenSSL 4.1.1. The validation of 4.0.0
covers the toolkit itself.

## 4.0.0 — 2026-12-20

Upgrade promptly: this release fixes a revocation that could report success without
taking effect. Read both sections below before upgrading.

### Breaking changes

- **The default `KEY_ALG` is now ML-DSA-65 instead of RSA.** Commands that omit it behave
  differently, including on authorities created by an earlier version:
  - new leaves get an ML-DSA-65 key, even under an RSA intermediate, and clients without
    ML-DSA support cannot use them;
  - repeating `make intermediate` for an existing RSA intermediate replaces its key with
    an ML-DSA-65 key;
  - `make email` is refused unless `KEY_ALG=RSA` or `SMIME_MODE=sign` is given;
  - generating a key fails, before any change, if the backend does not provide ML-DSA.
- Leaf issuance refuses to reuse a key whose certificate was revoked for compromise. Pass
  `FORCE_NEW_KEY=1` to issue with a new key.
- Revoking an intermediate for compromise also revokes every other unexpired certificate
  of the same key. Preview the list with `DRY_RUN=1`.
- `make revoke-intermediate` now honors `SERIAL`, which was ignored. Bulk revocation
  rejects it.
- Repeating `make root` with a `ROOT_CNF` that differs from the installed policy is refused.

### Upgrading from 3.x

1. To keep issuing RSA certificates, set `KEY_ALG=RSA` on each command or run
   `export KEY_ALG=RSA` before calling `make`. No existing key or certificate is converted
   by the upgrade itself.
2. Check past revocations: in each authority's `index.txt`, every certificate you revoked
   must have status `R`. Repeat the revocation of any still marked `V`, then regenerate
   and publish the CRL.

### Added

- Post-quantum signature keys for roots, intermediates and leaves: ML-DSA-44/65/87 and
  SLH-DSA. They need a backend that provides them, such as OpenSSL 3.5 or later.
- GitHub Actions regression workflow running stages 0–14, smoke, versioning and
  named-PKI suites on macOS with OpenSSL 4.1.x.
- French versions of specification chapters 01–10, the operator security contract and
  both specification indexes; stage 0 checks the test counts in both languages.
- Continuous integration also runs ShellCheck, Ruff, and a compatibility job with
  Python 3.8 and OpenSSL 3.x. Dependabot proposes updates of pinned actions and linters.
- `SECURITY.md` describes supported versions and how to report a vulnerability.

### Fixed

- **Security:** serials that read as the same decimal number, such as `1000` and `10E2`,
  are no longer confused. When one was already revoked, revoking the other could report
  success while the certificate stayed valid and absent from the CRL; other orders failed
  after committing, without refreshing the CRL. Issuance checks and preserving migrations
  were also affected. An authority with consecutive serials is exposed from its 227th
  certificate. Compare past revocations with the status in `index.txt`, and repeat the
  revocation of any certificate still marked `V`.
- Preserving migration reads the source index once per certificate instead of twice.
- A failing `sort` no longer makes inventory export or batch reissuance use the active
  authority instead of the newest legacy one.
- Cancelling a CRL publication while a hook is starting no longer leaves that hook running.
- `tools/release.py` and `make version-bump` exclude each other. A concurrent bump could
  previously advance `VERSION` twice and stop the release.
- After an uncertain push, the release tool tells how to check the push destination
  instead of the URL that origin fetches from.
- Test snapshots no longer depend on directories above the fixture, and the publication
  test no longer inherits the caller's environment.
- Makefile examples no longer use intermediate names that the toolkit rejects.
- Reissuing a leaf after `FORCE_NEW_KEY=1` no longer fails on the read-only canonical
  CSR, which left a recovery journal to acknowledge.
- Revoking an intermediate for compromise, alone or in bulk, now revokes every unexpired
  root-issued certificate of the same key. Earlier certificates kept after an in-place
  renewal previously stayed valid. `DRY_RUN=1` lists them.
- `make revoke-intermediate SERIAL=...` selects a previous intermediate. The value was
  previously ignored and the current intermediate revoked; bulk revocation rejects it.
- Batch issuance commands no longer inherit the inventory as standard input. An `ISSUE_CMD`
  reading it could skip the remaining rows with a zero status.
- `QUIET_OPENSSL=1` now shows the OpenSSL error of a failed command.
- `ROOT_CNF` is installed as `root/openssl.cnf`; previously no other command could use such
  a root. Repeating `make root` with the same file repairs an affected workspace. A file
  that differs from the installed policy is now refused.
- An interruption while a command is being admitted no longer leaves a recovery fence.
- Configuration and index checks also fail when their caller disables `errexit`.
- `make clean` warns that retained recovery journals can contain private key copies.
- A rejected publication read-back reports its cause on macOS.
- The root SKI is displayed; bulk revocation previews and preserving migrations no longer
  print misleading messages. GNU-only `sed` expressions were removed.
- Stage-6 rollover handoff probe and S/MIME smoke commands, which had not followed
  the source-directory change and the ML-DSA-65 default.
- Rollover, root, intermediate and leaf issuance now check that the backend can
  generate and sign with a requested ML-DSA or SLH-DSA key before changing
  authority state. Previously a missing provider could leave no active authority.
- `KEY_ALG=ML-KEM-*` is rejected explicitly: it cannot sign, so no issuance using
  it could ever complete.
- An interrupted certificate-history read now stops rollover, rollback and
  intermediate renewal instead of passing for the end of the index.
- A failed lock-owner write no longer leaves an orphan workspace lock.
- Preserving batch reissuance accepts ML-DSA and SLH-DSA certificates. One leaf using
  the default algorithm previously blocked the whole batch.
- The refusal of `make email` with the ML-DSA-65 default names both valid choices:
  `KEY_ALG=RSA` or `SMIME_MODE=sign`.
- Documentation and script headers state the actual ML-DSA-65 default and its effect
  on existing intermediates.
- The OpenSSL matrix reports classical contracts, the default path and optional
  post-quantum algorithms separately.
- Source archives now include the logo displayed by both READMEs.
- `tools/release.py` no longer prints credentials, queries or fragments of the push
  URL, in previews or errors.
- Remote Git commands in `tools/release.py` stop after 120 seconds (`--timeout`),
  and failures after the push starts report an uncertain remote state.
- Release tests now run in CI through `make test-release`.

### Validation

All regression suites ran on macOS with OpenSSL 4.1.1 from the extracted source archive.
Continuous integration runs them on macOS with OpenSSL 4.1.x, and a compatibility job
uses Python 3.8 and OpenSSL 3.x. An in-place upgrade from 3.0.3 was tried on a disposable
RSA authority. Linux, network filesystems and real power loss were not tested.

## 3.0.0 to 3.0.3 — 2026-10-30 to 2026-11-02

These releases were tagged without their own changelog sections.

### Added

- Unified toolkit version in `VERSION`, `make version`, and explicit
  `make version-bump LEVEL=patch|minor|major` maintenance.
- Manifest-only source archive generation and documented English/French manual
  release procedure.
- Disposable source-maintenance regression gate: `make test-versioning`, covering
  version validation/increments, literal inputs, locks and archive safety.

## 1.0.0 — Initial versioning baseline

The existing toolkit contract is the initial numbered baseline. This entry does
not assert that a Git tag or published release already exists. Earlier acceptance
records remain dated evidence, not a new qualification of this baseline.
