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
- Leaf issuance refuses to reuse a key whose certificate was revoked for compromise.
  **Behavior change:** pass `FORCE_NEW_KEY=1` to issue with a new key.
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

## 1.0.0 — Initial versioning baseline

The existing toolkit contract is the initial numbered baseline. This entry does
not assert that a Git tag or published release already exists. Earlier acceptance
records remain dated evidence, not a new qualification of this baseline.
