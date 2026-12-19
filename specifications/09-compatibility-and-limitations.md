# 09 — Compatibility and limitations

[Français](09-compatibility-and-limitations-fr.md)

## Required compatibility

Retain operation coverage, explicit routing/defaults, profiles and extension
criticality, key reuse/rotation controls, chain order, strict requested CRL checks,
issuer-scoped serial uniqueness, exact CN ambiguity handling, and failure outcomes.
The interoperable formats are defined in chapter 03. Internal storage/language may
change only with explicit import/export behavior; filenames are not identities.

| Input or state | Required treatment |
| --- | --- |
| Existing raw CN filenames | Preserve on import/lookup; use safe mapped names for new artifacts |
| Existing complete unversioned configuration | Validate required sections and paths; retain operator policy |
| Changed source profile fragments | Affect new configurations only; installed policy changes require a supported toolkit operation or separately documented offline maintenance under chapter 01, never routine direct edits |
| Legacy meta/regular chain layout | Normalize companions without inventing a new issuer or losing original material |
| Archived issuer generations | Preserve leaf binding to the actual issuing certificate and key |
| Missing/ambiguous history or stale absolute configuration paths | Fail closed; require explicit reconciliation/rebinding |
| Large/leading-zero hexadecimal serial | Preserve numeric identity within checked unsigned 64-bit range; never lower counters |
| Nonempty CHAIN | Reject; no arbitrary trust-chain override |
| Ambiguous CN | Report candidates; require explicit supported SERIAL/FILE selection |
| Explicit SAN list | Suppress implicit CN SAN; reject unsupported syntax rather than drop it |
| Failed issuance or directory move | Resume only a complete verified installation plan; otherwise preserve evidence for manual review |
| Failed CRL publication | Preserve committed local CRL; resume with FINAL_CRL only with matching local resume state; otherwise generate a fresh CRL; retain per-artifact outcomes |
| Four-column reissuance | Default preserving migration requires source certificate and archived profile; explicit `REISSUE_MODE=cn-only` permits reviewed loss |

## Deliberate exclusions

No root rollover, arbitrary crash reconciliation, live/concurrent workspace
relocation, or lossless full-policy batch migration is implemented. Individual
certificateHold release, verified installation recovery and explicit offline
workspace rebinding are supported with the guards in chapters 02, 06 and 08. A final CRL is advisory, not persistent retirement.
These are scope boundaries, not a list of unfinished correction tasks.

There is no atomic multi-file transaction, hardware power-cut qualification,
distributed locking, network-filesystem qualification or protection against
concurrent external writers. Checked persistence barriers and a durable interrupted-
command fence are implemented as described in chapter 08.
External writes are prohibited by the operating contract in chapter 01, whether
concurrent or offline; their exclusion relies on deployment isolation and is not
guaranteed by the current shell code. Durability now requires Python 3.8+ on Linux
or macOS and a single local filesystem honoring persistence barriers. Other
platforms fail closed; real power-loss behavior still requires qualification.
Publication commands are privileged operator code; exit zero is not independently
verified remote delivery. Repeated publication must be safe for the chosen command.
Read-only permissions do not establish immutability or tamper evidence.

Shared scalar controls are type-checked before mutation; configuration fragments
remain trusted operator input. DN/SAN validation is the bounded subset in chapter
04, not Unicode normalization, complete mailbox/URI syntax
or proof of domain ownership. Excessive requested validity is refused against the full chain; it is not silently capped.
Explicit identity/application-purpose checks and a strict verification mode are
available; default verification remains chain-only. CRL endpoints are not
automatically embedded or fetched. Additional services outside scope are listed
in chapter 01.

## Qualification and security boundaries

Current full functional acceptance passed with OpenSSL 4.1.0 on macOS 26.7.1
x86_64, Bash 3.2.57, GNU Make 3.81 and Python 3.15.2: 162 numbered-suite methods
(stages 0–14) and smoke. See the [support table](#openssl-support-and-evidence)
for the distinction between full acceptance and targeted backend checks.

Historical full qualification used macOS with Bash 3.2.57, GNU Make 3.81,
OpenSSL 3.6.4 and Python 3.14.7. The executable gate accepts stable OpenSSL 1.1.1/3.x/4.1.x
and rejects LibreSSL and other release families; acceptance is not testing or a
vendor-support claim. The opt-in [backend matrix](../test/README.md#openssl-backend-matrix) exercises
real executable identities against the ASN.1, key metadata, CRL, date and strict
verification contracts, with preserving migration selected on admitted 3.x and
4.1.x backends.
Aliases of one installed executable do not qualify additional versions.
Current results and untested combinations are recorded in the
[support table](#openssl-support-and-evidence) and
[chapter 10](10-acceptance-and-traceability.md#openssl-41-qualification-slice-4-2026-10-28).
Other backend versions, Linux/newer Bash, actual remote publishers and network
filesystems still need their own qualification.

Keys are unencrypted files under restrictive permissions. Use the documented data
locations or add explicit exclusions for custom locations before generation. Git
ignore rules do not remove tracked secrets or constitute a history audit. Source
packages use an explicit manifest and never copy operational PKI state.

## OpenSSL backend admission

The shared bootstrap accepts stable release tokens `1.1.1` (with optional
lowercase patch letters), `3.MINOR.PATCH` and `4.1.PATCH`, where MINOR/PATCH are
nonempty decimal digits. OpenSSL 4.0, 4.2 and unknown major families are refused.
Prerelease/development tokens and attached vendor suffixes (`-beta`, `-dev`,
`+vendor`, etc.) are refused. No automatic future-major acceptance is implied.

`openssl version` must succeed and return a complete standard `OpenSSL VERSION`
banner, optionally followed by a release date and an optional
`(Library: OpenSSL VERSION [date])` field. The library version, if present, must
match the executable version exactly. Date fields have day/month/year syntax;
they are metadata, not a release-authenticity or calendar-validity check. Embedded
banners, extra lines, arbitrary vendor annotations and malformed output fail
closed. The normal trailing command newline is ignored. This is an executable
identity/admission policy, not verification of the binary's provenance.

Both Make and direct scripts use this gate before operational admission. Accepting
a backend never bypasses the workspace lock, pending recovery journal or durable
operation fence. Rejected identities and failed/missing version commands must
leave fixture state unchanged, including in shell contexts that suppress errexit.

Admission and qualification have separate scopes as recorded in the
[support table](#openssl-support-and-evidence). The backend matrix selects seven classical
methods for admitted 3.x and 4.1.x, including preserving migration; 1.1.1 retains six
common methods and an explicit inapplicable migration record. The ML-DSA-65 default
path and each optional post-quantum algorithm are separate groups, selected from an
observed capability; an absent one is recorded as inapplicable, not as passed. The benchmark uses the
same feature selector after nonmutating runtime admission in a disposable source
package. Neither tool treats version selection as proof of feature behavior.
The actual migration preflight and cryptographic policy remain unchanged. See
the [slice-1 evidence](10-acceptance-and-traceability.md#openssl-41-admission-slice-1-2026-10-27)
and [slice-2 evidence](10-acceptance-and-traceability.md#openssl-41-tooling-slice-2-2026-10-27).

The opt-in [backend transition suite](../test/README.md#openssl-backend-transitions)
checks selected real 3.x/4.1.x installations on disposable PKIs. Backend switching
must preserve issuer-scoped serial monotonicity, existing identity material and
retained generations; switching the executable back does not undo committed
issuance, revocation or rollover. Verified installation resume must use the saved
artifacts and retain counters, never sign again. A backend change does not permit
bypassing pending recovery, removing fences or weakening strict verification.
Evidence for a tested pair does not qualify all builds, imported policies or
arbitrary interrupted operations. See the
[slice-3 results](10-acceptance-and-traceability.md#openssl-41-transitions-slice-3-2026-10-28).

## OpenSSL support and evidence

Admission applies to the stable release families below. Feature availability
still depends on the actual capability preflight and configured cryptographic
policy. Qualification applies only to the exact tested builds and environment,
not every release admitted by the gate.

| Backend | Admission | Feature availability | Targeted compatibility | Full numbered suites and smoke |
| --- | --- | --- | --- | --- |
| OpenSSL 4.1.0 | Accepted | Core operations and preserving migration | Slice 3: real matrix 7/7 and two transition methods with 3.5.9 | 162/162 methods (stages 0–14) and smoke passed on macOS 26.7.1 x86_64 / Python 3.15.2 |
| Other stable 4.1.x | Accepted | Same feature selection; actual preflight required | No other patch/build tested | Not qualified |
| Stable OpenSSL 3.x | Accepted | Core operations and preserving migration | 3.5.9: matrix 7/7, full stage 2 17/17 and mixed-backend transitions | No current full 3.x run; historical 3.6.4 evidence belongs to its recorded source/environment snapshot |
| Stable OpenSSL 1.1.1 | Accepted | Core operations; preserving migration and its benchmark unavailable | 1.1.1w: common matrix 6/6 | No full current-suite qualification |
| LibreSSL, 4.0, 4.2, unknown families and malformed/prerelease identities | Rejected | None | Real LibreSSL 3.3.6 rejected through Make/direct scripts; other unsupported identities tested with synthetic stage-2 responses | Not applicable |

See the [dated acceptance record](10-acceptance-and-traceability.md#openssl-41-qualification-slice-4-2026-10-28)
for commands, counts and build identities. The 3.5.9/4.1.0 transition results are
[recorded separately](10-acceptance-and-traceability.md#openssl-41-transitions-slice-3-2026-10-28).
These results do not qualify Linux, other architectures, nondefault/FIPS providers,
network filesystems, real power loss or actual remote publication.
