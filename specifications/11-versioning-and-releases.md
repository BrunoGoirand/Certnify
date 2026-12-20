# 11 — Toolkit versioning and source releases

[Français](guides/versioning-fr.md)

## Version contract

`VERSION` is the sole toolkit version: three nonnegative decimal integers without
leading zeroes, separated by dots and terminated by exactly one LF newline.
The initial baseline is `1.0.0`; this does not assert a published release or tag.
OpenSSL versions, certificate serials, issuer generations and storage format
versions are independent. Changing VERSION neither migrates nor touches PKI state.

Run from the source root with Python 3.8+ and Make:

```sh
make version
make version-bump LEVEL=patch
# Alternatives: LEVEL=minor or LEVEL=major
```

`make version` prints only the version and newline. Direct equivalents are
`python3 -B tools/version.py show` and
`LEVEL=patch python3 -B tools/version.py bump`.
Both work without Git, OpenSSL or an initialized authority.

Choose patch for compatible fixes, minor for compatible functionality, and major
for incompatible public command, policy or storage-contract changes. Document
migration requirements explicitly; a major bump is not a migration mechanism.
Patch increments PATCH; minor increments MINOR and resets PATCH; major increments
MAJOR and resets MINOR and PATCH. Every successful invocation increments again.
Missing, empty or unknown LEVEL fails without changing VERSION. Malformed,
missing, symlinked or nonregular VERSION files are rejected, never initialized.

A bump replaces only VERSION, preserving its permission bits, using a temporary
file in the same directory and atomic replacement. A separate exclusive
`.version-bump.lock/` serializes cooperating bumps; an existing lock causes failure.
It does not acquire the operational PKI lock or invoke PKI bootstrap. Ordinary
errors clean up owned temporary files and the lock. Abrupt termination may retain
source-maintenance evidence; inspect it and confirm no bump is running before
manual cleanup. This is not a power-loss durability guarantee. Do not edit or
package sources concurrently with a bump.

## Changelog and manual release procedure

Maintain `CHANGELOG.md` manually: collect user-visible changes under Unreleased,
including compatibility breaks, migration steps and exact validation scope.
Before a release, choose the increment, run it once, and move the relevant notes
into a section bearing that VERSION and the release date. Retain Unreleased for
future work. Review the diff and run the relevant acceptance gates. Historical
qualification records do not automatically qualify new versions.

The version helper has no automatic hooks or Git side effects. Git publication
is a deliberate maintainer action, either manually or through the explicit
combined release command below.

### Create and publish a Git tag

From the `certnify` repository root, first commit the reviewed release changes,
including VERSION and CHANGELOG.md. Confirm that HEAD is the intended release
commit and that `origin` points to the intended GitHub repository:

```sh
git status --short
git log -1 --oneline
git remote -v
git show HEAD:VERSION
```

Release tags must be signed. Configure the maintainer's signing key in this checkout
once; the path below is an example:

```sh
git config --local gpg.format ssh
git config --local user.signingkey "$HOME/.ssh/release_key.pub"
git config --local tag.gpgSign true
```

Replace `vX.Y.Z` below with `v` followed by the committed VERSION, and
`ALLOWED_SIGNERS` with the absolute path of a file listing the trusted maintainer keys,
in the `ssh-keygen` allowed signers format. Run each command separately and stop if it
fails:

```sh
git tag -s vX.Y.Z -m "Release vX.Y.Z"
git -c gpg.ssh.allowedSignersFile=ALLOWED_SIGNERS verify-tag vX.Y.Z
git push origin vX.Y.Z
```

The first command creates a signed annotated tag on HEAD and fails without a usable
key. The second must report a good signature; it fails on an unsigned tag. The third
publishes that specific tag to GitHub. Never replace or re-sign a published tag:
release a new version. Verify its remote presence with:

```sh
git ls-remote --exit-code --tags origin refs/tags/vX.Y.Z
```

A GitHub Release with release notes and attached assets is a separate publication
step; pushing a tag does not itself create one.

## Source archives

Use the explicit source distribution manifest, including runtime, profiles,
tests, documentation, VERSION and changelog:

```sh
python3 -B test/workspace.py archive . /tmp/certnify-1.0.0.tar.gz
```

Choose a fresh output filename matching the inspected VERSION. The command does
not infer or validate the filename version. Members are exactly the files listed
in `test/source-manifest.txt`, under `certnify/`; no recursive directory or Git
tracked-file enumeration is used. The complete manifest is validated first:
missing files, duplicate/unsafe paths, symlinks and nonregular files fail before
output creation. The destination is exclusive: existing files and links are never
overwritten. An I/O failure after creation removes the incomplete archive.

Review manifest additions as source packaging changes. Never list operational
state, private keys, recovery journals or local planning/configuration. Unlisted
files are excluded even inside source directories. The manifest is a reviewed
allowlist, not a secret-content scanner. Archive only a quiescent trusted source
tree; concurrent external edits are unsupported. Archives preserve source modes
and timestamps and are not promised byte-for-byte reproducible.

Validate the archive's member list and test a separately extracted source tree
before distributing it. Extraction and subsequent tests must use disposable
locations, never an operational PKI. See [test guidance](../test/README.md) and
[the French guide](guides/versioning-fr.md).

## Combined release command

After reviewing, testing and committing the changes and changelog, use:

```sh
python3 -B tools/release.py patch
# Optional preview only:
python3 -B tools/release.py patch --dry-run
# Alternatives: minor or major
```

The optional `--dry-run` previews the next version, annotated tag and origin push
destination (network read access is required), without modifying VERSION, commits
or tags. Without this flag, the command increments VERSION
through the existing helper, commits only VERSION as `Release vX.Y.Z`, creates
an annotated tag and pushes only that tag to origin's single push destination.
The tag is signed only if `tag.gpgSign` is enabled as described above: the command
neither requires nor checks a signature, so confirm that configuration first.
It verifies the remote tag object. No branch is pushed and no GitHub Release or
asset is created. The commit is available through the tag; the branch can be
pushed separately. Git authentication and configured author/committer identity
must already be available. This command does not run acceptance tests or edit
the changelog: prepare notes for the intended version in the preceding commit.

The displayed destination and every reported Git error omit URL credentials,
queries and fragments: `https://user:secret@host/path?key=x` appears as
`https://***@host/path?***`. This protects the command's own output, not Git
configuration or the process list. Prefer a credential helper or SSH key to a
secret stored in the remote URL.

Each remote command (tag lookup, push, verification) is limited to 120 seconds,
including any passphrase prompt; `--timeout SECONDS` changes the limit. On expiry
Git and its transport processes are stopped. After the push has started, any
failure is reported as an UNCERTAIN remote state with the tag object to look for:
the tag may already be published. Before retrying, check the push destination, which
can differ from the URL origin fetches from:

```sh
git ls-remote --tags "$(git remote get-url --push origin)" refs/tags/vX.Y.Z
```

A clean attached Git checkout, committed VERSION and absent local/remote tag are
required. `.release.lock/` serializes these commands, which also hold
`.version-bump.lock/` from the first read of VERSION: a concurrent `make version-bump`
fails, and a release fails while a bump is running. Do not edit, commit or
publish concurrently. Stop on any error: retain the version, commit or tag already
created and inspect local/remote state before retrying. No rollback, force-push,
tag replacement or automatic retry. A failed push may leave a local release;
a failed remote verification may follow a successful publication. Interrupted
processes may leave either lock; inspect before manual cleanup. Existing Git hooks
remain active. No PKI state or installed skill is modified.

`make test-release` (or `python3 -B test/release.py -v`) validates redaction, remote
time limits, terminal prompts, preview, all three increments, annotated
tags, tag-only pushes, dirty/duplicate rejection and retained state after rejected
pushes using manifest-only fixtures and local bare remotes, not GitHub publication.
