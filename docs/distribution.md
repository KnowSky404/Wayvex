# Distribution and maintenance

[WVX-016](https://github.com/KnowSky404/Wayvex/issues/77) · revision 1

**No signed release is available.** Alpha.1, Alpha.2 and [Alpha.4](https://github.com/KnowSky404/Wayvex/releases/tag/v0.2.0-alpha.4) are unsigned
experiments for isolated, trusted Linux hosts. They have no maintenance
window or guaranteed backports. The [RC compatibility contract](rc.md)
covers source behavior. Do not use a checksum from the download page as
proof of publisher identity.

## S1 · verify a future signed archive

This is a proposed procedure for one Linux x86-64 GNU archive per tag.
Verify the expected tag and signer through an independently authenticated
maintainer channel. No production signer has been designated. Stop if
either value is unavailable, withdrawn or ambiguous.

Use OpenSSH with SSH signature support on a trusted machine. Maintain
a private, operator-controlled `allowed_signers` file outside the download
directory with one reviewed public key for the release. Its line starts
with `wayvex-release ssh-ed25519` followed by the base64 public key.
Compare the key fingerprint independently. Never accept a key or a
replacement trust file solely from the archive or its hosting location.

In an empty private directory with one writer, place the archive and its
detached `.sig` file. Use only regular files. The example assumes a future
approved 1.0.0 release. Select the version from the independently confirmed
tag, never from an unverified filename. Set `SIGNERS` to the absolute path
of the reviewed file.

```sh
set -eu
version=1.0.0
target=x86_64-unknown-linux-gnu
archive="wayvex-$version-$target.tar.gz"
ssh-keygen -Y verify -f "${SIGNERS:?}" -I wayvex-release \
  -n "wayvex-release-v$version-$target" -s "$archive.sig" < "$archive"
```

A zero exit verifies the exact bytes under that key, identity and namespace.
It cannot prove freshness or safety. Check the retained release record for
the tag, source commit, digest, size and platform. Reject a previously
withdrawn build even if the signature passes. Keep files unchanged between
verification and use. Inspect the member list and follow the
[package checks](../proxy/PACKAGING.md) before installation. Confirm both
binary versions and rehearse [recovery](releases.md#recover-from-a-failed-upgrade)
with the verified previous build before promoting an upgrade.

## S2 · rehearse rejection

Run `python3 -B scripts/test_distribution.py` with Python 3.11+ and
OpenSSH in an isolated workspace. The opt-in test uses disposable keys
and synthetic bytes. It exercises success, altered data, wrong signer,
version or target and unusable signatures. It establishes no production
trust and signs no release artifact.

On any failure, stop before extraction. Preserve the last verified install
if it remains safe. Quarantine the suspect files. For a suspected key
compromise suspend distribution, withdraw affected releases, revoke trust
in the key and independently authenticate the replacement before reuse.
Publish corrected artifacts under a new version after fresh review.
Never replace published bytes in place.

## S3 · maintenance policy

The repository owner is the escalation point for release decisions. Before
1.0, confirm a security responder and backup, a monitored private reporting
route and a process for independently communicating key changes. Keep
sensitive reports, credentials and private configurations out of public
issues. Hold publication until the response path has been verified.

Before listing a channel in the [security policy](../SECURITY.md), send a
harmless test message through it. Confirm that only intended recipients can
read it and that both the primary responder and backup can acknowledge it
privately. Record the date, channel and acknowledgements privately. Repeat
after any routing or staffing change. If delivery or confidentiality cannot
be confirmed, withdraw the listing and keep the stable release on hold.

For each stable release, publish the supported platform matrix, supported
version lines, maintenance end dates and update path alongside the signed
artifact. Until those commitments are accepted, no stable support period
is promised. Announce deprecations with the affected versions, replacement,
migration example, rollback procedure and earliest removal release. Preserve
the old interface through the announced window except when unsafe. In that
case withdraw affected builds and document safe shutdown and recovery.
