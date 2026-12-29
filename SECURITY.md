# Wayvex security policy

## Reporting a concern

**Keep sensitive details private.** Wayvex has no verified private reporting
channel yet. Do not put security reports, reproduction steps, configurations,
logs or credentials in public issues, pull requests or comments.

If you already have an independently verified private contact for the
repository owner, ask them to confirm a secure reporting route before
sending details. Otherwise, retain only a redacted summary locally and
check this policy for updates. Treat unsolicited requests for details
as unverified.

Once a private route is confirmed, include the version or commit, platform,
affected command, expected behavior and observed impact. Use synthetic
examples only. Even command output may contain input names and addresses.

## If a test behaves unexpectedly

1. Stop the proxy and its test peers. On Linux use Ctrl-C in the foreground
   and confirm the processes exit. Clear the client's explicit proxy settings.
2. Withdraw affected grants and discard test credentials. If a download
   fails verification, quarantine it without extracting or running it.
3. Follow the [recovery procedure](docs/specs/alpha3-safety.md#recovery-and-future-scope).
   Keep the proxy stopped if an older build or configuration would restore
   revoked access or remove a required protection.

## Supported versions

No version currently has a guaranteed security update window. Published
Alpha builds are unsigned previews for isolated testing with trusted users and owned
loopback peers. Do not use them in production. See the
[maintenance and deprecation policy](docs/distribution.md)
for the requirements before stable distribution.
