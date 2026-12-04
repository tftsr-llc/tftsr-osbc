# Revocation lists: the fetcher, the installer, the units and the live tests

## Description
Second part of the CRL work (owner decisions of 2026-12-03). The lists are fetched every 6 hours from the configured addresses and installed where the signalling service reads, with the program that talks to the network kept apart from the one that decides what the signalling service trusts.

## Acceptance Criteria
- `osbc-crl fetch` (user `osbc-crl`, hourly timer) fetches into a staging directory it owns and publishes when it tried and a fixed-word error; a context is fetched every 6 hours, a failed fetch at every run.
- `osbc-crl install` (root, no network; path unit and a 5-minute timer) checks what was staged again against the context's authorities, installs it encoded again from the parsed lists, publishes what is installed and which contexts the profile may name, and asks the signalling service to load the lists (`tls.reload`) only when a file changed.
- `osbc-apply` records where the lists come from and which contexts the rendered profile names a list for, after a configuration goes live: root writes the installer's copy into `/var/lib/osbc-crl` and the fetcher's copy, with a copy of the authorities, into `/var/lib/osbc-crl-sources` (root-owned, readable by the fetcher); root never writes into the directory the fetcher owns.
- Live (Kamailio 6.1.5): a revoked trunk certificate is refused while a good list is kept; the same list that does not name it lets the trunk through; with no list kept the context is not checked; a list that has ended refuses every peer of the context until the profile is rendered again.

## Work Implemented
`internal/crl` (`checkAll`, `Install`, `Fetch`, `Installed`, sources file), `cmd/osbc-crl`, `osbc-apply` (`AfterApply`), the units, tmpfiles and image changes, live tests in `internal/render/tls_crl_integration_test.go`.

## Testing Needed
Unit and live tests are in place. The units and the image are checked by a test of their text and by the image build; they have not run under systemd in this session. Next (third part): the management service reads the two status files, raises `tls.crl.missing`, `tls.crl.stale`, `tls.crl.expired` (major), and asks for the running configuration to be applied again when the lists the profile names differ from the ones that are good (a list newly kept, or one that has ended).

## Security review (round 1)
Fixed: root no longer writes into the fetcher's directory (it could not, and a link left there would have been written through): the sources go to a root-owned directory; the installer reads staged files with no link, device or pipe followed and a size limit (a pipe or `/dev/zero` could have stopped installation for every context, and so let the lists expire, which fails open); the fetcher's user is passed to the check per call and a missing user is a loud failure; a load of the lists that failed is asked for again at the next run (a marker); the fetch has a total time under the unit's; the installer does not make the directory the signalling service reads (tmpfiles does, with its group); fewer capabilities, memory limits, start limits on the path and the service.
Known: an ended list is dropped from the profile only when the next part makes the host apply the running configuration again; until then the signalling service refuses the peers of that context (the fail-closed side). The units have not run under systemd here.

## Security review (round 2)
Fixed: no start or trigger limit on the installer (a limit that is hit fails the path unit until the next boot; a pause after each run keeps the rate); one total size for a context's lists (8 MiB) on both sides, with memory limits that fit it; the contexts that waited longest are fetched first and one left out for lack of time says so in the status; only certificates are copied for the fetcher (a file that also held a key would have handed it over); the fetcher cannot reach this host or link-local addresses.
Not done (a choice): a context's first list can take up to an hour after it is configured (the hourly timer); starting a fetch after an apply is a follow-up.
