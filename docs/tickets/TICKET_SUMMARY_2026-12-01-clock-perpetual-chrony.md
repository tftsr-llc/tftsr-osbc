# Clock guard: perpetual licenses are not locked; the image's time sources

## Description
Two owner decisions (2026-12-01). (1) A perpetual license has no expiry for a clock to extend, so the clock guard must not switch its features off (a perpetual 911 host with a dead CMOS battery and no time source would lose them 30 days after the clock went wrong). (2) The image ships the time configuration the subscription clause requires: Google's public time service and the Red Hat zone of the NTP Pool, and no other source.

## Acceptance Criteria
- A perpetual license (v1 or v2, any state but `build_grace`) is never locked by the clock guard: the publisher, the status, `osbc-apply` and the CLI say the clock is wrong and that the clock decides no licensed feature (`no_lock`), and nothing is switched off. A term license, and a perpetual license in `build_grace` (judged by the clock), are still locked after the grace. The same words are used where there is nothing licensed to take (no license, an expired one). A license that the clock cannot lock shows no end of a grace.
- The notice for such a license never speaks of the free tier; a fine clock with a used grace says nothing to it.
- The image installs chrony, ships `/etc/chrony.conf` with exactly `time.google.com` and `2.rhel.pool.ntp.org` (pool, at most 3 sources), `rtcsync`, `makestep 1.0 -1`, the drift file and log directory and the loopback command ports, and no other line (a test pins the whole file; no `sourcedir`, no keys); the SBC does not answer NTP (`port 0`); `chronyd` is enabled, does not start in a container (a container shares its host's clock), and `chrony-wait` is not enabled.
- The four lines of the sample in LICENSING.md are in the file that ships (a test compares them).

## Work Implemented
`internal/license` (`ClockFor`, `ClockReport.Exempt`, `PublishedClock.NoLock`, `WithClock`, the notice and the strict read-back), `cmd/osbc-license`, `cmd/osbc-apply`, `internal/api`, `cmd/osbc-api`, `internal/cli` (the `no_lock` field and wording), `packaging/sbc/chrony.conf`, the Containerfile (chrony installed before the package list is written, the file copied, `chronyd` enabled), the bill of materials, docs.

## Testing Needed
`make test lint` (static tests of the shipped chrony file, the Containerfile and the sample in the document); `go test -tags integration ./cmd/osbc-api` after `make sbc-image` (the image has chronyd enabled and the parsed configuration has the two sources). Not done: monitoring which sources a host really uses, authenticated time (neither source offers NTS).
