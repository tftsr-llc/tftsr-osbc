# Monitor the time sources of a subscription host

## Description
A subscription license requires that the host takes its time from `time.google.com` and the Red Hat zone of the NTP Pool and from nothing else, because the clock guard trusts a clock that the kernel calls synchronised. The image ships that configuration; nothing told an operator when a host's configuration was changed. The publisher now checks it, and only tells.

## Acceptance Criteria
- Every look reads the chrony configuration (a regular file that is not a link, at most 64 KiB) and judges it: `ok`; `unexpected` (a `server` or `pool` that is not one of the two, or a `peer`, `refclock`, `local`, `sourcedir`, `confdir` or `include`); `missing` (neither required source); `not_checked` (no readable chrony configuration).
- The check is published (`license.time_sources`, with only the names of the offending directives, each once, at most 8), shown by `show status` and `osbc-license show`, written to the journal with a notice that names the requirement, and held to strict shapes when read back.
- It applies only to a license that depends on the clock (a term license, or a perpetual one in `build_grace`); a perpetual license, or none, is not told. Nothing is locked or switched off.
- What the file says is never printed: only the directive keyword.

## Work Implemented
`internal/license/timesources.go` (`CheckTimeSources`, `PublishedTimeSourcesOf`, `TimeSourcesNotice`), `host.go` (`Published.TimeSources`, `PublishFull`, the strict read-back), `cmd/osbc-license` (`-chrony-conf`, publish and show), `internal/api` and `cmd/osbc-api` (the `time_sources` object and its notice), `internal/cli` (`show status`), docs.

## Testing Needed
`make test lint`. Not done: the daemon's run-time sources (`chronyc sources`), and any enforcement (a lock for a host that uses other sources is a decision of the owner).
