# The transaction module records a first reply that arrives as a forked call is answered

## Description
With a parallel rule, a trunk whose first provisional reply arrived just as another trunk answered could be sent no CANCEL. The workaround of
[the earlier ticket](TICKET_SUMMARY_2026-12-25-fork-late-ring-cancel.md) made such a reply wait 0.1 s, which narrows the window and does not close it.
The owner decided to patch `tm` of Kamailio 6.1.5. Upstream has a fix (commit `9bd125f8dc` on the branch 6.1, released in 6.1.6).

## Acceptance Criteria
- A first 1xx of a losing branch processed around the winner's 200 is recorded, and the branch gets its CANCEL.
- The 0.1 s workaround is gone.
- The source is pinned by digest, the patches are in the repository, and the licence notes name them.
- An upgrade brings the patched module together with the configuration that loads it.

## Work Implemented
- `packaging/kamailio/kamailio-6.1.5-tm-late-provisional.patch`: the upstream fix, unchanged. `kamailio-6.1.5-tm-wait-match.patch`: our own change, reply
  matching asks whether the transaction is on wait before it reads the branch flag; a cancel asked for after the answer leaves the branches without a reply alone;
  every changed file carries a dated change notice.
- The Kamailio image builds `tm` from a pinned source image (`packaging/kamailio-src.lock`, `.digest`; `build-input-images.sh kamailio-src`,
  `ci-fetch-inputs.sh kamailio-src`, a public source image for GitHub) and loads it once as a check. The package `osbc` carries it as
  `/usr/lib64/osbc/kamailio/tm.so` and requires `kamailio = 6.1.5-0.el9.rocky`. The configuration loads it by that path.
- Removed: `route[FORK_LATE_RING]`, the table `forklate`, the load of `cfgutils`, and the second cancel of the branches at the caller's ACK (`t_cancel_callid`).
  With the patched module that second cancel caused the fault it was meant to catch: it marked the CANCEL buffer of a branch without a reply busy for a moment, and
  a 180 handled in that moment was thrown away (seen in the debug log of `ok,late,late`, repeated runs of the whole parallel test).
- Tests: hygiene tests for the patches and the source pin; a render test for the module path; the live reproducer now covers ringing and media after the
  answer, and ringing and media processed as the answer arrives.
- Review (by the author only): no new input reaches the script; the module is root-owned; the source is checked by tree hash, commit and tag; the removal
  of the wait also removes a way for a trunk to hold workers.

## Testing Needed
- Done on 2026-12-25: image build with the public source image; all forking integration tests once; the whole parallel test 48 times in a row without a failure
  (before the fix it failed 2 of 12).
- Done on 2026-12-26: the integration packages of `make integration`, run on the fixed patch with the public source image: all pass.
- The owner pushes the Kamailio source image and writes its digest (docs/BUILD-INPUTS.md section 3). Until then the Gitea checks are red, by design.
  For a local run before that: `make kamailio-src-public-image` and `make integration KAMAILIO_SRC_IMAGE_USED=osbc-kamailio-src-public:dev`.
- Security review: approved, no finding above Low. Fixed: a build check in the Containerfile that could never fail. A live test of a caller's CANCEL crossing
  the winner's 200 is suggested and not written.
- Not covered: a branch whose only first reply the script refuses (dropped, so not recorded), a branch that first replies after `tm` has freed the call
  (about 5 s), and the same ordering on a `6xx` of one branch.
  Also a caller's CANCEL crossing the winner's 200 within microseconds. Whether these are accepted as known limits is the owner's decision, not yet made.
