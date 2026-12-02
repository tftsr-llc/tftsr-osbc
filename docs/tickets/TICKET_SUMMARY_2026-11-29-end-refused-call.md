# OSBC: a call whose first answer is refused is ended; in-call requests to a TLS trunk use its client profile

## Description

When the answer to a call's first INVITE was refused (media security `required` answered with plain RTP, a certificate that does
not name the trunk, an unusable SDP), the SBC relayed a media-less 200 and left the call standing. While testing this, a second
fault showed: a BYE sent toward a TLS trunk (the caller's own, or one the dialog module sends) did not reuse the call's connection and
opened a new one with the default TLS profile, which does not trust the trunk's CA ("certificate verify failed"); the BYE never
arrived. Only new calls had selected the trunk's client profile.

## Acceptance Criteria

- After a refused answer to the first INVITE, the caller's ACK ends the call: BYE to both legs, before the ACK's body is screened
  (a late-offer call's ACK carries the answer), with the early-offer media session released.
- Only the caller's ACK of the first INVITE can end the call; a trunk's re-INVITE with the same CSeq cannot.
- An accepted answer leaves the call alone.
- A request inside a call that goes to a TLS trunk (the caller's BYE, the SBC's own BYE) is sent with the trunk's client profile and
  server name.
- A hygiene walk no longer trips over a live test's scratch directory.

## Work Implemented

- `internal/render/kamailio.go`: `$dlg_var(endcall) = "1"` set in the reply route for a refused 2xx to the caller's first INVITE;
  `route[ENDCALL]` (release media, `route(TLSCTX)`, `dlg_bye("all")`), called at the head of `route[RELAY]` for the caller's ACK;
  `route(TLSCTX)` before relaying a caller's in-dialog request toward the trunk.
- `internal/render/tls_probe.go`: `tlsDialogRoute` renders `route[TLSCTX]` (the client profile chosen by `$dlg_var(trunk_id)`).
- `test/siprobe/tls.go`, `main.go`: `tls-media:...:end|bye` scenarios (ACK, then watch for a BYE on both sides or hang up), a
  late-offer caller, the trunk's Contact names the TLS listener.
- Tests: unit (`tls_test.go`), live (`TestARefusedAnswerEndsTheCallOnBothSides` with three cases plus late offer,
  `TestTheCallersByeReachesATLSTrunk`), hygiene skip list.
- Security review (two real findings fixed: direction check on the flag, the late-offer ACK; early-offer media release).
- Pitfall note in the vault; `docs/ROADMAP.md` updated (also records that the tcpops module is not in the image, which blocks
  binding the TLS gate to the probed connection).

## Testing Needed

- `make test lint` and `go test -count=1 -timeout 90m -tags integration ./...` (about 27 minutes).
- On a real carrier over TLS: a call with a deliberately refused answer ends; a normal hang-up from the caller reaches the carrier.
- Open: a forking trunk's refused 2xx followed by an accepted one leaves the flag set; the end BYE uses the trunk's TLS profile on
  both legs (a TLS caller whose connection dropped); a refused provisional or re-INVITE answer is unchanged.
