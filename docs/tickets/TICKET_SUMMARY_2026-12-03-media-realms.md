# Network interface roles, slice 4b: media realms

## Description

With several service links the media address a call is given must be the one on the link of the side it goes to. Each media address is a named interface (realm) of the relay, and a call's offers and answers carry the directions between the two sides' realms.

## Acceptance Criteria

- With several listen addresses and several media addresses, `rtpengine.conf` names every interface (`m0/<address>`, ...); otherwise the file is as before.
- The caller's realm is that of the media address on the link its INVITE came in on (same family); the trunk's is its `media_address`, else that of its local address; several SIP and several media addresses of one family need `interfaces`.
- Every offer and answer carries `direction=` for the two realms in the order of the sender and receiver, with the `address-family` of the side the SDP goes to.
- `media_address` is one of the relay's media addresses and of the family of the trunk's local address.

## Work Implemented

- `internal/config`: `Trunk.MediaAddress`, `Config.MediaAddressFor`, `Trunk.MediaOf`, `Config.Realms`, the validation.
- `internal/render`: the named interfaces, `$var(trealm)`, `route[CREALM]`, `$dlg_var(crealm)` and `trealm`, the direction flags in the relay route and the late-offer reply.
- Docs: CONFIG.md, NETWORK.md, README.md, ROADMAP.md.

## Security review

Eight findings, fixed or documented: realms depend on the media addresses and a local relay (not on the number of listen addresses: a listen change no longer restarts the relay and cuts the audio), `media_address` is refused with a remote relay, a call with an unknown realm is not relayed, the realm variable is reset, an ambiguous media link is refused, a trunk's media link must reach the trunk. Documented: the SDP check does not tell realms apart.

## Testing Needed

- `go test -race ./...`, `make lint`.
- `make integration`: `TestEachSideOfACallIsGivenTheMediaAddressOfItsRealm` (the trunk receives the media address of its `media_address`, the caller that of its own realm).
- On a host with two service links: the SDP each trunk receives names the media address of its own link.
