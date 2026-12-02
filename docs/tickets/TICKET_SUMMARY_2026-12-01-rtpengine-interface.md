# Render the media relay's interfaces from the configuration

## Description
`rtpengine.conf` shipped with a placeholder `interface = 127.0.0.1`, so an installed SBC could not relay real media, and nothing tied the relay's interfaces to `rtpengine.media_addresses`, the addresses every SDP is checked against. The renderer now writes `/etc/rtpengine/rtpengine.conf` (the packaged file with the media addresses on its one `interface` line, separated by `;`), and applying a configuration restarts the relay when that file changes.

## Acceptance Criteria
- The relay's file holds exactly the configured media addresses; the packaged file and the renderer's template cannot drift apart (test).
- A change of media address restarts the relay before Kamailio; a change that leaves the file alone restarts Kamailio only; a relay that does not start puts the previous files back and restarts both on them.
- A live RTPEngine started on the rendered file (two addresses) anchors a call end to end; all the integration fixtures now run the relay on the rendered file.

## Work Implemented
- `internal/render/rtpengine.go`, `rtpengine_template.go` (copy of the packaged file, pinned by a test); `internal/deploy` target `etc/rtpengine/rtpengine.conf`; `internal/cfgstore/system.go` (`RestartMedia`, ordered restart and rollback); `osbc-apply.service` (`ReadWritePaths` + `/etc/rtpengine`).
- Docs: CONFIG.md (RTP), RTPENGINE-BUILD.md, ROADMAP.md.

## Testing Needed
- `make lint test`, full `make integration`; on an installed SBC change a media address and confirm `rtpengine` and `kamailio` restart in that order and a call is anchored on the new address.
