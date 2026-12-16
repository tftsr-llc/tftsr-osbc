# MSRP relay: the sidecar's configuration, units, apply and firewall port

## Description

The MSRP relay (`osbc-msrp`) is a program with flags only. To be part of the product it needs a configuration made from the `msrp` section, a unit that is inert until that file is installed, a held control port that only the signalling service may reach, a place in the apply (set up before the signalling service is restarted), a port in the interface firewall, and its entries in the image.

## Acceptance Criteria

- The renderer writes `osbc-msrp.json` only with the section; the program parses it as strictly as the SBC's configuration, and `check` validates it without starting anything.
- The control address is fixed (127.0.0.1:8097), held by a socket unit; the guard table lets only `kamailio` connect; the program serves the handed-over descriptor and refuses a wrong one.
- The apply installs the file under `/etc/osbc-msrp` (group `osbc-msrp`, 0640), sets the relay up before the signalling service is restarted and takes it down after it; a failure puts the previous files back.
- The relay's port is let in on the signalling addresses of a service link, and only with the section.
- The unit is hardened like the other sidecars; the image builds, installs and enables it; the appliance check covers it.

## Work Implemented

- `internal/msrp/service.go` (document type), `cmd/osbc-msrp` (`-config`, `check`, socket activation), `internal/render/msrp.go`, firewall rule, `internal/deploy`, `internal/cfgstore` (set-up order), `packaging/sbc` (service, socket, guard, set-up unit and script, tmpfiles, apply unit, Containerfile), `packaging/appliance/check-appliance.sh`, docs. The section's `control` field is removed (fixed address).

## Testing Needed

- `go test ./...` and lint (done). On the lab pair: apply a configuration with the section and check that `osbc-msrp.socket` holds 8097, `osbc-msrp.service` runs, a connection to 8097 from another user is reset, and removing the section stops both.
