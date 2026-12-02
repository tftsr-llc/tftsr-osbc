# Network interface roles, slice 3: the host's network

## Description

Slice 3 of the network interface roles ([NETWORK.md](../NETWORK.md)). The SBC configures the host's network from `interfaces[]` through NetworkManager (bonds, VLANs,
addresses, gateways, MTU, a NIC pinned by MAC), and every change can be undone from outside the process that made it, so a model that cuts the SBC off reverts.

## Acceptance Criteria

- One keyfile per link, mode 0600, from parsed values only; addresses are manual, IPv6 is disabled on a link with no IPv6 address, `never-default` is on every link but the one that has the default route.
- The SBC changes only the connections its record says it made; an administrator's `osbc-x` keyfile is never overwritten or removed; a damaged or lost record stops every change; an empty model leaves the host alone.
- Before anything changes: a pending marker and a systemd timer outside the helper. A failed command, a timer that cannot be armed, or a model NetworkManager cannot activate undoes the change (or changes nothing). A marker found at boot is reverted before NetworkManager starts, whatever the clock says.
- The confirmation carries the digest of the configuration; a stale one confirms nothing. A commit that changes `interfaces` is refused without `confirm_seconds`; the API's confirm confirms the network; a revert, a rollback and the recovery of an interrupted change confirm the network of the configuration they go back to.
- The network is applied before the firewall and the services, and put back when any later step fails.

## Work Implemented

- `internal/hostnet`: `Keyfiles`, `UUID`, `Manager` (`Apply`, `Confirm`, `Revert`, `Pending`, `FilesOnly`), the record and the marker, atomic writes with fsync.
- `cmd/osbc-apply`: `hostnet-revert [-boot]` (the timer and the boot unit), `ConfirmNetwork` passed through the rate limiter, the real manager in the helper.
- `internal/cfgstore`: `SystemApplier.Network` and `ConfirmNetwork`; the store refuses a change of `interfaces` without a time to confirm, confirms the network with the commit's confirmation, and confirms it for a revert, a rollback and a recovery.
- `internal/applyspool`: the `confirm-network` request (never mixed with a configuration), `Client.ConfirmNetwork`, `NetworkConfirmer`.
- Packaging: `osbc-hostnet-boot.service`, the helper may write the keyfile directory and `/var/lib/osbc-hostnet`, NetworkManager and iproute in the image.
- `test/hostnetlab`, the live test; `make integration` runs `internal/hostnet`.
- Docs: NETWORK.md, CONFIG.md, API.md, README.md, ROADMAP.md.

## Testing Needed

- `go test -race ./...`, `make lint`.
- `make integration`: `TestTheModelBecomesTheHostsNetworkInRealNetworkManager`, `TestAChangeNobodyConfirmsIsRevertedByTheTimerAndByTheBootUnit`, `TestAModelNetworkManagerCannotActivateIsUndoneAtOnce` (a real NetworkManager in a privileged container; a mutation that drops `never-default` fails the first).
- On a real host with systemd: arm the timer for a short window, let it fire, and reboot inside the window (the container has no systemd, so the timer and the boot unit are played).
