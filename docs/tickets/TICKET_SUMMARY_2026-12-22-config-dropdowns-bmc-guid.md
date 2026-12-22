# Config drop-downs for trunks and rules, and BMC GUID read over the network

## Description

1. In the Configuration GUI, Default trunk (`lost.default_trunk`), From trunks and To trunks (`routing[]`, `number_rules[]`) and From rules were free text. They now offer the trunks and classification rules configured in the draft.
2. In Configuration > HA > Fence (ipmi), "Read this node's BMC GUID" fails on VMs whose guest cannot read its own BMC over the local interface, although the virtual BMC answers over the LAN. The GUID the form needs is the peer's, so a network read was added.

## Acceptance Criteria

- Default trunk is a single select; the list fields are check-box lists; all are filled from the draft's `trunks[].name` and `classification[].name` at the moment they are shown.
- Adding, renaming or removing a trunk or rule changes the choices without a reload.
- A value the draft no longer has stays visible, ticked/selected and marked "(not configured)".
- A second button, "Read the GUID from the BMC address", reads the GUID with ipmitool lanplus from the form's address, user, cipher suite (3 or 17) and uploaded credential file.
- The password is only in the environment of the one ipmitool process (`-E`), read from a checked 0600 file; it is never in argv, answers, errors or audit.
- Every input is validated strictly (IP only, user pattern, cipher 3/17, `/etc/osbc-ha/<name>.cred`); a file that is not uploaded is refused; the action is audited without secrets.
- The local-read error says to use the network read.

## Work Implemented

- `internal/gui/assets/ui/lib.js`: `referenceField`, `referenceNames`, `referenceOptions`, `bmcNetworkRead`; `config.js`: select and check-box list with live redraw, second GUID button with Copy and "Use it in the field"; `app.css`.
- `internal/filesweb`: op `guid-net` (address, user, cipher, file checks; password read with `os.Root`, no links, owner, mode, size, format; fixed argv; output parsed as GUID), `Env.Ops` allow-list, `CheckBMCRequest`, `ErrNoLocalBMC` text.
- `cmd/osbc-files`: `-net` mode (only `guid-net`, only the HA area), `runIPMINet` (clean environment, 15 s timeout, 64 KiB output cap, runs ipmitool as the unprivileged `-ipmi-user`, default osbc-ha).
- `internal/api`: `POST /v1/host/bmc-guid-network` (`files.manage`, audited: address, user, cipher, file name), `Deps.FilesNet`; `cmd/osbc-api`: `-files-net-spool`.
- Packaging: `osbc-files-net.service` and `.path` (network allowed, localhost/link-local/multicast denied, secret folders inaccessible, minimal capabilities), spool in tmpfiles, Containerfile, check script, `osbc-api` ReadWritePaths. A second helper is needed because `osbc-files.service` has no network and must keep none.
- Docs: GUI.md, API.md, CONFIG.md, schema help for `ha.fence.system_guid`.

## Testing Needed

- Unit tests (added): lib helpers, filesweb argv/environment/validation/file checks/parser/no-echo, helper env, runner, API validation/audit/permissions.
- On a lab pair with virtual BMCs: upload a `.cred`, enter address, user and cipher 3, press "Read the GUID from the BMC address"; compare with `ipmitool -I lanplus -C 3 -L OPERATOR -H <addr> -U <user> -E mc guid`.
- Confirm `osbc-files-net.path` starts the unit, ipmitool runs as osbc-ha, and the default-trunk and from/to lists track edits live in a browser.
- Open security point: an admin can pair any stored `.cred` with any unicast IP (a fake BMC could attempt an offline guess of the RAKP exchange); restricting to the configured pair would stop using the form before saving. Owner decision.
