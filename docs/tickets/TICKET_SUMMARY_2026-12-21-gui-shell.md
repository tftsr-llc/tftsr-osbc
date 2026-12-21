# The web interface, slice 1 (M3)

## Description
The SBC has a management API but no interface. The first slice gives operators a TFTSR-themed page to log in, see the state of the box and handle alarms, built so that it adds no new attack surface of its own.

## Acceptance Criteria
- Served by `osbc-api` at `/`, behind the access list; nothing but the shipped files is reachable.
- Strict headers on every answer; no inline script or style, no markup built from service text, no external resource.
- Login (with the forced password change), logout, dashboard, alarms with acknowledge, account; pages follow the role's permissions.
- TFTSR theme with light, dark and auto, usable on a narrow screen.

## Work Implemented
- `internal/gui` (embedded assets, handler, tests including a scan of the shipped files and the logic tests run with node), `api.Deps.GUI`, `cmd/osbc-api`, `docs/GUI.md`, `docs/ROADMAP.md`.

## Testing Needed
- Unit tests (included). Checked by hand against a mock service in a browser: login, dashboard, alarms, a hostile alarm text shown as text. Still to do on the lab pair: the same against the real service in the browsers operators use.
