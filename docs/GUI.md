# The web interface (M3)

The interface is a few static files (`internal/gui/assets`) built into `osbc-api`: no build step, no framework, no package from anywhere, nothing fetched from another site. It is served by the same listener as the API, at `/` and `/ui/<file>` (GET and HEAD only), **behind the same access list**: an address that may not use the management plane is refused before it learns that an interface is there. The API keeps its own answers and headers.

## Security rules (checked by tests)

- A strict policy on every answer: `default-src 'none'`, scripts, styles, images and connections from this origin only, no inline script or style, no `eval`, `frame-ancestors 'none'`, `base-uri` and `form-action` none, plus `nosniff`, `no-referrer`, `no-store`, HSTS, same-origin opener and resource policies. An image opened as a page is sandboxed.
- Only the shipped files are served, by one plain file name: no folder, no climbing, no hidden file, no escape.
- Everything the service says goes into the page as a text node. A test reads the shipped files and refuses `innerHTML`, `eval`, inline handlers, `javascript:` links, inline script or style, external addresses, `document.cookie` and console output of data.
- The session is a bearer token kept in `sessionStorage` (gone when the tab closes) and sent only in the header of a request to this service (no cookie, so no forged request from another site). An answer of 401 ends the session. A user who must change the password sees nothing else until they have.
- Links to the outside open with `noopener noreferrer`, and only `https`.

## Built (slice 1)

Login, forced password change, dashboard (version, time, license and its notice, alarm counts, the offer of the source), alarms (active by severity, cleared, acknowledge for those who may), account (password, session end, log out), theme (auto, light, dark), a layout for narrow screens. The pages a user sees follow the permissions of the role (`/v1/me`).

## Built (slice 2): configuration

`GET /v1/config/schema` gives the shape of the configuration document (fields, kinds, which may be left out). It is made from the Go types by reflection, and a test fills every field and checks that every key is in it, so the editor cannot fall behind the configuration. The page builds its form from it: a section that may be off has a tick box, a list has Add and Remove, numbers are checked as they are typed, and a JSON view is there for those who prefer it. The service still checks every candidate; the page only helps to write one.

Tabs: **Edit** (the candidate, saved with its revision; a stale revision is refused by the service), **Review and commit** (the diff; the commit asks first, says that calls in progress are dropped, and takes an optional time after which the SBC goes back by itself unless confirmed), **History** (the versions; roll back asks the same way), **Export and import** (download the running configuration or the candidate; an exported document is checked first (dry run) and then goes into the candidate, never straight into the running configuration). A commit that waits for its confirmation is shown on every tab with the time left and a button to keep it. Which buttons are there follows the permissions: read, edit, commit.

## Open

Users, tokens and audit, maintenance and switchover, recordings, license, the upgrade, SIP/RTP trace and CDR/KPI (these have no backend yet), a test in a real browser on the lab pair.
