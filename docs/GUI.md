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

## Built (slices 3 and 4): users, tokens, audit, maintenance, recordings

**Users and tokens** (`users.manage`): add a user (who must change the password at the first login), change a role (asks first, and says when it is your own account, whose permissions are then read again), reset a password, delete a user (asks first). API tokens: issue one (name, role, lifetime in hours) and revoke one (asks first). A new token is shown once, in a read-only box, and is forgotten when you press "I have copied it", leave the page or log out; an answer that arrives after the page or the session changed is not shown at all (the token is on the service and can be revoked from the list).

**Audit log** (`audit.read`): the newest 100 to 1000 records, a filter on what is shown (who, what, on what, result, address, detail), and "Verify the chain". Text in the log can come from outside (a user name tried at the login), so it is shown without control, direction or invisible characters and cut to 300 characters; the filter and the limit are forgotten at logout.

**Maintenance** (`maintenance.read`; the actions `maintenance.manage`): the state in words (a count that is not known is said to be unknown, never zero). Quiesce asks first and says emergency calls are refused too; "end the calls that are left" needs `END ALL CALLS` typed (the service checks it again); take calls again; the switchover of a pair (asks first; calls are not kept); and, for `license.manage`, the clock acknowledgement. **Recordings** (`recordings.read`, `recordings.manage`): the calls being recorded, record a call by its Call-ID, end a recording (asks first; the call goes on).

The page shows what the role may do; the service decides. Every action also needs its permission on the service.

## Built (slice 5): upgrade and metrics

**Upgrade** (`maintenance.read`) says (administrators can also stage, check and install a release ISO from this page: `docs/UPGRADE.md`, "From the web interface"): the release running, what stands in the way of an upgrade of this node (a build that is not a release, a quiesce made on purpose, a critical alarm, an unreadable state) and the steps. **It has no button that starts an upgrade, on purpose:** the upgrade is a package install as root, made on the host from a release ISO that an operator mounts there (`osbc-upgrade`, docs/UPGRADE.md). A web or API route that started it would let anyone who holds a token replace the software of an emergency call system. The same tool is the way for a pair, from the standby first.

**Metrics** (`status.read`): the Prometheus text of `GET /v1/metrics`, read at most 2 MB, at most 2000 families and 20000 samples, shown as a table with a filter, and three cards (API, signalling, media relay: "up", "down", or "not reported", never a guess).

## Built: single sign-on

The login page offers "Sign in with <name>" (OpenID Connect) and a choice of the directory (LDAP) when the service says they are on; the local login is always there. An OpenID Connect sign-in ends at the page with a one-time code in the address fragment, which the page removes at once and trades with a POST for the session: the token is never in an address. The administrator's page **Single sign-on** (`sso.manage`) has every setting with a plain-language line, role maps as `value => role` lines, and Test buttons; secrets are never typed, only the names of the files that hold them. Users who sign in this way are listed on the users page as external, and have no password form on the account page. See [SSO.md](SSO.md).

## Open

SIP/RTP trace and CDR have no backend in the SBC to show (the trace goes to a HEP collector by the `capture` setting; CDR records are not built: ROADMAP, EMERGENCY.md); the pages follow the backends. A test in a real browser against the real service (done against a mock service while building).
