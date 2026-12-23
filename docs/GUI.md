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

**Users and tokens** (`users.manage`) are the pair's, not a node's: on the standby of a pair the list and the account page work, and a change answers "this node is the standby of a pair: change users, passwords and API tokens on the active node" (the management address reaches the active node); a session made on one node is good on the other after a switchover.

**Users and tokens** (`users.manage`): add a user (who must change the password at the first login), change a role (asks first, and says when it is your own account, whose permissions are then read again), reset a password, delete a user (asks first). API tokens: issue one (name, role, lifetime in hours) and revoke one (asks first). A new token is shown once, in a read-only box, and is forgotten when you press "I have copied it", leave the page or log out; an answer that arrives after the page or the session changed is not shown at all (the token is on the service and can be revoked from the list).

**Audit log** (`audit.read`): the newest 100 to 1000 records, a filter on what is shown (who, what, on what, result, address, detail), and "Verify the chain". Text in the log can come from outside (a user name tried at the login), so it is shown without control, direction or invisible characters and cut to 300 characters; the filter and the limit are forgotten at logout.

**Maintenance** (`maintenance.read`; the actions `maintenance.manage`): the state in words (a count that is not known is said to be unknown, never zero). Quiesce asks first and says emergency calls are refused too; "end the calls that are left" needs `END ALL CALLS` typed (the service checks it again); take calls again; the switchover of a pair (asks first; calls are not kept); and, for `license.manage`, the clock acknowledgement. **Recordings** (`recordings.read`, `recordings.manage`): the calls being recorded, record a call by its Call-ID, end a recording (asks first; the call goes on).

The page shows what the role may do; the service decides. Every action also needs its permission on the service.

## Built (slice 5): upgrade and metrics

**Upgrade** (`maintenance.read`) says (administrators can also stage, check and install a release ISO from this page: `docs/UPGRADE.md`, "From the web interface"): the release running, what stands in the way of an upgrade of this node (a build that is not a release, a quiesce made on purpose, a critical alarm, an unreadable state) and the steps. **It has no button that starts an upgrade, on purpose:** the upgrade is a package install as root, made on the host from a release ISO that an operator mounts there (`osbc-upgrade`, docs/UPGRADE.md). A web or API route that started it would let anyone who holds a token replace the software of an emergency call system. The same tool is the way for a pair, from the standby first.

**Metrics** (`status.read`): the Prometheus text of `GET /v1/metrics`, read at most 2 MB, at most 2000 families and 20000 samples, shown as a table with a filter, and three cards (API, signalling, media relay: "up", "down", or "not reported", never a guess).

**Dashboards** (a tab of the Metrics page, `status.read`): the five prebuilt dashboards of the SBC (overview and health, calls and capacity, signalling and media relay, alarms, the HA pair) drawn **by the page itself** as charts, with nothing else installed. The tabs are Metrics (the table above) and Dashboards.

- With `monitoring.demo_history` on, a notice at the top of the tab (a `role=status` paragraph, in words, with a warning border) says "Example data: the history before HH:MM UTC is generic demo data, not measured on this SBC. Turn it off with monitoring.demo_history." while the time it names is inside the range shown, and each chart draws a dashed vertical line where the example part ends, labelled "demo | measured" (SVG attributes only, no `style`; the position and label maths are `demoLineX` and `demoLabelX` in `lib.js`). The chart's accessible name says the part before the line is example data.
- Built-in charts (the default, and the only choice without a Grafana): a drop-down of the dashboards (remembered, `osbc.dashboard`), a time range (Last hour at 15 seconds, Last 24 hours as 5-minute averages; remembered, `osbc.dashrange`) and a refresh button. Single values (up or down, license state, calls now) are tiles with a big number and a word; the rest are line charts in SVG with a unit on the axis (percent, per second, per hour, count, seconds), round ticks, times in UTC, a legend in which every line differs in colour, dash pattern **and** marker (so none depends on colour alone) and, as text under each chart, the last, lowest and highest value of each line. Hovering a chart, or focusing it (Tab) and using Left, Right, Home, End and Escape, moves a cursor and reads the nearest point out as text under the chart. A chart with no data says "No data yet". The charts refresh every 15 seconds while the tab is open, keep the cursor and the focus over a refresh, and stop when another page is shown. The page says that the history starts when the service starts (a restart empties it; in a pair each node keeps its own).
- The charts are made with `createElementNS`, attributes and text nodes only (`dom.js` `svg()` takes a list of tags and attributes: no `style`, no event attribute, no link); the colours are classes of `app.css` (`--c0` to `--c7`, light and dark). The numbers come from `GET /v1/metrics/history`, read by `cleanHistory` (units and kinds from a list, plain texts, finite numbers, at most 40 panels, 40 series and 300 points each). The scales, ticks, paths, downsampling, nearest point and number formats are plain functions in `lib.js`, tested in `lib_test.mjs`.
- With `monitoring.grafana_url` set, a **Show with** drop-down offers Built-in charts or Grafana (remembered, `osbc.dashmode`; built-in is the default). The setup steps, the dashboard downloads and the Prometheus scrape job are in a closed section, "Grafana (optional)", below the charts.

- Grafana, when `monitoring.grafana_url` is set in the configuration ([CONFIG.md](CONFIG.md#monitoring-wheres-the-operators-grafana-is)) and Grafana is chosen: the chosen dashboard is shown in kiosk mode (`<grafana>/d/<uid>?kiosk&theme=dark|light`, the theme of the page) in a frame: `sandbox="allow-scripts allow-same-origin allow-forms"` (no pop-up, no top navigation, no download), `referrerpolicy="no-referrer"`, `allow=""` (no browser feature), lazy. The frame is made by one function that accepts only the address the page makes itself. A Grafana on the page's own origin is not framed (allow-scripts with allow-same-origin on the same origin would let the framed page take its sandbox off). There is a link to open the dashboard in Grafana, and a reload button.
- The closed section offers, with or without a Grafana, the setup steps and the same two things: **Download the dashboards** (each as a JSON file from `GET /v1/dashboards/{uid}`, to import into Grafana) and the **Prometheus scrape job** for this SBC (the host of the address bar as the target, `/v1/metrics`, a bearer token and the CA in files, `server_name` the host name; a host that is not a plain name or address is replaced by a placeholder, never copied in).
- The page's Content-Security-Policy is `default-src 'none'` as before. Only the shell (`/`) gets one more directive, `frame-src <origin>`, computed from the running configuration at each request (a change is live with the next page load, nothing to restart), and only when the origin is exactly the canonical origin of a valid address; otherwise the page frames nothing. `frame-ancestors 'none'` stays: nobody may frame the management page. Grafana needs `allow_embedding = true` (and `cookie_samesite = none` over https when it is on another site than this page, and a sign-in or anonymous viewing in this browser).
- The header search finds the tab ("Dashboards (charts)"), the table, the scrape job, the downloads and the settings `monitoring.grafana_url` and `monitoring.demo_history` (the tab's entry also answers "demo" and "example data").

## Built: single sign-on

The login page offers "Sign in with <name>" (OpenID Connect) and a choice of the directory (LDAP) when the service says they are on; the local login is always there. An OpenID Connect sign-in ends at the page with a one-time code in the address fragment, which the page removes at once and trades with a POST for the session: the token is never in an address. The administrator's page **Single sign-on** (`sso.manage`) has every setting with a plain-language line, role maps as `value => role` lines, and Test buttons; secrets are never typed, only the names of the files that hold them. Users who sign in this way are listed on the users page as external, and have no password form on the account page. See [SSO.md](SSO.md).

## Built: files and the fence form

**Files** (`files.manage`). A field that names a file on the host has an "Upload" button: the page sends the file to the management service, which leaves a request in its spool; the root helper `osbc-files` (hardened unit, `ReadWritePaths` for its folders only, `os.Root` writes) checks that the file is what its name says and writes it into the folder of its area with the owner of that folder. The content is never logged or audited (a certificate is audited by its SHA-256, which says which one was put; a secret is not hashed), a key or a secret is never read back, and the helper refuses a name that is not valid for the area, a folder that already holds 200 files, and a delete of a file a configuration names (`409 in_use`).

| Area | Folder | Names | Mode and owner | Checked as |
|---|---|---|---|---|
| `tls` | `/etc/osbc/tls` | `*.pem` `*.crt` `*.key` | 0640, folder's owner and group | certificate chain / one unencrypted private key |
| `ha` | `/etc/osbc-ha` | `*.cred`, `*.pem` | 0600, folder's owner and group | credential (text up to 4096 bytes) / certificate chain |
| `channels` | `/etc/osbc-api` | the alarm channels' files; not the service's own (below) | 0600, the service's | by extension |
| `capture` | `/etc/osbc-capture` | `[A-Za-z0-9][A-Za-z0-9._-]{0,57}.secret` | 0600, folder's owner and group (root: the apply program, which runs as root, is the only reader) | UTF-8 text up to 4096 bytes, no NUL |
| `sso` | `/etc/osbc-api/sso` | any valid name, `.pem` and `.crt` are certificates | 0640, folder's owner and group (root:osbc) | secret text / certificate chain |

**Files that decide how the management service starts** are not changed here: `osbc-api.conf`, `api.key` and `api.crt` (in any case of letters), and every file the arguments in `osbc-api.conf` name, such as a certificate under another
name or the files of the audit collector. Otherwise whoever has `files.manage` could take the forwarding of the audit log out of the arguments, open the access list, or stop the service from starting. The helper refuses to write or
remove them (it compares the files themselves, so a link does not help, and changes nothing when the arguments cannot be read); the API answers `400` for the three names. They stay in the listing, with the end date of the certificate.
Change them on the host ([OPERATIONS.md](OPERATIONS.md#the-certificate-of-the-web-interface-and-the-api)). A file that the channels file names cannot be removed either (`409 in_use`): the service does not start without it.

**Every configuration field that holds a file path** and what it does now:

| Field | Upload | Area, kind |
|---|---|---|
| `tls_contexts[].certificate_file` | yes | tls, certificate |
| `tls_contexts[].private_key_file` | yes | tls, key |
| `tls_contexts[].ca_file` | yes | tls, certificate |
| `tls_contexts[].ocsp_cert_files[]` | yes | tls, certificate |
| `i3_logging.signing.key` / `.cert` | yes | tls, key / certificate |
| `ha.fence.credentials_file` | yes | ha, secret |
| `ha.fence.ca_file` | yes | ha, certificate |
| `capture.feeds[].auth_key_file` | yes | capture, secret |
| Single sign-on page: `client_secret_file`, `ca_file` (OIDC), `ca_file` and `bind_password_file` (LDAP) | yes, when the folder is `/etc/osbc-api/sso` | sso |
| Alarm channels (channels page): the CA, client certificate, client key and secret files of each channel | yes | channels |

No path field is left without an upload; the paths of the system itself (the state directory, sockets) are command-line options of the services, not configuration fields.

**The fence form** shows, for the method chosen, only the fields it uses (a table in `lib.js`, `FENCE_FIELDS`): ipmi: address, user, credentials_file, system_guid; redfish: address, port, user, credentials_file, system_id, system_uuid, ca_file; proxmox: address, port, node, vmid, user, credentials_file, ca_file, system_uuid. Changing the method drops the fields of the old one. The field a method needs from the other node has a "Read this node's ..." button: for ipmi the system GUID of this node's BMC (`GET /v1/host/bmc-guid`, read through the local interface; on a virtual machine whose guest cannot read its own BMC it fails, and the error says to use the network read or redfish), for redfish and proxmox the SMBIOS system UUID of this host (`GET /v1/host/system-uuid`, read by the helper from `/sys/class/dmi/id/product_uuid`, which only root can read; lower case, canonical, and the all-zero and all-one values are refused). The value is entered as `system_uuid` of the OTHER node. The fence section says in plain words what no fence means: the standby cannot power the peer off, and `on_fence_failure` decides (`hold`: it never takes over by itself; `promote`: it takes over anyway, with the risk of two active nodes).

**Reading the GUID over the network.** The GUID the ipmi form needs is the PEER's: the fence compares it with what `ipmitool ... -H <peer BMC address> mc guid` says. Under the system GUID the form has a second button, "Read the GUID from the BMC address" (`POST /v1/host/bmc-guid-network`, `files.manage`, audited), which works on a virtual machine whose BMC is reachable over the LAN but cannot be read through the guest's local interface. It sends the address, user, cipher suite (3 or 17, 17 when left out) and credentials file of the form (the file must already be uploaded to `/etc/osbc-ha/`, a `.cred` name). The service checks every value again and leaves a request in its own spool, `/var/spool/osbc-files-net`; a second root helper, `osbc-files -net` (unit `osbc-files-net.service`, started by `osbc-files-net.path`), takes it. That helper is apart from `osbc-files` because the first one has no network at all and must keep none; this one has the network (IP only) and takes one operation, the read of a GUID. It reads the password from the checked file (a plain file of the folder's owner, mode 0600, one line of 1 to 20 bytes with no white space, never a link), runs `ipmitool -I lanplus -C <3|17> -L OPERATOR -H <address> -U <user> -E -N 2 -R 2 mc guid` with the password only in `IPMI_PASSWORD` of that one process (never on a command line, never in an answer or error: it is replaced by `***` if a tool ever echoes it), keeps at most 64 KiB of output, and accepts only a GUID that is not all zeroes or all ones. The address must be one unicast IP address, not a name, loopback, multicast, link-local or an address of this node. The audit record has the address, user, cipher suite and file name, never the password or the GUID. The button puts nothing in the field by itself: it shows the GUID with Copy and "Use it in the field".


**Fields that name a trunk or a rule.** `lost.default_trunk` is a drop-down, and `routing[].from_trunks`, `number_rules[].from_trunks`, `number_rules[].to_trunks` (trunks) and `routing[].from_rules`, `number_rules[].from_rules` (classification rules) are lists of check boxes. The choices are the names in the draft configuration at that moment (`trunks[].name`, `classification[].name`, helpers `referenceField`, `referenceNames` and `referenceOptions` in `lib.js`), redrawn whenever a field is edited or a trunk or rule is added or removed, so a new one appears at once without leaving the page. A value the draft no longer has (renamed or removed) stays in the field, shown as "name (not configured)" and ticked, so it is not dropped silently; the service's validation still refuses a configuration that names a trunk or rule that does not exist.

## Built: call history

The page **Call history** (`#/calls`, for the permission `cdr.read`; the CSV button needs `cdr.export`) lists the calls that reached the SBC, newest first, from `GET /v1/cdrs` ([CDR.md](CDR.md)). Columns: date and time (local; the UTC time is the tooltip), calling number, called number, direction, trunk (the ingress trunk of an inbound call, else the egress trunk), duration (hh:mm:ss, `-` when the call was not answered) and the result: a badge with the end cause in words and a symbol, so colour is never the only sign (an end cause this page does not know is shown as plain text). A call to an emergency number or with an emergency marker also says so.

- **Filters:** time range (last hour, 24 hours, 7 days, 30 days, or custom from and to), number (digits and `+`, as a prefix or as part of a number), direction, end cause, trunk (a list of the configured trunks; a text box when the configuration cannot be read), answered or failed, emergency only, and Call-ID. A filter that cannot be valid is refused on the page before any request.
- **Paging:** 50 calls a page; Older and Newer follow the cursors of the service (the stack of the pages left is kept in the page). The page says how many calls it shows.
- **Detail:** a click on a row, or Enter or Space on it, opens a panel with every field (times, durations, numbers as received and as sent, trunks, addresses, the SIP status and reason, the end cause, the emergency marker, the recording flag, the node). Esc or Close ends it and the focus returns to the row.
- **Export:** the button saves the calls that match the current filters as a CSV file (the service protects cells that start with `=`, `+`, `-` or `@`). The browser keeps the first 2 MB of the answer; a longer one is saved cut and the page says so.
- **Refresh:** a switch reloads the newest page every 10 seconds, only while the newest page is shown and the tab is visible; it stops when another page is drawn.
- **A pair:** the page works from the management address of either node. On the standby it says so and where the active node is, shows what the service returns (the pair's history, as far as it has been copied) and the service's own note when part of the history could not be read.

The page and its filters are in the header search. The pure parts (the query from the filters, durations, the end cause table, the stack of cursors) are in `lib.js` and tested in `lib_test.mjs`.

## Open

The RTP statistics of a call that is up (the SIP trace is built: page **SIP trace**, [TRACE.md](TRACE.md)). A test in a real browser against the real service (done against a mock service while building).
