# Grafana dashboards in the Metrics page

## Description
The owner asked for a sub-tab of the Metrics page that shows Grafana with prebuilt dashboards. The Metrics page now has two tabs: Metrics (the table, as before) and Dashboards. Five Grafana dashboards are built into the program and offered for download over the API; when the operator sets the address of a Grafana in a new `monitoring` configuration section, the Dashboards tab shows the chosen dashboard in a sandboxed frame in kiosk mode. Without an address the tab shows the setup steps, the downloads and the exact Prometheus scrape job for this SBC.

## Acceptance Criteria
- Five prebuilt dashboards (overview and health, calls and capacity, signalling and media relay, alarms, the HA pair): valid Grafana documents with a fixed `uid`, tags, and the data source as the input `DS_PROMETHEUS`; no link, script or address of anyone's server in them.
- They use only metrics the exporter declares (a test reads the exporter's source), `rate()`/`increase()` only on counters, and only counter kinds the manual lists.
- Built into the binary (`go:embed`), served read-only: `GET /v1/dashboards` (list and the configured Grafana address) and `GET /v1/dashboards/{uid}` (the JSON file; `.json` after the uid is accepted), both `status.read`, in the OpenAPI document; any other uid is 404.
- Config section `monitoring.grafana_url` (optional): https, or http for localhost/127.0.0.1/::1 only; no credentials, query, fragment, escape, wildcard, space, semicolon or quote; canonical form; in the schema, with help and an example (the editor's example data), in the configuration export/import, shared by the pair.
- The page's CSP frames only that origin: `frame-src <origin>` on the shell only, computed from the running configuration at each request and re-validated (it must equal the canonical origin); never a wildcard; `frame-ancestors 'none'` and `default-src 'none'` unchanged; a bad value gives a page that frames nothing.
- The frame is sandboxed (`allow-scripts allow-same-origin allow-forms`), `referrerpolicy="no-referrer"`, no browser features, made by one function that accepts only the address the page builds; a Grafana on the page's own origin is not framed.
- Dashboard picker (remembered), downloads, scrape job, setup help; the header search finds the tab, the table, the scrape job, the downloads and the setting.

## Work Implemented
- `internal/dashboards` (embedded files and `List`/`Get`), `internal/dashboards/files/*.json` (five dashboards, with a node variable `instance`).
- `internal/api/dashboards.go` (routes, `Deps.GrafanaURL`), `Text.Filename` (Content-Disposition), OpenAPI media type of a `Text` route.
- New exporter metrics the dashboards need and the exporter did not have: `osbc_calls_up`, `osbc_signalling_quiesced`, `osbc_signalling_memory_used_percent`, `osbc_media_relay_ports_used_percent`, `osbc_ha_active`, `osbc_ha_term`, `osbc_ha_peer_path_up` (left out when not known, listed in MONITORING.md).
- `internal/config/monitoring.go` (`Monitoring`, `ParseGrafanaURL`), `config.go`, `shared.go`, `schema_docs.go`, `configdoc` (section, golden `v1_full_before_monitoring.json`).
- `internal/gui/gui.go` (`HandlerFraming`), `cmd/osbc-api/main.go` (wiring from the running configuration).
- GUI: `metrics.js` (tabs, Dashboards tab), `lib.js` (address, frame address, theme, list cleaning, scrape job, search entries), `dom.js` (`frame`), `search.js`, `app.css`.
- Docs: `docs/GUI.md`, `docs/API.md`, `docs/CONFIG.md`, `docs/MONITORING.md`.

## Testing Needed
- `make lint` (both passes), `go test ./internal/... ./cmd/... ./packaging/...`, `node --test internal/gui/lib_test.mjs`.
- By hand, with a Grafana (10 or later, `allow_embedding = true`) and a Prometheus that scrapes the SBC with the job the tab prints: import the five files, set `monitoring.grafana_url`, commit, reload the page, and see the dashboard in the frame and the picker remember its choice; stop the signalling service and see the panels change; with a pair, see the HA dashboard show one active node.
- By hand, in the browser console: no CSP violation on the Metrics page; with the address removed, the page's `Content-Security-Policy` has no `frame-src`.
- Decisions that may need the owner: where Grafana runs (the page cannot start one); whether an anonymous-viewer Grafana, or a sign-in in the same browser, is the way operators get past Grafana's own login inside the frame.
