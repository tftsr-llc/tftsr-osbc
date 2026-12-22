# Built-in charts for the Dashboards tab

## Description
The Dashboards tab of the Metrics page needed a Grafana to show anything, and the owner has none and does not want to stand one up. The tab now draws the five prebuilt dashboards (overview and health, calls and capacity, signalling and media relay, alarms, the HA pair) as real charts in the page itself, from a short history that the management service keeps in memory. Grafana stays optional: with `monitoring.grafana_url` set, a drop-down switches between Built-in charts (the default) and Grafana; the setup help, the dashboard downloads and the scrape job are in a closed section below.

## Acceptance Criteria
- The service samples its own metrics every 15 seconds through the code that writes `GET /v1/metrics` (no HTTP scrape), keeps an allowlist of series only, and holds each in rings of 240 points at 15 seconds (an hour) and 288 five-minute averages (a day). Counters are shown as rates per second (a reset is a gap), gauges as values.
- Memory is bounded and documented: at most 256 series, 32 values of a label for a metric, allowlisted metrics and labels, label values of a plain character set; about 1.1 MB.
- `GET /v1/metrics/history?dashboard=<uid>&range=1h|24h` needs `status.read`, answers 400 for an unknown dashboard, an unknown range, a repeated or extra parameter, is in the OpenAPI document and in `docs/API.md`, and caps the points of an answer.
- Each dashboard is a grid of panels mirroring the Grafana panels (title, unit, series): tiles with a big number for single values, SVG line charts for the rest, with axes, units, ticks, a legend that differs in colour, dash and marker, last/lowest/highest as text, a "No data yet" state, a hover and keyboard (arrow keys) cursor read out as text, a Last hour / Last 24 hours switch, and a refresh every 15 seconds that stops when the page is left.
- The charts are made with attributes and text nodes only (no style attribute, no markup, no inline script) and use the colours of `app.css` in the dark and the light theme.
- The page says the history starts when the service starts (a restart empties it); docs say a node of a pair keeps its own and a new active node has less history.
- The Grafana iframe, downloads, scrape job and setup help are kept (closed section); the header search finds the tab.

## Work Implemented
- `internal/metricshist` (new): sampler, rings, rates with reset handling, derived series, caps, allowlist, the chart definitions of the five dashboards, `Query`.
- `internal/api/metricshistory.go`: the route, the conversion of the exporter's families into observations; `server.go`: the sampler is fed from `Server.Start` every 15 seconds.
- GUI: `charts.js` (new), `dom.js` (`svg()`), `lib.js` (ticks, scales, paths, downsampling, nearest point, number formats, `cleanHistory`, styles and markers, ranges, mode), `metrics.js`, `app.css`, search entries.
- Docs: `docs/MONITORING.md`, `docs/GUI.md`, `docs/API.md`.
- Tests: `internal/metricshist/metricshist_test.go`, `internal/api/metricshistory_test.go`, `internal/gui/lib_test.mjs`.
- Not charted (said in MONITORING.md): the tables of active alarms and per-alarm timelines, the LoST 95th percentile, "by node" panels, role changes per hour.

## Testing Needed
- `make lint` (both passes), `go test ./internal/... ./cmd/... ./packaging/...`, `node --test internal/gui/lib_test.mjs`.
- By hand on the lab: open Metrics, Dashboards; the five dashboards fill in over a few minutes (the history starts empty); switch to Last 24 hours; hover and use the arrow keys; check the dark theme; restart `osbc-api` and see the history start empty; quiesce and see "Takes new calls" and the line change; on a pair, compare the active node after a switchover.
- With a Grafana configured: the Show with drop-down appears, Grafana still frames, the choice is remembered; without it only the charts are offered.
- In the browser console: no Content-Security-Policy violation on the tab.
