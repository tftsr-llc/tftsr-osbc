# Demo history for the Metrics dashboards

## Description
The built-in charts of Metrics, Dashboards are empty on a fresh or restarted SBC, because the history is in memory and starts empty. The owner asked to be able to force-load some generic history so the dashboards show what the data would look like. This adds an explicit, clearly labelled, off-by-default switch, `monitoring.demo_history`, that fills the history of every panel of the five dashboards with generic example numbers. The example numbers can never be mistaken for measured ones: a notice at the top of the tab, a dashed "demo | measured" line on every chart, and `demo_until` in the API. They live only in the history sampler, never in the exports, the alarms or the counters.

## Acceptance Criteria
- `monitoring.demo_history` (boolean, default false, a setting of the pair like the rest of the section) is in the schema with a plain explanation, an example and a warning that the numbers are example data; it is in the configuration export golden, `docs/CONFIG.md` and the GUI form (from the schema).
- With it true, at the next sample (15 seconds, no restart), every line of every panel of the five dashboards has 240 fine and 288 coarse points with plausible values for its unit (calls a daily wave with a constant license limit, refused calls low with two bursts, memory and ports slow drifts, alarms by severity with a few steps, a who-is-active step, one restart blip, a constant HA term, license use equal to calls over the limit); no randomness from the clock, the same moment gives the same curves; text tiles show a neutral "example" only while there is no real license or version text.
- Only series that the dashboards define are made, within 256 series and 32 values of a label; real samples continue after the demo; real samples already there are kept and the demo goes in front of them; a counter's first real rate is still a gap.
- With it false (or removed), the demo is taken out at the next sample and the real samples are kept.
- `GET /v1/metrics/history` has `demo_until` (omitted when none, or older than a day); in the OpenAPI summary and `docs/API.md`.
- The Dashboards tab shows a `role=status` notice in words ("Example data: the history before HH:MM UTC is generic demo data, not measured on this SBC. Turn it off with monitoring.demo_history.") while the time is in the shown range, and each chart marks the end of the demo with a dashed vertical line labelled "demo | measured" (SVG attributes only, no style attribute). The header search finds it.
- The demo never appears in `GET /v1/metrics`, the Prometheus, OTLP or Influx exports, or the alarms.

## Work Implemented
- `internal/metricshist/demo.go` (new): `SeedDemo`, `DropDemo`, `DemoUntil`, the pure functions that make the numbers, ring snapshot and reload; `metricshist.go`: demo marks, `Result.DemoUntil`, a series the demo made takes its kind from the first real sample.
- `internal/config`: `Monitoring.DemoHistory`, `DemoHistoryOn`, schema docs; `internal/configdoc` golden document and sample.
- `internal/api`: `Deps.DemoHistory`, the sampler seeds or drops at each sample; the route summary. `cmd/osbc-api`: `demoHistoryOf` reads the running configuration at each sample, like `grafanaBaseOf`.
- GUI: `lib.js` (`demoNotice`, `demoLineX`, `demoLabelX`, `cleanHistory` reads `demo_until`, search text), `charts.js` (line and label), `metrics.js` (notice), `app.css`.
- Docs: `docs/MONITORING.md` (the demo history), `docs/GUI.md`, `docs/CONFIG.md`, `docs/API.md`.
- Tests: `internal/metricshist/demo_test.go`, `internal/api/metricshistory_test.go`, `internal/config/monitoring_test.go`, `cmd/osbc-api/grafana_test.go`, `internal/gui/lib_test.mjs`.

## Testing Needed
- `make lint` (both passes), `go test ./internal/... ./cmd/... ./packaging/...`, `node --test internal/gui/lib_test.mjs`.
- By hand on the lab: commit `monitoring.demo_history: true`; within 15 seconds open Metrics, Dashboards: the warning notice is at the top, all five dashboards have curves in both ranges, each chart has the dashed "demo | measured" line near the right edge; real samples continue to the right of it. Check dark theme and the keyboard cursor. Commit it false: the example part and the notice go at the next refresh and only the real samples are left. Confirm `GET /v1/metrics` and the alarms have nothing of it.
- In the browser console: no Content-Security-Policy violation on the tab.
