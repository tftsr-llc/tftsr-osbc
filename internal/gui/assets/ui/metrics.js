// SPDX-License-Identifier: AGPL-3.0-only
// The state of the SBC as numbers: the Prometheus metrics of the service, read and shown (GET /v1/metrics). A filter, and a refresh by hand.
// The second tab, Dashboards, draws the five prebuilt dashboards as charts in this page from the history the service keeps (GET /v1/metrics/history), with nothing else
// installed. When a Grafana is configured (monitoring.grafana_url) the same dashboards can be shown in a frame instead; they are offered for download, with the scrape
// job that feeds Grafana, in a section that is closed.
import { h, table, download, frame, safeLink } from './dom.js';
import { dashboardCharts } from './charts.js';
import {
  parseMetrics, formatMetric, plain, errorText, METRICS_TABS, cleanDashboards, pickDashboard, grafanaFrameUrl, grafanaTheme, grafanaSameOrigin, scrapeJob, GRAFANA_SETUP,
  cleanHistory, chartMode, pickRange, HISTORY_RANGES, formatTime, demoNotice,
} from './lib.js';

const filter = { text: '' };
const page = { tab: 'metrics' };
const PICK_KEY = 'osbc.dashboard';
const MODE_KEY = 'osbc.dashmode';
const RANGE_KEY = 'osbc.dashrange';

// The few that say at once whether the SBC is working.
const HEADLINE = [['osbc_up', 'API'], ['osbc_signalling_up', 'Signalling'], ['osbc_media_relay_up', 'Media relay']];

// The search goes to a tab by name.
export function showMetricsTab(tab) {
  if (METRICS_TABS.some(([id]) => id === tab)) page.tab = tab;
}

function savedPick() {
  try { return localStorage.getItem(PICK_KEY) || ''; } catch { return ''; }
}

function savePick(uid) {
  try { localStorage.setItem(PICK_KEY, uid); } catch { /* the choice is kept for this page only */ }
}

function tabsOf(ctx) {
  return h('div', { class: 'tabs', role: 'tablist' }, METRICS_TABS.map(([id, title]) => h('button', {
    type: 'button', role: 'tab', class: id === page.tab ? 'tab active' : 'tab', 'aria-selected': id === page.tab ? 'true' : 'false', on: { click: () => { page.tab = id; ctx.redraw(); } },
  }, title)));
}

export async function metricsView(ctx) {
  if (page.tab === 'dashboards') return dashboardsView(ctx);
  const my = ctx.state.epoch;
  const r = await ctx.api('GET', '/v1/metrics', {}, undefined, undefined, true);
  if (my !== ctx.state.epoch) return;
  const body = [h('h1', null, 'Metrics'), tabsOf(ctx)];
  if (r.status !== 200 || typeof r.body !== 'string') {
    body.push(h('p', { class: 'error', role: 'alert' }, errorText(r.status, null)));
    ctx.shell('metrics', body);
    return;
  }
  const fams = parseMetrics(r.body);
  if (r.cut) body.push(h('p', { class: 'notice warn', role: 'status' }, 'The answer was longer than 2 MB: only the first part is shown.'));
  const cards = HEADLINE.map(([name, title]) => {
    const f = fams.find(x => x.name === name);
    const v = f && f.samples[0] ? f.samples[0].value : undefined;
    return h('div', { class: 'card' }, h('h2', null, title), h('div', { class: 'big' }, v === undefined ? 'not reported' : v === 1 ? 'up' : 'down'));
  });
  const out = h('div');
  const q = h('input', { type: 'text', id: 'mf', autocomplete: 'off', placeholder: 'part of a metric name or a label', 'aria-label': 'Filter the metrics' });
  q.value = filter.text;
  const draw = () => {
    const t = q.value.trim().toLowerCase();
    const rows = [];
    for (const f of fams) {
      for (const s of f.samples) {
        const labels = Object.keys(s.labels).sort().map(k => `${k}=${s.labels[k]}`).join(' ');
        if (t && !`${f.name} ${labels}`.toLowerCase().includes(t)) continue;
        rows.push(h('tr', { title: f.help }, h('td', null, plain(f.name)), h('td', null, labels), h('td', null, formatMetric(s.value))));
      }
    }
    out.replaceChildren(table(['Metric', 'Labels', 'Value'], rows, 'No metric matches.'));
  };
  q.addEventListener('input', () => { filter.text = q.value; draw(); });
  const refresh = h('button', { type: 'button', class: 'secondary', on: { click: () => ctx.redraw() } }, 'Refresh');
  body.push(h('div', { class: 'cards' }, cards), h('div', { class: 'toolbar' }, h('label', { for: 'mf', class: 'sr' }, 'Filter'), q, refresh), out);
  ctx.shell('metrics', body);
  draw();
}

// ---- the Dashboards tab

async function downloadDashboard(ctx, d, note) {
  const r = await ctx.api('GET', '/v1/dashboards/{uid}', { uid: d.uid }, undefined, undefined, true);
  if (r.status === 200 && typeof r.body === 'string' && !r.cut) {
    download(`${d.uid}.json`, r.body, 'application/json');
    note.textContent = `Saved ${d.uid}.json`;
  } else note.textContent = errorText(r.status, null);
}

function savedOf(key) {
  try { return localStorage.getItem(key) || ''; } catch { return ''; }
}

function saveOf(key, v) {
  try { localStorage.setItem(key, v); } catch { /* kept for this page only */ }
}

const REFRESH_CHARTS_MS = 15000;

// The charts of the page, drawn from the history of the service. They refresh every 15 seconds while the tab is open (the timer of the page stops when another page is
// shown), and keep the cursor and the focus of a chart over a refresh.
function chartsArea(ctx, uid, range) {
  const status = h('p', { class: 'help', role: 'status', 'aria-live': 'polite' }, 'Loading the charts.');
  const area = h('div', { class: 'chart-area' });
  const notice = h('div', { class: 'demo-notice' });
  let shown = null;
  const mine = () => ctx.state.epoch;
  let start = -1; // the page this belongs to: read at the first load, which comes after the page was drawn
  const load = async () => {
    if (start < 0) start = mine();
    const r = await ctx.api('GET', '/v1/metrics/history', {}, undefined, { dashboard: uid, range });
    if (start !== mine()) return; // another page was drawn meanwhile
    const hist = r.status === 200 ? cleanHistory(r.body) : null;
    if (!hist) {
      status.textContent = errorText(r.status, r.body);
    } else {
      const cursors = new Map();
      let focused = '';
      if (shown) {
        for (const [id, c] of shown.charts) if (c.cursorIndex && c.cursorIndex() >= 0) cursors.set(id, c.cursorIndex());
        const f = document.activeElement && document.activeElement.closest ? document.activeElement.closest('[data-panel]') : null;
        focused = f ? f.getAttribute('data-panel') : '';
      }
      const demo = demoNotice(hist.demoUntil, hist.now, range);
      notice.replaceChildren(...(demo ? [h('p', { class: 'notice warn', role: 'status' }, demo)] : []));
      shown = dashboardCharts(hist, { range, cursors });
      area.replaceChildren(shown.el);
      const c = focused && shown.charts.get(focused);
      if (c && c.svgEl) c.svgEl.focus({ preventScroll: true });
      status.textContent = `Updated ${formatTime(new Date(hist.now * 1000).toISOString())}. Refreshes every 15 seconds. The history starts when this service starts, and is lost when it restarts; in a pair, each node keeps its own.`;
    }
    ctx.refreshLater(load, REFRESH_CHARTS_MS);
  };
  return { area, status, notice, load };
}

async function dashboardsView(ctx) {
  const my = ctx.state.epoch;
  const r = await ctx.api('GET', '/v1/dashboards', {});
  if (my !== ctx.state.epoch) return;
  const body = [h('h1', null, 'Metrics'), tabsOf(ctx)];
  if (r.status !== 200 || !r.body) {
    body.push(h('p', { class: 'error', role: 'alert' }, errorText(r.status, r.body)));
    ctx.shell('metrics', body);
    return;
  }
  const { grafana, dashboards } = cleanDashboards(r.body);
  const uid = pickDashboard(dashboards, savedPick());
  const chosen = dashboards.find(d => d.uid === uid);
  const framed = grafana !== '' && grafanaSameOrigin(grafana, location.origin) === false;
  const mode = chartMode(framed ? grafana : '', savedOf(MODE_KEY));
  const range = pickRange(savedOf(RANGE_KEY));
  let charts = null;

  const pick = h('select', {
    id: 'dash-pick', 'aria-label': 'Dashboard', on: { change: ev => { savePick(ev.target.value); ctx.redraw(); } },
  }, dashboards.map(d => h('option', { value: d.uid }, d.title)));
  pick.value = uid;
  const tools = [h('label', { for: 'dash-pick' }, 'Dashboard'), pick];
  if (framed) {
    const how = h('select', { id: 'dash-mode', 'aria-label': 'Show the dashboard with', on: { change: ev => { saveOf(MODE_KEY, ev.target.value); ctx.redraw(); } } },
      h('option', { value: 'builtin' }, 'Built-in charts'), h('option', { value: 'grafana' }, 'Grafana'));
    how.value = mode;
    tools.push(h('label', { for: 'dash-mode' }, 'Show with'), how);
  }

  if (mode === 'grafana' && chosen) {
    const dark = typeof matchMedia === 'function' && matchMedia('(prefers-color-scheme: dark)').matches;
    const src = grafanaFrameUrl(grafana, uid, grafanaTheme(document.documentElement.getAttribute('data-theme'), dark));
    tools.push(safeLink(src.replace('?kiosk&theme=', '?theme='), 'Open it in Grafana'), h('button', { type: 'button', class: 'secondary', on: { click: () => ctx.redraw() } }, 'Reload'));
    body.push(h('div', { class: 'toolbar' }, tools), h('p', { class: 'help' }, chosen.description),
      src ? frame(src, `${chosen.title} (Grafana)`) : null,
      h('p', { class: 'help' }, 'If the frame stays empty, Grafana is not allowed to be shown in a frame, or it needs a sign-in in this browser: see the setup help below.'));
  } else if (chosen) {
    const rng = h('select', { id: 'dash-range', 'aria-label': 'Time range', on: { change: ev => { saveOf(RANGE_KEY, ev.target.value); ctx.redraw(); } } },
      HISTORY_RANGES.map(([id, t]) => h('option', { value: id }, t)));
    rng.value = range;
    tools.push(h('label', { for: 'dash-range' }, 'Time range'), rng, h('button', { type: 'button', class: 'secondary', on: { click: () => ctx.redraw() } }, 'Refresh'));
    charts = chartsArea(ctx, uid, range);
    body.push(charts.notice, h('div', { class: 'toolbar' }, tools), h('p', { class: 'help' }, `${chosen.description} Times are in UTC.${range === '24h' ? ' Each point is the average of 5 minutes.' : ''}`), charts.status, charts.area);
    if (grafana !== '' && !framed) body.push(h('p', { class: 'notice warn', role: 'status' }, 'The address of Grafana in the configuration (monitoring.grafana_url) is the address of this page. It is not shown in a frame: give Grafana an address of its own.'));
  }

  const setup = [h('p', { class: 'help' }, 'The charts above need nothing else. If you run Grafana, the same five dashboards can be shown from it: set it up, import the dashboards, and give its address in monitoring.grafana_url; this tab then offers it next to the built-in charts.'),
    h('h3', null, 'Set up Grafana'), h('ol', { class: 'setup-steps' }, GRAFANA_SETUP.map(t => h('li', null, t)))];
  const note = h('span', { class: 'help', role: 'status', 'aria-live': 'polite' });
  setup.push(h('h2', null, 'Download the dashboards'), h('ul', { class: 'dash-list' }, dashboards.map(d => h('li', null,
    h('div', { class: 'what' }, h('strong', null, d.title), d.description),
    h('button', { type: 'button', class: 'secondary', 'aria-label': `Download ${d.title}`, on: { click: () => downloadDashboard(ctx, d, note) } }, 'Download')))), note);
  const job = scrapeJob(location.host);
  const copied = h('span', { class: 'help', role: 'status', 'aria-live': 'polite' });
  setup.push(h('h2', null, 'Prometheus scrape job'),
    h('p', { class: 'help' }, 'Add this to the Prometheus that feeds Grafana. The token is an API token with the viewer role; the CA is the one of this management page.'),
    h('pre', { class: 'snippet' }, job),
    h('p', null, h('button', {
      type: 'button', class: 'secondary', on: {
        click: async () => {
          try { await navigator.clipboard.writeText(job); copied.textContent = 'Copied'; } catch { copied.textContent = 'Could not copy: select the text and copy it.'; }
        },
      },
    }, 'Copy'), ' ', copied));
  body.push(h('details', { class: 'section' }, h('summary', null, 'Grafana (optional): setup, dashboards to download and the scrape job'), setup));
  ctx.shell('metrics', body);
  if (charts) await charts.load();
}

export function forgetMetrics() {
  filter.text = '';
  page.tab = 'metrics';
}
