// SPDX-License-Identifier: AGPL-3.0-only
// The state of the SBC as numbers: the Prometheus metrics of the service, read and shown (GET /v1/metrics). A filter, and a refresh by hand.
// The second tab, Dashboards, shows the prebuilt Grafana dashboards in a frame from the Grafana of the configuration (monitoring.grafana_url), and offers them for
// download with the scrape job that feeds them.
import { h, table, download, frame, safeLink } from './dom.js';
import {
  parseMetrics, formatMetric, plain, errorText, METRICS_TABS, cleanDashboards, pickDashboard, grafanaFrameUrl, grafanaTheme, grafanaSameOrigin, scrapeJob, GRAFANA_SETUP,
} from './lib.js';

const filter = { text: '' };
const page = { tab: 'metrics' };
const PICK_KEY = 'osbc.dashboard';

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

  if (framed && chosen) {
    const pick = h('select', {
      id: 'dash-pick', 'aria-label': 'Dashboard', on: { change: ev => { savePick(ev.target.value); ctx.redraw(); } },
    }, dashboards.map(d => h('option', { value: d.uid }, d.title)));
    pick.value = uid;
    const dark = typeof matchMedia === 'function' && matchMedia('(prefers-color-scheme: dark)').matches;
    const src = grafanaFrameUrl(grafana, uid, grafanaTheme(document.documentElement.getAttribute('data-theme'), dark));
    const open = safeLink(src.replace('?kiosk&theme=', '?theme='), 'Open it in Grafana');
    body.push(h('div', { class: 'toolbar' }, h('label', { for: 'dash-pick' }, 'Dashboard'), pick, open, h('button', { type: 'button', class: 'secondary', on: { click: () => ctx.redraw() } }, 'Reload')),
      h('p', { class: 'help' }, chosen.description),
      src ? frame(src, `${chosen.title} (Grafana)`) : null,
      h('p', { class: 'help' }, 'If the frame stays empty, Grafana is not allowed to be shown in a frame, or it needs a sign-in in this browser: see the setup help below.'));
  } else if (grafana !== '' && !framed) {
    body.push(h('p', { class: 'notice warn', role: 'status' }, 'The address of Grafana in the configuration (monitoring.grafana_url) is the address of this page. It is not shown in a frame: give Grafana an address of its own.'));
  } else {
    body.push(h('p', { class: 'notice', role: 'status' }, 'No Grafana is set up for this page yet. The steps are below; the dashboards and the scrape job are here to take with you.'));
  }

  body.push(h('details', { class: 'section', open: !framed }, h('summary', null, 'Set up Grafana'), h('ol', { class: 'setup-steps' }, GRAFANA_SETUP.map(t => h('li', null, t)))));

  const note = h('span', { class: 'help', role: 'status', 'aria-live': 'polite' });
  body.push(h('h2', null, 'Download the dashboards'), h('ul', { class: 'dash-list' }, dashboards.map(d => h('li', null,
    h('div', { class: 'what' }, h('strong', null, d.title), d.description),
    h('button', { type: 'button', class: 'secondary', 'aria-label': `Download ${d.title}`, on: { click: () => downloadDashboard(ctx, d, note) } }, 'Download')))), note);

  const job = scrapeJob(location.host);
  const copied = h('span', { class: 'help', role: 'status', 'aria-live': 'polite' });
  body.push(h('h2', null, 'Prometheus scrape job'),
    h('p', { class: 'help' }, 'Add this to the Prometheus that feeds Grafana. The token is an API token with the viewer role; the CA is the one of this management page.'),
    h('pre', { class: 'snippet' }, job),
    h('p', null, h('button', {
      type: 'button', class: 'secondary', on: {
        click: async () => {
          try { await navigator.clipboard.writeText(job); copied.textContent = 'Copied'; } catch { copied.textContent = 'Could not copy: select the text and copy it.'; }
        },
      },
    }, 'Copy'), ' ', copied));
  ctx.shell('metrics', body);
}

export function forgetMetrics() {
  filter.text = '';
  page.tab = 'metrics';
}
