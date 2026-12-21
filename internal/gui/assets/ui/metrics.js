// SPDX-License-Identifier: AGPL-3.0-only
// The state of the SBC as numbers: the Prometheus metrics of the service, read and shown (GET /v1/metrics). A filter, and a refresh by hand.
import { h, table } from './dom.js';
import { parseMetrics, formatMetric, plain, errorText } from './lib.js';

const filter = { text: '' };

// The few that say at once whether the SBC is working.
const HEADLINE = [['osbc_up', 'API'], ['osbc_signalling_up', 'Signalling'], ['osbc_media_relay_up', 'Media relay']];

export async function metricsView(ctx) {
  const my = ctx.state.epoch;
  const r = await ctx.api('GET', '/v1/metrics', {}, undefined, undefined, true);
  if (my !== ctx.state.epoch) return;
  const body = [h('h1', null, 'Metrics')];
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

export function forgetMetrics() {
  filter.text = '';
}
