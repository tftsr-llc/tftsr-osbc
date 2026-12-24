// SPDX-License-Identifier: AGPL-3.0-only
// Call history (docs/CDR.md): the calls that reached this SBC, from GET /v1/cdrs. Filters, paging by cursor, a detail panel and a CSV export.
// Every value is shown as text (plain, h); a record from a newer service with a value this page does not know is shown as it is, as text.
import { h, table, download } from './dom.js';
import { refreshNow } from './pair.js';
import { cdrCause, cdrDirection, cdrDuration, cdrKnown, cdrTrunkOf, cdrQuery, cdrExportName, cdrRows, cdrNote, cursorPush, cursorPop, CDR_RANGES, CDR_CAUSES, errorText, formatTime, listOf, plain, recordingsPlace } from './lib.js';

const REFRESH_MS = 10000;

// The filters survive a redraw of the page (the header is drawn again from time to time); they are the person's, and never leave the page but in a request.
const st = { range: '24h', from: '', to: '', number: '', match: 'substring', direction: '', end_cause: '', trunk: '', emergency: false, result: '', call_id: '', auto: false };
const notice = (kind, text) => h('p', { class: kind, role: kind === 'error' ? 'alert' : 'status' }, text);
const has = (ctx, perm) => listOf(ctx.state.me.permissions).includes(perm);
const localToIso = v => { const ms = typeof v === 'string' && v !== '' ? Date.parse(v) : NaN; return Number.isFinite(ms) ? new Date(ms).toISOString() : v; };

function badge(cause) {
  const c = cdrCause(cause);
  return h('span', { class: `cause ${c.cls}`, title: c.label }, h('span', { 'aria-hidden': 'true' }, `${c.symbol} `), c.label);
}

// the trunks written in the configuration, for the dropdown; null when they cannot be read (the filter is then a text box)
async function trunkNames(ctx) {
  if (!has(ctx, 'config.read')) return null;
  const r = await ctx.api('GET', '/v1/config', {});
  if (r.status !== 200 || !r.body || !r.body.config) return null;
  const names = listOf(r.body.config.trunks).map(t => (t && typeof t === 'object' ? plain(t.name, 64) : '')).filter(Boolean);
  return [...new Set(names)].sort();
}

function field(label, id, control) { return h('div', { class: 'cdr-field' }, h('label', { for: id }, label), control); }
function select(id, options, value, onchange) {
  const el = h('select', { id }, options.map(([v, t]) => h('option', { value: v }, t)));
  el.value = value;
  el.addEventListener('change', () => onchange(el.value));
  return el;
}

function detailRows(r) {
  const c = cdrCause(r.end_cause);
  const t = v => (v === undefined || v === null || v === '' ? '—' : plain(v, 300));
  const when = v => (typeof v === 'string' && v !== '' ? formatTime(v) : '—');
  const k = (name, text) => cdrKnown(r, name, text);
  const secs = v => (Number.isInteger(v) && v >= 0 ? `${v} s` : '—');
  return [
    ['Call-ID', t(r.call_id)], ['Record ID', t(r.id)], ['Handled by node', t(r.node)], ['Recorded by the other node', r.source_node ? t(r.source_node) : null],
    ['Started (setup)', when(r.start_time)], ['Ringing', k('ring_time', when(r.ring_time))], ['Answered', k('answer_time', when(r.answer_time))], ['Ended', k('end_time', when(r.end_time))],
    ['Post-dial delay', secs(r.pdd_seconds)], ['Connected time', k('duration_seconds', r.answered ? `${cdrDuration(r.duration_seconds, true)} (${secs(r.duration_seconds)})` : '— (not answered)')], ['Total time', k('end_time', secs(r.total_seconds))],
    ['Calling number', t(r.caller_number)], ['Calling number (P-Asserted-Identity)', t(r.caller_pai)], ['Called number (as sent)', t(r.called_number)], ['Called number (as received)', t(r.called_number_original)],
    ['Direction', cdrDirection(r.direction)], ['Ingress trunk', t(r.ingress_trunk)], ['Egress trunk', k('egress_trunk', t(r.egress_trunk))],
    ['Source', `${t(r.src)}${r.src_transport ? ` (${plain(r.src_transport, 8)})` : ''}`], ['Destination', k('dst', r.dst ? `${t(r.dst)}${r.dst_transport ? ` (${plain(r.dst_transport, 8)})` : ''}` : '—')],
    ['Final SIP status', k('status', `${Number.isInteger(r.status) ? r.status : '—'} ${plain(r.reason, 120)}`.trim())], ['Answered', r.answered ? 'yes' : 'no'],
    ['End cause', `${c.symbol} ${c.label}`], ['Emergency', r.emergency ? `yes${r.emergency_marker ? ` (marked by: ${plain(r.emergency_marker, 40)})` : ''}` : 'no'], ['Recorded (SIPREC)', k('recorded', r.recorded ? 'yes' : 'no')],
  ].filter(x => x[1] !== null);
}

// The detail panel: a dialog over the page. Esc and the close button end it, and the focus goes back to the row.
function openDetail(root, r, back) {
  const close = () => { panel.remove(); if (back && back.isConnected) back.focus(); };
  const btn = h('button', { type: 'button', on: { click: close } }, 'Close');
  const panel = h('div', {
    class: 'cdr-overlay', on: { keydown: ev => { if (ev.key === 'Escape') { ev.stopPropagation(); close(); } }, click: ev => { if (ev.target === panel) close(); } },
  }, h('div', { class: 'cdr-detail', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'cdr-dt' },
    h('h2', { id: 'cdr-dt' }, 'Call detail'),
    h('p', null, badge(r.end_cause)),
    h('dl', { class: 'kv' }, detailRows(r).flatMap(([k, v]) => [h('dt', null, k), h('dd', null, v)])),
    btn));
  root.append(panel);
  btn.focus();
}

export async function callsView(ctx) {
  let my = ctx.state.epoch;
  const msg = h('div');
  const body = [h('h1', null, 'Call history'), msg];
  const ovr = await refreshNow(ctx);
  const trunks = await trunkNames(ctx);
  if (my !== ctx.state.epoch) return;
  const place = recordingsPlace(ovr && ovr.body && typeof ovr.body === 'object' ? ovr.body.ha : undefined);
  const notes = h('div');
  if (place) {
    const link = place.address ? h('a', { href: '#/calls' }, 'Reload this page') : null;
    notes.append(h('div', { class: 'notice warn', role: 'status' }, h('p', null, 'This node is the standby. The history below is what this node holds and what the pair has copied to it; the active node holds the newest calls.'), place.address ? h('p', null, `The active node is at ${place.address}.`) : null, link ? h('p', null, link) : null));
  }
  body.push(notes);

  const list = h('div', { 'aria-live': 'polite' });
  const state = { stack: [], cursor: '', next: '', count: 0, busy: false, seq: 0 };
  let timer = 0;

  const bar = h('form', { class: 'cdr-filters', 'aria-label': 'Filters', on: { submit: ev => { ev.preventDefault(); reset(); } } });
  const rangeSel = select('cdr-range', CDR_RANGES.map(r => [r.id, r.label]), st.range, v => { st.range = v; customBox.hidden = v !== 'custom'; });
  const customBox = h('span', { class: 'cdr-custom' });
  const fromIn = h('input', { type: 'datetime-local', id: 'cdr-from', 'aria-label': 'From' });
  const toIn = h('input', { type: 'datetime-local', id: 'cdr-to', 'aria-label': 'To' });
  fromIn.addEventListener('input', () => { st.from = localToIso(fromIn.value); });
  toIn.addEventListener('input', () => { st.to = localToIso(toIn.value); });
  customBox.append(field('From', 'cdr-from', fromIn), field('To', 'cdr-to', toIn));
  customBox.hidden = st.range !== 'custom';
  const num = h('input', { type: 'text', id: 'cdr-num', autocomplete: 'off', inputmode: 'tel', placeholder: 'digits and +', value: st.number });
  num.addEventListener('input', () => { st.number = num.value; });
  const trunkControl = trunks && trunks.length
    ? select('cdr-trunk', [['', 'Any trunk'], ...trunks.map(t => [t, t])], trunks.includes(st.trunk) ? st.trunk : '', v => { st.trunk = v; })
    : (() => { const i = h('input', { type: 'text', id: 'cdr-trunk', autocomplete: 'off', value: st.trunk }); i.addEventListener('input', () => { st.trunk = i.value; }); return i; })();
  const emer = h('input', { type: 'checkbox', id: 'cdr-em', checked: st.emergency });
  emer.addEventListener('change', () => { st.emergency = emer.checked; });
  const cid = h('input', { type: 'text', id: 'cdr-cid', autocomplete: 'off', spellcheck: 'false', value: st.call_id });
  cid.addEventListener('input', () => { st.call_id = cid.value; });
  bar.append(
    field('Time range', 'cdr-range', rangeSel), customBox,
    field('Number', 'cdr-num', num),
    field('Number match', 'cdr-match', select('cdr-match', [['substring', 'Contains'], ['prefix', 'Starts with']], st.match, v => { st.match = v; })),
    field('Direction', 'cdr-dir', select('cdr-dir', [['', 'Any'], ['inbound', 'Inbound'], ['outbound', 'Outbound'], ['internal', 'Internal'], ['unknown', 'Unknown']], st.direction, v => { st.direction = v; })),
    field('End cause', 'cdr-cause', select('cdr-cause', [['', 'Any'], ...CDR_CAUSES.map(c => [c.id, c.label])], st.end_cause, v => { st.end_cause = v; })),
    field(trunks && trunks.length ? 'Trunk' : 'Trunk (name)', 'cdr-trunk', trunkControl),
    field('Result', 'cdr-res', select('cdr-res', [['', 'Answered and failed'], ['answered', 'Answered'], ['failed', 'Failed']], st.result, v => { st.result = v; })),
    field('Call-ID', 'cdr-cid', cid),
    h('div', { class: 'cdr-field' }, h('label', { for: 'cdr-em' }, 'Emergency calls only'), emer),
    h('div', { class: 'cdr-actions' }, h('button', { type: 'submit' }, 'Apply filters'), ' ',
      h('button', { type: 'button', class: 'secondary', on: { click: () => { Object.assign(st, { range: '24h', from: '', to: '', number: '', match: 'substring', direction: '', end_cause: '', trunk: '', emergency: false, result: '', call_id: '' }); ctx.redraw(); } } }, 'Clear')),
  );

  const pager = h('div', { class: 'cdr-pager' });
  const status = h('span', { role: 'status' });
  const newer = h('button', { type: 'button', class: 'secondary', on: { click: () => { const p = cursorPop(state.stack); state.stack = p.stack; state.cursor = p.cursor; load(); } } }, 'Newer');
  const older = h('button', { type: 'button', class: 'secondary', on: { click: () => { state.stack = cursorPush(state.stack, state.cursor); state.cursor = state.next; load(); } } }, 'Older');
  const auto = h('input', { type: 'checkbox', id: 'cdr-auto', checked: st.auto });
  auto.addEventListener('change', () => { st.auto = auto.checked; schedule(); });
  const csv = has(ctx, 'cdr.export') ? h('button', { type: 'button', on: { click: () => exportCsv() } }, 'Export CSV') : null;
  pager.append(newer, ' ', older, ' ', status, ' ', csv, ' ', h('label', { for: 'cdr-auto', class: 'inline' }, auto, ' Refresh every 10 seconds'));
  body.push(bar, list, pager);

  function schedule() {
    clearTimeout(timer);
    if (!st.auto) return;
    timer = setTimeout(async () => {
      if (my !== ctx.state.epoch) return; // another page was drawn: this one ends here
      if (!document.hidden && !state.cursor && !state.busy) await load(true);
      if (my === ctx.state.epoch) schedule();
    }, REFRESH_MS);
  }

  function reset() { state.stack = []; state.cursor = ''; load(); }

  async function load(quiet) {
    const q = cdrQuery(st, Date.now());
    if (!q.ok) { msg.replaceChildren(notice('error', q.error)); return; }
    msg.replaceChildren();
    const params = { ...q.query };
    if (state.cursor) params.cursor = state.cursor;
    const seq = ++state.seq;
    state.busy = true;
    const r = await ctx.api('GET', '/v1/cdrs', {}, undefined, params);
    state.busy = false;
    if (my !== ctx.state.epoch || seq !== state.seq) return;
    if (r.status === 404) {
      list.replaceChildren(h('p', { class: 'notice', role: 'status' }, 'Call history is not recorded on this SBC. It is switched on in the configuration (the cdr section).'));
      newer.disabled = older.disabled = true; status.textContent = '';
      return;
    }
    if (r.status !== 200 || !r.body) {
      if (!quiet) msg.replaceChildren(notice('error', errorText(r.status, r.body)));
      return;
    }
    const rows = cdrRows(r.body);
    state.next = typeof r.body.next_cursor === 'string' ? r.body.next_cursor : '';
    state.count = rows.length;
    const filtered = Object.keys(q.exportQuery).some(k => k !== 'from' && k !== 'to') || st.range === 'custom';
    const trs = rows.map(rec => {
      const tr = h('tr', { class: 'cdr-row', tabindex: '0', 'aria-label': `Call detail of ${plain(rec.caller_number, 40) || 'unknown'} to ${plain(rec.called_number, 40) || 'unknown'}` },
        h('td', { title: formatTime(rec.start_time) }, rec.start_time ? new Date(Date.parse(rec.start_time)).toLocaleString() : '—'),
        h('td', null, plain(rec.caller_number, 40) || '—'), h('td', null, plain(rec.called_number, 40) || '—'),
        h('td', null, cdrDirection(rec.direction).split(' (')[0]), h('td', null, cdrTrunkOf(rec)),
        h('td', null, cdrKnown(rec, 'duration_seconds', cdrDuration(rec.duration_seconds, rec.answered === true))), h('td', null, badge(rec.end_cause), rec.emergency ? h('span', { class: 'cause cause-major' }, ' ⚑ Emergency') : null));
      const open = () => openDetail(document.getElementById('app'), rec, tr);
      tr.addEventListener('click', open);
      tr.addEventListener('keydown', ev => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); open(); } });
      return tr;
    });
    list.replaceChildren(table(['Date/Time', 'Calling number', 'Called number', 'Direction', 'Trunk', 'Duration', 'Result / end cause'], trs, filtered ? 'No calls match these filters.' : 'No calls have been recorded yet.'));
    const note = cdrNote(r.body);
    if (note) list.prepend(h('p', { class: 'notice warn', role: 'status' }, note));
    status.textContent = `Showing ${rows.length} call${rows.length === 1 ? '' : 's'}${state.stack.length ? ` (page ${state.stack.length + 1})` : ''}`;
    newer.disabled = state.stack.length === 0 && !state.cursor;
    older.disabled = state.next === '';
  }

  async function exportCsv() {
    const q = cdrQuery(st, Date.now());
    if (!q.ok) { msg.replaceChildren(notice('error', q.error)); return; }
    const r = await ctx.api('GET', '/v1/cdrs/export', {}, undefined, q.exportQuery, true);
    if (my !== ctx.state.epoch) return;
    if (r.status === 200 && typeof r.body === 'string') {
      download(cdrExportName(Date.now()), r.body, 'text/csv');
      msg.replaceChildren(notice('good', r.cut ? 'The file was saved, but it was cut: narrow the time range for the rest.' : 'The file was saved.'));
    } else msg.replaceChildren(notice('error', errorText(r.status, r.body)));
  }

  ctx.shell('calls', body);
  my = ctx.state.epoch; // the page was mounted: this is its epoch
  newer.disabled = older.disabled = true;
  await load();
  schedule();
}
