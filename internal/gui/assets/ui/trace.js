// SPDX-License-Identifier: AGPL-3.0-only
// SIP trace (docs/TRACE.md): start a trace of a number, a trunk or a Call-ID, and see the messages of each call it caught as a ladder. The service has cut out the
// keys, the location and every other body before this page gets a message; every value is shown as text (plain, h).
import { h, table } from './dom.js';
import { refreshNow } from './pair.js';
import { traceLadder, traceProblem, traceStatus, traceLeftOut, errorText, formatTime, listOf, plain, recordingsPlace } from './lib.js';

const REFRESH_MS = 2000;
const st = { kind: 'number', value: '', minutes: '10' };
const notice = (kind, text) => h('p', { class: kind, role: kind === 'error' ? 'alert' : 'status' }, text);
const field = (label, id, control) => h('div', { class: 'cdr-field' }, h('label', { for: id }, label), control);

async function trunkNames(ctx) {
  const r = await ctx.api('GET', '/v1/config', {});
  if (r.status !== 200 || !r.body || !r.body.config) return [];
  return [...new Set(listOf(r.body.config.trunks).map(t => (t && typeof t === 'object' ? plain(t.name, 64) : '')).filter(Boolean))].sort();
}

// The ladder: a row for each message, its arrow over the columns it joins. A click shows the message under it.
function ladder(call) {
  const l = traceLadder(call);
  const rows = l.rows.flatMap((m, i) => {
    const id = `trace-m${i}`;
    const text = h('tr', { id }, h('td', { colspan: l.columns.length + 1 }, h('pre', { class: 'trace-text' }, m.text)));
    text.hidden = true;
    const btn = h('button', { type: 'button', 'aria-expanded': 'false', 'aria-controls': id, 'aria-label': `${m.summary}, from ${m.from} to ${m.to}, ${m.after}` }, m.dir === 'left' ? `◀ ${m.summary}` : `${m.summary} ▶`);
    btn.addEventListener('click', () => { text.hidden = !text.hidden; btn.setAttribute('aria-expanded', String(!text.hidden)); });
    const after = l.columns.length - 1 - m.right;
    return [h('tr', null, h('td', { class: 'trace-time', title: m.time }, m.after),
      m.left > 0 ? h('td', { colspan: m.left }) : null, h('td', { class: 'trace-arrow', colspan: m.right - m.left + 1 }, btn), after > 0 ? h('td', { colspan: after }) : null), text];
  });
  return h('div', { class: 'table-wrap' }, h('table', { class: 'trace-ladder' }, h('thead', null, h('tr', null, h('th', { scope: 'col' }, 'Time'), l.columns.map(c => h('th', { scope: 'col' }, c)))), h('tbody', null, rows)));
}

async function openCall(ctx, id, back, msg) {
  const epoch = ctx.state.epoch;
  const r = await ctx.api('GET', '/v1/trace/calls/{id}', { id });
  if (epoch !== ctx.state.epoch) return;
  if (r.status !== 200 || !r.body) { msg.replaceChildren(notice('error', errorText(r.status, r.body))); return; }
  const close = () => { panel.remove(); const row = back(); if (row) row.focus(); };
  const btn = h('button', { type: 'button', on: { click: close } }, 'Close');
  const panel = h('div', {
    class: 'cdr-overlay', on: { keydown: ev => { if (ev.key === 'Escape') { ev.stopPropagation(); close(); } }, click: ev => { if (ev.target === panel) close(); } },
  }, h('div', { class: 'cdr-detail trace-detail', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'trace-dt' },
    h('h2', { id: 'trace-dt' }, `${plain(r.body.caller, 64) || 'unknown'} to ${plain(r.body.called, 64) || 'unknown'}`),
    h('p', null, `Call-ID ${plain(r.body.call_id, 256)}, first message ${formatTime(r.body.start)}. Choose a message to read it.`), ladder(r.body), btn));
  document.getElementById('app').append(panel);
  btn.focus();
}

export async function traceView(ctx) {
  let my = ctx.state.epoch;
  const ovr = await refreshNow(ctx);
  const trunks = await trunkNames(ctx);
  if (my !== ctx.state.epoch) return;
  const place = recordingsPlace(ovr && ovr.body && typeof ovr.body === 'object' ? ovr.body.ha : undefined);
  const msg = h('div');
  const status = h('p', { role: 'status' });
  const left = h('div');
  const list = h('div');
  let timer = 0;
  let seq = 0;
  let shown = ''; // the list as it was last drawn: it is drawn again only when it changed, so that the focus stays on its row

  const value = h('div', { class: 'cdr-field' });
  function drawValue() {
    let el;
    if (st.kind === 'trunk') {
      el = h('select', { id: 'trace-value' }, h('option', { value: '' }, 'Choose a trunk'), trunks.map(t => h('option', { value: t }, t)));
      if (!trunks.includes(st.value)) st.value = '';
      el.value = st.value;
      el.addEventListener('change', () => { st.value = el.value; });
    } else {
      el = h('input', { type: 'text', id: 'trace-value', autocomplete: 'off', spellcheck: 'false', value: st.value, placeholder: st.kind === 'number' ? 'the last digits, at least 3' : '' });
      el.addEventListener('input', () => { st.value = el.value.trim(); });
    }
    value.replaceChildren(h('label', { for: 'trace-value' }, { number: 'Number', trunk: 'Trunk', call_id: 'Call-ID' }[st.kind]), el);
  }
  const kind = h('select', { id: 'trace-kind' }, h('option', { value: 'number' }, 'A number (calling or called)'), h('option', { value: 'trunk' }, 'A trunk'), h('option', { value: 'call_id' }, 'A Call-ID'));
  kind.value = st.kind;
  kind.addEventListener('change', () => { st.kind = kind.value; st.value = ''; drawValue(); });
  const minutes = h('input', { type: 'number', id: 'trace-min', min: 1, max: 60, value: st.minutes });
  minutes.addEventListener('input', () => { st.minutes = minutes.value; });
  drawValue();
  const start = h('button', { type: 'submit' }, 'Start the trace');
  const clear = h('button', { type: 'button', class: 'secondary', on: { click: () => change('DELETE') } }, 'End and clear');
  const form = h('form', { class: 'cdr-filters', on: { submit: ev => { ev.preventDefault(); change('POST'); } } },
    field('What to trace', 'trace-kind', kind), value, field('Minutes', 'trace-min', minutes), h('div', { class: 'cdr-actions' }, start, ' ', clear));

  async function change(method) {
    msg.replaceChildren();
    const body = { filter: st.kind, value: st.value, minutes: Number(st.minutes) };
    const why = method === 'POST' ? traceProblem(body.filter, body.value, body.minutes) : '';
    if (why) { msg.replaceChildren(notice('error', why)); return; }
    start.disabled = clear.disabled = true;
    const r = await ctx.api(method, '/v1/trace', {}, method === 'POST' ? body : undefined);
    if (my !== ctx.state.epoch) return;
    if (r.status !== 200 && r.status !== 204) msg.replaceChildren(notice('error', errorText(r.status, r.body)));
    await load();
  }

  async function load() {
    const n = ++seq;
    const r = await ctx.api('GET', '/v1/trace', {});
    if (my !== ctx.state.epoch || n !== seq) return;
    if (r.status !== 200 || !r.body) {
      status.textContent = '';
      start.disabled = clear.disabled = r.status === 404;
      list.replaceChildren(notice('error', errorText(r.status, r.body)));
      shown = '';
      return;
    }
    const s = r.body;
    start.disabled = s.running === true;
    clear.disabled = !s.filter;
    status.textContent = traceStatus(s, Date.now());
    const out = traceLeftOut(s);
    left.replaceChildren(...(out ? [notice('notice warn', out)] : []));
    const calls = listOf(s.calls).filter(c => c && typeof c === 'object');
    const now = JSON.stringify([calls, s.running, Boolean(s.filter)]);
    if (now === shown) return;
    shown = now;
    const focused = document.activeElement && document.activeElement.getAttribute('data-call');
    list.replaceChildren(table(['First message', 'Calling', 'Called', 'Messages', 'Last answer', 'Call-ID'], calls.map(c => {
      const id = plain(c.id, 24);
      const open = () => openCall(ctx, id, () => list.querySelector(`[data-call="${CSS.escape(id)}"]`), msg);
      return h('tr', { class: 'cdr-row', tabindex: '0', 'data-call': id, 'aria-label': `Messages of the call of ${plain(c.caller, 64) || 'unknown'} to ${plain(c.called, 64) || 'unknown'}`, on: { click: open, keydown: ev => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); open(); } } } },
        h('td', null, formatTime(c.start)), h('td', null, plain(c.caller, 64) || '—'), h('td', null, plain(c.called, 64) || '—'), h('td', null, plain(c.messages)), h('td', null, plain(c.last_status) || '—'), h('td', null, plain(c.call_id, 256)));
    }), s.running ? 'No call has been caught yet. Make the call now.' : 'No call was caught.'));
    if (!s.filter) list.replaceChildren();
    if (focused) { const row = list.querySelector(`[data-call="${CSS.escape(focused)}"]`); if (row) row.focus(); }
  }

  function schedule() {
    clearTimeout(timer);
    timer = setTimeout(async () => {
      if (my !== ctx.state.epoch) return; // another page was drawn: this one ends here
      if (!document.hidden) await load();
      if (my === ctx.state.epoch) schedule();
    }, REFRESH_MS);
  }

  ctx.shell('trace', [h('h1', null, 'SIP trace'), msg,
    place ? h('div', { class: 'notice warn', role: 'status' }, h('p', null, `This node is the standby and handles no calls: a trace catches calls on the active node only${place.address ? ` (${place.address})` : ''}.`)) : null,
    h('h2', null, 'Start a trace'),
    h('p', null, 'A trace catches the calls that start while it runs. It is kept in memory on this node only, and is gone when it is cleared, when its service restarts, or when a new one is started. Keys, the caller\'s location and other bodies are left out. Starting a trace and opening a call are written to the audit log.'),
    form, h('h2', null, 'Calls'), status, left, list]);
  my = ctx.state.epoch; // the page was mounted: this is its epoch
  await load();
  schedule();
}
