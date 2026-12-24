// SPDX-License-Identifier: AGPL-3.0-only
// Support bundle (docs/SUPPORT-BUNDLE.md): shows what an encrypted bundle holds, has the helper of this node make one, and downloads it. The page cannot open a bundle.
import { h, table, download } from './dom.js';
import { SUPPORT_HOURS, supportRequest, supportBusy, supportStatus, supportRefused, supportNode, supportNotes, errorText, listOf, plain, formatBytes } from './lib.js';

const REFRESH_MS = 2000;
const form = { hours: '2', until: '', call_id: '', what: '', when: '', expected: '' }; // stays while the page is left and opened again
const notice = (kind, text) => h('p', { class: kind, role: kind === 'error' ? 'alert' : 'status' }, text);

function input(tag, name, label, attrs) {
  const id = `sup-${name}`;
  const el = h(tag, { id, ...attrs });
  el.value = form[name];
  el.addEventListener('input', () => { form[name] = el.value; });
  return h('div', { class: 'field' }, h('label', { for: id }, label), el);
}

export async function supportView(ctx) {
  let my = ctx.state.epoch;
  const first = await ctx.api('GET', '/v1/support/bundle', {});
  if (my !== ctx.state.epoch) return;
  if (first.status !== 200 || !first.body) {
    ctx.shell('support', [h('h1', null, 'Support bundle'), notice('error', first.status === 404 ? 'This host has no helper for support bundles.' : errorText(first.status, first.body))]);
    return;
  }
  let cur = first.body;
  let timer = 0;
  const msg = h('div');
  const state = h('p', { role: 'status' });
  const sum = h('p');
  const warn = h('div');
  const notes = h('div');

  const make = h('button', { type: 'submit' }, 'Make the bundle');
  const get = h('button', { type: 'button', on: { click: fetchFile } }, 'Download');
  const del = h('button', { type: 'button', class: 'secondary', on: { click: () => send('DELETE') } }, 'Delete');
  const hours = h('select', { id: 'sup-hours' }, SUPPORT_HOURS.map(([v, t]) => h('option', { value: String(v) }, t)));
  hours.value = form.hours;
  hours.addEventListener('change', () => { form.hours = hours.value; });
  const f = h('form', { class: 'panel wide', on: { submit: ev => { ev.preventDefault(); send('POST'); } } },
    h('div', { class: 'field' }, h('label', { for: 'sup-hours' }, 'Logs and call records of'), hours),
    input('input', 'until', 'until (your local time; empty: now)', { type: 'datetime-local' }),
    input('input', 'call_id', 'Call-ID of a call that failed (optional)', { type: 'text', autocomplete: 'off', spellcheck: 'false' }),
    input('textarea', 'what', 'What happened', { rows: 4 }), input('input', 'when', 'When, with the time zone', { type: 'text', autocomplete: 'off' }), input('textarea', 'expected', 'What you expected', { rows: 3 }),
    h('p', null, h('strong', null, 'A bundle holds telephone numbers and locations of callers.'), ' It is encrypted: only the support of the maker can open it, not even this SBC. A new bundle takes the place of the one before.'), make);

  function draw() {
    const st = cur.status || {};
    const busy = supportBusy(st);
    state.textContent = supportStatus(st, cur.contents);
    make.disabled = busy;
    get.hidden = del.hidden = st.state !== 'done';
    get.textContent = `Download (${formatBytes(st.size)})`;
    sum.textContent = st.state === 'done' ? `SHA-256 of the file: ${plain(st.sha256, 64)}` : '';
    const refused = supportRefused(cur);
    warn.replaceChildren(...(refused ? [notice('error', refused)] : []), ...(cur.test_key || st.state === 'done' && st.test_key ? [notice('error', 'This is a test or development build: anybody can open its bundles. Do not send one with data of real callers.')] : []));
    const lines = st.state === 'done' ? supportNotes(st, cur.contents) : [];
    notes.replaceChildren(...(lines.length ? [h('p', null, 'What is missing or was cut:'), h('ul', null, lines.map(l => h('li', null, l)))] : []));
  }

  async function load() {
    const r = await ctx.api('GET', '/v1/support/bundle', {});
    if (my !== ctx.state.epoch) return;
    if (r.status === 200 && r.body) { cur = r.body; draw(); } else msg.replaceChildren(notice('error', errorText(r.status, r.body)));
  }

  function poll() {
    clearTimeout(timer);
    timer = setTimeout(async () => {
      if (my !== ctx.state.epoch) return; // another page was drawn: this one ends here
      if (!document.hidden) await load();
      if (my === ctx.state.epoch) poll();
    }, REFRESH_MS);
  }

  async function send(method) {
    msg.replaceChildren();
    const q = method === 'POST' ? supportRequest(form, Date.now()) : {};
    if (q.error) { msg.replaceChildren(notice('error', q.error)); return; }
    make.disabled = true;
    const r = await ctx.api(method, '/v1/support/bundle', {}, q.body);
    if (my !== ctx.state.epoch) return;
    if (r.status !== 200) msg.replaceChildren(notice('error', errorText(r.status, r.body)));
    await load();
  }

  async function fetchFile() {
    get.disabled = true;
    msg.replaceChildren(notice('notice', 'The file is being fetched. The SBC sends it slowly, so that calls are not disturbed.'));
    const name = plain(cur.status.name, 100);
    const r = await ctx.api('GET', '/v1/support/bundle/download', {}, undefined, undefined, 'file');
    if (my !== ctx.state.epoch) return;
    get.disabled = false;
    if (r.status !== 200 || !r.body) { msg.replaceChildren(notice('error', r.status === 200 ? 'The download was cut off. Try again.' : errorText(r.status, r.body))); return; }
    msg.replaceChildren();
    download(/^osbc-support-[0-9a-f-]+\.osbcsup$/.test(name) ? name : 'osbc-support.osbcsup', r.body, 'application/octet-stream');
  }

  ctx.shell('support', [h('h1', null, 'Support bundle'),
    h('p', null, 'One encrypted file with what the support of the maker needs to find a fault. ', supportNode(cur)), msg,
    h('h2', null, 'The bundle of this node'), state, warn, sum, h('p', null, get, ' ', del), notes,
    h('h2', null, 'Make a bundle'), f,
    h('h2', null, 'What it holds'),
    table(['Part', 'What it holds', 'Data of callers', 'At most'], listOf(cur.contents).map(p => h('tr', null, h('td', null, plain(p.title, 80)), h('td', { class: 'wrap' }, plain(p.holds, 400)), h('td', null, p.callers === true ? 'yes' : 'no'), h('td', null, formatBytes(p.max_bytes)))), 'The list cannot be shown.'),
    h('p', null, `Never in it: ${listOf(cur.never_in).map(x => plain(x, 200)).join(', ')}.`)]);
  my = ctx.state.epoch; // the page was mounted: this is its epoch
  draw();
  poll();
}
