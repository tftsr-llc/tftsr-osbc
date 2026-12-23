// SPDX-License-Identifier: AGPL-3.0-only
// Alerts and metrics: where the SBC sends alarms and metrics (the channels file): OpenTelemetry for Grafana and Elastic, InfluxDB, syslog, webhooks and SNMPv3.
// The page writes the file through the service, which builds the channels as it will at its start before anything is written; a restart of the service
// puts the new file to use. Tokens, passwords and keys are files uploaded here and kept on the SBC: they are never shown again.
import { h, download } from './dom.js';
import { bytesToBase64, CHANNEL_TYPES, channelFields, newChannel, cleanChannel, channelFileName, channelFileState, uploadTarget, listOf, errorText, plain } from './lib.js';

const SEVERITIES = ['', 'critical', 'major', 'minor', 'warning', 'info'];
const draft = { doc: null, files: new Map(), saved: false, dirty: false, msg: new Map() };

const notice = (kind, text) => h('p', { class: kind, role: kind === 'error' ? 'alert' : 'status' }, text);

async function load(ctx) {
  const my = ctx.state.epoch;
  const [c, f] = await Promise.all([ctx.api('GET', '/v1/channels', {}), ctx.api('GET', '/v1/files', {})]);
  if (my !== ctx.state.epoch) return null;
  if (c.status !== 200 || !c.body) return errorText(c.status, c.body);
  draft.doc = { heartbeat_seconds: c.body.heartbeat_seconds || 0, channels: listOf(c.body.channels).map(x => ({ ...x })) };
  draft.files = new Map(f.status === 200 && f.body ? listOf(f.body.files).filter(x => x.area === 'channels').map(x => [`/etc/osbc-api/${x.name}`, x]) : []);
  draft.dirty = false;
  return null;
}

export async function channelsView(ctx) {
  const my = ctx.state.epoch;
  if (draft.doc === null) {
    const err = await load(ctx);
    if (my !== ctx.state.epoch) return;
    if (err) { ctx.shell('channels', [h('h1', null, 'Alerts and metrics'), notice('error', err)]); return; }
  }
  const msg = h('div');
  const body = h('div');
  const redraw = () => { const y = window.scrollY; body.replaceChildren(...draw(ctx, msg, redraw)); window.scrollTo(0, y); };
  redraw();
  ctx.shell('channels', [h('h1', null, 'Alerts and metrics'), intro(ctx), msg, body]);
}

function intro(ctx) {
  const url = `${location.origin}/v1/metrics`;
  return h('div', { class: 'notice' },
    h('p', null, 'Metrics can be pulled or pushed. ', h('strong', null, 'Pull: '), `Prometheus scrapes ${url} with a viewer API token (Users and tokens), and the Grafana dashboards in docs/grafana read them. `, h('strong', null, 'Push: '), 'the channels below send alarms, and optionally the same metrics, to OpenTelemetry (a collector that exports to Grafana, Elastic/ECK, Loki, Tempo or anything else), InfluxDB, syslog, a webhook or an SNMPv3 receiver.'),
    h('p', { class: 'help' }, 'Saving checks every channel the way the service will build it (files exist, addresses are https, certificates are read) and writes the file. The service reads it when it restarts: use the button after saving. It is away for a few seconds; calls are not affected.'));
}

function draw(ctx, msg, redraw) {
  const doc = draft.doc;
  const out = [];
  const hb = h('input', { type: 'text', id: 'hb', inputmode: 'numeric', autocomplete: 'off', placeholder: 'for example 300', value: doc.heartbeat_seconds ? String(doc.heartbeat_seconds) : '', on: { input: ev => { doc.heartbeat_seconds = Number(ev.target.value.trim()) || 0; draft.dirty = true; } } });
  out.push(h('div', { class: 'field' }, h('label', { for: 'hb' }, 'Heartbeat (seconds)'), h('p', { class: 'help' }, 'Every channel is sent a small "still alive" message this often (30 to 86400), so the receiving end can alarm when the SBC goes silent. Empty or 0 sends none. A channel may set its own.'), hb));
  doc.channels.forEach((ch, i) => out.push(channelCard(ctx, ch, i, redraw)));
  const sel = h('select', { id: 'addtype', 'aria-label': 'Type of the new channel' }, CHANNEL_TYPES.map(t => h('option', { value: t.id }, t.title)));
  out.push(h('div', { class: 'toolbar' }, sel, h('button', { type: 'button', class: 'secondary', on: { click: () => { const c = newChannel(sel.value, doc.channels); doc.channels = [...doc.channels, c]; draft.dirty = true; draft.open = c.name; redraw(); } } }, 'Add a channel')));
  const save = h('button', {
    type: 'button', on: {
      click: async () => {
        msg.replaceChildren();
        save.disabled = true;
        const payload = { channels: doc.channels.map(cleanChannel) };
        if (doc.heartbeat_seconds) payload.heartbeat_seconds = doc.heartbeat_seconds;
        const r = await ctx.api('PUT', '/v1/channels', {}, payload);
        save.disabled = false;
        if (r.status === 204 || r.status === 200) { draft.saved = true; draft.dirty = false; msg.replaceChildren(restartNotice(ctx, msg)); } else msg.replaceChildren(notice('error', errorText(r.status, r.body)));
      },
    },
  }, 'Save the channels');
  out.push(h('div', { class: 'toolbar' }, save, h('button', { type: 'button', class: 'secondary', on: { click: () => { draft.doc = null; draft.saved = false; ctx.redraw(); } } }, 'Start again from what is on the SBC')));
  return out;
}

function restartNotice(ctx, msg) {
  const btn = h('button', {
    type: 'button', on: {
      click: async () => {
        btn.disabled = true;
        const r = await ctx.api('POST', '/v1/channels/restart', {});
        if (r.status !== 204 && r.status !== 200) { btn.disabled = false; msg.replaceChildren(notice('error', errorText(r.status, r.body))); return; }
        msg.replaceChildren(notice('good', 'The service is restarting. This page reconnects by itself; if it asks you to log in again, do.'));
        for (let n = 0; n < 40; n++) {
          await new Promise(res => setTimeout(res, 1500));
          const c = await ctx.api('GET', '/v1/channels', {});
          if (c.status === 200) { msg.replaceChildren(notice('good', 'The service is back and reads the new channels.')); return; }
          if (c.status === 401) return;
        }
        msg.replaceChildren(notice('error', 'The service has not come back yet: look at the Dashboard, and at the service\'s journal if it stays away.'));
      },
    },
  }, 'Restart the service now');
  return h('div', { class: 'notice warn' }, h('p', null, 'Saved on the SBC. The service reads the channels file when it starts, so the new channels are used after a restart.'), btn);
}

function channelCard(ctx, ch, i, redraw) {
  const doc = draft.doc;
  const set = (k, v) => { ch[k] = v; draft.dirty = true; };
  const typeSel = h('select', { id: `ct${i}`, on: { change: ev => { ch.type = ev.target.value; draft.dirty = true; redraw(); } } }, CHANNEL_TYPES.map(t => h('option', { value: t.id }, t.title)));
  typeSel.value = ch.type;
  const name = h('input', { type: 'text', id: `cn${i}`, autocomplete: 'off', spellcheck: 'false', value: ch.name || '', on: { input: ev => set('name', ev.target.value) } });
  const sev = h('select', { id: `cs${i}` }, SEVERITIES.map(s => h('option', { value: s }, s === '' ? '(all alarms)' : s)));
  sev.value = ch.min_severity || '';
  sev.addEventListener('change', () => set('min_severity', sev.value));
  const fields = channelFields(ch.type).map((f, k) => fieldFor(ctx, ch, f, `${i}_${k}`, set, redraw));
  const remove = h('button', { type: 'button', class: 'secondary', on: { click: () => { doc.channels = doc.channels.filter((_, j) => j !== i); draft.dirty = true; redraw(); } } }, 'Remove this channel');
  return h('details', { class: 'item', open: draft.open === undefined || draft.open === ch.name || doc.channels.length <= 3 },
    h('summary', null, `${plain(ch.name || '(unnamed)', 40)}: ${plain((CHANNEL_TYPES.find(t => t.id === ch.type) || { title: ch.type }).title, 70)}`),
    h('div', { class: 'group' },
      h('div', { class: 'field' }, h('label', { for: `ct${i}` }, 'Type'), typeSel),
      h('div', { class: 'field' }, h('label', { for: `cn${i}` }, 'Name'), h('p', { class: 'help' }, 'Lower case letter first, then lower case letters, digits, "_" or "-", at most 32 characters. Must be unique.'), name),
      h('div', { class: 'field' }, h('label', { for: `cs${i}` }, 'Send alarms of this severity and worse'), h('p', { class: 'help' }, 'The least severe alarm this channel gets. All alarms is the default.'), sev),
      ...fields),
    ch.type === 'snmpv3' ? mibButton(ctx, ch) : null,
    remove);
}

// The MIB module of the notifications, as the saved channel of this name sends them (a channel may have an enterprise of its own).
function mibButton(ctx, ch) {
  const note = h('div');
  const get = async () => {
    note.replaceChildren();
    const own = String(ch.enterprise || '').trim() !== '';
    const r = await ctx.api('GET', '/v1/mibs/{name}', { name: 'OSBC-ALARM-MIB' }, undefined, own ? { channel: String(ch.name || '').trim() } : undefined, true);
    if (r.status === 200 && typeof r.body === 'string') download('OSBC-ALARM-MIB.txt', r.body, 'text/plain');
    else note.replaceChildren(notice('error', r.status === 404 ? 'Save the channel first: the MIB is made for the enterprise OID of the saved channel.' : errorText(r.status, null)));
  };
  return h('div', { class: 'field' }, h('p', { class: 'help' }, 'The MIB tells the monitoring system what the notifications mean. Load it there.'),
    h('button', { type: 'button', class: 'secondary', on: { click: get } }, 'Download the MIB'), note);
}

function fieldFor(ctx, ch, f, id, set, redraw) {
  const label = h('label', { for: `cf${id}` }, f.label);
  const help = h('p', { class: 'help' }, f.help);
  if (f.kind === 'select') {
    const sel = h('select', { id: `cf${id}` }, ['', ...f.choices].map(c => h('option', { value: c }, c === '' ? '(default)' : c)));
    sel.value = ch[f.key] || '';
    sel.addEventListener('change', () => set(f.key, sel.value));
    return h('div', { class: 'field' }, label, help, sel);
  }
  const input = h('input', { type: 'text', id: `cf${id}`, autocomplete: 'off', spellcheck: 'false', placeholder: f.placeholder || null, inputmode: f.kind === 'int' ? 'numeric' : null, value: ch[f.key] === undefined || ch[f.key] === null ? '' : String(ch[f.key]), on: { input: ev => set(f.key, ev.target.value) } });
  if (f.kind !== 'file') return h('div', { class: 'field' }, label, help, input);
  const out = h('div', { class: 'filewidget' });
  const state = () => {
    const st = channelFileState(input.value, f.fileKind, draft.files);
    const m = draft.msg.get(`${id}`);
    return [st ? h('p', { class: `filestate ${st.level}` }, st.text) : null, m ? notice(m.kind, m.text) : null].filter(Boolean);
  };
  const finish = (kind, text) => { draft.msg.set(`${id}`, { kind, text }); out.replaceChildren(...drawFile()); };
  const spec = { area: 'channels', kind: f.fileKind };
  const send = async (t, file) => {
    const buf = new Uint8Array(await file.arrayBuffer());
    const r = await ctx.api('PUT', '/v1/files/{area}/{name}', { area: t.area, name: t.name }, { content: bytesToBase64(buf) });
    if (r.status !== 204 && r.status !== 200) { finish('error', errorText(r.status, r.body)); return; }
    input.value = t.path;
    set(f.key, t.path);
    const l = await ctx.api('GET', '/v1/files', {});
    if (l.status === 200 && l.body) draft.files = new Map(listOf(l.body.files).filter(x => x.area === 'channels').map(x => [`/etc/osbc-api/${x.name}`, x]));
    finish('good', `Uploaded to ${t.path}. Save the channels to use it.`);
  };
  const pick = h('input', {
    type: 'file', class: 'hidden', 'aria-label': `File for ${f.label}`, on: {
      change: async ev => {
        const file = ev.target.files[0];
        ev.target.value = '';
        if (!file) return;
        if (file.size > 65536) { finish('error', 'The file is larger than 64 KiB.'); return; }
        const t = uploadTarget(spec, input.value, file.name, channelFileName(ch.name || ch.type, f.key));
        if (draft.files.has(t.path)) {
          const yes = h('button', { type: 'button', on: { click: () => send(t, file) } }, 'Replace it');
          out.replaceChildren(h('div', { class: 'notice warn' }, h('p', null, `${t.path} is already on this host. Uploading replaces it.`), yes), ...state());
          return;
        }
        await send(t, file);
      },
    },
  });
  const drawFile = () => [h('div', { class: 'toolbar' }, h('button', { type: 'button', class: 'secondary', on: { click: () => pick.click() } }, f.fileKind === 'key' ? 'Upload the key…' : f.fileKind === 'certificate' ? 'Upload the certificate…' : 'Upload the file…'), pick), ...state()];
  out.replaceChildren(...drawFile());
  return h('div', { class: 'field' }, label, help, input, out);
}

export function leaveChannels() {
  draft.doc = null;
  draft.saved = false;
  draft.msg = new Map();
  draft.open = undefined;
}
