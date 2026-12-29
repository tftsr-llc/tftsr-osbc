// SPDX-License-Identifier: AGPL-3.0-only
// The configuration pages: edit the candidate with a form made from the schema the service gives, review the diff, commit (with a confirmation window), the
// history with roll back, export and import. The service checks every candidate; the page only helps to write one.
import { h, warningNotices, table, download } from './dom.js';
import { mibButtons } from './mibs.js';
import { PREFILL_EXAMPLES } from './preview.js';
import { commitWarning, addsAPair, blankFor, getAt, setAt, removeAt, prune, parseScalar, diffClass, secondsLeft, titleOf, listOf, errorText, formatTime, startValue, newItem, placeholderOf, isOpen, toggleOpen, plain, bytesToBase64, schemaKey, fileField, uploadTarget, uploadedText, certStatus, hiddenField, fieldVisible, listedPath, pruneFence, hostIdentity, parentChoices, nicChoices, referenceField, referenceNames, referenceOptions, bmcNetworkRead, freezeNote, LIFT_PHRASE, cutPhrase, impactLines, textLines } from './lib.js';

const TABS = [['edit', 'Edit'], ['review', 'Review and commit'], ['history', 'History'], ['transfer', 'Export and import']];

// The state of the page lives here between redraws; a visit to another page ends it.
const page = { tab: 'edit', draft: null, schema: null, revision: 0, present: false, fresh: false, dirty: false, invalid: new Set(), uid: 0, raw: false, open: new Set(), files: null, hostLinks: null, fileMsg: new Map(), warning: '', redraw: () => {} };

const can = (state, p) => listOf(state.me.permissions).includes(p);

function notice(kind, text) {
  return h('p', { class: kind, role: kind === 'error' ? 'alert' : 'status' }, text);
}

// ---- the form

function label(text, id) {
  return h('label', { for: id }, text);
}

// The fields that name a trunk or a rule are drawn again from the draft whenever something is edited, so a trunk or rule added, renamed or removed is there at once.
const refRedraws = new Set();
function refreshRefs() {
  for (const f of [...refRedraws]) { if (!f.el.isConnected) refRedraws.delete(f); else f.draw(); }
}

function scalarInput(ctx, node, path, value, editable, meta, parent) {
  const id = `f${++page.uid}`;
  const skey = schemaKey(path);
  const setValue = v => { page.draft = setAt(page.draft, path, v); page.dirty = true; refreshRefs(); };
  if (node.kind === 'string' && skey === 'lost.default_trunk') return referenceSelect(path, editable, meta, id, setValue, referenceField(skey));
  if (node.kind === 'boolean') {
    return h('div', { class: 'field check' }, h('input', { type: 'checkbox', id, checked: value === true, disabled: !editable, on: { change: ev => setValue(ev.target.checked) } }), label(titleOf(path[path.length - 1]), id), helpLine(meta));
  }
  if (meta && Array.isArray(meta.choices) && meta.choices.length && node.kind === 'string') return choiceInput(path, value, editable, meta, id, setValue);
  // the name of an ethernet link is one of the host's NICs; the link a VLAN runs on is one of the other links of the configuration
  if (node.kind === 'string' && skey === 'interfaces[].name' && parent && parent.kind === 'ethernet' && page.hostLinks) {
    return choiceInput(path, value, editable, { help: meta && meta.help, choices: nicChoices(page.hostLinks, value) }, id, setValue);
  }
  if (node.kind === 'string' && skey === 'trunks[].media_address') {
    const addrs = listOf(page.draft && page.draft.rtpengine && page.draft.rtpengine.media_addresses).filter(a => typeof a === 'string' && a !== '');
    if (addrs.length) return choiceInput(path, value, editable, { help: meta && meta.help, choices: addrs }, id, setValue);
  }
  if (node.kind === 'string' && skey === 'interfaces[].parent') {
    return choiceInput(path, value, editable, { help: meta && meta.help, choices: parentChoices(page.draft && page.draft.interfaces, parent && parent.name) }, id, setValue);
  }
  const err = h('span', { class: 'fielderr', role: 'alert' }, '');
  const key = path.join('.');
  const shown = node.kind === 'any' ? JSON.stringify(value ?? null) : value ?? '';
  const input = node.kind === 'any'
    ? h('textarea', { id, rows: 3, spellcheck: 'false', disabled: !editable })
    : h('input', { type: 'text', id, autocomplete: 'off', spellcheck: 'false', disabled: !editable, placeholder: placeholderOf(meta) || null, inputmode: node.kind === 'integer' || node.kind === 'number' ? 'numeric' : null });
  input.value = String(shown);
  const spec = node.kind === 'string' ? fileField(skey) : null;
  const extra = [];
  if (spec && can(ctx.state, 'files.manage') && editable) extra.push(fileWidget(ctx, spec, path, input, setValue));
  else if (spec) extra.push(fileNote(spec, () => input.value));
  if (skey === 'ha.fence.system_guid' || skey === 'ha.fence.system_uuid') {
    const idn = hostIdentity(parent && parent.method);
    if (idn && (skey === 'ha.fence.system_guid') === (idn.field === 'guid')) extra.push(guidWidget(ctx, idn, path, input));
  }
  input.addEventListener('input', () => {
    const r = parseScalar(node, input.value);
    if (!r.ok && !(input.value.trim() === '' && node.kind !== 'any')) {
      page.invalid.add(key);
      err.textContent = node.kind === 'any' ? 'Not valid JSON.' : 'Not a number.';
      return;
    }
    page.invalid.delete(key);
    err.textContent = '';
    setValue(r.ok ? r.value : node.kind === 'string' ? '' : null); // an emptied number is nothing, not a zero (a field that may be left out is then left out)
  });
  return h('div', { class: 'field' }, label(titleOf(path[path.length - 1]), id), helpLine(meta), input, err, ...extra);
}


// ---- what the host has: the files the page can upload, and its network links

async function loadExtras(ctx) {
  page.files = null;
  page.hostLinks = null;
  const my = ctx.state.epoch;
  const [f, l] = await Promise.all([
    can(ctx.state, 'files.manage') ? ctx.api('GET', '/v1/files', {}) : Promise.resolve(null),
    can(ctx.state, 'config.read') ? ctx.api('GET', '/v1/host/interfaces', {}) : Promise.resolve(null),
  ]);
  if (my !== ctx.state.epoch) return;
  if (f && f.status === 200 && f.body) page.files = new Map(listOf(f.body.files).filter(x => listedPath(x)).map(x => [listedPath(x), x]));
  if (l && l.status === 200 && l.body) page.hostLinks = listOf(l.body.interfaces);
}

// Under a file field: what the host has by that name (for a certificate, until when it is valid).
function fileState(spec, value) {
  if (typeof value !== 'string' || value === '') return null;
  if (!page.files) return null;
  const info = page.files.get(value);
  if (!info) return { level: 'warn', text: 'no file of that name is on this host yet' };
  if (info.waiting) return { level: 'warn', text: 'a new file of this name is kept aside until the other file of its pair is uploaded too' };
  if (spec.kind === 'certificate') {
    const c = certStatus(info, Date.now());
    return { level: c.level, text: `${plain(info.subject || info.name, 80)}: ${c.text}` };
  }
  return { level: 'ok', text: `${spec.kind === 'key' ? 'a private key' : 'a credential'} is on this host (${info.size} bytes; its content is never shown)` };
}

function fileNote(spec, current) {
  const st = fileState(spec, current());
  return st ? h('p', { class: `filestate ${st.level}` }, st.text) : null;
}

// The upload button of a file field: the file is sent to the host (a root helper checks that it is what its name says and puts it in the right folder with the right mode), and the field then holds its path.
function fileWidget(ctx, spec, path, input, setValue) {
  const key = path.join('.');
  const out = h('div', { class: 'filewidget' });
  const note = () => {
    const kids = [];
    const st = fileState(spec, input.value);
    if (st) kids.push(h('p', { class: `filestate ${st.level}` }, st.text));
    const m = page.fileMsg.get(key);
    if (m) kids.push(h('p', { class: m.kind, role: m.kind === 'error' ? 'alert' : 'status' }, m.text));
    return kids;
  };
  const finish = (kind, text) => { page.fileMsg.set(key, { kind, text }); out.replaceChildren(...draw()); };
  const send = async (t, file) => {
    const buf = new Uint8Array(await file.arrayBuffer());
    const r = await ctx.api('PUT', '/v1/files/{area}/{name}', { area: t.area, name: t.name }, { content: bytesToBase64(buf) });
    if (r.status !== 204 && r.status !== 200) { finish('error', errorText(r.status, r.body)); return; }
    input.value = t.path;
    setValue(t.path);
    await loadExtras(ctx);
    const said = uploadedText(t.path, r.body);
    finish(said.kind === 'warn' ? 'filestate warn' : said.kind, said.text);
  };
  const pick = h('input', { type: 'file', class: 'hidden', 'aria-label': `File for ${titleOf(path[path.length - 1])}`, on: {
    change: async ev => {
      const file = ev.target.files[0];
      ev.target.value = '';
      if (!file) return;
      if (file.size > 65536) { finish('error', 'The file is larger than 64 KiB: a certificate chain, key or credential is smaller than that.'); return; }
      const t = uploadTarget(spec, input.value, file.name);
      const existing = page.files && page.files.get(t.path);
      if (existing || (!page.files && t.path === input.value)) {
        page.fileMsg.delete(key);
        const yes = h('button', { type: 'button', on: { click: () => send(t, file) } }, 'Replace it');
        const same = t.path === input.value;
        out.replaceChildren(h('div', { class: 'notice warn' }, h('p', null, same
          ? `${t.path} is the file this configuration already names, and it may be in use now. Uploading replaces it at once; the services that read it take the new one at their next restart or reload. A certificate and a key that the signalling service uses are put in place together, when both have come.`
          : `A file named ${t.path} is already on this host and may be used by something else. Uploading replaces it.`), yes), ...note());
        return;
      }
      await send(t, file);
    },
  } });
  const draw = () => [h('div', { class: 'toolbar' }, h('button', { type: 'button', class: 'secondary', on: { click: () => pick.click() } }, spec.kind === 'secret' ? 'Upload the credential file…' : spec.kind === 'key' ? 'Upload the private key…' : 'Upload the certificate…'), pick), ...note()];
  out.replaceChildren(...draw());
  return out;
}

// Under the peer's system GUID (ipmi) or system UUID (redfish, proxmox): this node's own, to be put in the other node's configuration. For ipmi a second button
// reads the GUID of the BMC at the address of the form over the network, which is the peer's: the way that works on a virtual machine whose guest cannot read
// its own BMC.
function guidWidget(ctx, idn, path, input) {
  const out = h('div', { class: 'filewidget' });
  if (!can(ctx.state, 'files.manage')) return out;
  const toolbar = h('div', { class: 'toolbar' });
  const result = h('div');
  const show = (r, lead, help, fill) => {
    if (r.status !== 200 || !r.body) { result.replaceChildren(h('p', { class: 'error', role: 'alert' }, errorText(r.status, r.body))); return; }
    const g = plain(String(r.body[idn.field]), 40);
    const note = h('span');
    const copy = h('button', { type: 'button', class: 'secondary', on: { click: async () => { try { await navigator.clipboard.writeText(g); note.textContent = ' Copied.'; } catch { note.textContent = ' Select it and copy it by hand.'; } } } }, 'Copy');
    const use = fill ? h('button', { type: 'button', class: 'secondary', on: { click: () => { input.value = g; input.dispatchEvent(new Event('input')); note.textContent = ' Put in the field.'; } } }, 'Use it in the field') : null;
    result.replaceChildren(h('p', { class: 'filestate ok' }, lead, h('code', null, g), ' ', copy, ' ', use, note), h('p', { class: 'help' }, help));
  };
  const btn = h('button', {
    type: 'button', class: 'secondary', on: {
      click: async () => {
        btn.disabled = true;
        const r = await ctx.api('GET', idn.path, {});
        btn.disabled = false;
        show(r, idn.shown, idn.help, false);
      },
    },
  }, idn.button);
  toolbar.append(btn);
  if (idn.field === 'guid') {
    const net = h('button', {
      type: 'button', class: 'secondary', on: {
        click: async () => {
          const want = bmcNetworkRead(getAt(page.draft, path.slice(0, -1)));
          if (!want.ok) { result.replaceChildren(h('p', { class: 'error', role: 'alert' }, want.reason)); return; }
          net.disabled = true;
          const r = await ctx.api('POST', '/v1/host/bmc-guid-network', {}, want.body);
          net.disabled = false;
          show(r, `The system GUID of the BMC at ${plain(want.body.address, 64)}: `, 'Read over the network with the address, user, cipher suite and credential file of this form. Check it is the PEER\'s BMC, then put it in the field.', true);
        },
      },
    }, 'Read the GUID from the BMC address');
    toolbar.append(net);
  }
  out.append(toolbar, result);
  return out;
}

// What a field is for, in the words the service gives.
function helpLine(f) {
  return f && typeof f.help === 'string' && f.help ? h('p', { class: 'help' }, plain(f.help, 700)) : null;
}

// A field that names one trunk or rule: a list of the ones configured in the draft now. A name that is not configured (renamed or removed) stays, marked so.
function referenceSelect(path, editable, f, id, setValue, ref) {
  const sel = h('select', { id, disabled: !editable });
  const draw = () => {
    const cur = getAt(page.draft, path);
    const opts = referenceOptions(referenceNames(page.draft, ref.source), cur);
    sel.replaceChildren(h('option', { value: '' }, '(not set)'), ...opts.map(o => h('option', { value: o.value }, o.known ? plain(o.value, 60) : `${plain(o.value, 60)} (not configured)`)));
    sel.value = typeof cur === 'string' ? cur : '';
  };
  draw();
  sel.addEventListener('change', () => setValue(sel.value));
  const wrap = h('div', { class: 'field' }, label(titleOf(path[path.length - 1]), id), helpLine(f), sel);
  refRedraws.add({ el: sel, draw });
  return wrap;
}

// A list of trunks, rules or proxy sets: one box for each configured name, ticked when it is in the list; what the list holds that is not configured stays, ticked and marked.
function referenceList(path, editable, f, ref) {
  const grid = h('div', { class: 'pickgrid' });
  const note = h('p', { class: 'help' });
  const draw = () => {
    const have = listOf(getAt(page.draft, path)).filter(v => typeof v === 'string');
    const opts = referenceOptions(referenceNames(page.draft, ref.source), have);
    grid.replaceChildren(...opts.map(o => {
      const id = `f${++page.uid}`;
      return h('div', { class: o.known ? 'field check pick' : 'field check pick unknown' }, h('input', {
        type: 'checkbox', id, checked: have.includes(o.value), disabled: !editable, on: {
          change: ev => {
            const now = new Set(listOf(getAt(page.draft, path)).filter(v => typeof v === 'string'));
            if (ev.target.checked) now.add(o.value); else now.delete(o.value);
            const order = referenceOptions(referenceNames(page.draft, ref.source), [...now]).map(x => x.value);
            page.draft = setAt(page.draft, path, order.filter(x => now.has(x)));
            page.dirty = true;
          },
        },
      }), label(o.known ? plain(o.value, 60) : `${plain(o.value, 60)} (not configured)`, id));
    }));
    const noun = ref.source === 'proxy_sets' ? 'proxy sets' : ref.source;
    note.textContent = opts.length === 0 ? `No ${noun} are configured yet: add one in its own section and it appears here.` : have.length ? '' : `Nothing ticked: no ${noun} are named.`;
  };
  draw();
  refRedraws.add({ el: grid, draw });
  return h('div', { class: 'picks' }, helpLine(f), grid, note);
}

// A field that takes one of a fixed set of values.
function choiceInput(path, value, editable, f, id, setValue) {
  const cur = typeof value === 'string' ? value : '';
  const sel = h('select', { id, disabled: !editable }, [h('option', { value: '' }, cur === '' ? '(not set)' : '(none)'), ...f.choices.map(c => h('option', { value: c }, c)), cur !== '' && !f.choices.includes(cur) ? h('option', { value: cur }, `${plain(cur, 60)} (not a listed value)`) : null]);
  sel.value = cur;
  sel.addEventListener('change', () => {
    setValue(sel.value);
    if (schemaKey(path) === 'ha.fence.method') { // the fields of the old method are not the new one's: they are dropped, not left to be refused
      const at = path.slice(0, -1);
      page.draft = setAt(page.draft, at, pruneFence(getAt(page.draft, at)));
    }
    if (['interfaces[].kind', 'ha.fence.method'].includes(schemaKey(path))) page.redraw();
  });
  return h('div', { class: 'field' }, label(titleOf(path[path.length - 1]), id), helpLine(f), sel);
}

// A list whose entries are picked from a fixed set (the allowed codecs): one box for each, ticked when it is in the list. What the list holds that is not a choice stays, ticked.
function multiChoice(path, value, editable, f, redraw) {
  const have = [...new Set(listOf(value).filter(v => typeof v === 'string'))];
  const all = [...f.choices, ...have.filter(v => !f.choices.includes(v))];
  const boxes = all.map(c => {
    const id = `f${++page.uid}`;
    return h('div', { class: 'field check pick' }, h('input', {
      type: 'checkbox', id, checked: have.includes(c), disabled: !editable, on: {
        change: ev => {
          const now = new Set(listOf(getAt(page.draft, path)).filter(v => typeof v === 'string'));
          if (ev.target.checked) now.add(c); else now.delete(c);
          page.draft = setAt(page.draft, path, all.filter(a => now.has(a)));
          page.dirty = true;
        },
      },
    }), label(plain(c, 60), id));
  });
  return h('div', { class: 'picks' }, helpLine(f), h('div', { class: 'pickgrid' }, boxes), h('p', { class: 'help' }, have.length ? '' : 'Nothing ticked: no limit, every codec the caller offers is allowed.'));
}

function editNode(ctx, node, path, value, editable, redraw, meta, parent) {
  const set = v => { page.draft = setAt(page.draft, path, v); page.dirty = true; redraw(); };
  if (node.kind === 'object') {
    const v = value && typeof value === 'object' && !Array.isArray(value) ? value : {};
    return h('div', { class: 'group' }, (node.fields || []).map(f => fieldRow(ctx, f, [...path, f.name], v[f.name], editable, redraw, v)));
  }
  if (node.kind === 'array') {
    const items = listOf(value);
    const scalarItem = node.item && node.item.kind !== 'object' && node.item.kind !== 'array';
    const rows = items.map((it, i) => {
      const itemMeta = { example: meta && Array.isArray(meta.example) ? meta.example[0] : undefined, choices: undefined };
      const remove = editable ? h('button', { type: 'button', class: 'secondary', on: { click: () => { page.draft = removeAt(page.draft, [...path, i]); page.dirty = true; redraw(); refreshRefs(); } } }, 'Remove') : null;
      if (scalarItem) return h('div', { class: 'row', 'data-key': schemaKey([...path, i]) }, scalarInput(ctx, node.item, [...path, i], it, editable, itemMeta), remove);
      const name = it && typeof it === 'object' && typeof it.name === 'string' && it.name ? ` – ${plain(it.name, 60)}` : '';
      const key = [...path, i].join('.');
      return h('details', { class: 'item', 'data-key': schemaKey([...path, i]), open: isOpen(page.open, key, items.length <= 3), on: { toggle: ev => toggleOpen(page.open, key, ev.target.open) } }, h('summary', null, `${titleOf(path[path.length - 1])} ${i + 1}${name}`), editNode(ctx, node.item, [...path, i], it, editable, redraw, itemMeta), remove);
    });
    const add = editable ? h('button', { type: 'button', class: 'secondary', on: { click: () => { toggleOpen(page.open, [...path, items.length].join('.'), true); set([...items, newItem({ schema: node, example: meta && meta.example }, PREFILL_EXAMPLES)]); refreshRefs(); } } }, 'Add') : null;
    return h('div', { class: 'list' }, rows, add);
  }
  return scalarInput(ctx, node, path, value, editable, meta, parent);
}

// keyed marks a part of the form with its key in the schema, which is how the search of the page finds it.
function keyed(el, skey) {
  if (el && typeof el.setAttribute === 'function') el.setAttribute('data-key', skey);
  return el;
}

function fieldRow(ctx, f, path, value, editable, redraw, parent) {
  const skey = schemaKey(path);
  if (hiddenField(skey) || !fieldVisible(skey, parent)) return null;
  const title = titleOf(f.name);
  const complex = f.schema.kind === 'object' || f.schema.kind === 'array';
  const key = path.join('.');
  const keepOpen = ev => toggleOpen(page.open, key, ev.target.open);
  const ref = f.schema.kind === 'array' ? referenceField(skey) : null;
  if (ref && ref.multi) return h('details', { class: 'section', 'data-key': skey, open: isOpen(page.open, key, true), on: { toggle: keepOpen } }, h('summary', null, title), referenceList(path, editable, f, ref));
  if (f.multi && Array.isArray(f.choices) && f.schema.kind === 'array') return h('details', { class: 'section', 'data-key': skey, open: isOpen(page.open, key, true), on: { toggle: keepOpen } }, h('summary', null, title), multiChoice(path, value, editable, f, redraw));
  if (f.optional && f.schema.kind === 'object') {
    const on = value !== undefined && value !== null;
    const id = `f${++page.uid}`;
    const toggle = h('div', { class: 'field check' }, h('input', {
      type: 'checkbox', id, checked: on, disabled: !editable, on: {
        change: ev => {
          if (ev.target.checked) toggleOpen(page.open, key, true);
          page.draft = ev.target.checked ? setAt(page.draft, path, startValue(f, PREFILL_EXAMPLES)) : removeAt(page.draft, path);
          page.dirty = true;
          redraw();
        },
      },
    }), label(`${title} (off when not ticked)`, id));
    return h('details', { class: 'section', 'data-key': skey, open: isOpen(page.open, key, on), on: { toggle: keepOpen } }, h('summary', null, title), helpLine(f), toggle, on ? editNode(ctx, f.schema, path, value, editable, redraw, f) : null,
      skey === 'snmp' ? mibButtons(ctx, ['OSBC-STATUS-MIB', 'OSBC-ALARM-MIB'], 'The modules (MIBs) for the monitoring system: OSBC-STATUS-MIB for the values it reads, OSBC-ALARM-MIB for the alarms the SBC sends (Alerts and metrics).') : null);
  }
  if (complex) {
    return h('details', { class: 'section', 'data-key': skey, open: isOpen(page.open, key, false), on: { toggle: keepOpen } }, h('summary', null, title, f.optional ? ' (optional)' : ''), helpLine(f), editNode(ctx, f.schema, path, value, editable, redraw, f));
  }
  return keyed(editNode(ctx, f.schema, path, value === undefined ? blankFor(f.schema) : value, editable, redraw, f, parent), skey);
}

// ---- the tabs

async function loadSchemaAndCandidate(ctx) {
  if (!page.schema) {
    const s = await ctx.api('GET', '/v1/config/schema', {});
    if (s.status !== 200 || !s.body) return errorText(s.status, s.body);
    page.schema = s.body;
  }
  const c = await ctx.api('GET', '/v1/config/candidate', {});
  if (c.status !== 200 || !c.body) return errorText(c.status, c.body);
  page.revision = c.body.revision || 0;
  page.present = c.body.present === true;
  if (page.present && c.body.config) page.draft = c.body.config;
  else {
    const r = await ctx.api('GET', '/v1/config', {});
    if (r.status === 404) { page.draft = blankFor(page.schema); page.fresh = true; } // nothing committed yet: a new configuration starts blank
    else if (r.status !== 200 || !r.body || !r.body.config) return errorText(r.status, r.body);
    else { page.draft = r.body.config; page.fresh = false; }
  }
  page.dirty = false;
  page.invalid = new Set();
  return null;
}

async function editTab(ctx, box, banner) {
  const editable = can(ctx.state, 'config.edit');
  if (page.draft === null || !page.schema) {
    const my = ctx.state.epoch;
    const err = await loadSchemaAndCandidate(ctx);
    if (my !== ctx.state.epoch) { page.draft = null; return; }
    if (err) { box.append(notice('error', err)); return; }
  }
  await loadExtras(ctx);
  const msg = h('div');
  const form = h('div');
  const redraw = () => {
    page.uid = 0;
    const y = window.scrollY;
    form.replaceChildren(page.raw ? rawEditor(ctx, editable, redraw) : editNode(ctx, page.schema, [], page.draft, editable, redraw));
    window.scrollTo(0, y); // a form drawn again stays where it was
  };
  page.redraw = redraw;
  redraw();
  const save = h('button', {
    type: 'button', on: {
      click: async () => {
        msg.replaceChildren();
        if (page.invalid.size) { msg.append(notice('error', 'Some fields hold something that is not allowed. Correct them first.')); return; }
        save.disabled = true;
        const r = await ctx.api('PUT', '/v1/config/candidate', {}, { revision: page.revision, config: prune(page.draft, page.schema) });
        save.disabled = false;
        if (r.status === 200 && r.body) {
          page.revision = r.body.revision;
          page.present = true;
          page.dirty = false;
          msg.append(notice('good', `Saved as the candidate (revision ${r.body.revision}). It is not running until you commit it.`), ...warningNotices(r.body.warnings));
        } else msg.append(notice('error', errorText(r.status, r.body)));
      },
    },
  }, 'Save as the candidate');
  const reload = h('button', { type: 'button', class: 'secondary', on: { click: () => { page.draft = null; ctx.redraw(); } } }, 'Start again from the saved candidate');
  const discard = h('button', {
    type: 'button', class: 'secondary', on: {
      click: () => {
        const sure = h('button', {
          type: 'button', on: {
            click: async () => {
              sure.disabled = true;
              const r = await ctx.api('DELETE', '/v1/config/candidate', {}, undefined, { revision: page.revision });
              if (r.status === 204 || r.status === 200) { page.draft = null; ctx.redraw(); } else { sure.disabled = false; msg.replaceChildren(notice('error', errorText(r.status, r.body))); }
            },
          },
        }, 'Discard it');
        msg.replaceChildren(h('div', { class: 'notice warn' }, h('p', null, 'The saved candidate and the changes in the form are thrown away; the form starts again from the running configuration.'), sure, ' ', h('button', { type: 'button', class: 'secondary', on: { click: () => msg.replaceChildren() } }, 'Keep it')));
      },
    },
  }, 'Discard the candidate');
  const mode = h('button', { type: 'button', class: 'secondary', on: { click: () => { page.raw = !page.raw; redraw(); } } }, page.raw ? 'Form' : 'JSON');
  box.append(
    banner,
    h('p', null, page.present ? `The candidate is revision ${page.revision}.` : page.fresh ? 'Nothing has been committed on this SBC yet: this is a new, blank configuration. Fill it in and save it as the candidate, then review and commit it.' : 'There is no candidate yet: what is shown is the running configuration. Saving makes a candidate.'),
    editable ? h('div', { class: 'toolbar' }, save, reload, page.present ? discard : null, mode) : h('p', { class: 'notice' }, 'You may read the configuration but not change it.'),
    msg,
    form,
  );
}

function rawEditor(ctx, editable, redraw) {
  const ta = h('textarea', { rows: 24, spellcheck: 'false', disabled: !editable, 'aria-label': 'The configuration as JSON' });
  ta.value = JSON.stringify(prune(page.draft, page.schema), null, 2);
  const err = h('p', { class: 'error', role: 'alert' }, '');
  err.hidden = true;
  const apply = h('button', {
    type: 'button', class: 'secondary', on: {
      click: () => {
        try {
          const v = JSON.parse(ta.value);
          if (v === null || typeof v !== 'object' || Array.isArray(v)) throw new Error('not an object');
          page.draft = v;
          page.dirty = true;
          page.raw = false;
          redraw();
        } catch { err.hidden = false; err.textContent = 'That is not a JSON object.'; }
      },
    },
  }, 'Use this JSON in the form');
  return h('div', null, err, ta, editable ? apply : null);
}

function diffBlock(text) {
  return h('pre', { class: 'diff', tabindex: '0' }, String(text || '').split('\n').map(l => h('span', { class: `dl ${diffClass(l)}` }, `${l}\n`)));
}

async function reviewTab(ctx, box, banner) {
  const my = ctx.state.epoch;
  const d = await ctx.api('GET', '/v1/config/diff', {});
  if (my !== ctx.state.epoch) return;
  if (d.status !== 200 || !d.body) { box.append(banner, notice('error', errorText(d.status, d.body))); return; }
  const c = await ctx.api('GET', '/v1/config/candidate', {});
  const present = c.status === 200 && c.body && c.body.present === true;
  if (my !== ctx.state.epoch) return;
  box.append(banner);
  if (!present) { box.append(h('p', null, 'There is no candidate: nothing to commit.')); return; }
  box.append(h('p', null, d.body.changed ? 'The candidate differs from the running configuration:' : 'The candidate is the same as the running configuration.'), diffBlock(d.body.diff), ...warningNotices(d.body.warnings));
  if (addsAPair(d.body.diff)) box.append(notice('notice warn', 'This puts the node into a pair. The users, passwords and API tokens of a pair are one set, the active node\'s: if this node becomes the standby, its own are replaced when the two nodes connect, and users that only it has are set aside. Make sure that you can sign in with an administrator of the node that will be active.'));
  if (page.dirty) box.append(notice('notice warn', 'The form holds changes that are not saved. This is the saved candidate: save first if you want those changes in it.'));
  if (!d.body.changed || !can(ctx.state, 'config.commit')) return;
  const impact = h('div');
  const secs = h('input', { type: 'text', id: 'cs', inputmode: 'numeric', autocomplete: 'off', placeholder: 'for example 120' });
  const msg = h('div');
  const confirmPanel = h('div', { class: 'notice warn' });
  confirmPanel.hidden = true;
  const doIt = h('button', {
    type: 'button', on: {
      click: async () => {
        const body = { revision: d.body.revision }; // the revision the diff above is of
        if (secs.value.trim() !== '') {
          const p = parseScalar({ kind: 'integer' }, secs.value);
          if (!p.ok || p.value < 1) { msg.replaceChildren(notice('error', 'The time to confirm is a whole number of seconds.')); return; }
          body.confirm_seconds = p.value;
        }
        if (page.dirty && !doIt.dataset.sure) { doIt.dataset.sure = '1'; msg.replaceChildren(notice('error', 'There are unsaved changes in the form, which this commit does not include. Press Commit now again to commit the saved candidate as it is.')); return; }
        doIt.disabled = true;
        msg.replaceChildren(notice('notice', 'Committing: the configuration is checked and the services restarted. This can take a minute.'));
        const done = r => { page.draft = null; page.warning = commitWarning(r.body); page.tab = 'history'; page.calls = textLines(r.body.calls_text); ctx.redraw(); };
        const r = await ctx.api('POST', '/v1/config/commit', {}, body);
        doIt.disabled = false;
        if (r.status === 200 && r.body) done(r);
        else if (cutPhrase(r.body)) askAudio(ctx, msg, '/v1/config/commit', body, r, 'Commit all the same', done);
        else msg.replaceChildren(notice('error', errorText(r.status, r.body)));
      },
    },
  }, 'Commit now');
  confirmPanel.append(impact, h('p', null, 'If you give a time, the SBC goes back to the earlier configuration by itself unless you confirm in that time.'), doIt, ' ', h('button', { type: 'button', class: 'secondary', on: { click: () => { confirmPanel.hidden = true; } } }, 'Cancel'));
  const start = h('button', { type: 'button', on: { click: () => { showImpact(ctx, impact, {}); confirmPanel.hidden = false; } } }, 'Commit…');
  box.append(h('div', { class: 'field' }, label('Go back by itself after this many seconds unless confirmed (optional)', 'cs'), secs), start, confirmPanel, msg);
}

// What the change does to the calls, and how many there are at this moment: asked when the person is about to decide.
async function showImpact(ctx, box, query) {
  box.replaceChildren(h('p', null, 'Asking what this does to the calls…'));
  const r = await ctx.api('GET', '/v1/config/impact', {}, undefined, query);
  box.replaceChildren(...impactLines(r.status, r.body).map(l => h('p', null, l)));
}

// The refusal of a change that would cut live audio or a ringing 911 call, with the box for the phrase it names. The service checks what is typed, and asks again
// when the count grew. The phrases typed so far stay with the request.
export function askAudio(ctx, box, path, body, refused, label, done) {
  const { field, phrase: need } = cutPhrase(refused.body);
  const phrase = h('input', { type: 'text', id: 'audio-phrase', autocomplete: 'off' });
  const go = h('button', {
    type: 'button', class: 'danger', on: {
      click: async () => {
        go.disabled = true;
        const sent = { ...body, [field]: phrase.value };
        const r = await ctx.api('POST', path, {}, sent);
        if (r.status === 200 && r.body) done(r);
        else if (cutPhrase(r.body)) askAudio(ctx, box, path, sent, r, label, done);
        else { go.disabled = false; box.replaceChildren(notice('error', errorText(r.status, r.body))); }
      },
    },
  }, label);
  box.replaceChildren(notice('error', errorText(refused.status, refused.body)), h('div', { class: 'toolbar' }, h('label', { for: 'audio-phrase' }, `Type ${need} to allow it`), phrase, go));
}

async function historyTab(ctx, box, banner, versions) {
  box.append(banner);
  if (page.calls && page.calls.length) box.append(h('div', { class: 'notice', role: 'status' }, page.calls.map(l => h('p', null, l))));
  page.calls = null;
  if (page.warning) box.append(notice('notice warn', page.warning)); // of the last commit: it stays until the next one, or until the page is left
  const list = listOf(versions.versions);
  const canRoll = can(ctx.state, 'config.commit');
  const msg = h('div');
  const rows = list.map(v => h('tr', null,
    h('td', null, String(v.n)), h('td', null, formatTime(v.time)), h('td', null, String(v.actor || '')), h('td', null, String(v.note || '')), h('td', null, String(v.digest || '').slice(0, 12)),
    h('td', null, canRoll && v !== list[0] ? rollButton(ctx, v.n, msg) : '')));
  box.append(msg, table(['Version', 'Time', 'By', 'Note', 'Digest', ''], rows, 'No versions yet.'));
}

function rollButton(ctx, n, msg) {
  const b = h('button', {
    type: 'button', class: 'secondary', on: {
      click: () => {
        const go = h('button', {
          type: 'button', on: {
            click: async () => {
              go.disabled = true;
              const done = a => { page.draft = null; page.calls = textLines(a.body && a.body.calls_text); page.warning = commitWarning(a.body); ctx.redraw(); };
              const r = await ctx.api('POST', '/v1/config/rollback', {}, { version: n });
              if (r.status === 200) done(r);
              else if (cutPhrase(r.body)) askAudio(ctx, msg, '/v1/config/rollback', { version: n }, r, `Roll back to version ${n} all the same`, done);
              else { go.disabled = false; msg.replaceChildren(notice('error', errorText(r.status, r.body))); }
            },
          },
        }, `Roll back to version ${n} now`);
        const impact = h('div');
        showImpact(ctx, impact, { version: String(n) });
        msg.replaceChildren(h('div', { class: 'notice warn' }, h('p', null, `Version ${n} becomes the running configuration again.${page.dirty ? ' Changes in the form that are not saved are lost.' : ''}`), impact, go, ' ', h('button', { type: 'button', class: 'secondary', on: { click: () => msg.replaceChildren() } }, 'Cancel')));
      },
    },
  }, 'Roll back…');
  return b;
}

async function transferTab(ctx, box, banner) {
  box.append(banner);
  const msg = h('div');
  const get = async source => {
    const r = await ctx.api('GET', '/v1/config/export', {}, undefined, source === 'candidate' ? { source } : {});
    if (r.status === 200 && r.body) download(`osbc-config-${source}.json`, JSON.stringify(r.body, null, 2), 'application/json');
    else msg.replaceChildren(notice('error', errorText(r.status, r.body)));
  };
  box.append(h('h2', null, 'Export'), h('div', { class: 'toolbar' },
    h('button', { type: 'button', on: { click: () => get('running') } }, 'Download the running configuration'),
    h('button', { type: 'button', class: 'secondary', on: { click: () => get('candidate') } }, 'Download the candidate')));
  if (can(ctx.state, 'config.edit')) {
    const ta = h('textarea', { rows: 12, spellcheck: 'false', 'aria-label': 'An exported configuration document' });
    const file = h('input', { type: 'file', accept: '.json,application/json', 'aria-label': 'Choose a file' });
    file.addEventListener('change', async () => {
      const f = file.files[0];
      if (f && f.size <= 4 * 1024 * 1024) { try { ta.value = await f.text(); } catch { msg.replaceChildren(notice('error', 'That file could not be read.')); } }
      else if (f) msg.replaceChildren(notice('error', 'That file is too big for a configuration.'));
    });
    const host = h('input', { type: 'checkbox', id: 'hb' });
    const result = h('div');
    const send = async dry => {
      let doc;
      try { doc = JSON.parse(ta.value); } catch { msg.replaceChildren(notice('error', 'That is not JSON.')); return; }
      const c = await ctx.api('GET', '/v1/config/candidate', {});
      if (c.status !== 200 || !c.body) { msg.replaceChildren(notice('error', errorText(c.status, c.body))); return; }
      const r = await ctx.api('POST', '/v1/config/import', {}, { revision: c.body.revision || 0, document: doc, dry_run: dry, include_host_bound: host.checked });
      if (r.status !== 200 || !r.body) { msg.replaceChildren(notice('error', errorText(r.status, r.body))); return; }
      msg.replaceChildren();
      page.draft = null;
      result.replaceChildren(
        notice(dry ? 'notice' : 'good', dry ? 'Nothing was changed. This is what loading it would do:' : 'Loaded into the candidate. Review it, then commit.'),
        h('dl', { class: 'kv' }, h('dt', null, 'Applied'), h('dd', null, listOf(r.body.applied).join(', ') || 'none'), h('dt', null, 'Skipped'), h('dd', null, listOf(r.body.skipped).join(', ') || 'none'),
          h('dt', null, 'Emptied'), h('dd', null, listOf(r.body.cleared).join(', ') || 'none')),
        diffBlock(r.body.diff), ...warningNotices(r.body.warnings));
    };
    box.append(h('h2', null, 'Import'), h('p', null, 'An exported document goes into the candidate, never straight into the running configuration.'), file, ta,
      h('div', { class: 'field check' }, host, label('Include what belongs to this host (addresses, interfaces, the node of a pair)', 'hb')),
      h('div', { class: 'toolbar' }, h('button', { type: 'button', class: 'secondary', on: { click: () => send(true) } }, 'Check only'), h('button', { type: 'button', on: { click: () => send(false) } }, 'Load into the candidate')), result);
  }
  box.append(msg);
}

// The commit that waits for its confirmation is shown on every tab, with the time left.
function pendingBanner(ctx, versions) {
  const p = versions && versions.pending;
  if (!p) return h('div');
  const left = h('span', null, String(secondsLeft(p.deadline, Date.now())));
  const first = secondsLeft(p.deadline, Date.now());
  const tick = () => {
    if (!left.isConnected) return; // the page was redrawn: this banner is gone
    const n = secondsLeft(p.deadline, Date.now());
    left.textContent = String(n);
    if (n > 0) { setTimeout(tick, 1000); return; }
    // the window has ended: look once, a little later and not while a field is being typed in (the service may still be going back)
    const typing = document.activeElement && ['INPUT', 'TEXTAREA'].includes(document.activeElement.tagName);
    setTimeout(() => { if (left.isConnected && !typing) ctx.redraw(); }, 3000);
  };
  if (first > 0) setTimeout(tick, 1000);
  const msg = h('span');
  const keep = can(ctx.state, 'config.commit') ? h('button', {
    type: 'button', on: {
      click: async () => {
        const r = await ctx.api('POST', '/v1/config/confirm', {});
        if (r.status === 204 || r.status === 200) ctx.redraw(); else msg.textContent = errorText(r.status, r.body);
      },
    },
  }, 'Keep this configuration') : null;
  return h('div', { class: 'notice warn' }, h('strong', null, 'A commit waits for your confirmation. '), 'The SBC goes back by itself in ', left, ' seconds. ', keep, ' ', msg);
}

// freezeBanner says that an upgrade freezes the configuration, and lets an administrator lift that by typing the words.
function freezeBanner(ctx, st) {
  const note = freezeNote(st);
  if (!note) return null;
  const parts = [h('p', null, note.text)];
  if (note.frozen && can(ctx.state, 'upgrade.manage')) {
    const words = h('input', { type: 'text', id: 'lift-words', autocomplete: 'off', spellcheck: 'false' });
    const msg = h('div');
    parts.push(h('form', {
      class: 'cdr-filters', on: {
        submit: async ev => {
          ev.preventDefault();
          if (words.value !== LIFT_PHRASE) { msg.replaceChildren(notice('error', `Type ${LIFT_PHRASE} exactly to lift the freeze.`)); return; }
          const r = await ctx.api('POST', '/v1/config/freeze/lift', {}, { confirm: words.value });
          if (r.status === 200) ctx.redraw(); else msg.replaceChildren(notice('error', errorText(r.status, r.body)));
        },
      },
    }, h('div', { class: 'cdr-field' }, h('label', { for: 'lift-words' }, `For a change that cannot wait, type ${LIFT_PHRASE}`), words), h('div', { class: 'cdr-actions' }, h('button', { type: 'submit', class: 'secondary' }, 'Lift the freeze for an hour'))), msg);
  }
  return h('div', { class: 'notice warn', role: 'status' }, parts);
}

export async function configView(ctx) {
  const my = ctx.state.epoch;
  const [v, fr] = await Promise.all([ctx.api('GET', '/v1/config/versions', {}), ctx.api('GET', '/v1/config/freeze', {})]);
  if (my !== ctx.state.epoch) return;
  const versions = v.status === 200 && v.body ? v.body : {};
  const box = h('div');
  const tabs = h('div', { class: 'tabs', role: 'tablist' }, TABS.map(([id, title]) => h('button', {
    type: 'button', role: 'tab', class: id === page.tab ? 'tab active' : 'tab', 'aria-selected': id === page.tab ? 'true' : 'false', on: { click: () => { page.tab = id; ctx.redraw(); } },
  }, title)));
  const banner = pendingBanner(ctx, versions);
  ctx.shell('config', [h('h1', null, 'Configuration'), v.status !== 200 ? notice('error', errorText(v.status, v.body)) : null, versions.revert_error ? notice('error', 'The last automatic go-back failed. Check the SBC.') : null, fr.status === 200 ? freezeBanner(ctx, fr.body) : null, tabs, box]);
  if (page.tab === 'edit') await editTab(ctx, box, banner);
  else if (page.tab === 'review') await reviewTab(ctx, box, banner);
  else if (page.tab === 'history') await historyTab(ctx, box, banner, versions);
  else await transferTab(ctx, box, banner);
}

// showConfigTab: the tab the next drawing of the configuration page shows (the search goes to one).
export function showConfigTab(id) {
  if (!TABS.some(t => t[0] === id)) return;
  page.tab = id;
  if (id === 'edit') page.raw = false;
}

// Leaving the pages forgets the draft: another visit starts from the service.
export function leaveConfig() {
  page.draft = null;
  page.schema = null;
  page.open = new Set();
  page.tab = 'edit';
  page.raw = false;
  page.warning = '';
}
