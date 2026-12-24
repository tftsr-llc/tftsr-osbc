// SPDX-License-Identifier: AGPL-3.0-only
// The SSH keys with which a user opens the console of the SBC. The service checks them; the page asks, and never sends on what looks like a private key.
import { h, table } from './dom.js';
import { plain, listOf, errorText, formatTime, sshKeyProblem } from './lib.js';

const notice = (kind, text) => h('p', { class: kind, role: kind === 'error' ? 'alert' : 'status' }, text);

const BASE = '/v1/users/{name}/ssh-keys';

// sshKeysPanel lists the keys of a user, with the form to add one. Whoever changes their own types their password again. changed is called after each change,
// and settled when a button that had the focus may be gone.
export function sshKeysPanel(ctx, name, changed, settled = () => {}) {
  const own = name === ctx.state.me.name && !ctx.state.me.realm;
  const box = h('div');
  const msg = h('div');
  const gone = () => !box.isConnected; // the page was left, or drawn again. The number of the view does not say it: it goes up when the page with this panel is put up
  const password = id => {
    const pw = h('input', { type: 'password', id, autocomplete: 'current-password', required: true });
    return own ? { pw, row: [h('label', { for: id }, 'Your password'), pw] } : { pw: null, row: [] };
  };
  const text = h('textarea', { id: 'sk-key', rows: 4, spellcheck: 'false', autocomplete: 'off', placeholder: 'ssh-ed25519 AAAA… name@computer' });
  const label = h('input', { type: 'text', id: 'sk-name', autocomplete: 'off', placeholder: 'for example: laptop' });
  const file = h('input', {
    type: 'file', id: 'sk-file', accept: '.pub,text/plain', on: {
      change: async () => {
        const f = file.files[0];
        file.value = '';
        if (!f) return;
        if (f.size > 16384) { msg.replaceChildren(notice('error', 'That file is too big for a public key.')); return; }
        let t = '';
        try { t = await f.text(); } catch { msg.replaceChildren(notice('error', 'That file could not be read.')); return; }
        const p = sshKeyProblem(t);
        if (p) { msg.replaceChildren(notice('error', p)); return; }
        text.value = t.trim();
        msg.replaceChildren();
      },
    },
  });
  const ask = password('sk-pw');
  const go = h('button', { type: 'submit' }, 'Add the key');
  const form = h('form', {
    class: 'panel', on: {
      submit: async ev => {
        ev.preventDefault();
        const p = sshKeyProblem(text.value);
        if (p) { text.value = ''; msg.replaceChildren(notice('error', p)); return; }
        go.disabled = true;
        const r = await ctx.api('POST', BASE, { name }, { key: text.value.trim(), ...(label.value.trim() ? { name: label.value.trim() } : {}), ...(own ? { password: ask.pw.value } : {}) });
        if (ask.pw) ask.pw.value = '';
        go.disabled = false;
        if (gone()) return;
        if (r.status !== 201) { msg.replaceChildren(notice('error', errorText(r.status, r.body))); settled(); return; }
        text.value = label.value = '';
        msg.replaceChildren(notice('good', 'The key was added. A login with it is possible in a few seconds.'));
        settled();
        changed();
        await load();
      },
    },
  }, h('label', { for: 'sk-key' }, 'Public key (the one line of the file that ends in .pub)'), text, h('label', { for: 'sk-file' }, 'or take it from a file'), file,
    h('label', { for: 'sk-name' }, 'Name (empty: the comment of the key)'), label, ask.row, go);

  const remove = k => {
    const again = password('sk-rm');
    const yes = h('button', {
      type: 'button', on: {
        click: async () => {
          yes.disabled = true;
          const r = await ctx.api('POST', `${BASE}/remove`, { name }, { fingerprint: k.fingerprint, ...(own ? { password: again.pw.value } : {}) });
          if (again.pw) again.pw.value = '';
          yes.disabled = false;
          if (gone()) return;
          if (r.status !== 204 && r.status !== 200) { out.replaceChildren(notice('error', errorText(r.status, r.body))); settled(); return; }
          msg.replaceChildren(notice('good', 'The key was removed. A login that was made with it ends within a few seconds.'));
          settled();
          changed();
          await load();
        },
      },
    }, 'Remove the key');
    const out = h('div');
    msg.replaceChildren(h('div', { class: 'notice warn' }, h('p', null, `Remove the key ${plain(k.name)}? A login that was made with it ends.`), again.row, yes, ' ',
      h('button', { type: 'button', class: 'secondary', on: { click: () => { msg.replaceChildren(); settled(); } } }, 'Cancel'), out));
  };

  const load = async () => {
    const r = await ctx.api('GET', BASE, { name });
    if (gone()) return;
    if (r.status !== 200 || !r.body) { box.replaceChildren(notice('error', errorText(r.status, r.body))); return; }
    const keys = listOf(r.body.keys);
    form.hidden = keys.length >= r.body.max;
    box.replaceChildren(table(['Name', 'Fingerprint', 'Added', 'Added by', 'Last login on this node', 'Actions'], keys.map(k => h('tr', null, h('td', null, plain(k.name)), h('td', { class: 'wrap' }, plain(k.fingerprint)),
      h('td', null, formatTime(k.added)), h('td', null, plain(k.added_by)), h('td', null, k.last_use ? formatTime(k.last_use) : 'never'),
      h('td', null, h('button', { type: 'button', class: 'secondary', 'aria-label': `Remove the key ${plain(k.name)}`, on: { click: () => remove(k) } }, 'Remove…')))), 'No SSH keys.'),
    form.hidden ? h('p', { class: 'help' }, `A user has at most ${r.body.max} keys.`) : '');
  };
  load();
  return h('div', null, h('p', { class: 'help' }, `With such a key ${own ? 'you open' : `${name} opens`} the console of this SBC: ssh osbcadmin@ADDRESS. The key names the person, and the console allows what their role allows.`), msg, box, form);
}

// adminKeysPanel lists the keys of osbcadmin, the operator account of this node, for administrators. A key is added in the console of the SBC only.
export function adminKeysPanel(ctx) {
  const box = h('div');
  const msg = h('div');
  const gone = () => !box.isConnected;
  const remove = k => {
    const out = h('div');
    const yes = h('button', {
      type: 'button', on: {
        click: async () => {
          yes.disabled = true;
          const r = await ctx.api('POST', '/v1/console/keys/remove', {}, { fingerprint: k.fingerprint });
          yes.disabled = false;
          if (gone()) return;
          if (r.status !== 204 && r.status !== 200) { out.replaceChildren(notice('error', errorText(r.status, r.body))); return; }
          msg.replaceChildren(notice('good', 'The key was removed: nobody logs in as osbcadmin with it any more.'));
          await load();
        },
      },
    }, 'Remove the key');
    msg.replaceChildren(h('div', { class: 'notice warn' }, h('p', null, `Remove the key ${plain(k.comment) || plain(k.fingerprint)} of osbcadmin on this node? Whoever has only this key can no longer log in.`), yes, ' ',
      h('button', { type: 'button', class: 'secondary', on: { click: () => msg.replaceChildren() } }, 'Cancel'), out));
    yes.focus();
  };
  const load = async () => {
    const r = await ctx.api('GET', '/v1/console/keys', {});
    if (gone()) return;
    if (r.status === 404) { box.replaceChildren(h('p', { class: 'help' }, 'This SBC has no console with SSH keys.')); return; }
    if (r.status !== 200 || !r.body) { box.replaceChildren(notice('error', errorText(r.status, r.body))); return; }
    const keys = listOf(r.body.keys);
    box.replaceChildren(table(['Comment', 'Type', 'Fingerprint', 'Added', 'Added by', 'Last login on this node', 'Actions'], keys.map(k => h('tr', null, h('td', null, plain(k.comment) || '(none)'), h('td', null, plain(k.type)),
      h('td', { class: 'wrap' }, plain(k.fingerprint)), h('td', null, formatTime(k.added)), h('td', null, plain(k.added_by)), h('td', null, k.last_use ? formatTime(k.last_use) : 'never'),
      h('td', null, h('button', { type: 'button', class: 'secondary', 'aria-label': `Remove the key ${plain(k.comment) || plain(k.fingerprint)} of osbcadmin`, on: { click: () => remove(k) } }, 'Remove…')))), 'osbcadmin has no SSH key.'),
    ...keys.filter(k => k.user).map(k => notice('notice warn', `The key ${plain(k.fingerprint)} is with the user ${plain(k.user)} too: it opens the console as osbcadmin, with every right, and not as ${plain(k.user)}. Remove it in one of the two places.`)));
  };
  load();
  return h('div', null, h('p', { class: 'help' }, 'osbcadmin is the operator account that this node was installed with. Whoever has one of these keys opens the console of this node as an administrator. The list is of this node only: the other node of a pair has its own. A key is added in the console: console key add.'), msg, box);
}

// openKeys shows the panel over the page. Esc and the close button end it. The focus stays in the dialog when the button that had it is gone: a key that is pressed outside of it,
// Esc too, does not reach it.
export function openKeys(ctx, root, name, back) {
  let dirty = false;
  const close = () => { panel.remove(); if (dirty) ctx.redraw(); else if (back && back.isConnected) back.focus(); };
  const btn = h('button', { type: 'button', class: 'secondary', on: { click: close } }, 'Close');
  const settled = () => { if (panel.isConnected && !panel.contains(document.activeElement)) btn.focus(); };
  const panel = h('div', { class: 'cdr-overlay', on: { keydown: ev => { if (ev.key === 'Escape') { ev.stopPropagation(); close(); } } } },
    h('div', { class: 'cdr-detail keys-detail', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'sk-title' }, h('h2', { id: 'sk-title' }, `SSH keys of ${name}`), sshKeysPanel(ctx, name, () => { dirty = true; }, settled), btn));
  root.append(panel);
  btn.focus();
}
