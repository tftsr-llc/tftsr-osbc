// SPDX-License-Identifier: AGPL-3.0-only
// Users, API tokens and the audit log. The service enforces who may do what; the page shows what the service allows and asks before anything that cannot be undone.
import { h, table } from './dom.js';
import { accountsBanner } from './overview.js';
import { refreshNow } from './pair.js';
import { openKeys, adminKeysPanel } from './keys.js';
import { ROLES, plain, filterRecords, detailText, listOf, errorText, formatTime, parseScalar } from './lib.js';

const notice = (kind, text) => h('p', { class: kind, role: kind === 'error' ? 'alert' : 'status' }, text);

// An API token is shown once, when it is issued, and is gone from the page as soon as the page is left or the message is closed.
const issued = { value: null };

function roleSelect(id, current) {
  const sel = h('select', { id }, ROLES.map(r => h('option', { value: r }, r)));
  if (current && ROLES.includes(current)) sel.value = current;
  return sel;
}

function confirmPanel(text, doLabel, action, msg) {
  const go = h('button', {
    type: 'button', on: {
      click: async () => {
        go.disabled = true;
        let err;
        try { err = await action(); } catch { err = 'The request could not be made.'; }
        if (err) { go.disabled = false; msg.replaceChildren(notice('error', err)); }
      },
    },
  }, doLabel);
  return h('div', { class: 'notice warn' }, h('p', null, text), go, ' ', h('button', { type: 'button', class: 'secondary', on: { click: () => msg.replaceChildren() } }, 'Cancel'));
}

// ---- users

function userRow(ctx, u, keys, msg) {
  const sel = roleSelect(`role-${u.name}`, u.role);
  sel.setAttribute('aria-label', `Role of ${u.name}`);
  const setRole = h('button', {
    type: 'button', class: 'secondary', on: {
      click: () => {
        if (sel.value === u.role) { msg.replaceChildren(notice('error', `${u.name} already has the role ${u.role}.`)); return; }
        const own = u.name === ctx.state.me.name;
        msg.replaceChildren(confirmPanel(`Change the role of ${u.name} from ${u.role} to ${sel.value}?${own ? ' This is your own account: what you may do changes with it.' : ''}`, 'Change the role', async () => {
          const r = await ctx.api('PATCH', '/v1/users/{name}', { name: u.name }, { role: sel.value });
          if (!(r.status === 204 || r.status === 200)) return errorText(r.status, r.body);
          if (own) { const me = await ctx.api('GET', '/v1/me', {}); if (me.status === 200 && me.body) ctx.state.me = me.body; }
          ctx.redraw();
          return '';
        }, msg));
      },
    },
  }, 'Set role…');
  const reset = h('button', {
    type: 'button', class: 'secondary', on: {
      click: () => {
        const pw = h('input', { type: 'password', id: 'rp', autocomplete: 'new-password', required: true });
        const form = h('div', { class: 'notice' }, h('label', { for: 'rp' }, `New password for ${u.name}`), pw);
        const go = h('button', {
          type: 'button', on: {
            click: async () => {
              if (pw.value === '') { msg.replaceChildren(form, notice('error', 'Type the new password.')); return; }
              go.disabled = true;
              const r = await ctx.api('POST', '/v1/users/{name}/reset', { name: u.name }, { password: pw.value });
              pw.value = '';
              if (r.status === 204 || r.status === 200) { msg.replaceChildren(notice('good', `The password of ${u.name} was set. They must change it at the next login.`)); } else { go.disabled = false; msg.replaceChildren(form, notice('error', errorText(r.status, r.body))); }
            },
          },
        }, 'Set the password');
        form.append(go, ' ', h('button', { type: 'button', class: 'secondary', on: { click: () => { pw.value = ''; msg.replaceChildren(); } } }, 'Cancel'));
        msg.replaceChildren(form);
      },
    },
  }, 'Reset password…');
  const del = h('button', {
    type: 'button', class: 'secondary', on: {
      click: () => msg.replaceChildren(confirmPanel(`Delete the user ${u.name}? Their API tokens and sessions end with it. This cannot be undone.`, `Delete ${u.name}`, async () => {
        const r = await ctx.api('DELETE', '/v1/users/{name}', { name: u.name });
        if (r.status === 204 || r.status === 200) { ctx.redraw(); return ''; }
        return errorText(r.status, r.body);
      }, msg)),
    },
  }, 'Delete…');
  const ssh = h('button', { type: 'button', class: 'secondary', 'aria-label': `SSH keys of ${u.name}`, on: { click: () => openKeys(ctx, msg.parentNode, u.name, ssh) } }, 'SSH keys…');
  return h('tr', null, h('td', null, u.name), h('td', null, sel, ' ', setRole), h('td', null, u.must_change_password ? 'must change at next login' : ''),
    h('td', null, formatTime(u.created)), h('td', null, formatTime(u.password_changed)), h('td', null, String(keys)), h('td', null, ssh, ' ', reset, ' ', del));
}

function createUserForm(ctx, msg) {
  const name = h('input', { type: 'text', id: 'nu', autocomplete: 'off', required: true });
  const role = roleSelect('nr', 'viewer');
  const pw = h('input', { type: 'password', id: 'np', autocomplete: 'new-password', required: true });
  const go = h('button', { type: 'submit' }, 'Create the user');
  return h('form', {
    class: 'panel', on: {
      submit: async ev => {
        ev.preventDefault();
        go.disabled = true;
        const r = await ctx.api('POST', '/v1/users', {}, { name: name.value.trim(), role: role.value, password: pw.value });
        pw.value = '';
        if (r.status === 201 || r.status === 200) { ctx.redraw(); return; }
        go.disabled = false;
        msg.replaceChildren(notice('error', errorText(r.status, r.body)));
      },
    },
  }, h('label', { for: 'nu' }, 'User name'), name, h('label', { for: 'nr' }, 'Role'), role, h('label', { for: 'np' }, 'First password (they must change it at their first login)'), pw, go);
}

// ---- tokens

function tokenRow(ctx, t, msg) {
  const revoke = h('button', {
    type: 'button', class: 'secondary', on: {
      click: () => msg.replaceChildren(confirmPanel(`Revoke the token ${t.name}? Whatever uses it stops working at once.`, 'Revoke it', async () => {
        const r = await ctx.api('DELETE', '/v1/tokens/{id}', { id: t.id });
        if (r.status === 204 || r.status === 200) { ctx.redraw(); return ''; }
        return errorText(r.status, r.body);
      }, msg)),
    },
  }, 'Revoke…');
  return h('tr', null, h('td', null, plain(t.name)), h('td', null, plain(t.owner)), h('td', null, plain(t.role)), h('td', null, formatTime(t.created)), h('td', null, formatTime(t.expires)), h('td', null, revoke));
}

function createTokenForm(ctx, msg) {
  const name = h('input', { type: 'text', id: 'tn', autocomplete: 'off', required: true });
  const role = roleSelect('tr', 'viewer');
  const ttl = h('input', { type: 'text', id: 'tt', inputmode: 'numeric', autocomplete: 'off', placeholder: 'for example 720', required: true });
  const go = h('button', { type: 'submit' }, 'Issue the token');
  return h('form', {
    class: 'panel', on: {
      submit: async ev => {
        ev.preventDefault();
        const hours = parseScalar({ kind: 'integer' }, ttl.value);
        if (!hours.ok || hours.value < 1) { msg.replaceChildren(notice('error', 'The lifetime is a whole number of hours.')); return; }
        go.disabled = true;
        const my = ctx.state.epoch, tok = ctx.state.token, label = name.value.trim();
        const r = await ctx.api('POST', '/v1/tokens', {}, { name: label, role: role.value, ttl_hours: hours.value });
        // Another page or another session now: the token is not shown there (it is on the service, and can be revoked in the list).
        if (my !== ctx.state.epoch || tok !== ctx.state.token) return;
        if ((r.status === 201 || r.status === 200) && r.body && typeof r.body.token === 'string') { issued.value = { token: r.body.token, name: label }; ctx.redraw(); return; }
        go.disabled = false;
        msg.replaceChildren(notice('error', errorText(r.status, r.body)));
      },
    },
  }, h('label', { for: 'tn' }, 'What it is for'), name, h('label', { for: 'tr' }, 'Role'), role, h('label', { for: 'tt' }, 'Lifetime in hours'), ttl, go);
}

function issuedPanel(ctx) {
  const box = h('input', { type: 'text', id: 'tv', 'aria-label': 'The new token' });
  box.value = issued.value.token;
  box.readOnly = true;
  const note = h('span', null, '');
  const copy = h('button', {
    type: 'button', on: {
      click: async () => {
        try { await navigator.clipboard.writeText(issued.value.token); note.textContent = ' Copied.'; } catch { note.textContent = ' Could not copy: select the token and copy it by hand.'; }
      },
    },
  }, 'Copy');
  return h('div', { class: 'notice warn' }, h('p', null, h('strong', null, `The token "${issued.value.name}" is shown only now. `), 'Copy it to where it will be used; it cannot be shown again.'), box, h('div', { class: 'toolbar' }, copy, h('button', { type: 'button', class: 'secondary', on: { click: () => { issued.value = null; ctx.redraw(); } } }, 'I have copied it'), note));
}

export async function usersView(ctx) {
  const my = ctx.state.epoch;
  const [u, t, o] = await Promise.all([ctx.api('GET', '/v1/users', {}), ctx.api('GET', '/v1/tokens', {}), refreshNow(ctx)]);
  if (my !== ctx.state.epoch) return;
  const msg = h('div');
  const body = [h('h1', null, 'Users and tokens'), msg];
  const joined = accountsBanner(o ? o.body : null);
  if (joined) body.push(joined);
  if (issued.value) body.push(issuedPanel(ctx));
  body.push(h('h2', null, 'Users'));
  if (u.status !== 200 || !u.body) body.push(notice('error', errorText(u.status, u.body)));
  else body.push(table(['Name', 'Role', 'Password', 'Created', 'Password changed', 'SSH keys', 'Actions'], listOf(u.body.users).map(x => userRow(ctx, x, (u.body.ssh_keys && u.body.ssh_keys[x.name]) || 0, msg)), 'No users.'));
  const external = u.status === 200 && u.body ? listOf(u.body.external) : [];
  if (external.length) {
    body.push(h('h3', null, 'Signed in through a provider'),
      h('p', { class: 'help' }, 'These users are not kept here: they sign in at OpenID Connect or a directory, and their role comes from their groups there. A change of role is made in the settings of single sign-on or at the provider. The list is of those who signed in since the service started.'),
      table(['Name', 'Provider', 'Role', 'Role came from', 'Last signed in'], external.map(x => h('tr', null, h('td', null, plain(x.name)), h('td', null, plain(x.realm)), h('td', null, plain(x.role)), h('td', { class: 'wrap' }, plain(x.role_source)), h('td', null, formatTime(x.last_login)))), 'Nobody.'));
  }
  body.push(h('h2', null, 'SSH keys of osbcadmin'), adminKeysPanel(ctx));
  const addUser = h('div', null, h('h3', null, 'Add a user'), createUserForm(ctx, msg));
  body.push(h('h2', null, 'API tokens'));
  if (t.status !== 200 || !t.body) body.push(notice('error', errorText(t.status, t.body)));
  else body.push(table(['Name', 'Owner', 'Role', 'Created', 'Expires', 'Actions'], listOf(t.body.tokens).map(x => tokenRow(ctx, x, msg)), 'No tokens.'));
  const issueToken = h('div', null, h('h3', null, 'Issue a token'), createTokenForm(ctx, msg));
  body.push(h('div', { class: 'formgrid' }, addUser, issueToken));
  ctx.shell('users', body);
}

// Leaving the page forgets a token that was just issued.
export function leaveAdmin() {
  issued.value = null;
}

// A session ends: nothing of it stays, neither a token that was issued nor what was searched for.
export function forgetAdmin() {
  issued.value = null;
  view.limit = '100';
  view.text = '';
}

// ---- the audit log

const view = { limit: '100', text: '' };

export async function auditView(ctx) {
  const my = ctx.state.epoch;
  const r = await ctx.api('GET', '/v1/audit', {}, undefined, { limit: view.limit });
  if (my !== ctx.state.epoch) return;
  const box = h('div');
  if (r.status !== 200 || !r.body) {
    box.append(notice('error', errorText(r.status, r.body)));
  } else {
    const all = listOf(r.body.records);
    const filter = h('input', { type: 'text', id: 'af', autocomplete: 'off', placeholder: 'who, what, result, address…', 'aria-label': 'Filter the records shown' });
    filter.value = view.text;
    const limit = h('select', { id: 'al', 'aria-label': 'How many records' }, ['100', '250', '500', '1000'].map(n => h('option', { value: n }, `Newest ${n}`)));
    limit.value = view.limit;
    limit.addEventListener('change', () => { view.limit = limit.value; limit.disabled = true; setTimeout(() => ctx.redraw(), 1100); });
    const out = h('div');
    const draw = () => {
      const rows = filterRecords(all, filter.value).map(x => h('tr', null, h('td', null, String(x.seq)), h('td', null, formatTime(x.time)), h('td', null, plain(x.actor)), h('td', null, plain(x.action)),
        h('td', null, plain(x.target)), h('td', null, plain(x.result)), h('td', null, plain(x.source)), h('td', { class: 'wrap' }, detailText(x.detail))));
      out.replaceChildren(table(['#', 'Time', 'Who', 'What', 'On', 'Result', 'From', 'Detail'], rows, 'No records match.'));
    };
    filter.addEventListener('input', () => { view.text = filter.value; draw(); });
    const verifyMsg = h('div');
    const verify = h('button', {
      type: 'button', class: 'secondary', on: {
        click: async () => {
          verify.disabled = true;
          const v = await ctx.api('GET', '/v1/audit/verify', {});
          verify.disabled = false;
          if (v.status !== 200 || !v.body) { verifyMsg.replaceChildren(notice('error', errorText(v.status, v.body))); return; }
          verifyMsg.replaceChildren(v.body.ok ? notice('good', `The chain of ${v.body.records} records is intact (last number ${v.body.last_seq}).`) : notice('error', `The chain is broken: ${plain(v.body.error) || 'no reason given'}`));
        },
      },
    }, 'Verify the chain');
    box.append(h('div', { class: 'toolbar' }, h('label', { for: 'af', class: 'sr' }, 'Filter'), filter, limit, verify), verifyMsg, out);
    draw();
  }
  ctx.shell('audit', [h('h1', null, 'Audit log'), box]);
}
