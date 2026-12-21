// SPDX-License-Identifier: AGPL-3.0-only
// The web interface of the SBC. Every piece of text from the service goes into the page as a text node (never as markup), and the only thing that leaves
// the page is a request to this same service with the bearer token in its header.
import { listOf, endsSession, pagesFor, severityRank, formatTime, errorText, sessionLive, authHeader, alarmCounts, safePath } from './lib.js';

const SESSION_KEY = 'osbc.session';
const THEME_KEY = 'osbc.theme';
const REFRESH_MS = 10000;

const state = { token: '', expires: '', me: null, timer: 0, epoch: 0 };

// ---- small helpers

// h builds an element. Attributes are a short list of known names; text is a text node; nothing is parsed as markup.
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if ((k === 'href' && !/^#\/[a-z]+$/.test(v) && !(v.startsWith('https://') && tag === 'a')) || (k === 'src' && !/^\/ui\/[a-z-]+\.svg$/.test(v))) throw new Error(`${k} is not one the page links to`);
    if (k === 'class') el.className = v;
    else if (k === 'on') for (const [ev, fn] of Object.entries(v)) el.addEventListener(ev, fn);
    else if (/^(type|name|value|id|for|autocomplete|placeholder|disabled|href|rel|target|role|aria-[a-z]+|data-[a-z]+|src|alt|title|colspan|scope|required|minlength|autofocus)$/.test(k)) el.setAttribute(k, v === true ? '' : String(v));
    else throw new Error(`attribute ${k} is not one the page uses`);
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

function mount(...nodes) {
  clearTimeout(state.timer);
  state.epoch++; // a view that was still loading is out of date
  const root = document.getElementById('app');
  root.replaceChildren(...nodes);
}

function safeLink(url, text) {
  try {
    const u = new URL(url);
    if (u.protocol === 'https:') return h('a', { href: u.href, rel: 'noopener noreferrer', target: '_blank' }, text);
  } catch { /* not a link */ }
  return document.createTextNode(text);
}

// go moves to a page once: by the hash (whose change routes) or, when it is the page already shown, by routing.
function go(hash) {
  if (location.hash === hash) route();
  else location.hash = hash;
}

// ---- the session

function loadSession() {
  try {
    const s = JSON.parse(sessionStorage.getItem(SESSION_KEY) || 'null');
    if (s && typeof s.token === 'string' && sessionLive(s.expires, Date.now())) {
      state.token = s.token;
      state.expires = s.expires;
    }
  } catch { /* none */ }
}

function saveSession(token, expires) {
  state.token = token;
  state.expires = expires;
  sessionStorage.setItem(SESSION_KEY, JSON.stringify({ token, expires }));
}

function endSession() {
  state.epoch++;
  clearTimeout(state.timer);
  state.token = '';
  state.expires = '';
  state.me = null;
  sessionStorage.removeItem(SESSION_KEY);
}

async function api(method, template, params, body) {
  const headers = { Accept: 'application/json', ...authHeader(state.token) };
  const init = { method, headers, credentials: 'omit', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer' };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch(safePath(template, params), init);
  } catch {
    return { status: 0, body: null };
  }
  let data = null;
  if (res.status !== 204) {
    try { data = await res.json(); } catch { data = null; }
  }
  if (endsSession(res.status, template, Boolean(state.token))) {
    endSession();
    route();
  }
  return { status: res.status, body: data };
}

// ---- theme

function applyTheme() {
  const t = localStorage.getItem(THEME_KEY);
  if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
  else document.documentElement.removeAttribute('data-theme');
}

function themeButton() {
  return h('button', {
    type: 'button', title: 'Change the theme', on: {
      click: () => {
        const cur = localStorage.getItem(THEME_KEY);
        const next = cur === 'light' ? 'dark' : cur === 'dark' ? null : 'light';
        if (next) localStorage.setItem(THEME_KEY, next); else localStorage.removeItem(THEME_KEY);
        applyTheme();
        route();
      },
    },
  }, `Theme: ${localStorage.getItem(THEME_KEY) || 'auto'}`);
}

// ---- views

function loginView(message) {
  const user = h('input', { type: 'text', id: 'u', name: 'username', autocomplete: 'username', required: true, autofocus: true });
  const pass = h('input', { type: 'password', id: 'p', name: 'password', autocomplete: 'current-password', required: true });
  const err = h('p', { class: 'error', role: 'alert' }, message || '');
  err.hidden = !message;
  const btn = h('button', { type: 'submit' }, 'Log in');
  const form = h('form', {
    class: 'panel', on: {
      submit: async ev => {
        ev.preventDefault();
        btn.disabled = true;
        const r = await api('POST', '/v1/login', {}, { username: user.value, password: pass.value });
        pass.value = '';
        if (r.status === 200 && r.body && typeof r.body.token === 'string') {
          saveSession(r.body.token, r.body.expires);
          go(r.body.must_change_password ? '#/account' : '#/dashboard');
          return;
        }
        err.textContent = errorText(r.status, r.body);
        err.hidden = false;
        btn.disabled = false;
      },
    },
  }, err, h('label', { for: 'u' }, 'User name'), user, h('label', { for: 'p' }, 'Password'), pass, btn);
  mount(h('div', { class: 'login' }, h('div', { class: 'box' }, h('img', { src: '/ui/logo-horizontal.svg', alt: 'TFTSR' }), form, h('p', null, themeButton()))));
}

function shell(current, content) {
  const pages = state.me.must_change_password ? pagesFor([]) : pagesFor(state.me.permissions);
  const nav = h('nav', { 'aria-label': 'Main' }, pages.map(p => h('a', { href: `#/${p.id}`, 'aria-current': p.id === current ? 'page' : null }, p.title)));
  const out = h('button', {
    type: 'button', on: {
      click: async () => {
        await api('POST', '/v1/logout', {});
        endSession();
        route();
      },
    },
  }, 'Log out');
  mount(
    h('header', { class: 'top' }, h('img', { src: '/ui/logo-horizontal.svg', alt: 'TFTSR' }), nav, h('div', { class: 'who' }, `${state.me.name} (${state.me.role})`, themeButton(), out)),
    h('main', null, content),
  );
}

function refreshLater(fn) {
  state.timer = setTimeout(fn, REFRESH_MS);
}

async function dashboardView() {
  const my = state.epoch;
  const r = await api('GET', '/v1/status', {});
  if (my !== state.epoch) return;
  const box = h('div');
  if (r.status !== 200 || !r.body) {
    box.append(h('p', { class: 'error', role: 'alert' }, errorText(r.status, r.body)));
  } else {
    const s = r.body;
    const lic = s.license;
    if (lic && lic.notice) box.append(h('p', { class: 'notice warn', role: 'status' }, String(lic.notice)));
    const counts = alarmCounts(s.alarms);
    box.append(h('div', { class: 'cards' },
      h('div', { class: 'card' }, h('h2', null, 'Version'), h('div', { class: 'big' }, String(s.version || '—'))),
      h('div', { class: 'card' }, h('h2', null, 'Time'), h('div', null, formatTime(s.time))),
      h('div', { class: 'card' }, h('h2', null, 'License'), h('div', { class: 'big' }, lic ? String(lic.state || '—') : '—'), lic ? h('div', null, `${lic.edition || ''}${lic.unlimited ? ', unlimited sessions' : lic.max_sessions ? `, ${lic.max_sessions} sessions` : ''}`) : null),
      h('div', { class: 'card' }, h('h2', null, 'Alarms'),
        h('div', null, counts.map(c => h('span', { class: `sev ${c.n ? c.severity : ''}`, title: c.severity }, c.n)).flatMap((e, i) => [e, ' '])),
        h('div', null, s.alarms ? `${s.alarms.unacknowledged || 0} not acknowledged` : 'not kept')),
    ));
    if (s.source) box.append(h('p', null, `Licensed ${s.source.license || ''}. Source: `, safeLink(String(s.source.url || ''), String(s.source.url || ''))));
  }
  shell('dashboard', [h('h1', null, 'Dashboard'), box]);
  refreshLater(dashboardView);
}

function alarmRow(a, canAck, reload) {
  const sev = ['critical', 'major', 'minor', 'warning', 'info'].includes(a.severity) ? a.severity : '';
  const cells = [
    h('td', null, h('span', { class: `sevtext ${sev}` }, String(a.severity || '—'))),
    h('td', null, String(a.title || a.id || '—')),
    h('td', null, String(a.detail || '')),
    h('td', null, formatTime(a.raised)),
  ];
  if (a.cleared) cells.push(h('td', null, formatTime(a.cleared)));
  else if (a.acked) cells.push(h('td', null, `acknowledged by ${a.acked_by || '—'}`));
  else if (canAck) {
    const b = h('button', {
      type: 'button', class: 'secondary', on: {
        click: async () => {
          b.disabled = true;
          if (!Number.isInteger(a.seq)) { alert_('This alarm cannot be acknowledged.'); return; }
          const r = await api('POST', '/v1/alarms/{seq}/ack', { seq: a.seq });
          if (r.status !== 204 && r.status !== 200) alert_(errorText(r.status, r.body));
          reload();
        },
      },
    }, 'Acknowledge');
    cells.push(h('td', null, b));
  } else cells.push(h('td', null, ''));
  return h('tr', null, cells);
}

// a message is shown in the page, never in a dialog of the browser
function alert_(text) {
  const main = document.querySelector('main');
  if (main) main.prepend(h('p', { class: 'error', role: 'alert' }, text));
}

function table(head, rows, empty) {
  if (!rows.length) return h('div', { class: 'table-wrap' }, h('p', { class: 'empty' }, empty));
  return h('div', { class: 'table-wrap' }, h('table', null, h('thead', null, h('tr', null, head.map(t => h('th', { scope: 'col' }, t)))), h('tbody', null, rows)));
}

async function alarmsView() {
  const my = state.epoch;
  const r = await api('GET', '/v1/alarms', {});
  if (my !== state.epoch) return;
  const box = h('div');
  if (r.status !== 200 || !r.body) {
    box.append(h('p', { class: 'error', role: 'alert' }, errorText(r.status, r.body)));
  } else {
    const canAck = listOf(state.me.permissions).includes('alarms.ack');
    const active = [...listOf(r.body.active)].sort((x, y) => severityRank(x.severity) - severityRank(y.severity) || (Date.parse(y.raised) || 0) - (Date.parse(x.raised) || 0));
    const history = [...listOf(r.body.history)];
    box.append(
      h('h2', null, 'Active'),
      table(['Severity', 'Alarm', 'Detail', 'Raised', ''], active.map(a => alarmRow(a, canAck, alarmsView)), 'No active alarms.'),
      h('h2', null, 'Recently cleared'),
      table(['Severity', 'Alarm', 'Detail', 'Raised', 'Cleared'], history.map(a => alarmRow(a, false, alarmsView)), 'Nothing cleared lately.'),
    );
  }
  shell('alarms', [h('h1', null, 'Alarms'), box]);
  refreshLater(alarmsView);
}

function accountView() {
  const forced = state.me.must_change_password;
  const oldp = h('input', { type: 'password', id: 'o', name: 'old', autocomplete: 'current-password', required: true });
  const newp = h('input', { type: 'password', id: 'n', name: 'new', autocomplete: 'new-password', required: true });
  const again = h('input', { type: 'password', id: 'a', name: 'again', autocomplete: 'new-password', required: true });
  const msg = h('p', { role: 'status' }, '');
  msg.hidden = true;
  const btn = h('button', { type: 'submit' }, 'Change the password');
  const form = h('form', {
    class: 'panel', on: {
      submit: async ev => {
        ev.preventDefault();
        msg.hidden = false;
        if (newp.value !== again.value) {
          msg.className = 'error';
          msg.textContent = 'The two new passwords are not the same.';
          return;
        }
        btn.disabled = true;
        const my = state.epoch;
        const r = await api('POST', '/v1/password', {}, { old_password: oldp.value, new_password: newp.value });
        if (my !== state.epoch) return;
        oldp.value = newp.value = again.value = '';
        if (r.status === 200 && r.body && typeof r.body.token === 'string') {
          saveSession(r.body.token, r.body.expires);
          const me = await api('GET', '/v1/me', {});
          if (me.status === 200 && me.body) state.me = me.body;
          go('#/dashboard');
          return;
        }
        msg.className = 'error';
        msg.textContent = errorText(r.status, r.body);
        btn.disabled = false;
      },
    },
  }, msg, h('label', { for: 'o' }, 'Current password'), oldp, h('label', { for: 'n' }, 'New password'), newp, h('label', { for: 'a' }, 'New password again'), again, btn);
  shell('account', [
    h('h1', null, 'Account'),
    forced ? h('p', { class: 'notice warn', role: 'status' }, 'You must change your password before you can use anything else.') : null,
    h('dl', { class: 'kv' }, h('dt', null, 'User'), h('dd', null, state.me.name), h('dt', null, 'Role'), h('dd', null, state.me.role), h('dt', null, 'Session ends'), h('dd', null, formatTime(state.expires))),
    h('h2', null, 'Password'),
    form,
  ]);
}

// ---- routing

const views = { dashboard: dashboardView, alarms: alarmsView, account: accountView };

async function route() {
  clearTimeout(state.timer);
  if (!state.token || !sessionLive(state.expires, Date.now())) {
    endSession();
    loginView('');
    return;
  }
  const my = state.epoch;
  try {
    if (!state.me) {
      const r = await api('GET', '/v1/me', {});
      if (my !== state.epoch) return;
      if (r.status !== 200 || !r.body || !Array.isArray(r.body.permissions)) {
        endSession();
        loginView(errorText(r.status, r.body));
        return;
      }
      state.me = r.body;
    }
    const want = (location.hash.match(/^#\/([a-z]+)$/) || [])[1];
    const allowed = (state.me.must_change_password ? pagesFor([]) : pagesFor(state.me.permissions)).map(p => p.id);
    const id = allowed.includes(want) ? want : allowed[0];
    if (location.hash !== `#/${id}`) history.replaceState(null, '', `#/${id}`); // no event: this call goes on
    await views[id]();
  } catch {
    // a view that could not be built: say so, and keep the way out (log out) and a way to try again
    if (state.me) shell('dashboard', [h('h1', null, 'Something went wrong'), h('p', { class: 'error', role: 'alert' }, 'This page could not be shown. Reload it, or log out and in again.')]);
    else loginView('The page could not be shown.');
  }
}

applyTheme();
loadSession();
window.addEventListener('hashchange', route);
route();
