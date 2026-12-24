// SPDX-License-Identifier: AGPL-3.0-only
// The web interface of the SBC. Every piece of text from the service goes into the page as a text node (never as markup), and the only thing that leaves
// the page is a request to this same service with the bearer token in its header.
import { h, safeLink, table } from './dom.js';
import { overviewBox } from './overview.js';
import { startPairPoll, stopPairPoll, pairStripEl } from './pair.js';
import { configView, leaveConfig } from './config.js';
import { metricsView, forgetMetrics } from './metrics.js';
import { maintenanceView, recordingsView, upgradeView } from './ops.js';
import { callsView } from './cdr.js';
import { traceView } from './trace.js';
import { supportView } from './support.js';
import { channelsView, leaveChannels } from './channels.js';
import { usersView, auditView, leaveAdmin, forgetAdmin } from './admin.js';
import { sshKeysPanel } from './keys.js';
import { ssoView } from './sso.js';
import { searchBox, searchHadFocus, restoreSearchFocus, forgetSearch } from './search.js';
import { listOf, endsSession, pagesFor, severityRank, formatTime, errorText, sessionLive, authHeader, alarmCounts, safePath, cutAtLine, parseSsoHash, ssoReasonText, loginProviders } from './lib.js';

const SESSION_KEY = 'osbc.session';
const THEME_KEY = 'osbc.theme';
const REFRESH_MS = 10000;

const state = { token: '', expires: '', me: null, timer: 0, epoch: 0 };

// ---- small helpers

function mount(...nodes) {
  clearTimeout(state.timer);
  state.epoch++; // a view that was still loading is out of date
  const root = document.getElementById('app');
  root.replaceChildren(...nodes);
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
  stopPairPoll();
  forgetAdmin();
  forgetMetrics();
  forgetSearch();
  leaveConfig();
  clearTimeout(state.timer);
  state.token = '';
  state.expires = '';
  state.me = null;
  sessionStorage.removeItem(SESSION_KEY);
}

// asText: the answer is text (the metrics), read to at most 2 MB, and given as a string; 'file': a file, given as a Blob.
async function api(method, template, params, body, query, asText) {
  const headers = { Accept: asText === 'file' ? '*/*' : asText ? 'text/plain' : 'application/json', ...authHeader(state.token) };
  const init = { method, headers, credentials: 'omit', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer' };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const sent = state.token; // the session that makes this request: its 401 ends that session only
  let res;
  try {
    const qs = query && Object.keys(query).length ? `?${new URLSearchParams(query)}` : '';
    res = await fetch(safePath(template, params) + qs, init);
  } catch {
    return { status: 0, body: null };
  }
  let data = null;
  let cut = false;
  const file = asText === 'file' && res.status === 200;
  if (res.status !== 204) {
    try {
      if (file) data = await res.blob(); else if (asText && asText !== 'file') { const c = cutAtLine(await res.text(), 2 * 1024 * 1024); data = c.text; cut = c.cut; } else data = await res.json();
    } catch { data = null; }
  }
  if (endsSession(res.status, template, Boolean(sent) && state.token === sent)) {
    endSession();
    route();
  }
  return { status: res.status, body: data, cut };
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

async function loginView(message) {
  const user = h('input', { type: 'text', id: 'u', name: 'username', autocomplete: 'username', required: true, autofocus: true });
  const pass = h('input', { type: 'password', id: 'p', name: 'password', autocomplete: 'current-password', required: true });
  const err = h('p', { class: 'error', role: 'alert' }, message || '');
  err.hidden = !message;
  const btn = h('button', { type: 'submit' }, 'Log in');
  const how = h('select', { id: 'how', name: 'how' }, h('option', { value: 'local' }, 'Local account'));
  const howField = h('div', { class: 'field' }, h('label', { for: 'how' }, 'Sign in with'), how);
  howField.hidden = true;
  const form = h('form', {
    class: 'panel', on: {
      submit: async ev => {
        ev.preventDefault();
        btn.disabled = true;
        const r = how.value === 'ldap' ? await api('POST', '/v1/sso/ldap/login', {}, { username: user.value, password: pass.value }) : await api('POST', '/v1/login', {}, { username: user.value, password: pass.value });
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
  }, err, howField, h('label', { for: 'u' }, 'User name'), user, h('label', { for: 'p' }, 'Password'), pass, btn);
  const sso = h('div', { class: 'sso' });
  mount(h('div', { class: 'login' }, h('div', { class: 'box' }, h('img', { src: '/ui/logo-horizontal.svg', alt: 'TFTSR', class: 'logo-on-light' }), h('img', { src: '/ui/logo-horizontal-light.svg', alt: 'TFTSR', class: 'logo-on-dark' }), form, sso, h('p', null, themeButton()))));
  // The other ways to sign in are offered when the service says they are on; the local login works without them.
  const my = state.epoch; // after the mount: a page drawn later makes this answer out of date
  const pr = await api('GET', '/v1/sso/providers', {});
  if (my !== state.epoch || pr.status !== 200) return;
  for (const p of loginProviders(pr.body)) {
    if (p.id === 'oidc') {
      sso.append(h('button', { type: 'button', class: 'secondary', on: { click: () => location.assign('/v1/sso/oidc/start') } }, `Sign in with ${p.name}`));
    } else {
      how.append(h('option', { value: 'ldap' }, p.name));
      howField.hidden = false;
    }
  }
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
  const strip = pairStripEl(ctx); // null for a role that may not read the overview
  if (strip) startPairPoll(ctx); else stopPairPoll();
  const hadFocus = searchHadFocus(); // the header is drawn again: the box keeps its place and its text
  mount(
    h('header', { class: 'top' }, h('img', { src: '/ui/logo-horizontal-light.svg', alt: 'TFTSR' }), nav, searchBox(ctx), h('div', { class: 'who' }, `${state.me.name} (${state.me.role})`, themeButton(), out), strip),
    h('main', null, content),
  );
  restoreSearchFocus(hadFocus);
}

function refreshLater(fn, ms) {
  state.timer = setTimeout(fn, ms || REFRESH_MS);
}

async function dashboardView() {
  const my = state.epoch;
  const r = await api('GET', '/v1/status', {});
  if (my !== state.epoch) return;
  const box = h('div');
  const node = await overviewBox(ctx);
  if (my !== state.epoch) return;
  if (node) box.append(node);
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
    h('td', { class: 'wrap' }, String(a.detail || '')),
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
    state.me.realm ? h('p', { class: 'notice' }, 'This account signs in through a provider: its password and its role are managed there.') : [h('h2', null, 'Password'), form, forced ? null : [h('h2', null, 'SSH keys'), sshKeysPanel(ctx, state.me.name, () => {})]].flat(),
  ]);
}

// ---- routing


const ctx = { api, shell, state, refreshLater, redraw: () => route() };
const views = { dashboard: dashboardView, alarms: alarmsView, config: () => configView(ctx), metrics: () => metricsView(ctx), maintenance: () => maintenanceView(ctx), recordings: () => recordingsView(ctx), calls: () => callsView(ctx), trace: () => traceView(ctx), support: () => supportView(ctx), upgrade: () => upgradeView(ctx), channels: () => channelsView(ctx), users: () => usersView(ctx), sso: () => ssoView(ctx), audit: () => auditView(ctx), account: accountView };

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
    if (id !== 'config') leaveConfig();
    if (id !== 'users') leaveAdmin();
    if (id !== 'channels') leaveChannels();
    await views[id]();
  } catch {
    // a view that could not be built: say so, and keep the way out (log out) and a way to try again
    if (state.me) shell('dashboard', [h('h1', null, 'Something went wrong'), h('p', { class: 'error', role: 'alert' }, 'This page could not be shown. Reload it, or log out and in again.')]);
    else loginView('The page could not be shown.');
  }
}

// The page is sent back from a sign-in at a provider with a one-time code (or a reason) in the fragment. The fragment is taken out of the address at once
// (it is not kept in the history), and the code is traded for the session in a POST: the session token itself is never in an address.
async function finishSso() {
  const found = parseSsoHash(location.hash);
  if (!found) return false;
  history.replaceState(null, '', location.pathname);
  endSession();
  if (found.error) { loginView(ssoReasonText(found.error)); return true; }
  const r = await api('POST', '/v1/sso/exchange', {}, { code: found.code });
  if (r.status === 200 && r.body && typeof r.body.token === 'string') {
    saveSession(r.body.token, r.body.expires);
    go('#/dashboard');
  } else {
    loginView(errorText(r.status, r.body));
  }
  return true;
}

applyTheme();
loadSession();
window.addEventListener('hashchange', route);
finishSso().then(done => { if (!done) route(); });
