// SPDX-License-Identifier: AGPL-3.0-only
// The pair, live: one poll of /v1/overview every 2 seconds (not while the tab is hidden, never after the log out) that feeds the strip in the header, the
// node card and the pair panel, and says in words what changed (a screen reader hears it, a toast shows it). Text goes in as text nodes through h().
import { h } from './dom.js';
import { pairStrip, pairEvents, errorText, listOf } from './lib.js';

const POLL_MS = 2000;
const TOAST_MS = 8000;
const GLYPH = { ok: '✓', info: 'ℹ', warn: '▲', bad: '✕', unknown: '?' };

const st = { ctx: null, gen: 0, timer: 0, running: false, inflight: null, good: null, resp: null, subs: [], ticks: 0, live: null, toasts: null };

// ---- the poll

// A poll that comes back after the log out, a new login or a stop is dropped: the generation (and the token that asked) must be the same as at the start.
async function poll() {
  if (!st.ctx) return;
  if (st.inflight) return st.inflight;
  const ctx = st.ctx, gen = st.gen, token = ctx.state.token;
  const run = (async () => {
    const r = await ctx.api('GET', '/v1/overview', {});
    if (st.inflight === run) st.inflight = null; // only its own marker
    if (gen !== st.gen || token !== ctx.state.token) return;
    st.resp = { status: r.status, body: r.status === 200 && r.body && typeof r.body === 'object' ? r.body : null, failure: r.body };
    if (st.resp.body) {
      announce(pairEvents(st.good, st.resp.body));
      st.good = st.resp.body;
    }
    notify();
  })();
  st.inflight = run;
  return run;
}

// The overview now: a fresh answer for a view that is about to be drawn (the one in flight is awaited, not doubled).
export async function refreshNow(ctx) {
  st.ctx = ctx;
  await poll();
  return st.resp;
}

function loop() {
  clearTimeout(st.timer);
  if (!st.running) return;
  st.timer = setTimeout(async () => {
    try { if (!document.hidden) await poll(); } catch { /* the next tick tries again */ } finally { loop(); }
  }, POLL_MS);
}

function onVisible() {
  if (st.running && !document.hidden) { poll(); loop(); }
}

export function startPairPoll(ctx) {
  st.ctx = ctx;
  if (st.running) return;
  st.running = true;
  document.addEventListener('visibilitychange', onVisible);
  poll();
  loop();
}

export function stopPairPoll() {
  st.gen++;
  st.running = false;
  st.inflight = null;
  st.good = null;
  st.resp = null;
  st.subs = [];
  clearTimeout(st.timer);
  document.removeEventListener('visibilitychange', onVisible);
  if (st.live) st.live.textContent = '';
  if (st.toasts) st.toasts.replaceChildren();
}

// ---- who is drawn when an answer comes

// An element and the function that redraws it. One that was on the page and is not any more (the page was changed) is dropped.
export function subscribe(el, fn) {
  st.subs.push({ el, fn, seen: false, born: st.ticks });
}

function notify() {
  st.ticks++;
  st.subs = st.subs.filter(s => {
    if (s.el.isConnected) s.seen = true;
    else if (s.seen || st.ticks - s.born > 3) return false;
    return true;
  });
  for (const s of [...st.subs]) { try { s.fn(st.resp, st.good); } catch { /* one view that cannot be drawn does not stop the others */ } }
}

// ---- saying what changed

function ensureAnnouncers() {
  if (!st.live || !st.live.isConnected) {
    st.live = h('div', { id: 'pairlive', class: 'sr', role: 'status', 'aria-live': 'polite', 'aria-atomic': 'true' });
    st.toasts = h('div', { id: 'toasts', 'aria-hidden': 'true' });
    document.body.append(st.live, st.toasts);
  }
}

function announce(events) {
  if (!events.length) return;
  ensureAnnouncers();
  events = events.slice(0, 4);
  st.live.textContent = events.map(e => e.text).join('. ');
  for (const e of events) {
    const t = h('p', { class: `toast ${e.level}` }, h('span', { class: 'glyph', 'aria-hidden': 'true' }, GLYPH[e.level] || ''), e.text);
    st.toasts.append(t);
    while (st.toasts.children.length > 4) st.toasts.firstChild.remove();
    setTimeout(() => t.remove(), TOAST_MS);
  }
}

// ---- the strip of the header

// Null for a role that may not read the overview.
export function pairStripEl(ctx) {
  if (!ctx.state.me || ctx.state.me.must_change_password || !listOf(ctx.state.me.permissions).includes('status.read')) return null; // a forced password change is refused (and audited) on every poll
  const el = h('div', { class: 'pairstrip unknown', 'aria-label': 'Pair state' });
  let shown = '';
  const draw = resp => {
    let level, parts;
    if (!resp || resp.body === null) {
      level = 'unknown';
      parts = [resp ? errorText(resp.status, resp.failure) : 'Checking the pair state…'];
    } else {
      const s = pairStrip(resp.body.ha, location.host);
      level = s.level;
      parts = [s.text, s.where, ...s.flags.map(f => f.text)];
    }
    const key = `${level}|${parts.join('|')}`;
    if (key === shown) return;
    const changed = shown !== '';
    shown = key;
    el.className = `pairstrip ${level}${changed ? ' changed' : ''}`;
    const [head, ...rest] = parts;
    el.replaceChildren(h('span', { class: 'glyph', 'aria-hidden': 'true' }, GLYPH[level] || '?'), h('span', { class: 'sr' }, 'Pair state: '), h('strong', null, head), ...rest.filter(Boolean).map(t => h('span', { class: 'pairpart' }, t)));
    if (changed) setTimeout(() => el.classList.remove('changed'), 1800);
  };
  draw(st.resp);
  subscribe(el, draw);
  if (!st.resp) poll();
  return el;
}
