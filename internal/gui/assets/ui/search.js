// SPDX-License-Identifier: AGPL-3.0-only
// The search of the header: one box that finds any page, section, action or configuration field of the interface, and goes to it. The matching and the index
// are plain functions in lib.js (tested with node); this file is the box, its list and the walk to the element. Every text is a text node (h()), never markup.
import { h } from './dom.js';
import { pagesFor, listOf, buildIndex, search, pathToTarget, deepestPresent, plain } from './lib.js';
import { showConfigTab } from './config.js';
import { showMetricsTab } from './metrics.js';

const LIMIT = 10;
const WAIT_MS = 8000; // how long a page that is still loading is waited for
const HIT_MS = 2600; // how long the target stays marked
const RETRY_MS = 30000; // after a schema that could not be loaded, the next try is not before this

const st = { ctx: null, root: null, input: null, list: null, live: null, index: [], indexKey: '', schema: null, loading: false, failedAt: 0, gen: 0, timer: 0, results: [], active: -1, open: false, walk: 0, hit: null, hitTimer: 0, wired: false };

const focusable = el => el.querySelector('input:not(:disabled):not([type="hidden"]), select:not(:disabled), textarea:not(:disabled), button:not(:disabled)');
const reduced = () => typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches;

function permissions() {
  const me = st.ctx && st.ctx.state.me;
  if (!me) return [];
  return me.must_change_password ? [] : listOf(me.permissions);
}

// The index follows the role and the schema: made again when either changes.
function refreshIndex() {
  const perms = permissions();
  const key = `${perms.join(',')}|${st.schema ? 's' : ''}`;
  if (key === st.indexKey) return;
  st.indexKey = key;
  st.index = buildIndex(pagesFor(perms), perms.includes('config.read') ? st.schema : null, perms);
}

// The schema of the configuration is asked for once, at the first need (the first focus of the box), so that the fields are found from any page.
async function loadSchema() {
  const ctx = st.ctx;
  if (!ctx || st.schema || st.loading || !permissions().includes('config.read') || Date.now() - st.failedAt < RETRY_MS) return;
  st.loading = true;
  const gen = ++st.gen;
  const r = await ctx.api('GET', '/v1/config/schema', {});
  if (gen !== st.gen) return;
  st.loading = false;
  if (r.status === 200 && r.body && typeof r.body === 'object') {
    st.schema = r.body;
    refreshIndex();
    if (st.open) update();
  } else st.failedAt = Date.now();
}

function say(text) {
  st.live.textContent = text;
}

// ---- the list

function optionId(i) {
  return `sr-opt-${i}`;
}

function setActive(i) {
  st.active = i;
  for (const [n, li] of [...st.list.children].entries()) li.setAttribute('aria-selected', n === i ? 'true' : 'false');
  if (i >= 0 && st.list.children[i]) {
    st.input.setAttribute('aria-activedescendant', optionId(i));
    st.list.children[i].scrollIntoView({ block: 'nearest' });
  } else st.input.removeAttribute('aria-activedescendant');
}

function close() {
  st.open = false;
  st.list.hidden = true;
  st.list.replaceChildren();
  st.results = [];
  st.input.setAttribute('aria-expanded', 'false');
  st.input.removeAttribute('aria-activedescendant');
  st.active = -1;
}

function snippet(e) {
  const where = e.kind === 'field' ? `${e.key}${e.help ? ' – ' : ''}` : '';
  return plain(`${where}${e.help}`, 110);
}

function update() {
  const q = st.input.value;
  const found = search(st.index, q, LIMIT);
  st.results = found;
  if (!q.trim()) { close(); say(''); return; }
  st.open = true;
  st.list.hidden = false;
  st.input.setAttribute('aria-expanded', 'true');
  if (!found.length) {
    st.list.replaceChildren(h('li', { class: 'sr-none', role: 'presentation' }, 'Nothing matches that.'));
    st.active = -1;
    st.input.removeAttribute('aria-activedescendant');
    say('No results');
    return;
  }
  st.list.replaceChildren(...found.map((e, i) => h('li', {
    id: optionId(i), role: 'option', class: 'sr-opt', 'aria-selected': 'false', on: {
      mousedown: ev => ev.preventDefault(), // the box keeps the focus
      click: () => choose(e),
      mousemove: () => { if (st.active !== i) setActive(i); },
    },
  }, h('span', { class: 'sr-title' }, e.title), h('span', { class: 'sr-kind' }, e.kind === 'field' ? 'field' : e.kind),
  h('span', { class: 'sr-crumb' }, [...e.crumbs, e.title].join(' › ')), h('span', { class: 'sr-help' }, snippet(e)))));
  setActive(0);
  say(`${found.length} ${found.length === 1 ? 'result' : 'results'}`);
}

// ---- the walk to the element

function textOf(el) {
  return (el.textContent || '').replace(/\s+/g, ' ').trim();
}

function keyed(scope, key) {
  for (const el of scope.querySelectorAll('[data-key]')) if (el.getAttribute('data-key') === key) return el;
  return null;
}

// locate: the element a target is on the page now, or null while the page is not drawn yet.
function locate(t) {
  const main = document.querySelector('main');
  if (!main) return null;
  if (t.chain.length) {
    let scope = main;
    const found = deepestPresent(t.chain, k => {
      const el = keyed(scope, k);
      if (el) scope = el;
      return Boolean(el);
    });
    if (found === null) return null;
    return { el: keyed(main, t.chain[0]) && scope, whole: found === t.chain[t.chain.length - 1] };
  }
  if (t.tab && !t.heading) {
    const b = main.querySelector('.tabs [role="tab"][aria-selected="true"]');
    return b ? { el: b, whole: true } : null;
  }
  const want = t.heading || '';
  const heads = [...main.querySelectorAll(want ? 'h1, h2, h3, summary' : 'h1')];
  const head = want ? heads.find(x => textOf(x) === want) : heads[0];
  if (!head) return null;
  if (!t.action) return { el: head.tagName === 'SUMMARY' ? head.parentElement : head, whole: true };
  for (let n = head.nextElementSibling; n && !/^H[1-3]$/.test(n.tagName); n = n.nextElementSibling) {
    const b = n.tagName === 'BUTTON' ? n : n.querySelector('button, input, select');
    if (b) return { el: b, whole: true };
  }
  return { el: head, whole: true };
}

function mark(el) {
  if (st.hit) st.hit.classList.remove('search-hit');
  clearTimeout(st.hitTimer);
  st.hit = el;
  el.classList.add('search-hit');
  st.hitTimer = setTimeout(() => { el.classList.remove('search-hit'); if (st.hit === el) st.hit = null; }, HIT_MS);
}

// The walk may move the focus only while the person has not gone elsewhere: from nothing, the old heading, or the box itself.
function mayFocus() {
  const a = document.activeElement;
  return !a || a === document.body || !a.isConnected || a === st.input || a.tagName === 'H1';
}

function reveal(found, t) {
  let el = found.el;
  for (let d = el.tagName === 'DETAILS' ? el : el.closest('details'); d; d = d.parentElement && d.parentElement.closest('details')) d.open = true; // every collapsed section on the way
  let focus = el;
  if (!found.whole && t.chain.length) focus = [...el.querySelectorAll('button')].find(b => textOf(b) === 'Add' && !b.disabled) || focusable(el) || el; // a list without the item yet: its Add
  else if (el.tagName === 'DETAILS') focus = el.querySelector(':scope > summary') || el;
  else if (!/^(BUTTON|INPUT|SELECT|TEXTAREA|SUMMARY|A)$/.test(el.tagName)) focus = focusable(el) || el;
  if (!/^(BUTTON|INPUT|SELECT|TEXTAREA|SUMMARY|A)$/.test(focus.tagName) && !focus.hasAttribute('tabindex')) focus.setAttribute('tabindex', '-1');
  requestAnimationFrame(() => {
    if (mayFocus()) focus.focus({ preventScroll: true });
    focus.scrollIntoView({ block: 'center', behavior: reduced() ? 'auto' : 'smooth' });
    mark(el.classList && el.matches('input, select, textarea') && el.parentElement ? el.parentElement : el);
  });
}

// waitFor: the walk starts when the page it goes to is drawn (a page loads its data first), and gives up after a while with a word to the screen reader.
function waitFor(t, title, skipFirst) {
  const my = ++st.walk;
  const app = document.getElementById('app');
  let done = false;
  let obs = null;
  let timer = 0;
  const finish = () => { done = true; if (obs) obs.disconnect(); clearTimeout(timer); };
  const attempt = () => {
    if (done || my !== st.walk) { finish(); return; }
    const found = locate(t);
    if (!found || !found.el) return;
    finish();
    reveal(found, t);
    say(found.whole ? `Went to ${title}` : `Went to the section of ${title}. Switch it on or add an item to edit it.`);
  };
  obs = new MutationObserver(attempt);
  obs.observe(app, { childList: true, subtree: true });
  timer = setTimeout(() => {
    if (done || my !== st.walk) { finish(); return; }
    finish();
    const h1 = document.querySelector('main h1');
    if (h1 && mayFocus()) { h1.setAttribute('tabindex', '-1'); h1.focus(); }
    say(`Went to the page of ${title}, but could not find the place itself`);
  }, WAIT_MS);
  if (!skipFirst) attempt();
}

function choose(e) {
  const t = pathToTarget(e);
  close();
  st.input.value = '';
  if (!t) return;
  st.input.blur();
  const same = location.hash === t.hash;
  if (t.hash === '#/config' && t.tab) showConfigTab(t.tab);
  else if (t.hash === '#/metrics' && t.tab) showMetricsTab(t.tab);
  // on the page already: a field that is on the form needs no new drawing; another tab does
  const now = same && t.chain.length && t.tab === 'edit' ? locate(t) : null;
  const again = same && Boolean(t.tab) && !(now && now.whole);
  waitFor(t, e.title, again || !same); // after a new drawing, what is on the screen now is the old page
  if (!same) location.hash = t.hash;
  else if (again) st.ctx.redraw();
}

// ---- the box

function onInputKey(ev) {
  if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') {
    if (!st.results.length) return;
    ev.preventDefault();
    const n = st.results.length;
    setActive(ev.key === 'ArrowDown' ? (st.active + 1) % n : (st.active - 1 + n) % n);
  } else if (ev.key === 'Enter') {
    ev.preventDefault();
    const e = st.results[st.active >= 0 ? st.active : 0];
    if (e) choose(e);
  } else if (ev.key === 'Escape') {
    ev.preventDefault();
    if (st.open) close();
    else { st.input.value = ''; st.input.blur(); }
  } else if (ev.key === 'Tab') close();
}

function wireShortcuts() {
  if (st.wired) return;
  st.wired = true;
  document.addEventListener('pointerdown', ev => { if (st.root && !st.root.contains(ev.target)) st.walk++; }); // a click elsewhere ends a walk that waits
  document.addEventListener('keydown', ev => {
    if (!st.root || !st.root.isConnected || ev.defaultPrevented || ev.isComposing) return;
    const k = ev.key;
    const a0 = document.activeElement;
    const typing = a0 && (a0.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(a0.tagName));
    if ((ev.ctrlKey || ev.metaKey) && !ev.altKey && !ev.shiftKey && k.toLowerCase() === 'k' && !(ev.ctrlKey && !ev.metaKey && typing && a0 !== st.input)) { // Ctrl-K in a text field is the field's own (delete to the end of the line)
      ev.preventDefault();
      st.input.focus();
      st.input.select();
      return;
    }
    if (k !== '/' || ev.ctrlKey || ev.metaKey || ev.altKey) return;
    const a = document.activeElement;
    if (a && (a.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName))) return;
    ev.preventDefault();
    st.input.focus();
    st.input.select();
  });
}

// searchBox: the one box of the page, kept between the drawings of the header (the page is drawn again every few seconds on some pages).
export function searchBox(ctx) {
  st.ctx = ctx;
  if (!st.root) {
    st.input = h('input', {
      type: 'text', id: 'sr-input', role: 'combobox', autocomplete: 'off', spellcheck: 'false', placeholder: 'Search (press /)', 'aria-label': 'Search the whole interface',
      'aria-autocomplete': 'list', 'aria-expanded': 'false', 'aria-controls': 'sr-list', 'aria-haspopup': 'listbox', on: {
        input: () => { loadSchema(); clearTimeout(st.timer); st.timer = setTimeout(update, 60); },
        keydown: onInputKey,
        focus: () => { loadSchema(); if (st.input.value.trim()) update(); },
        blur: () => close(),
      },
    });
    st.input.maxLength = 100;
    st.list = h('ul', { id: 'sr-list', role: 'listbox', class: 'sr-list', 'aria-label': 'Search results' });
    st.list.hidden = true;
    st.live = h('div', { class: 'sr-live', role: 'status', 'aria-live': 'polite' });
    st.root = h('div', { class: 'search', role: 'search' }, st.input, st.list, st.live);
    wireShortcuts();
  }
  refreshIndex();
  return st.root;
}

// The header is built again at times, which takes the focus from the box: the page asks before and puts it back after.
export function searchHadFocus() {
  if (!st.input || document.activeElement !== st.input) return null;
  return { from: st.input.selectionStart, to: st.input.selectionEnd };
}

export function restoreSearchFocus(sel) {
  if (!sel || !st.input || !st.input.isConnected) return;
  st.input.focus({ preventScroll: true });
  try { st.input.setSelectionRange(sel.from, sel.to); } catch { /* none */ }
  if (st.open) update();
}

// The end of a session: what the index was made from is the session's.
export function forgetSearch() {
  st.walk++;
  st.gen++;
  clearTimeout(st.timer);
  st.schema = null;
  st.loading = false;
  st.failedAt = 0;
  st.index = [];
  st.indexKey = '';
  if (st.hit) st.hit.classList.remove('search-hit');
  st.hit = null;
  if (st.root) { st.input.value = ''; close(); say(''); st.root.remove(); }
}
