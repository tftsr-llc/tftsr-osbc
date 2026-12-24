// SPDX-License-Identifier: AGPL-3.0-only
// The node at a glance: its place in its pair, whether it takes calls and how many are up, what runs, how full it is and what is alarming. Drawn from what
// /v1/overview says; a part that was not reported is shown as unknown, never as well.
import { h, warningNotices } from './dom.js';
import { accountsNotice, overviewDiagram, errorText, nodeLines, quiesceStatus } from './lib.js';
import { refreshNow, subscribe } from './pair.js';

const ROLE_TEXT = { active: 'ACTIVE', standby: 'STANDBY', promoting: 'TAKING OVER', single: 'SINGLE NODE', unknown: 'ROLE UNKNOWN' };
const TONE_TEXT = { ok: 'running', bad: 'not running', unknown: 'not known' };

function bar(label, pct) {
  const known = Number.isInteger(pct);
  const tone = !known ? 'unknown' : pct >= 90 ? 'bad' : pct >= 70 ? 'warn' : 'ok';
  const fill = h('span', { class: `fill ${tone}` });
  fill.style.width = known ? `${Math.min(100, pct)}%` : '0%';
  return h('div', { class: 'meter' }, h('span', { class: 'meterlabel' }, label), h('span', { class: 'track', role: 'img', 'aria-label': `${label}: ${known ? `${pct} percent` : 'not known'}` }, fill), h('span', { class: 'meterval' }, known ? `${pct}%` : '—'));
}

// The picture of one node. `o` is the answer of /v1/overview (or null).
export function nodeCard(o) {
  const d = overviewDiagram(o);
  const calls = h('div', { class: `calls ${d.takingCalls === false ? (d.role === 'standby' ? 'unknown' : 'bad') : d.takingCalls === true ? 'ok' : 'unknown'}` },
    h('div', { class: 'big' }, d.calls === null ? '—' : String(d.calls)),
    h('div', null, d.calls === 1 ? 'call up' : 'calls up', d.role === 'standby' && d.calls > 0 ? ' on the active node (copied here)' : ''),
    h('div', { class: 'sub' }, d.takingCalls === true ? 'taking new calls' : d.emergencyOnly ? 'emergency calls only, until the restart' : d.takingCalls === false ? (d.refusingCode === null ? (d.role === 'standby' ? 'standby: not taking new calls' : 'refusing new calls') : `refusing new calls with ${d.refusingCode}`) : 'whether it takes calls is not known'));
  const flow = h('div', { class: 'flow', 'aria-label': 'Path of a call through this node' },
    h('div', { class: 'tile edge' }, 'Callers and trunks'), h('span', { class: 'arrow', 'aria-hidden': 'true' }, '→'),
    ...d.parts.flatMap((p, i) => [h('div', { class: `tile ${p.tone}` }, h('strong', null, p.title), h('span', null, TONE_TEXT[p.tone])), i < d.parts.length - 1 ? h('span', { class: 'arrow', 'aria-hidden': 'true' }, '→') : null]));
  const alarms = d.alarmTotal === null ? h('span', { class: 'sub' }, 'alarms not kept') : d.alarmTotal === 0 ? h('span', { class: 'chip ok' }, 'no active alarms') : h('a', { class: `chip ${d.worst || ''}`, href: '#/alarms' }, `${d.alarmTotal} active ${d.alarmTotal === 1 ? 'alarm' : 'alarms'}, worst ${d.worst}`);
  return h('section', { class: `nodecard role-${d.role}`, 'aria-label': 'This node' },
    h('div', { class: 'nodehead' }, h('span', { class: `badge role-${d.role}` }, ROLE_TEXT[d.role]), alarms),
    h('div', { class: 'nodebody' }, calls, h('div', { class: 'nodemid' }, flow, h('div', { class: 'meters' }, bar('Signalling memory', d.memory), bar('Media ports in use', d.ports)))));
}

const GLYPH = { ok: '✓', info: 'ℹ', warn: '▲', bad: '✕', unknown: '?' };

// A quiesce, said in the page: refusing, draining (calls still up) or drained. Null when the node takes calls.
export function quiesceBanner(o) {
  const q = quiesceStatus(o, null);
  if (q.kind === 'off' || q.kind === 'unknown') return null;
  return h('div', { class: `notice warn quiesce ${q.kind}` }, h('p', null, h('span', { class: 'glyph', 'aria-hidden': 'true' }, '▲'), h('strong', null, q.text)), h('p', { class: 'sub' }, q.kind === 'drained' ? 'No call is left on this node. Emergency calls are refused too. Take calls again from the Maintenance page.' : 'Emergency calls are refused too. Take calls again from the Maintenance page.'));
}

const ACCOUNTS_KEY = 'osbc-accounts-notice';
let closedNow = ''; // closed on this page, also when the browser keeps nothing

// The notice that the users of this node are, or were, replaced by those of its pair. Null when there is none; closing it is remembered in this browser.
export function accountsBanner(o) {
  let closed = closedNow;
  try { closed = closed || localStorage.getItem(ACCOUNTS_KEY) || ''; } catch { /* it is shown again */ }
  const n = accountsNotice(o ? o.ha : null, closed, Date.now());
  if (!n) return null;
  const box = h('div', { class: 'notice warn accounts', role: 'status' }, h('p', null, h('span', { class: 'glyph', 'aria-hidden': 'true' }, '▲'), n.text),
    n.key ? h('button', { type: 'button', class: 'secondary', on: { click: () => { closedNow = n.key; try { localStorage.setItem(ACCOUNTS_KEY, n.key); } catch { /* closed for this page only */ } box.remove(); } } }, 'Close this notice') : null);
  return box;
}

function side(n) {
  return h('section', { class: 'pairnode', 'aria-label': n.title }, h('h3', null, n.title),
    h('dl', { class: 'pairrows' }, n.rows.flatMap(r => [h('dt', null, r.label), h('dd', { class: `lv ${r.level}` }, h('span', { class: 'glyph', 'aria-hidden': 'true' }, GLYPH[r.level] || ''), r.value)])));
}

// The two nodes of a pair side by side: role, calls, quiesce, heartbeat, the service addresses, the fence and the last change. Null for a single node.
export function pairPanel(o) {
  if (!o || !o.ha || o.ha.configured !== true) return null;
  const n = nodeLines(o.ha, Number.isInteger(o.calls) ? o.calls : null);
  const vips = n.vips.service.length || n.vips.management ? h('p', null, h('strong', null, 'Service address: '), n.vips.service.join(', ') || 'none reported', n.vips.management ? h('span', null, h('strong', null, ' · Management address: '), n.vips.management) : null) : h('p', null, h('strong', null, 'Service address: '), 'not reported');
  return h('section', { class: 'pairpanel', 'aria-label': 'Pair' }, h('h2', null, 'Pair'),
    n.banner ? h('div', { class: `notice ${n.banner.level === 'bad' ? 'bad' : 'warn'} switchover`, role: 'status' }, h('span', { class: 'glyph', 'aria-hidden': 'true' }, GLYPH[n.banner.level]), h('strong', null, n.banner.text)) : null,
    h('div', { class: 'pairsides' }, side(n.mine), side(n.peer)),
    h('div', { class: 'pairfoot' }, vips, h('p', null, h('strong', null, 'Term: '), n.term, h('strong', null, ' · Last role change: '), n.lastChange), h('p', null, n.fence)));
}

// Fetch, draw, and keep drawing at every answer of the poll (every 2 seconds). Returns an element; an unreadable overview is said so.
// opts.onQuiesceChange is called once when the node starts or stops refusing calls (a page whose buttons depend on it draws itself again).
export async function overviewBox(ctx, opts = {}) {
  const my = ctx.state.epoch;
  const r = await refreshNow(ctx);
  if (my !== ctx.state.epoch) return null;
  const box = h('div', { class: 'overviewbox' });
  let was = null;
  let fired = false;
  const draw = resp => {
    if (!resp || resp.body === null) {
      box.replaceChildren(h('p', { class: 'error', role: 'alert' }, errorText(resp ? resp.status : 0, resp ? resp.failure : null)));
      return;
    }
    const refusing = quiesceStatus(resp.body, null).kind;
    const on = refusing !== 'off' && refusing !== 'unknown';
    if (was !== null && on !== was && !fired && opts.onQuiesceChange) { fired = true; opts.onQuiesceChange(); }
    was = on;
    box.replaceChildren(...[quiesceBanner(resp.body), accountsBanner(resp.body), ...warningNotices(resp.body.config_warnings), nodeCard(resp.body), pairPanel(resp.body)].filter(Boolean));
  };
  draw(r);
  subscribe(box, draw);
  return box;
}
