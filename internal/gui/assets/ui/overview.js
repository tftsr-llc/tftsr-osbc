// SPDX-License-Identifier: AGPL-3.0-only
// The node at a glance: its place in its pair, whether it takes calls and how many are up, what runs, how full it is and what is alarming. Drawn from what
// /v1/overview says; a part that was not reported is shown as unknown, never as well.
import { h } from './dom.js';
import { overviewDiagram, errorText } from './lib.js';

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
  const calls = h('div', { class: `calls ${d.takingCalls === false ? 'bad' : d.takingCalls === true ? 'ok' : 'unknown'}` },
    h('div', { class: 'big' }, d.calls === null ? '—' : String(d.calls)),
    h('div', null, d.calls === 1 ? 'call up' : 'calls up'),
    h('div', { class: 'sub' }, d.takingCalls === true ? 'taking new calls' : d.takingCalls === false ? `refusing new calls with ${d.refusingCode}` : 'whether it takes calls is not known'));
  const flow = h('div', { class: 'flow', 'aria-label': 'Path of a call through this node' },
    h('div', { class: 'tile edge' }, 'Callers and trunks'), h('span', { class: 'arrow', 'aria-hidden': 'true' }, '→'),
    ...d.parts.flatMap((p, i) => [h('div', { class: `tile ${p.tone}` }, h('strong', null, p.title), h('span', null, TONE_TEXT[p.tone])), i < d.parts.length - 1 ? h('span', { class: 'arrow', 'aria-hidden': 'true' }, '→') : null]));
  const alarms = d.alarmTotal === null ? h('span', { class: 'sub' }, 'alarms not kept') : d.alarmTotal === 0 ? h('span', { class: 'chip ok' }, 'no active alarms') : h('a', { class: `chip ${d.worst || ''}`, href: '#/alarms' }, `${d.alarmTotal} active ${d.alarmTotal === 1 ? 'alarm' : 'alarms'}, worst ${d.worst}`);
  return h('section', { class: `nodecard role-${d.role}`, 'aria-label': 'This node' },
    h('div', { class: 'nodehead' }, h('span', { class: `badge role-${d.role}` }, ROLE_TEXT[d.role]), alarms),
    h('div', { class: 'nodebody' }, calls, h('div', { class: 'nodemid' }, flow, h('div', { class: 'meters' }, bar('Signalling memory', d.memory), bar('Media ports in use', d.ports)))));
}

// Fetch and draw. Returns an element; an unreadable overview is said so.
export async function overviewBox(ctx) {
  const my = ctx.state.epoch;
  const r = await ctx.api('GET', '/v1/overview', {});
  if (my !== ctx.state.epoch) return null;
  if (r.status !== 200 || !r.body) return h('p', { class: 'error', role: 'alert' }, errorText(r.status, r.body));
  return nodeCard(r.body);
}
