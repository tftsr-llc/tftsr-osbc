// SPDX-License-Identifier: AGPL-3.0-only
// Maintenance (quiesce, force, take calls again), the switchover of a pair, the clock acknowledgement and the recordings of calls.
// Every action here ends or refuses calls, emergency calls included, so each asks first and says what it will do. The service checks it all again.
import { h, table } from './dom.js';
import { overviewBox } from './overview.js';
import { upgradeReadiness, UPGRADE_STEPS, QUIESCE_CODES, FORCE_PHRASE, validCallId, maintenanceText, plain, listOf, errorText, formatTime } from './lib.js';

const notice = (kind, text) => h('p', { class: kind, role: kind === 'error' ? 'alert' : 'status' }, text);
const has = (ctx, perm) => listOf(ctx.state.me.permissions).includes(perm);
const okStatus = r => r.status >= 200 && r.status < 300;

// A panel that says what will happen and does it only on a second press, once. A second press is taken by the same button, so it cannot be doubled.
// One request of these at a time, from any panel: a second press (or a new panel opened while one is out) sends nothing.
let inflight = false;

// Whether the page and the session are still those that asked: a result for another page, or another user, is not applied.
const stillHere = ctx => { const my = ctx.state.epoch, tok = ctx.state.token; return () => my === ctx.state.epoch && tok === ctx.state.token; };

function askFirst(text, label, action, msg) {
  const cancel = h('button', { type: 'button', class: 'secondary', on: { click: () => { if (!inflight) msg.replaceChildren(); } } }, 'Cancel');
  const go = h('button', {
    type: 'button', class: 'danger', on: {
      click: async () => {
        if (inflight) return;
        inflight = true;
        go.disabled = true; cancel.disabled = true;
        let err;
        try { err = await action(); } catch { err = 'The request could not be made.'; }
        inflight = false;
        if (err) { go.disabled = false; cancel.disabled = false; msg.replaceChildren(notice('error', err)); }
      },
    },
  }, label);
  return h('div', { class: 'notice warn' }, h('p', null, text), go, ' ', cancel);
}

export async function maintenanceView(ctx) {
  const my = ctx.state.epoch;
  const r = await ctx.api('GET', '/v1/maintenance', {});
  if (my !== ctx.state.epoch) return;
  const msg = h('div');
  const node = await overviewBox(ctx);
  if (my !== ctx.state.epoch) return;
  const body = [h('h1', null, 'Maintenance'), node, msg];
  const manage = has(ctx, 'maintenance.manage');
  if (r.status !== 200 || !r.body) {
    body.push(notice('error', errorText(r.status, r.body)));
  } else {
    const rep = r.body;
    const quiet = rep.state === 'quiescing' || rep.state === 'drained';
    body.push(h('div', { class: quiet ? 'notice warn' : 'notice' }, h('p', null, maintenanceText(rep)), rep.since ? h('p', null, `Since ${formatTime(rep.since)}.`) : null));
    if (manage) {
      const run = async (path, bodyObj) => {
        const here = stillHere(ctx);
        const a = await ctx.api('POST', path, {}, bodyObj);
        if (!here()) return '';
        if (okStatus(a)) { ctx.redraw(); return ''; }
        return errorText(a.status, a.body);
      };
      if (!quiet) {
        const code = h('select', { id: 'qc', 'aria-label': 'The answer to a new call' }, QUIESCE_CODES.map(c => h('option', { value: String(c) }, String(c))));
        body.push(h('h2', null, 'Quiesce'), h('p', null, 'Refuse new calls. Calls that are up go on. EMERGENCY CALLS ARE REFUSED TOO.'), h('div', { class: 'toolbar' }, h('label', { for: 'qc' }, 'Answer with'), code,
          h('button', {
            type: 'button', class: 'secondary', on: {
              click: () => {
                const c = Number(code.value); // read once: what is asked and what is sent are the same
                code.disabled = true;
                msg.replaceChildren(askFirst(`Refuse every new call with ${c}, emergency calls included, until you take calls again?`, 'Quiesce now', async () => { const e = await run('/v1/maintenance/quiesce', { code: c }); if (e) code.disabled = false; return e; }, msg));
              },
            },
          }, 'Quiesce…')));
      } else {
        const phrase = h('input', { type: 'text', id: 'fp', autocomplete: 'off', 'aria-label': `Type ${FORCE_PHRASE} to end the calls` });
        const force = h('button', {
          type: 'button', class: 'danger', on: {
            click: async () => {
              if (phrase.value !== FORCE_PHRASE) { msg.replaceChildren(notice('error', `Type ${FORCE_PHRASE} exactly to end the calls.`)); return; }
              force.disabled = true;
              const err = await run('/v1/maintenance/force', { confirm: phrase.value });
              if (err) { force.disabled = false; msg.replaceChildren(notice('error', err)); }
            },
          },
        }, 'End the calls that are left');
        body.push(h('h2', null, 'Take calls again'), h('button', {
          type: 'button', on: {
            click: () => msg.replaceChildren(askFirst('Take new calls again?', 'Take calls', () => run('/v1/maintenance/cancel'), msg)),
          },
        }, 'Take calls again…'),
        h('h2', null, 'End the calls that are left'), h('p', null, `This ends every call that is up, EMERGENCY CALLS INCLUDED. It cannot be undone. Type ${FORCE_PHRASE} to allow it.`), h('div', { class: 'toolbar' }, h('label', { for: 'fp', class: 'sr' }, 'Confirmation'), phrase, force));
      }
    }
  }
  if (manage) {
    const sw = h('div');
    body.push(h('h2', null, 'Pair switchover'), h('p', null, 'Ask the active node of a pair to hand the role to its standby. Calls and media are not kept yet (docs/MAINTENANCE.md).'), h('button', {
      type: 'button', class: 'secondary', on: {
        click: () => sw.replaceChildren(askFirst('Hand the active role to the standby now? Calls that are up are not kept.', 'Switch over', async () => {
          const here = stillHere(ctx);
          const a = await ctx.api('POST', '/v1/ha/switchover', {});
          if (!here()) return '';
          if (okStatus(a)) { sw.replaceChildren(notice('good', 'The switchover was asked of the HA service. Look at the alarms for the result.')); return ''; }
          return errorText(a.status, a.body);
        }, sw)),
      },
    }, 'Switch over…'), sw);
  }
  if (has(ctx, 'license.manage')) {
    const ck = h('div');
    body.push(h('h2', null, 'System clock'), h('p', null, 'After a clock rollback, a lock or a damaged record of the time was found, say that the system clock is right. Do this only when it is.'), h('button', {
      type: 'button', class: 'secondary', on: {
        click: () => ck.replaceChildren(askFirst('Say that the system clock is right? This clears the rollback, the lock and the grace.', 'The clock is right', async () => {
          const here = stillHere(ctx);
          const a = await ctx.api('POST', '/v1/license/clock/ack', {});
          if (!here()) return '';
          if (okStatus(a)) { ck.replaceChildren(notice('good', 'Acknowledged.')); return ''; }
          return errorText(a.status, a.body);
        }, ck)),
      },
    }, 'The clock is right…'), ck);
  }
  ctx.shell('maintenance', body);
}

export async function recordingsView(ctx) {
  const my = ctx.state.epoch;
  const r = await ctx.api('GET', '/v1/recordings', {});
  if (my !== ctx.state.epoch) return;
  const msg = h('div');
  const body = [h('h1', null, 'Recordings'), msg];
  const manage = has(ctx, 'recordings.manage') && r.status !== 404; // no form to record a call on an SBC that cannot
  if (r.status === 404) {
    // not an error: this SBC has no recording client until the configuration has a SIPREC section
    body.push(h('p', { class: 'notice', role: 'status' }, `${errorText(r.status, r.body)} Recording is set up in the configuration (the SIPREC section).`));
  } else if (r.status !== 200 || !r.body) {
    body.push(notice('error', errorText(r.status, r.body)));
  } else {
    const rows = listOf(r.body.recordings).filter(x => x && typeof x === 'object' && typeof x.call_id === 'string' && x.call_id !== '').map(x => {
      const stop = h('button', {
        type: 'button', class: 'secondary', on: {
          click: () => msg.replaceChildren(askFirst(`End the recording of the call ${plain(x.call_id)}${plain(x.call_id) === x.call_id ? '' : ' (its Call-ID has characters that are not shown)'}? The call goes on.${x.emergency ? ' THIS IS AN EMERGENCY CALL: its recording may be required.' : ''}`, 'End the recording', async () => {
            const here = stillHere(ctx);
            const a = await ctx.api('DELETE', '/v1/recordings/{call_id}', { call_id: x.call_id });
            if (!here()) return '';
            if (okStatus(a)) { ctx.redraw(); return ''; }
            return errorText(a.status, a.body);
          }, msg)),
        },
      }, 'End…');
      return h('tr', null, h('td', null, plain(x.call_id)), h('td', null, x.recording ? 'recording' : 'not recording'), h('td', null, listOf(x.servers).map(s => plain(s)).join(', ')), h('td', null, formatTime(x.since)), h('td', null, x.emergency ? 'emergency' : ''), manage ? h('td', null, stop) : h('td'));
    });
    body.push(table(['Call-ID', 'State', 'Recording servers', 'Since', '', ''], rows, 'No calls are being recorded.'));
  }
  if (manage) {
    const id = h('input', { type: 'text', id: 'ci', autocomplete: 'off', required: true });
    const go = h('button', { type: 'submit' }, 'Record the call');
    body.push(h('h2', null, 'Record a call'), h('form', {
      class: 'panel', on: {
        submit: async ev => {
          ev.preventDefault();
          const v = id.value.trim();
          if (!validCallId(v)) { msg.replaceChildren(notice('error', 'A Call-ID is 1 to 256 printable characters with no space.')); return; }
          go.disabled = true;
          const here = stillHere(ctx);
          const a = await ctx.api('POST', '/v1/recordings', {}, { call_id: v });
          if (!here()) return;
          if (okStatus(a)) { ctx.redraw(); return; }
          go.disabled = false;
          msg.replaceChildren(notice('error', errorText(a.status, a.body)));
        },
      },
    }, h('label', { for: 'ci' }, 'Call-ID of an answered call'), id, go));
  }
  ctx.shell('recordings', body);
}

// The upgrade page only reads and says. The upgrade is made on the host with the tool from a mounted release ISO: starting a package upgrade as root from the web would give
// anyone who gets a token the means to replace the software of a 911 SBC, so this page does not.
export async function upgradeView(ctx) {
  const my = ctx.state.epoch;
  const [st, mt, al] = await Promise.all([ctx.api('GET', '/v1/status', {}), ctx.api('GET', '/v1/maintenance', {}), ctx.api('GET', '/v1/alarms', {}, undefined, { history: '0' })]);
  if (my !== ctx.state.epoch) return;
  const body = [h('h1', null, 'Upgrade')];
  if (st.status !== 200 || !st.body) {
    body.push(notice('error', errorText(st.status, st.body)));
  } else {
    const version = String(st.body.version || '');
    const rd = upgradeReadiness(version, mt.status === 200 ? mt.body : null, al.status === 200 && al.body && Array.isArray(al.body.active) ? al.body.active : null);
    body.push(h('dl', { class: 'kv' }, h('dt', null, 'Release running'), h('dd', null, plain(version) || '—')),
      rd.ready ? notice('good', 'Nothing stands in the way of an upgrade of this node.') : h('div', { class: 'notice warn' }, h('p', null, 'Before an upgrade of this node:'), h('ul', null, rd.problems.map(p => h('li', null, p)))));
  }
  body.push(h('h2', null, 'How an upgrade is made'), h('p', null, 'The upgrade is made on the host, as root, from a release ISO that an operator mounts there. It is not started from the web: that would let a token replace the software of an emergency call system.'), h('ol', null, UPGRADE_STEPS.map(s => h('li', null, s))));
  ctx.shell('upgrade', body);
}
