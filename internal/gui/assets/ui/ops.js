// SPDX-License-Identifier: AGPL-3.0-only
// Maintenance (quiesce, force, take calls again), the switchover of a pair, the clock acknowledgement and the recordings of calls.
// Every action here ends or refuses calls, emergency calls included, so each asks first and says what it will do. The service checks it all again.
import { h, table } from './dom.js';
import { overviewBox } from './overview.js';
import { consoleFilesPanel } from './files.js';
import { refreshNow } from './pair.js';
import { activeAlarms, bytesToBase64, chunkRanges, applyPhrase, applyBody, FORCE_UPGRADE_PHRASE, FORCE_UPGRADE_RISKS, upgradeStatusText, formatBytes, validSha256, upgradeReadiness, UPGRADE_STEPS, QUIESCE_CODES, FORCE_PHRASE, validCallId, maintenanceText, plain, listOf, errorText, formatTime, switchoverPlan, switchoverProgress, switchoverPhrase, takeoverPlan, takeoverProgress, takeoverFailedAt, TAKEOVER_PHRASE, quiesceHelp, peerQuiescePlan, recordingsPlace, recordingSound, recordingsWhy, audioPhrase } from './lib.js';
import { askAudio } from './config.js';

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

// After a switchover was asked: look at the overview every 2 seconds (the poll of the page header feeds it too) until the role changed, the request failed, or 60 s
// have passed, and say it in the panel.
async function followSwitchover(ctx, plan, box, here) {
  const t0 = Date.now();
  box.replaceChildren(notice('good', 'The switchover was asked. Waiting for the pair to switch over…'));
  for (;;) {
    await new Promise(r => setTimeout(r, 2000));
    if (!here()) return;
    const r = await refreshNow(ctx);
    if (!here()) return;
    const p = switchoverProgress(plan, r && r.body);
    if (p.done) { box.replaceChildren(notice(p.level, p.text)); return; }
    if (Date.now() - t0 > 60000) { box.replaceChildren(notice('error', 'The pair has not switched over after a minute. It is as it was, or still moving: look at the pair panel above and at the alarms.')); return; }
    box.replaceChildren(notice('good', p.text));
  }
}

// Taking over by hand, on a node that waits because the other one is silent (docs/HA-REPLICATION.md): the person types that the other node is powered off, and the
// panel follows what comes of it. Nothing is drawn on a node that does not wait.
function takeoverSection(ctx, ha, body) {
  const plan = takeoverPlan(ha);
  if (!plan) return;
  const box = h('div', plan.running ? notice('good', takeoverProgress(plan, null).text) : plan.last ? notice('error', plan.last) : null);
  const phrase = h('input', { type: 'text', id: 'tkp', autocomplete: 'off', spellcheck: 'false' });
  const go = h('button', {
    type: 'button', class: 'danger', on: {
      click: async () => {
        if (phrase.value !== TAKEOVER_PHRASE) { box.replaceChildren(notice('error', `Type ${TAKEOVER_PHRASE} exactly to take over.`)); return; }
        if (inflight) return;
        inflight = true;
        go.disabled = true;
        const here = stillHere(ctx);
        let a = null, before = null;
        try { before = takeoverFailedAt((await refreshNow(ctx) || {}).body); } catch { /* not known */ }
        try { a = await ctx.api('POST', '/v1/ha/takeover', {}, { confirm: phrase.value }); } catch { /* said below */ }
        inflight = false;
        if (!here()) return;
        if (!a || !okStatus(a)) { go.disabled = false; box.replaceChildren(notice('error', a ? errorText(a.status, a.body) : 'The request could not be made.')); return; }
        for (const t0 = Date.now(); Date.now() - t0 < 180000;) {
          box.replaceChildren(notice('good', takeoverProgress(plan, null).text));
          await new Promise(r => setTimeout(r, 2000));
          if (!here()) return;
          const r = await refreshNow(ctx);
          if (!here()) return;
          const p = takeoverProgress(plan, r && r.body, before);
          if (p.done) { box.replaceChildren(notice(p.level, p.text)); go.disabled = p.level === 'good'; return; }
        }
        go.disabled = false;
        box.replaceChildren(notice('error', 'This node is not the active node after three minutes: look at the alarms.'));
      },
    },
  }, 'Take over by hand');
  body.push(h('h2', null, 'Take over by hand'), h('p', null, plan.intro), h('p', { class: 'notice warn', role: 'status' }, plan.warning),
    h('div', { class: 'toolbar' }, h('label', { for: 'tkp' }, `Type ${TAKEOVER_PHRASE} to allow it`), phrase, go), box);
}

// The switchover was refused because calls would lose their audio: the person may type the phrase that the refusal named and hand the role over all the same.
function switchoverAnyway(ctx, plan, sw, need, why) {
  const phrase = h('input', { type: 'text', id: 'swp', autocomplete: 'off', spellcheck: 'false' });
  const out = h('div');
  const go = h('button', {
    type: 'button', class: 'danger', on: {
      click: async () => {
        if (phrase.value !== need) { out.replaceChildren(notice('error', `Type ${need} exactly.`)); return; }
        go.disabled = true;
        const here = stillHere(ctx);
        let a = null;
        try { a = await ctx.api('POST', '/v1/ha/switchover', {}, { confirm: phrase.value }); } catch { /* said below */ }
        if (!here()) return;
        if (a && okStatus(a)) { await followSwitchover(ctx, plan, sw, here); return; }
        const next = a ? switchoverPhrase(a.body) : null; // more calls than a moment ago
        if (next) { switchoverAnyway(ctx, plan, sw, next, errorText(a.status, a.body)); return; }
        go.disabled = false;
        out.replaceChildren(notice('error', a ? errorText(a.status, a.body) : 'The request could not be made.'));
      },
    },
  }, 'Switch over all the same');
  sw.replaceChildren(notice('error', why), h('div', { class: 'toolbar' }, h('label', { for: 'swp' }, `Type ${need} to allow it`), phrase, go), out);
}

// The active node of a pair asks its standby to quiesce or resume (the address of the pair is always the active node's, which is never quiesced itself): the standby
// carries it out with its own rules and may refuse, and the answer says why. The page is drawn again once the heartbeat has had time to carry the new state.
function peerSection(ctx, ha, help, body, msg) {
  const plan = peerQuiescePlan(ha);
  if (!plan.available) return;
  const ask = async (path, bodyObj) => {
    const here = stillHere(ctx);
    const a = await ctx.api('POST', path, {}, bodyObj);
    if (!here()) return '';
    if (!okStatus(a)) return errorText(a.status, a.body);
    msg.replaceChildren(notice('good', 'Done. The standby answered; the pair panel shows its state in a moment.'));
    await new Promise(r => setTimeout(r, 2500));
    if (here()) ctx.redraw();
    return '';
  };
  body.push(h('h2', null, 'Quiesce the standby'), h('p', null, help.text), h('p', { class: plan.canQuiesce || plan.canResume ? 'notice' : 'notice warn', role: 'status' }, plan.text));
  if (plan.canQuiesce) {
    const code = h('select', { id: 'pqc', 'aria-label': 'The answer to a new call, on the standby' }, QUIESCE_CODES.map(c => h('option', { value: String(c) }, String(c))));
    body.push(h('div', { class: 'toolbar' }, h('label', { for: 'pqc' }, 'Answer with'), code,
      h('button', {
        type: 'button', class: 'secondary', on: {
          click: () => {
            const c = Number(code.value); // read once: what is asked and what is sent are the same
            code.disabled = true;
            msg.replaceChildren(askFirst(`Make the standby refuse every new call with ${c}, emergency calls included, and not take over until you resume it? The pair has no failover meanwhile.`, 'Quiesce the standby', async () => { const e = await ask('/v1/maintenance/peer/quiesce', { code: c }); if (e) code.disabled = false; return e; }, msg));
          },
        },
      }, 'Quiesce the standby…')));
  }
  if (plan.canResume && plan.quiesced) {
    body.push(h('h2', null, 'Resume the standby'), h('button', {
      type: 'button', on: {
        click: () => msg.replaceChildren(askFirst('Make the standby take new calls (and a failover) again?', 'Resume the standby', () => ask('/v1/maintenance/peer/cancel'), msg)),
      },
    }, 'Resume the standby…'));
  }
}

export async function maintenanceView(ctx) {
  const my = ctx.state.epoch;
  const r = await ctx.api('GET', '/v1/maintenance', {});
  if (my !== ctx.state.epoch) return;
  const msg = h('div');
  const node = has(ctx, 'status.read') ? await overviewBox(ctx, { onQuiesceChange: () => ctx.redraw() }) : null; // the overview needs status.read; an auditor has maintenance.read only
  if (my !== ctx.state.epoch) return;
  const body = [h('h1', null, 'Maintenance'), node, msg];
  const ov = node ? await refreshNow(ctx) : null; // the pair as this node sees it: what the actions below say and do depends on its role
  if (my !== ctx.state.epoch) return;
  const ha = ov && ov.body && typeof ov.body === 'object' ? ov.body.ha : undefined;
  const help = quiesceHelp(ha);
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
      if (!quiet && help.kind !== 'active') { // the active node of a pair is not quiesced itself: its standby is (below)
        const code = h('select', { id: 'qc', 'aria-label': 'The answer to a new call' }, QUIESCE_CODES.map(c => h('option', { value: String(c) }, String(c))));
        body.push(h('h2', null, 'Quiesce'), help.kind === 'standby' ? h('p', null, help.text) : null, h('p', null, 'Refuse new calls. Calls that are up go on. EMERGENCY CALLS ARE REFUSED TOO.'), h('div', { class: 'toolbar' }, h('label', { for: 'qc' }, 'Answer with'), code,
          h('button', {
            type: 'button', class: 'secondary', on: {
              click: () => {
                const c = Number(code.value); // read once: what is asked and what is sent are the same
                code.disabled = true;
                msg.replaceChildren(askFirst(`Refuse every new call with ${c}, emergency calls included, until you take calls again?`, 'Quiesce now', async () => { const e = await run('/v1/maintenance/quiesce', { code: c }); if (e) code.disabled = false; return e; }, msg));
              },
            },
          }, 'Quiesce…')));
      } else if (quiet) { // taking calls again and ending what is left are for a node that is quiesced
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
      if (help.kind === 'active') peerSection(ctx, ha, help, body, msg);
    }
  }
  if (manage) takeoverSection(ctx, ha, body);
  if (manage) {
    // from either node: on the active node the role goes to the standby, on the standby the pair is asked to hand it to this node
    const plan = ov && ov.body && typeof ov.body === 'object' ? switchoverPlan(ha) : { available: true, target: null, intro: 'Ask the pair to switch over: the active node hands the role to its standby (from the standby, the pair hands it to this node). Calls and media are not kept yet (docs/MAINTENANCE.md).', button: 'Switch over…', confirm: 'Switch the pair over now? Calls that are up are not kept.' };
    const sw = h('div');
    body.push(h('h2', null, 'Pair switchover'), h('p', null, plan.intro));
    if (plan.available) {
      body.push(h('button', {
        type: 'button', class: 'secondary', on: {
          click: () => sw.replaceChildren(askFirst(plan.confirm, 'Switch over', async () => {
            const here = stillHere(ctx);
            const a = await ctx.api('POST', '/v1/ha/switchover', {});
            if (!here()) return '';
            const need = okStatus(a) ? null : switchoverPhrase(a.body);
            if (need) { switchoverAnyway(ctx, plan, sw, need, errorText(a.status, a.body)); return ''; }
            if (!okStatus(a)) return errorText(a.status, a.body);
            await followSwitchover(ctx, plan, sw, here);
            return '';
          }, sw)),
        },
      }, plan.button), sw);
    }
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
  if (has(ctx, 'console.files')) body.push(consoleFilesPanel(ctx));
  ctx.shell('maintenance', body);
}

export async function recordingsView(ctx) {
  const my = ctx.state.epoch;
  const r = await ctx.api('GET', '/v1/recordings', {});
  if (my !== ctx.state.epoch) return;
  const msg = h('div');
  const body = [h('h1', null, 'Recordings'), msg];
  const ovr = await refreshNow(ctx); // a standby holds no calls: the page says where they are
  if (my !== ctx.state.epoch) return;
  const place = recordingsPlace(ovr && ovr.body && typeof ovr.body === 'object' ? ovr.body.ha : undefined);
  if (place) {
    const link = place.address ? h('a', { href: `${location.protocol}//${place.address.includes(':') && !place.address.startsWith('[') ? `[${place.address}]` : place.address}/#/recordings` }, 'Open the recordings of the active node') : null;
    body.push(h('div', { class: 'notice warn', role: 'status' }, h('p', null, place.text), link ? h('p', null, link) : null));
  }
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
      return h('tr', null, h('td', null, plain(x.call_id)), h('td', null, x.recording ? 'recording' : 'not recording'), h('td', { class: 'wrap' }, recordingSound(x)), h('td', null, listOf(x.servers).map(s => plain(s)).join(', ')), h('td', null, formatTime(x.since)), h('td', null, x.emergency ? 'emergency' : ''), manage ? h('td', null, stop) : null);
    });
    if (rows.length === 0 && !place) {
      const al = await ctx.api('GET', '/v1/alarms', {});
      if (my !== ctx.state.epoch) return;
      const why = recordingsWhy(al && al.body, ovr && ovr.body && typeof ovr.body === 'object' && ovr.body.calls ? Number(ovr.body.calls) : 0);
      if (why) body.push(notice('warn', why));
    }
    body.push(table(['Call-ID', 'State', 'Sound', 'Recording servers', 'Since', 'Emergency', ...(manage ? ['Actions'] : [])], rows, place ? 'None here: this node is the standby.' : 'No calls are being recorded.'));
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

// The upgrade page. An administrator may stage a release image here and have the root helper check it and install it; everyone else reads and is told how it is made on the
// host. The helper, not this page, judges the image: osbc-upgrade checks the release's signature against the keys installed on the host. The active node of a pair is refused by the
// service; the page says so before it is asked.
let busyUpload = false;

const sleep = ms => new Promise(r => setTimeout(r, ms));

export async function upgradeView(ctx) {
  const my = ctx.state.epoch;
  const manage = has(ctx, 'upgrade.manage');
  const [st, mt, al, up] = await Promise.all([ctx.api('GET', '/v1/status', {}), ctx.api('GET', '/v1/maintenance', {}), ctx.api('GET', '/v1/alarms', {}, undefined, { history: '0' }), manage ? ctx.api('GET', '/v1/upgrade', {}) : Promise.resolve(null)]);
  if (my !== ctx.state.epoch) return;
  const body = [h('h1', null, 'Upgrade')];
  let rd = { ready: false, problems: [] };
  if (st.status !== 200 || !st.body) {
    body.push(notice('error', errorText(st.status, st.body)));
  } else {
    const version = String(st.body.version || '');
    rd = upgradeReadiness(version, mt.status === 200 ? mt.body : null, al.status === 200 ? activeAlarms(al.body) : null);
    body.push(h('dl', { class: 'kv' }, h('dt', null, 'Release running'), h('dd', null, plain(version) || '—')),
      rd.ready ? notice('good', 'Nothing stands in the way of an upgrade of this node.') : h('div', { class: 'notice warn' }, h('p', null, 'Before an upgrade of this node:'), h('ul', null, rd.problems.map(p => h('li', null, p)))));
  }
  let startPolling = () => {};
  if (manage && up && up.status === 200 && up.body) { const sec = installSection(ctx, up.body, rd); body.push(sec.el); startPolling = sec.start; }
  else if (manage && up && up.status === 404) body.push(notice('notice', 'This host has no upgrade helper, so an upgrade cannot be started from here. Use the steps below, in the console of the SBC.'));
  else if (manage && up) body.push(notice('error', errorText(up.status, up.body)));
  else body.push(h('p', null, 'An administrator can start an upgrade from this page. The steps below can also be made in the console of the SBC.'));
  body.push(h('h2', null, 'How an upgrade is made'), h('p', null, 'A release ISO is checked against the keys installed on this host before anything is installed. The SBC never fetches software.'), h('ol', null, UPGRADE_STEPS.map(s => h('li', null, s))));
  ctx.shell('upgrade', body);
  startPolling(); // after the page is on the screen: the polling stops when the section is not
}

function installSection(ctx, initial, rd) {
  let cur = initial;
  let here = () => true; // set when the page is on the screen: showing it starts a new epoch, so it cannot be taken before
  const box = h('div', { class: 'upgradebox' });
  const msg = h('div');
  const progress = h('div');
  let waiting = false; // an upgrade was started: the node restarts, and the page waits for it
  let timer = null;

  const refresh = async () => {
    const r = await ctx.api('GET', '/v1/upgrade', {});
    if (!here() || !box.isConnected) return false;
    if (r.status === 200 && r.body) { const was = cur.status && cur.status.state; cur = r.body; if (was === 'running' && cur.status.state !== 'running') msg.replaceChildren(); if (waiting && cur.status && ['done', 'failed', 'verified'].includes(cur.status.state)) waiting = false; draw(); return true; }
    if (waiting && (r.status === 0 || r.status >= 500)) { msg.replaceChildren(notice('notice', 'The node is restarting: waiting for it to answer again.')); return false; }
    if (r.status !== 401) msg.replaceChildren(notice('error', errorText(r.status, r.body)));
    return false;
  };
  const poll = () => {
    clearTimeout(timer);
    if (!here() || !box.isConnected) return;
    const running = (cur.status && cur.status.state === 'running') || waiting;
    if (!running) return;
    timer = setTimeout(async () => { await refresh(); poll(); }, 3000);
  };
  const call = async (path, bodyObj) => {
    const r = await ctx.api('POST', path, {}, bodyObj);
    return r;
  };

  const upload = async (file, expected) => {
    if (busyUpload) return;
    if (!file) { msg.replaceChildren(notice('error', 'Choose the release ISO first.')); return; }
    if (expected && !validSha256(expected.trim())) { msg.replaceChildren(notice('error', 'The checksum is 64 hexadecimal characters, or leave it empty.')); return; }
    if (file.size > cur.max_size) { msg.replaceChildren(notice('error', `That file is ${formatBytes(file.size)}: this node takes at most ${formatBytes(cur.max_size)}.`)); return; }
    busyUpload = true;
    msg.replaceChildren();
    try {
      let r = await call('/v1/upgrade/upload/begin');
      if (r.status !== 200) { msg.replaceChildren(notice('error', errorText(r.status, r.body))); return; }
      const piece = Math.max(1, Math.min(4 * 1024 * 1024, Math.floor((cur.chunk_size || 8 * 1024 * 1024) / 2)));
      const ranges = chunkRanges(file.size, piece);
      let done = 0;
      for (const [a, b] of ranges) {
        const bytes = new Uint8Array(await file.slice(a, b).arrayBuffer());
        const data = bytesToBase64(bytes);
        let tries = 0;
        for (;;) {
          if (!here() || !box.isConnected) return;
          r = await ctx.api('POST', '/v1/upgrade/upload/chunk', {}, { offset: a, data });
          if (r.status === 200) break;
          if ((r.status === 429 || r.status === 0 || r.status === 503) && ++tries <= 8) { await sleep(2000 * tries); continue; } // the allowance of changes, or a moment's trouble
          msg.replaceChildren(notice('error', `The upload stopped at ${formatBytes(a)}: ${errorText(r.status, r.body)}`));
          return;
        }
        done += b - a;
        progress.replaceChildren(h('progress', { max: file.size, value: done, 'aria-label': 'Upload' }), ` ${formatBytes(done)} of ${formatBytes(file.size)}`);
      }
      r = await call('/v1/upgrade/upload/finish');
      if (r.status !== 200 || !r.body) { msg.replaceChildren(notice('error', errorText(r.status, r.body))); return; }
      progress.replaceChildren();
      if (expected && r.body.sha256 !== expected.trim().toLowerCase()) {
        await ctx.api('DELETE', '/v1/upgrade/medium', {});
        msg.replaceChildren(notice('error', `The checksum of what arrived (${r.body.sha256}) is not the one you gave. The image was thrown away.`));
        await refresh();
        return;
      }
      msg.replaceChildren(notice('good', 'The image is staged. Check it next: the check changes nothing on this node.'));
      await refresh();
    } finally { busyUpload = false; progress.replaceChildren(); }
  };

  const verifyBtn = () => h('button', {
    type: 'button', on: {
      click: async ev => {
        ev.target.disabled = true;
        const r = await call('/v1/upgrade/verify', { sha256: cur.medium.sha256 });
        if (r.status !== 200) { ev.target.disabled = false; msg.replaceChildren(notice('error', errorText(r.status, r.body))); return; }
        msg.replaceChildren(notice('notice', 'The check was asked for.'));
        cur = { ...cur, status: { ...cur.status, state: 'running', op: 'verify' } };
        draw(); poll();
      },
    },
  }, 'Check the image');

  const discardBtn = () => h('button', {
    type: 'button', class: 'secondary', on: {
      click: async () => {
        const r = await ctx.api('DELETE', '/v1/upgrade/medium', {});
        if (r.status !== 204 && r.status !== 200) { msg.replaceChildren(notice('error', errorText(r.status, r.body))); return; }
        msg.replaceChildren(); await refresh();
      },
    },
  }, 'Throw the image away');

  const applyPanel = () => {
    const wait = h('input', { type: 'text', id: 'dw', inputmode: 'numeric', autocomplete: 'off', value: '10' });
    const drop = h('input', { type: 'checkbox', id: 'dc' });
    const phrase = h('input', { type: 'text', id: 'ph', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Type the words to confirm' });
    const go = h('button', { type: 'button', class: 'danger', disabled: true }, 'Upgrade this node');
    const want = () => applyPhrase(drop.checked);
    const force = h('input', { type: 'checkbox', id: 'fu' });
    const forcePhrase = h('input', { type: 'text', id: 'fp', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Type the words that accept the risks of a forced upgrade' });
    const risks = h('div', { class: 'notice error' }, FORCE_UPGRADE_RISKS.map(l => h('p', null, l)),
      h('div', { class: 'field' }, h('label', { for: 'fp' }, 'To accept these risks, type ', h('code', null, FORCE_UPGRADE_PHRASE)), forcePhrase));
    risks.hidden = true; // until the box is ticked
    const sync = () => { go.disabled = busyUpload || phrase.value !== want() || (force.checked && forcePhrase.value !== FORCE_UPGRADE_PHRASE); };
    forcePhrase.addEventListener('input', sync);
    force.addEventListener('change', () => { risks.hidden = !force.checked; forcePhrase.value = ''; sync(); });
    phrase.addEventListener('input', sync);
    drop.addEventListener('change', sync);
    const hint = h('code', null, want());
    drop.addEventListener('change', () => { hint.textContent = want(); });
    const started = () => {
      waiting = true;
      msg.replaceChildren(notice('notice', 'The upgrade was asked for. New calls are refused while the calls that are up end; then the software is installed and the services restart. This page waits.'));
      cur = { ...cur, status: { state: 'running', op: 'apply' } };
      draw(); poll();
    };
    go.addEventListener('click', async () => {
      const minutes = Number(wait.value.trim());
      if (!Number.isInteger(minutes) || minutes < 0 || minutes > 1440) { msg.replaceChildren(notice('error', 'The wait for calls is a whole number of minutes, 0 to 1440.')); return; }
      go.disabled = true;
      const body = applyBody(cur.medium.sha256, phrase.value, minutes, drop.checked, force.checked ? forcePhrase.value : null);
      const r = await call('/v1/upgrade/apply', body);
      if (r.status === 200) { started(); return; }
      go.disabled = false;
      if (audioPhrase(r.body)) askAudio({ api: (_m, path, _q, b) => call(path, b) }, msg, '/v1/upgrade/apply', body, r, 'End calls and upgrade', started);
      else msg.replaceChildren(notice('error', errorText(r.status, r.body)));
    });
    return h('div', { class: 'notice warn' },
      h('p', null, h('strong', null, 'This upgrades this node now. '), 'New calls are refused (emergency calls too) while the calls that are up end; then the new release is installed and the services restart. In a pair, only the node that is standby is upgraded: hand the role over first.'),
      rd.ready ? null : h('p', null, 'What stands in the way (above) is not checked again here: read it before you go on.'),
      h('div', { class: 'field' }, h('label', { for: 'dw' }, 'Wait this many minutes for calls to end (0 to 1440)'), wait),
      h('div', { class: 'field check' }, drop, h('label', { for: 'dc' }, 'End the calls that are left when the wait is over (EMERGENCY CALLS TOO)')),
      h('div', { class: 'field check' }, force, h('label', { for: 'fu' }, 'Forced upgrade: go on when it cannot be known whether the media relay carries audio')),
      risks,
      h('div', { class: 'field' }, h('label', { for: 'ph' }, 'Type ', hint, ' to confirm'), phrase), go);
  };

  const draw = () => {
    const state = cur.status && cur.status.state;
    const kids = [h('h2', null, 'Install from this page')];
    const sd = cur.status || { state: 'none' };
    kids.push(h('div', { class: state === 'failed' ? 'notice warn' : 'notice' }, h('p', null, upgradeStatusText(sd)),
      Array.isArray(sd.output) && sd.output.length ? h('pre', { class: 'diff', tabindex: '0' }, sd.output.map(l => plain(l, 400)).join('\n')) : null));
    if (state === 'running' || waiting) { box.replaceChildren(...kids, progress, msg); return; }
    // what was verified is this image, not another one that was staged after it
    const verifiedHere = state === 'verified' && !!cur.medium && sd.sha256 === cur.medium.sha256;
    if (cur.medium) {
      kids.push(h('dl', { class: 'kv' }, h('dt', null, 'Image staged'), h('dd', null, `${formatBytes(cur.medium.size)}`), h('dt', null, 'SHA-256'), h('dd', null, h('code', null, plain(cur.medium.sha256, 64)))),
        h('p', { class: 'help' }, 'Compare this checksum with the one published with the release. The check below is what decides: it verifies the release\'s signature with the keys installed on this host.'),
        h('div', { class: 'toolbar' }, verifyBtn(), discardBtn()));
      if (verifiedHere) kids.push(applyPanel());
    } else if (typeof cur.uploaded_bytes === 'number') {
      kids.push(h('p', null, `An upload stopped at ${formatBytes(cur.uploaded_bytes)}. Choose the file again to start over.`));
    }
    if (!verifiedHere) {
      const file = h('input', { type: 'file', id: 'iso', accept: '.iso', 'aria-label': 'The release ISO' });
      const sum = h('input', { type: 'text', id: 'sum', autocomplete: 'off', spellcheck: 'false', placeholder: 'optional: the published SHA-256 of the ISO' });
      const go = h('button', { type: 'button', on: { click: () => upload(file.files[0], sum.value) } }, cur.medium ? 'Upload another image' : 'Upload the image');
      kids.push(h('h3', null, 'Stage a release image'), h('p', { class: 'help' }, `A release ISO of at most ${formatBytes(cur.max_size)}. It is sent in pieces and checked on the node; nothing is installed until you ask.`), file, h('div', { class: 'field' }, sum), go);
    }
    box.replaceChildren(...kids, progress, msg);
  };
  draw();
  return { el: box, start: () => { here = stillHere(ctx); poll(); } };
}
