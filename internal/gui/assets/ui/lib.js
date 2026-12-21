// SPDX-License-Identifier: AGPL-3.0-only
// The parts of the page that are plain functions of their input: no DOM, no network. They are tested with node (lib_test.mjs).

const PAGES = [
  { id: 'dashboard', title: 'Dashboard', needs: 'status.read' },
  { id: 'alarms', title: 'Alarms', needs: 'status.read' },
  { id: 'metrics', title: 'Metrics', needs: 'status.read' },
  { id: 'config', title: 'Configuration', needs: 'config.read' },
  { id: 'maintenance', title: 'Maintenance', needs: 'maintenance.read' },
  { id: 'recordings', title: 'Recordings', needs: 'recordings.read' },
  { id: 'upgrade', title: 'Upgrade', needs: 'maintenance.read' },
  { id: 'users', title: 'Users and tokens', needs: 'users.manage' },
  { id: 'audit', title: 'Audit log', needs: 'audit.read' },
  { id: 'account', title: 'Account', needs: null },
];

// The pages a user may see: those whose permission the role holds, and the account page for everybody.
export function pagesFor(permissions) {
  const held = Array.isArray(permissions) ? permissions : [];
  return PAGES.filter(p => p.needs === null || held.includes(p.needs));
}

const SEVERITIES = ['critical', 'major', 'minor', 'warning', 'info'];

export function severityRank(sev) {
  const i = SEVERITIES.indexOf(sev);
  return i < 0 ? SEVERITIES.length : i;
}

export function formatTime(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T/.test(value)) return '—';
  const ms = Date.parse(value);
  if (!Number.isFinite(ms) || new Date(ms).getUTCFullYear() < 2000) return '—'; // the zero time of the service is no time
  return new Date(ms).toISOString().slice(0, 19).replace('T', ' ') + ' UTC';
}

// What the service said is shown as text, once, without control characters and cut: it is never markup.
export function errorText(status, body) {
  const m = body && body.error && body.error.message;
  if (typeof m === 'string' && m.length > 0) return plain(m);
  if (!status) return 'The service cannot be reached.';
  return `The service answered with an error (${status}).`;
}

export function sessionLive(expires, nowMs) {
  const ms = typeof expires === 'string' ? Date.parse(expires) : NaN;
  return Number.isFinite(ms) && ms > nowMs;
}

export function authHeader(token) {
  return typeof token === 'string' && /^[A-Za-z0-9._~+/=-]+$/.test(token) ? { Authorization: `Bearer ${token}` } : {};
}

export function listOf(v) {
  return Array.isArray(v) ? v : [];
}

// A 401 ends the session, except the answer to a wrong current password on the password change (the session is fine, the user made a typo).
export function endsSession(status, template, heldToken) {
  return status === 401 && heldToken === true && template !== '/v1/password';
}

export function alarmCounts(summary) {
  const s = summary && typeof summary === 'object' ? summary : {};
  return SEVERITIES.map(sev => ({ severity: sev, n: Number.isInteger(s[sev]) && s[sev] >= 0 ? s[sev] : 0 }));
}

// A request path from a template of the API ({name}) and values: each value is one escaped part of the path.
export function safePath(template, params) {
  if (typeof template !== 'string' || !template.startsWith('/') || template.startsWith('//')) throw new Error('not a path of the API');
  return template.replace(/\{([a-z_]+)\}/g, (_, k) => {
    if (!params || params[k] === undefined || params[k] === null) throw new Error('a part of the path is missing');
    const v = String(params[k]);
    if (v === '.' || v === '..') throw new Error('a part of the path is not allowed');
    return encodeURIComponent(v);
  });
}

// ---- the editor of the configuration: plain functions on a document and on the schema the service gives (GET /v1/config/schema)

// The zero value of a schema node: what a new item of a list starts as. Fields that may be left out are left out.
export function blankFor(node) {
  if (!node || typeof node !== 'object') return null;
  switch (node.kind) {
    case 'object': return Object.fromEntries((node.fields || []).filter(f => !f.optional).map(f => [f.name, blankFor(f.schema)]));
    case 'array': return [];
    case 'string': return '';
    case 'integer': case 'number': return 0;
    case 'boolean': return false;
    default: return null;
  }
}

const FORBIDDEN = ['__proto__', 'constructor', 'prototype'];

export function getAt(doc, path) {
  let v = doc;
  for (const k of path) {
    if (v === null || typeof v !== 'object' || !Object.hasOwn(v, k)) return undefined;
    v = v[k];
  }
  return v;
}

function checkPath(path) {
  if (!Array.isArray(path) || path.some(k => FORBIDDEN.includes(k) || !(typeof k === 'string' || Number.isInteger(k)))) throw new Error('not a path of the document');
}

// A copy of doc with the value at path set (the parts of the path that are not there are made).
export function setAt(doc, path, value) {
  checkPath(path);
  const out = structuredClone(doc);
  let v = out;
  path.forEach((k, i) => {
    if (i === path.length - 1) { v[k] = value; return; }
    if (v[k] === null || typeof v[k] !== 'object') v[k] = Number.isInteger(path[i + 1]) ? [] : {};
    v = v[k];
  });
  return out;
}

// A copy of doc without the item or the key at path.
export function removeAt(doc, path) {
  checkPath(path);
  const out = structuredClone(doc);
  const parent = getAt(out, path.slice(0, -1));
  const last = path[path.length - 1];
  if (Array.isArray(parent) && Number.isInteger(last)) parent.splice(last, 1);
  else if (parent && typeof parent === 'object') delete parent[last];
  return out;
}

// The document as the service takes it: what may be left out is left out when it is empty (a section that is off is not there at all).
export function prune(value, node) {
  if (!node) return value;
  if (node.kind === 'object' && value && typeof value === 'object' && !Array.isArray(value)) {
    const out = {};
    const fields = new Map((node.fields || []).map(f => [f.name, f]));
    for (const [k, v] of Object.entries(value)) {
      if (FORBIDDEN.includes(k)) continue; // never a key that sets the prototype of the copy
      const f = fields.get(k);
      if (!f) { out[k] = v; continue; }
      if (f.optional && (v === null || v === '' || (Array.isArray(v) && v.length === 0))) continue;
      out[k] = prune(v, f.schema);
    }
    return out;
  }
  if (node.kind === 'array' && Array.isArray(value)) return value.map(v => prune(v, node.item));
  return value;
}

// What was typed into a field, as a value of the field's kind, or an error: never a guess.
export function parseScalar(node, text) {
  const t = String(text);
  switch (node && node.kind) {
    case 'integer': {
      const n = Number(t.trim());
      return /^-?\d+$/.test(t.trim()) && Number.isSafeInteger(n) ? { ok: true, value: n } : { ok: false };
    }
    case 'number': {
      const n = Number(t.trim());
      return t.trim() !== '' && Number.isFinite(n) ? { ok: true, value: n } : { ok: false };
    }
    case 'any':
      try { return { ok: true, value: JSON.parse(t) }; } catch { return { ok: false }; }
    default:
      return { ok: true, value: t };
  }
}

export function diffClass(line) {
  if (typeof line !== 'string') return '';
  if (line.startsWith('+++') || line.startsWith('---') || line.startsWith('@@')) return 'hunk';
  if (line.startsWith('+')) return 'add';
  if (line.startsWith('-')) return 'del';
  return '';
}

export function secondsLeft(by, nowMs) {
  const ms = typeof by === 'string' ? Date.parse(by) : NaN;
  return Number.isFinite(ms) ? Math.max(0, Math.ceil((ms - nowMs) / 1000)) : 0;
}

const ACRONYMS = { tls: 'TLS', ha: 'HA', udp: 'UDP', tcp: 'TCP', ip: 'IP', sip: 'SIP', rtp: 'RTP', srtp: 'SRTP', msrp: 'MSRP', siprec: 'SIPREC', lost: 'LoST', rtpengine: 'RTPengine',
  crl: 'CRL', ocsp: 'OCSP', dns: 'DNS', ntp: 'NTP', nat: 'NAT', uri: 'URI', url: 'URL', vip: 'VIP', vips: 'VIPs', id: 'ID', ca: 'CA', cdr: 'CDR', psap: 'PSAP', esn: 'ESN', ani: 'ANI', i3: 'I3' };

// A field name as a title: words, with the acronyms in capitals.
export function titleOf(name) {
  if (typeof name !== 'string' || name === '') return '';
  const words = name.split('_').map(w => ACRONYMS[w] || w);
  const t = words.join(' ');
  return t[0].toUpperCase() + t.slice(1);
}

// ---- users, tokens and the audit log

export const ROLES = ['viewer', 'operator', 'auditor', 'admin'];

// Text from outside, as a person may read it: control, direction and invisible characters become a space (they can reorder or hide what is shown), capped in length.
const HIDDEN = /[\u0000-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffc\u{e0000}-\u{e007f}\u{e0100}-\u{e01ef}]+/gu;
export function plain(s, max = 300) {
  if (s === undefined || s === null) return '';
  const t = String(s).replace(HIDDEN, ' ').trim();
  return t.length <= max ? t : Array.from(t.slice(0, max * 2)).slice(0, max).join('');
}
const clean = s => plain(s);

// The detail of a record as one line of text, in key order.
export function detailText(detail) {
  if (!detail || typeof detail !== 'object') return '';
  return Object.keys(detail).sort().map(k => `${clean(k)}=${clean(detail[k])}`).join(' ');
}

// The records that hold the text typed (any case) in what a person looks at: who, what, on what, the result, from where, and the detail.
export function filterRecords(records, text) {
  const list = Array.isArray(records) ? records.filter(r => r && typeof r === 'object') : [];
  const q = String(text || '').trim().toLowerCase();
  if (q === '') return list;
  return list.filter(r => [r.actor, r.action, r.target, r.result, r.source, r.role, detailText(r.detail)].some(v => typeof v === 'string' && v.toLowerCase().includes(q)));
}

// ---- maintenance and recordings

// The answer codes a quiesce may give, the service's own list; 503 first, the default.
export const QUIESCE_CODES = [503, 480, 486, 488, 500, 502, 504];

// What must be typed to end every call that is up, emergency calls included (the service checks it again).
export const FORCE_PHRASE = 'END ALL CALLS';

// A call id as the service takes it: 1 to 256 printable characters, no space.
export function validCallId(id) {
  return typeof id === 'string' && /^[\u0021-\u007e]{1,256}$/.test(id);
}

// The report of the maintenance helper as a sentence. A count that is not known is said to be unknown, never shown as zero.
export function maintenanceText(r) {
  if (!r || typeof r !== 'object') return '';
  const calls = typeof r.calls === 'number' ? (r.calls === 0 ? 'no calls are up' : `${r.calls} ${r.calls === 1 ? 'call is' : 'calls are'} still up`) : 'how many calls are up is not known';
  let text;
  switch (r.state) {
    case 'in-service': text = 'In service: the SBC is taking calls.'; break;
    case 'quiescing': text = `Quiescing: new calls are refused with ${Number(r.code) || '?'} (emergency calls included); ${calls}.`; break;
    case 'drained': text = `Drained: new calls are refused with ${Number(r.code) || '?'} and ${calls}.`; break;
    case 'not-in-effect': text = 'The request is not in effect.'; break;
    case 'unknown': text = 'The state is not known.'; break;
    default: text = `State: ${clean(r.state)}.`;
  }
  const d = r.detail ? ` ${clean(r.detail)}` : '';
  return text + d;
}

// ---- the upgrade page: what is read and said here; the upgrade itself is made on the host (a package upgrade as root is not started from the web)

export const UPGRADE_STEPS = [
  'Mount the release ISO on the node, read-only, and check it: osbc-upgrade verify -iso <folder>.',
  'In a pair, start with the standby: osbc-upgrade apply -iso <folder>. The standby is quiesced, installed, checked, restarted and taken back into service.',
  'On the active node, hand over the role (Maintenance, Pair switchover, or osbc-cli). The upgraded node takes it. There is no switch back, so the pair has one glitch only.',
  'On the node that is now standby: osbc-upgrade apply -iso <folder>.',
  'Look at the alarms and at this page: both nodes must show the new release.',
  'After a power loss or a failed run, the node recovers by itself at boot (osbc-upgrade recover).',
];

// What stands in the way of an upgrade of this node: the release, a quiesce that was made on purpose, a critical alarm, an unknown state.
export function upgradeReadiness(version, maintenance, alarms) {
  const problems = [];
  if (typeof version !== 'string' || !/^\d+\.\d+\.\d+$/.test(version)) problems.push('This is not a release build (the version is not X.Y.Z), so it is not upgraded by a release.');
  if (!maintenance || typeof maintenance !== 'object') problems.push('The state of maintenance cannot be read.');
  else if (maintenance.state === 'quiescing' || maintenance.state === 'drained') problems.push('The node is quiesced: a node quiesced on purpose is not upgraded (the upgrade would end by lifting the quiesce). Take calls again first, or leave it.');
  else if (maintenance.state !== 'in-service') problems.push('The state of maintenance is not clear: only a node that is in service is upgraded.');
  if (!Array.isArray(alarms)) problems.push('The alarms cannot be read, so it is not known whether a critical one is active.');
  else {
    const crit = alarms.filter(a => a && a.severity === 'critical' && a.state !== 'cleared').length;
    if (crit > 0) problems.push(`${crit} critical alarm${crit === 1 ? ' is' : 's are'} active: look at them first.`);
  }
  return { ready: problems.length === 0, problems };
}

// ---- metrics (the Prometheus text of GET /v1/metrics)

const MAX_FAMILIES = 2000;
const MAX_SAMPLES = 20000;

function unescapeLabel(s) {
  return s.replace(/\\(["\\n])/g, (_, c) => (c === 'n' ? '\n' : c));
}

// The text cut at the end of a line when it is longer than max, with whether it was cut (a line cut in the middle would show a wrong value).
export function cutAtLine(text, max) {
  if (typeof text !== 'string') return { text: '', cut: false };
  if (text.length <= max) return { text, cut: false };
  const head = text.slice(0, max);
  const nl = head.lastIndexOf('\n');
  return { text: nl < 0 ? '' : head.slice(0, nl + 1), cut: true };
}

const MAX_LABELS = 8192;

// The labels of one sample: name="value" pairs separated by commas, read in one pass; the first thing that is not well formed ends them.
function readLabels(block) {
  const labels = {};
  if (block.length > MAX_LABELS) return labels;
  const re = /\s*([A-Za-z_][A-Za-z0-9_]*)="((?:[^"\\]|\\.)*)"\s*(?:,|$)/y;
  while (re.lastIndex < block.length) {
    const x = re.exec(block);
    if (x === null) break;
    Object.defineProperty(labels, x[1], { value: plain(unescapeLabel(x[2]), 200), enumerable: true, writable: true, configurable: true });
  }
  return labels;
}

// Families (name, help, type, samples) from the text exposition format. A line that is not understood, or a value that is not a number, is dropped.
// A family exists only when it has a sample, so lines of help cannot use up the room.
export function parseMetrics(text) {
  if (typeof text !== 'string') return [];
  const fams = new Map();
  const meta = new Map();
  let samples = 0;
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (line === '') continue;
    if (line.startsWith('#')) {
      const m = /^#\s+(HELP|TYPE)\s+([A-Za-z_:][A-Za-z0-9_:]*)\s*(.*)$/.exec(line);
      if (m && (meta.size < MAX_FAMILIES * 4 || meta.has(m[2]))) {
        const e = meta.get(m[2]) || { help: '', type: '' };
        if (m[1] === 'HELP') e.help = plain(m[3]); else e.type = plain(m[3], 20);
        meta.set(m[2], e);
      }
      continue;
    }
    const m = /^([A-Za-z_:][A-Za-z0-9_:]*)(?:\{(.*)\})?\s+(\S+)(?:\s+\S+)?$/.exec(line);
    if (!m) continue;
    const value = Number(m[3]);
    if (!Number.isFinite(value)) continue;
    if (fams.size >= MAX_FAMILIES && !fams.has(m[1])) continue;
    if (++samples > MAX_SAMPLES) break;
    if (!fams.has(m[1])) { const e = meta.get(m[1]) || { help: '', type: '' }; fams.set(m[1], { name: m[1], help: e.help, type: e.type, samples: [] }); }
    fams.get(m[1]).samples.push({ labels: m[2] ? readLabels(m[2]) : {}, value });
  }
  return [...fams.values()];
}

export function formatMetric(v) {
  if (!Number.isFinite(v)) return '';
  if (Math.abs(v) > 1e15) return String(v);
  return String(Math.round(v * 1e6) / 1e6);
}
