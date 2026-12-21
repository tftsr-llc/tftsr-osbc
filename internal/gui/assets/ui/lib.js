// SPDX-License-Identifier: AGPL-3.0-only
// The parts of the page that are plain functions of their input: no DOM, no network. They are tested with node (lib_test.mjs).

const PAGES = [
  { id: 'dashboard', title: 'Dashboard', needs: 'status.read' },
  { id: 'alarms', title: 'Alarms', needs: 'status.read' },
  { id: 'config', title: 'Configuration', needs: 'config.read' },
  { id: 'maintenance', title: 'Maintenance', needs: 'maintenance.read' },
  { id: 'recordings', title: 'Recordings', needs: 'recordings.read' },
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
const HIDDEN = /[\u0000-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb]+/g;
export function plain(s, max = 300) {
  if (s === undefined || s === null) return '';
  return String(s).replace(HIDDEN, ' ').trim().slice(0, max);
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
