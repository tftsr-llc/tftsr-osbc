// SPDX-License-Identifier: AGPL-3.0-only
// The parts of the page that are plain functions of their input: no DOM, no network. They are tested with node (lib_test.mjs).

const PAGES = [
  { id: 'dashboard', title: 'Dashboard', needs: 'status.read' },
  { id: 'alarms', title: 'Alarms', needs: 'status.read' },
  { id: 'metrics', title: 'Metrics', needs: 'status.read' },
  { id: 'config', title: 'Configuration', needs: 'config.read' },
  { id: 'maintenance', title: 'Maintenance', needs: 'maintenance.read' },
  { id: 'recordings', title: 'Recordings', needs: 'recordings.read' },
  { id: 'calls', title: 'Call history', needs: 'cdr.read' },
  { id: 'trace', title: 'SIP trace', needs: 'trace.manage' },
  { id: 'upgrade', title: 'Upgrade', needs: 'maintenance.read' },
  { id: 'support', title: 'Support bundle', needs: 'support.manage' },
  { id: 'channels', title: 'Alerts and metrics', needs: 'files.manage' },
  { id: 'users', title: 'Users and tokens', needs: 'users.manage' },
  { id: 'sso', title: 'Single sign-on', needs: 'sso.manage' },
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

// Lines of plain text the server wrote for a person.
export function textLines(v) {
  return listOf(v).map(l => plain(l, 1000)).filter(l => l !== '');
}

// What a commit or a rollback does to the calls (GET /v1/config/impact). It is never empty: when the server cannot say it, that is said, and the person decides.
export function impactLines(status, body) {
  const lines = status === 200 && isObj(body) ? textLines(body.text) : [];
  return lines.length ? lines : ['What this does to the calls is not known: it can restart the signalling service.'];
}

// sshKeyProblem says why a text cannot be a public key, before it leaves the browser: a private key above all. Empty: the service judges it.
export function sshKeyProblem(text) {
  const t = String(text === undefined || text === null ? '' : text).trim();
  if (/PRIVATE KEY|PuTTY-User-Key-File/i.test(t)) return 'This is a private key: never paste that here. It was not sent. Give the public key, the file that ends in .pub.';
  if (t === '') return 'Paste a public key, or choose its file.';
  if (/[\r\n]/.test(t)) return 'A public key is one line. Add one key at a time.';
  return '';
}

// The warnings the server gives of a configuration, as they are shown: those that ask for a change first, then the notes. A level that is not known is a warning.
export function configWarnings(v) {
  const all = listOf(v).filter(isObj).map(w => {
    const note = w.level === 'note';
    return { kind: note ? 'note' : 'warning', title: note ? 'Note' : 'Warning', text: plain(w.text, 4000), todo: plain(w.do, 4000) };
  }).filter(w => w.text !== '');
  return [...all.filter(w => w.kind === 'warning'), ...all.filter(w => w.kind === 'note')];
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
  crl: 'CRL', ocsp: 'OCSP', dns: 'DNS', ntp: 'NTP', nat: 'NAT', uri: 'URI', url: 'URL', vip: 'VIP', vips: 'VIPs', id: 'ID', ca: 'CA', cdr: 'CDR', psap: 'PSAP', esn: 'ESN', ani: 'ANI', i3: 'I3', snmp: 'SNMP' };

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
  if (typeof s !== 'string' && typeof s !== 'number' && typeof s !== 'boolean') return ''; // an object or a list is not text (and may not convert)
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
  let calls = 'how many calls are up is not known';
  if (typeof r.calls === 'number') { // calls is all that are left, calls_up those the dashboard counts
    const up = Number.isInteger(r.calls_up) && r.calls_up >= 0 && r.calls_up <= r.calls ? r.calls_up : r.calls;
    const more = r.calls - up;
    calls = up === 0 ? 'no calls are up' : `${up} ${up === 1 ? 'call is' : 'calls are'} still up`;
    if (more > 0) calls += `, and ${more} ${more === 1 ? 'is being set up or has' : 'are being set up or have'} just ended`;
  }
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

// ---- the upgrade page: what is read and said here

export const UPGRADE_STEPS = [
  'From the web (administrators): stage the ISO on this page, check it, then upgrade. Or in the console of the SBC, with the release on a USB medium or disc: upgrade verify usb.',
  'In a pair, start with the standby (this page refuses the active node; in the console: upgrade apply usb). The standby is quiesced, installed, checked, restarted and taken back into service.',
  'On the active node, hand over the role (Maintenance, Pair switchover, or osbc-cli). The upgraded node takes it. There is no switch back, so the pair has one glitch only.',
  'On the node that is now standby: the same, on this page or with upgrade apply usb in its console.',
  'Look at the alarms and at this page: both nodes must show the new release.',
  'After a power loss or a failed run, the node recovers by itself at boot (in the console: upgrade recover).',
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

// ---- Grafana (the Dashboards tab of the Metrics page)

export const METRICS_TABS = [['metrics', 'Metrics'], ['dashboards', 'Dashboards']];

const GRAFANA_CHARS = /^[A-Za-z0-9.:/[\]_~-]+$/;
const GRAFANA_NAME = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
const GRAFANA_SEGMENT = /^[A-Za-z0-9._~-]+$/;
const DASHBOARD_UID = /^[a-z0-9-]{1,40}$/;

// The address of a Grafana as a base (with its path, no trailing slash) and an origin (scheme, host, port): the same rules as the configuration's (https, or http
// for this machine only; no credentials, query, fragment, escape or wildcard), checked again here because the address ends up in a frame. null when it is not plain.
function parseGrafana(url) {
  if (typeof url !== 'string' || url.length > 255 || !GRAFANA_CHARS.test(url)) return null;
  const m = /^(https|http):\/\/([^/]*)((?:\/.*)?)$/.exec(url);
  if (!m) return null;
  const [, scheme, authority, rawPath] = m;
  let host = authority;
  let port = '';
  let v6 = false;
  if (authority.startsWith('[')) {
    const end = authority.indexOf(']');
    if (end < 0) return null;
    host = authority.slice(1, end);
    const after = authority.slice(end + 1);
    if (after !== '') {
      if (!/^:[1-9][0-9]{0,4}$/.test(after)) return null;
      port = after.slice(1);
    }
    if (!/^[0-9a-fA-F:]+$/.test(host) || !host.includes(':')) return null;
    try { host = new URL(`http://[${host}]/`).hostname.slice(1, -1); } catch { return null; }
    if (host === '::' || /^ff/i.test(host) || host.includes('.')) return null; // unspecified, multicast, v4-mapped
    v6 = true;
  } else {
    const parts = authority.split(':');
    if (parts.length > 2) return null;
    host = parts[0];
    if (parts.length === 2) {
      if (!/^[1-9][0-9]{0,4}$/.test(parts[1])) return null;
      port = parts[1];
    }
    host = host.toLowerCase();
    if (/^[0-9]+(\.[0-9]+){3}$/.test(host)) {
      const o = host.split('.').map(Number);
      if (o.some(n => n > 255) || o.every(n => n === 0) || (o[0] >= 224 && o[0] <= 239)) return null;
    } else {
      if (host.length > 253 || !GRAFANA_NAME.test(host)) return null;
      const last = host.split('.').pop();
      if (/^[0-9]+$/.test(last) || /^0x[0-9a-f]*$/.test(last)) return null;
    }
  }
  if (port !== '' && !(Number(port) >= 1 && Number(port) <= 65535)) return null;
  if (scheme === 'http') {
    const loopback = host === 'localhost' || /^127(\.[0-9]+){3}$/.test(host) || host === '::1';
    if (!loopback) return null;
  }
  let path = rawPath === '/' ? '' : rawPath.replace(/\/$/, '');
  if (path !== '' && path.slice(1).split('/').some(seg => seg === '.' || seg === '..' || !GRAFANA_SEGMENT.test(seg))) return null;
  const origin = `${scheme}://${v6 ? `[${host}]` : host}${port ? `:${port}` : ''}`;
  return { base: origin + path, origin };
}

export const grafanaBase = url => { const g = parseGrafana(url); return g ? g.base : ''; };
export const grafanaOrigin = url => { const g = parseGrafana(url); return g ? g.origin : ''; };

// Whether a Grafana is on the origin of this page. The frame is sandboxed with allow-scripts and allow-same-origin, which only holds while the Grafana is another origin:
// a framed page of this origin could take the sandbox off itself. What is not plain, and a page origin that is not known, count as the same: not to be framed.
export function grafanaSameOrigin(base, pageOrigin) {
  const o = grafanaOrigin(base);
  if (!o || typeof pageOrigin !== 'string' || !/^https?:\/\/[^/]+$/.test(pageOrigin)) return true;
  const canon = x => x.replace(/^(https):\/\/(.*):443$/, '$1://$2').replace(/^(http):\/\/(.*):80$/, '$1://$2').toLowerCase();
  return canon(o) === canon(pageOrigin);
}

// The only address that goes into the frame: what grafanaFrameUrl makes.
export function frameSrcOk(src) {
  const m = typeof src === 'string' ? /^(.*)\/d\/[a-z0-9-]{1,40}\?kiosk&theme=(?:light|dark)$/.exec(src) : null;
  return Boolean(m) && grafanaBase(m[1]) === m[1];
}

// The theme of the frame follows the page: the one picked in the header (data-theme), else what the system prefers.
export function grafanaTheme(attr, prefersDark) {
  if (attr === 'light' || attr === 'dark') return attr;
  return prefersDark ? 'dark' : 'light';
}

// The address of one dashboard in kiosk mode (Grafana's /d/<uid>), or '' for a base or a uid that is not plain. The uid is one of the shipped ones: lower-case letters,
// digits and dashes, which need no escape.
export function grafanaFrameUrl(base, uid, theme) {
  const b = grafanaBase(base);
  if (!b || typeof uid !== 'string' || !DASHBOARD_UID.test(uid)) return '';
  return `${b}/d/${uid}?kiosk&theme=${theme === 'light' ? 'light' : 'dark'}`;
}

// The answer of GET /v1/dashboards, read with care: only a plain address, and only dashboards with a plain uid (once each), at most 50, with their texts as text.
export function cleanDashboards(body) {
  const out = { grafana: '', dashboards: [] };
  if (!body || typeof body !== 'object') return out;
  out.grafana = grafanaBase(body.grafana_url);
  if (!Array.isArray(body.dashboards)) return out;
  const seen = new Set();
  for (const d of body.dashboards) {
    if (out.dashboards.length >= 50) break;
    if (!d || typeof d !== 'object' || typeof d.uid !== 'string' || !DASHBOARD_UID.test(d.uid) || seen.has(d.uid)) continue;
    seen.add(d.uid);
    out.dashboards.push({ uid: d.uid, title: (typeof d.title === 'string' && plain(d.title, 100)) || d.uid, description: typeof d.description === 'string' ? plain(d.description, 300) : '' });
  }
  return out;
}

// The dashboard to show: the one that was picked when it is still offered, else the first, else none.
export function pickDashboard(list, saved) {
  if (!Array.isArray(list) || !list.length) return '';
  return list.some(d => d.uid === saved) ? saved : list[0].uid;
}

// This SBC as a scrape target, from the host the page was opened at (name, IPv4 or [IPv6], with an optional port); '' when it is not plain.
export function hostForScrape(host) {
  if (typeof host !== 'string' || host.length > 253) return '';
  return /^(?:[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*|\[[0-9a-fA-F:]+\])(?::[0-9]{1,5})?$/.test(host) ? host : '';
}

// The job that makes Prometheus scrape this SBC (GET /v1/metrics, over the management plane's TLS, with an API token of the viewer role kept in a file).
// Nothing that was typed into an address bar reaches the text unless it is a plain host.
export function scrapeJob(host) {
  const good = hostForScrape(host);
  const target = good || '<this-sbc>:8443';
  const name = !good ? '<this-sbc>' : good.startsWith('[') ? good.slice(1, good.indexOf(']')) : good.replace(/:[0-9]+$/, '');
  return [
    'scrape_configs:',
    '  - job_name: osbc',
    '    scheme: https',
    '    metrics_path: /v1/metrics',
    '    authorization:',
    '      type: Bearer',
    '      credentials_file: /etc/prometheus/osbc.token',
    '    tls_config:',
    '      ca_file: /etc/prometheus/osbc-ca.pem',
    `      server_name: ${name}`,
    '    static_configs:',
    `      - targets: ["${target}"]`,
  ].join('\n');
}

// What it takes to see the dashboards in this page, in order.
export const GRAFANA_SETUP = [
  'Run a Grafana (version 10 or later) with a Prometheus data source, and add the scrape job below to the Prometheus that feeds it. Make the token for it on the Users and tokens page (the viewer role) and keep it in the file the job names.',
  'Download the dashboards below and import each one in Grafana (Dashboards, New, Import, Upload JSON file). When it asks for DS_PROMETHEUS, pick your Prometheus data source. The uid of each stays as it is, so this page finds it.',
  'In the configuration of Grafana set allow_embedding = true, so that it may be shown in a frame, and let this browser see it: sign in to Grafana in this browser, or allow anonymous viewing. A Grafana on another address needs cookie_samesite = none, which needs https.',
  'Set monitoring.grafana_url in the Configuration (Edit, Monitoring) to the address of your Grafana and commit it. This tab then shows the dashboards here. This page may frame that one address and no other.',
];

// ---- built-in charts (the Dashboards tab, from GET /v1/metrics/history)

export const HISTORY_RANGES = [['1h', 'Last hour'], ['24h', 'Last 24 hours']];
export const HISTORY_UNITS = ['count', 'percent', 'per_second', 'per_hour', 'seconds', 'updown', 'yesno', 'active', 'failing', 'text'];
const FLAG_WORDS = { updown: ['down', 'up'], yesno: ['no', 'yes'], active: ['standby', 'active'], failing: ['ok', 'failing'] };
const MAX_PANELS = 40;
const MAX_SERIES = 40;
const MAX_POINTS = 300;

export function pickRange(saved) {
  return HISTORY_RANGES.some(([id]) => id === saved) ? saved : '1h';
}

// Grafana is shown only when there is one and it was chosen; the charts of the page are the default and the only choice with no Grafana.
export function chartMode(grafana, saved) {
  return grafana && saved === 'grafana' ? 'grafana' : 'builtin';
}

// ---- the demo history (monitoring.demo_history): generic example numbers that fill the charts, and that the page must never let pass for measured ones

export const DEMO_LABEL = 'demo | measured';
const MAX_TIME = 4102444800; // the year 2100: a time past it is not a time of this history
const rangeSpan = range => (range === '24h' ? 86400 : 3600);

// The notice of example data: it names the time the example part ends, and it is given only while that time is in the range that is shown ('' otherwise).
export function demoNotice(until, now, range) {
  if (!Number.isInteger(until) || !Number.isInteger(now) || until <= 0 || until > now || until < now - rangeSpan(range)) return '';
  const d = new Date(until * 1000);
  const p = n => String(n).padStart(2, '0');
  const n = new Date(now * 1000);
  const day = d.getUTCDate() === n.getUTCDate() && d.getUTCMonth() === n.getUTCMonth() ? '' : `${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())} `;
  return `Example data: the history before ${day}${p(d.getUTCHours())}:${p(d.getUTCMinutes())} UTC is generic demo data, not measured on this SBC. Turn it off with monitoring.demo_history.`;
}

// The values of a line with the example ones (at or before until) left out, for the numbers that are said of a line (last, lowest, highest).
export function measuredOnly(t, v, until) {
  return v.map((x, i) => (Number.isInteger(until) && t[i] <= until ? null : x));
}

// Where the line that marks the end of the example part is drawn (the time scaled onto left..right), or null when it is not inside the chart.
export function demoLineX(until, x0, x1, left, right) {
  if (!Number.isFinite(until) || !Number.isFinite(x0) || !Number.isFinite(x1) || x1 <= x0 || until <= x0 || until >= x1) return null;
  return scaleLinear(x0, x1, left, right)(until);
}

// The middle of the label of that line, held so that the whole label (half is half its width) stays between left and right.
export function demoLabelX(x, left, right, half) {
  return Math.min(right - half, Math.max(left + half, x));
}

const round10 = v => Math.round(v * 1e10) / 1e10;

// Round numbers (1, 2, 5 times a power of ten) from below the lowest to above the highest value, about n steps.
export function niceTicks(min, max, n = 5) {
  if (!Number.isFinite(min) || !Number.isFinite(max)) return [0, 1];
  if (max < min) [min, max] = [max, min];
  if (max === min) return min === 0 ? [0, 1] : [min, min + 1];
  const raw = (max - min) / Math.max(1, n);
  const exp = Math.floor(Math.log10(raw));
  const f = raw / 10 ** exp;
  const step = (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * 10 ** exp;
  const out = [];
  const first = Math.floor(min / step + 1e-9) * step;
  for (let i = 0; i < 60; i++) {
    const v = round10(first + i * step);
    out.push(v);
    if (v >= max - step * 1e-9) break;
  }
  return out;
}

// The vertical axis: from zero (a percentage from 0 to 100, a state from 0 to 1) up to a round number above the highest value.
export function yDomain(unit, values) {
  if (FLAG_WORDS[unit]) return { range: [0, 1], ticks: [0, 1] };
  if (unit === 'percent') return { range: [0, 100], ticks: [0, 20, 40, 60, 80, 100] };
  const vs = (Array.isArray(values) ? values : []).filter(v => Number.isFinite(v));
  const lo = Math.min(0, ...vs);
  const hi = Math.max(0, ...vs);
  if (hi <= lo) return { range: [0, 1], ticks: [0, 1] };
  const ticks = niceTicks(lo, hi, 5);
  return { range: [ticks[0], ticks[ticks.length - 1]], ticks };
}

export function scaleLinear(d0, d1, r0, r1) {
  if (d0 === d1) return () => (r0 + r1) / 2;
  return v => r0 + ((v - d0) / (d1 - d0)) * (r1 - r0);
}

const tenth = n => String(Math.round(n * 10) / 10);

// The path of a line through the points; a missing value (null) cuts the line. A state is drawn as steps.
export function linePath(xs, ys, step) {
  let d = '';
  let prev = -1;
  for (let i = 0; i < xs.length; i++) {
    if (!Number.isFinite(xs[i]) || !Number.isFinite(ys[i])) { prev = -1; continue; }
    if (prev < 0) d += `M${tenth(xs[i])} ${tenth(ys[i])}`;
    else if (step) d += `L${tenth(xs[i])} ${tenth(ys[prev])}L${tenth(xs[i])} ${tenth(ys[i])}`;
    else d += `L${tenth(xs[i])} ${tenth(ys[i])}`;
    prev = i;
  }
  return d;
}

// At most max points: the values of each run of neighbours are averaged (the time of a run is its last).
export function downsample(t, v, max) {
  if (t.length <= max) return { t: [...t], v: [...v] };
  const size = Math.ceil(t.length / max);
  const out = { t: [], v: [] };
  for (let i = 0; i < t.length; i += size) {
    const end = Math.min(i + size, t.length);
    let sum = 0;
    let n = 0;
    for (let j = i; j < end; j++) if (Number.isFinite(v[j])) { sum += v[j]; n++; }
    out.t.push(t[end - 1]);
    out.v.push(n ? sum / n : null);
  }
  return out;
}

// The index of the point nearest to x in a sorted list (the earlier one half way); -1 when there is none.
export function nearestIndex(xs, x) {
  if (!Array.isArray(xs) || !xs.length || !Number.isFinite(x)) return -1;
  let best = 0;
  for (let i = 1; i < xs.length; i++) if (Math.abs(xs[i] - x) < Math.abs(xs[best] - x)) best = i;
  return best;
}

function number(v) {
  const a = Math.abs(v);
  const trim = n => String(parseFloat(n));
  if (a === 0) return '0';
  if (a >= 1e6) return `${trim((v / 1e6).toFixed(1))}M`;
  if (a >= 1e3) return `${trim((v / 1e3).toFixed(1))}k`;
  if (a >= 100) return String(Math.round(v));
  if (a >= 10) return trim(v.toFixed(1));
  if (a >= 1) return trim(v.toFixed(2));
  if (a < 0.001) return v < 0 ? '>-0.001' : '<0.001';
  return trim(v.toPrecision(2));
}

// A number with its unit: counts, percent, per second, per hour, seconds (as s, min or h), and the states up/down, yes/no, active/standby, failing/ok.
export function formatValue(v, unit) {
  if (typeof v !== 'number' || !Number.isFinite(v)) return '–';
  const words = FLAG_WORDS[unit];
  if (words) return v === 0 ? words[0] : v === 1 ? words[1] : `${Math.round(v * 100)}% ${words[1]}`;
  switch (unit) {
    case 'percent': return `${number(v)}%`;
    case 'per_second': return `${number(v)}/s`;
    case 'per_hour': return `${number(v)}/h`;
    case 'seconds': return v < 60 ? `${number(v)} s` : v < 3600 ? `${number(v / 60)} min` : `${number(v / 3600)} h`;
    default: return number(v);
  }
}

const TIME_STEPS = [60, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200];

// Round times (UTC, in seconds since the epoch) from t0 to t1, about n of them.
export function timeTicks(t0, t1, n = 5) {
  if (!Number.isFinite(t0) || !Number.isFinite(t1) || t1 <= t0) return [];
  const step = TIME_STEPS.find(s => (t1 - t0) / s <= n) || TIME_STEPS[TIME_STEPS.length - 1];
  const out = [];
  for (let t = Math.ceil(t0 / step) * step; t <= t1 && out.length < 40; t += step) out.push(t);
  return out;
}

// A time of the axis as HH:MM (UTC); midnight on an axis of half a day or more is the date, MM-DD.
export function timeLabel(t, span) {
  if (!Number.isFinite(t)) return '';
  const d = new Date(t * 1000);
  const p = n => String(n).padStart(2, '0');
  const hm = `${p(d.getUTCHours())}:${p(d.getUTCMinutes())}`;
  return span >= 43200 && hm === '00:00' ? `${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())}` : hm;
}

// The lowest, the highest and the last value of a series (null where it has none).
export function seriesStats(v) {
  if (!Array.isArray(v)) return null;
  let min = Infinity;
  let max = -Infinity;
  let last = null;
  for (const x of v) {
    if (!Number.isFinite(x)) continue;
    if (x < min) min = x;
    if (x > max) max = x;
    last = x;
  }
  return last === null ? null : { min, max, last };
}

// The answer of GET /v1/metrics/history, read with care: the panels, series and points are capped, a unit or kind that is not known is a count or a line, texts are plain
// text, a number is a finite number, and a series whose times do not grow (or whose lists differ in length) is left out.
export function cleanHistory(body) {
  if (!body || typeof body !== 'object' || !Array.isArray(body.panels)) return null;
  const out = { title: plain(body.title, 100), range: pickRange(body.range), step: Number.isInteger(body.step_seconds) ? body.step_seconds : 15, now: Number.isInteger(body.now) ? body.now : 0, panels: [],
    demoUntil: Number.isInteger(body.demo_until) && body.demo_until > 0 && body.demo_until < MAX_TIME ? body.demo_until : 0 };
  const ids = new Set();
  for (const p of body.panels) {
    if (out.panels.length >= MAX_PANELS) break;
    if (!p || typeof p !== 'object' || typeof p.id !== 'string' || !/^[a-z0-9_]{1,40}$/.test(p.id) || ids.has(p.id)) continue;
    ids.add(p.id);
    const panel = {
      id: p.id, title: plain(p.title, 100) || p.id, unit: HISTORY_UNITS.includes(p.unit) ? p.unit : 'count', kind: p.kind === 'stat' ? 'stat' : 'line',
      text: typeof p.text === 'string' ? plain(p.text, 40) : '', series: [],
    };
    for (const s of Array.isArray(p.series) ? p.series : []) {
      if (panel.series.length >= MAX_SERIES) break;
      if (!s || typeof s !== 'object' || !Array.isArray(s.t) || !Array.isArray(s.v) || s.t.length !== s.v.length) continue;
      const t = s.t.slice(-MAX_POINTS);
      const v = s.v.slice(-MAX_POINTS);
      if (!t.every((x, i) => Number.isInteger(x) && (i === 0 || x > t[i - 1]))) continue;
      panel.series.push({ name: plain(s.name, 60) || 'value', t, v: v.map(x => (typeof x === 'number' && Number.isFinite(x) ? x : null)) });
    }
    out.panels.push(panel);
  }
  return out;
}

const STYLES = [
  ['', 'circle'], ['6 3', 'square'], ['2 3', 'triangle'], ['9 3 2 3', 'diamond'],
  ['', 'cross'], ['6 3', 'plus'], ['2 3', 'bar'], ['9 3 2 3', 'ring'],
];

// How the i-th line of a chart looks: a colour class, a dash pattern and a marker, so that no line is told apart by its colour alone.
export function seriesStyle(i) {
  const k = ((Math.trunc(i) % 8) + 8) % 8;
  return { cls: `s${k}`, dash: STYLES[k][0], marker: STYLES[k][1] };
}

// The path of a marker at (cx, cy) of radius r.
export function markerPath(shape, cx, cy, r) {
  const n = tenth;
  const circle = rad => `M${n(cx - rad)} ${n(cy)}a${n(rad)} ${n(rad)} 0 1 0 ${n(2 * rad)} 0a${n(rad)} ${n(rad)} 0 1 0 ${n(-2 * rad)} 0`;
  switch (shape) {
    case 'square': return `M${n(cx - r)} ${n(cy - r)}h${n(2 * r)}v${n(2 * r)}h${n(-2 * r)}z`;
    case 'triangle': return `M${n(cx)} ${n(cy - r)}L${n(cx + r)} ${n(cy + r)}L${n(cx - r)} ${n(cy + r)}z`;
    case 'diamond': return `M${n(cx)} ${n(cy - r)}L${n(cx + r)} ${n(cy)}L${n(cx)} ${n(cy + r)}L${n(cx - r)} ${n(cy)}z`;
    case 'cross': return `M${n(cx - r)} ${n(cy - r)}L${n(cx + r)} ${n(cy + r)}M${n(cx + r)} ${n(cy - r)}L${n(cx - r)} ${n(cy + r)}`;
    case 'plus': return `M${n(cx - r)} ${n(cy)}L${n(cx + r)} ${n(cy)}M${n(cx)} ${n(cy - r)}L${n(cx)} ${n(cy + r)}`;
    case 'bar': return `M${n(cx)} ${n(cy - r)}L${n(cx)} ${n(cy + r)}`;
    case 'ring': return circle(r) + circle(r / 2);
    default: return circle(r);
  }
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

// ---- examples and choices in the configuration form

const copyOf = v => JSON.parse(JSON.stringify(v));
const shapeOf = (kind, v) => (kind === 'object' ? v !== null && typeof v === 'object' && !Array.isArray(v) : kind === 'array' ? Array.isArray(v) : kind === 'string' ? typeof v === 'string' : kind === 'boolean' ? typeof v === 'boolean' : kind === 'integer' || kind === 'number' ? typeof v === 'number' : true);

// What a section starts as when it is ticked on: blank. Only for a review (prefill, see preview.js) it is the example of the schema (a copy).
export function startValue(f, prefill) {
  if (prefill === true && f && f.example !== undefined && f.example !== null && shapeOf(f.schema && f.schema.kind, f.example)) return copyOf(f.example);
  return blankFor(f && f.schema);
}

// What a list entry starts as when it is added: blank. Only for a review (prefill) it is the first entry of the list's example.
export function newItem(f, prefill) {
  const item = f && f.schema && f.schema.item;
  const ex = prefill === true && f && Array.isArray(f.example) ? f.example[0] : undefined;
  if (ex !== undefined && ex !== null && item && shapeOf(item.kind, ex)) return copyOf(ex);
  return blankFor(item);
}

// The hint in an empty field. It is text only.
export function placeholderOf(f) {
  const e = f && f.example;
  if (typeof e === 'string' || typeof e === 'number') return `for example ${String(e).slice(0, 80)}`;
  return '';
}

// Which sections of the form are open. The form is drawn again at every change; a section that was opened stays open, one that was closed stays closed.
export function isOpen(set, key, byDefault) {
  if (set.has(`+${key}`)) return true;
  if (set.has(`-${key}`)) return false;
  return byDefault;
}
export function toggleOpen(set, key, open) {
  set.delete(`+${key}`);
  set.delete(`-${key}`);
  set.add(`${open ? '+' : '-'}${key}`);
}

// ---- the overview of a node

const TONES = { up: 'ok', stopping: 'warn', starting: 'warn', down: 'bad', unknown: 'unknown' };
const ROLE_NAMES = ['active', 'standby', 'promoting'];

// What the node diagram shows, from the answer of /v1/overview: only what the service said. A part that was not reported is "unknown", never "up".
export function overviewDiagram(o) {
  const v = o && typeof o === 'object' ? o : {};
  const ha = v.ha && typeof v.ha === 'object' ? v.ha : {};
  const role = ha.configured === true ? (ROLE_NAMES.includes(ha.role) ? ha.role : 'unknown') : o ? 'single' : 'unknown';
  const part = (id, title) => { const s = v[id] && typeof v[id].state === 'string' ? v[id].state : 'unknown'; return { id, title, state: s, tone: TONES[s] || 'unknown' }; };
  const al = v.alarms && typeof v.alarms === 'object' ? v.alarms : null;
  const sev = ['critical', 'major', 'minor', 'warning', 'info'];
  const worst = al ? sev.find(s => Number.isInteger(al[s]) && al[s] > 0) || null : null;
  return {
    role,
    calls: Number.isInteger(v.calls) && v.calls >= 0 ? v.calls : null,
    takingCalls: v.taking_calls === 'yes' ? true : v.taking_calls === 'no' ? false : null,
    emergencyOnly: v.taking_calls === 'emergency_only',
    refusingCode: Number.isInteger(v.refusing_code) ? v.refusing_code : null,
    memory: Number.isInteger(v.memory_percent) ? v.memory_percent : null,
    ports: Number.isInteger(v.ports_percent) ? v.ports_percent : null,
    parts: [part('signalling', 'Signalling'), part('media_relay', 'Media relay')],
    alarmTotal: al ? sev.reduce((n, s) => n + (Number.isInteger(al[s]) ? al[s] : 0), 0) : null,
    worst,
  };
}

// ---- the pair: the strip in the header, the panel of the dashboard and what changed between two polls
// Drawn only from what /v1/overview says in `ha`: a field that is not there is "not known", never a guess.

const LEVEL_RANK = { ok: 0, unknown: 1, info: 1, warn: 2, bad: 3 };
const worseOf = (a, b) => (LEVEL_RANK[b] > LEVEL_RANK[a] ? b : a);
const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);

// The level of the state of the peer: online is ok, degraded is a warning, offline is bad, anything else is not known.
export function peerStateLevel(state) {
  return state === 'online' ? 'ok' : state === 'degraded' ? 'warn' : state === 'offline' ? 'bad' : 'unknown';
}

// How long ago a heartbeat was heard, in plain units.
export function ageText(ms) {
  if (!Number.isInteger(ms) || ms < 0) return 'age not known';
  if (ms < 1000) return `${ms} ms ago`;
  if (ms < 60000) return `${(ms / 1000).toFixed(1)} s ago`;
  return `${Math.round(ms / 60000)} min ago`;
}

// A role word as the page shows it: the two roles of a pair, any other short word in capitals, and anything else (markup, long text) as unknown.
function roleWord(role) {
  if (role === 'active' || role === 'standby') return role.toUpperCase();
  return typeof role === 'string' && role !== 'unknown' && /^[a-z][a-z0-9 _-]{0,23}$/i.test(role) ? role.toUpperCase() : 'UNKNOWN';
}
const lowerRole = role => (roleWord(role) === 'UNKNOWN' ? 'unknown' : roleWord(role).toLowerCase());
const yesNo = v => (v === 'emergency_only' ? 'emergency calls only' : v === true || v === 'yes' ? 'yes' : v === false || v === 'no' ? 'no' : 'not known');
const termOf = ha => (Number.isInteger(ha.term) && ha.term >= 0 ? ha.term : null);
const nodeName = ha => (Number.isInteger(ha.node_id) && ha.node_id > 0 ? `Node ${ha.node_id}` : 'This node');
const peerOf = ha => (isObj(ha.peer) ? ha.peer : {});
const thisOf = ha => (isObj(ha.this_node) ? ha.this_node : {});

// The strip of the page header: the place of this node in its pair, in one line, and the reasons for a warning.
export function pairStrip(ha, origin) {
  const where = typeof origin === 'string' && origin !== '' ? `connected to ${origin.replace(/[^A-Za-z0-9.:[\]%_-]/g, '')}` : '';
  if (!isObj(ha)) return { mode: 'unknown', level: 'unknown', text: 'Pair state not known', where, flags: [] };
  if (ha.configured !== true) return { mode: 'single', level: 'ok', text: 'Single node', where, flags: [] };
  const peer = peerOf(ha);
  const mine = thisOf(ha);
  const flags = [];
  const flag = (level, text) => flags.push({ level, text });
  const role = roleWord(ha.role);
  if (role === 'UNKNOWN') flag('warn', 'role not known');
  const pstate = peer.state === 'online' || peer.state === 'degraded' || peer.state === 'offline' ? peer.state : 'unknown';
  if (pstate === 'offline') flag('bad', 'peer offline');
  else if (pstate === 'degraded') flag('warn', 'peer degraded');
  if (role === 'ACTIVE' && peer.role === 'active') flag('bad', 'both nodes claim to be active');
  if (mine.quiesced === true) flag('warn', 'this node is quiesced: it refuses new calls');
  else if (mine.taking_calls === 'no' && role !== 'STANDBY') flag('warn', 'this node is not taking new calls');
  else if (mine.taking_calls === 'emergency_only') flag('warn', 'this node waits for its calls before a restart: emergency calls only');
  if (peer.quiesced === true) flag('warn', 'peer quiesced');
  const sw = isObj(ha.switchover) ? ha.switchover.state : '';
  if (sw === 'in_progress') flag('warn', 'switchover in progress');
  else if (sw === 'failed') flag('bad', 'switchover failed');
  const tk = isObj(ha.takeover) ? ha.takeover.state : '';
  if (tk === 'offered' || tk === 'failed') flag('bad', 'waits for a person to take over by hand');
  else if (tk === 'in_progress') flag('warn', 'takes over by hand');
  if (isObj(ha.fence) && ha.fence.configured === false) flag('warn', 'no fence');
  const t = termOf(ha);
  const text = `${nodeName(ha)}${nodeName(ha) === 'This node' ? '' : ' of 2'} · ${role === 'UNKNOWN' ? 'ROLE UNKNOWN' : role}${t === null ? '' : ` (term ${t})`} · peer: ${lowerRole(peer.role)}, ${pstate}`;
  return { mode: 'pair', level: flags.reduce((l, f) => worseOf(l, f.level), 'ok'), text, where, flags };
}

// The paths on whose addresses the two nodes have not heard each other yet, for a sentence ('' when there is none): until they have, neither node takes over by itself.
function unprovenPaths(ha) {
  const paths = Array.isArray(peerOf(ha).paths) ? peerOf(ha).paths.filter(isObj) : [];
  return [['link', 'the HA link'], ['second', 'the second path']].filter(([k]) => paths.some(p => p.name === k && p.unproven === true)).map(([, w]) => w).join(' and ');
}

// The two nodes of the pair side by side, for the panel of the dashboard. `calls` is the number of calls up on this node: the service gives none for the peer.
export function nodeLines(ha, calls) {
  const h0 = isObj(ha) ? ha : {};
  const peer = peerOf(h0);
  const mine = thisOf(h0);
  const callsText = Number.isInteger(calls) && calls >= 0 ? String(calls) : 'not known';
  const lvl = v => (v === 'yes' ? 'ok' : v === 'no' || v === 'emergency calls only' ? 'warn' : 'unknown');
  const roleLevel = r => (r === 'ACTIVE' ? 'ok' : r === 'STANDBY' ? 'info' : 'warn');
  const quiet = q => ({ label: 'Quiesced', value: yesNo(q), level: q === true ? 'warn' : q === false ? 'ok' : 'unknown' });
  const takes = (v, role) => ({ label: 'Takes new calls', value: yesNo(v), level: yesNo(v) === 'no' && role === 'STANDBY' ? 'none' : lvl(yesNo(v)) }); // a standby takes none, and that is right
  const holds = h0.holds_vips === true ? 'yes' : h0.holds_vips === false ? 'no' : null;
  const allPaths = Array.isArray(peer.paths) ? peer.paths.filter(isObj) : [];
  const paths = allPaths.slice(0, 8);
  const pathRows = paths.length ? paths.map(p => {
    const age = ageText(p.last_heard_ms);
    const up = p.up === true ? 'up' : p.up === false ? 'down' : 'not known';
    if (p.unproven === true && p.up !== true) return { label: `Heartbeat ${plain(p.name, 24) || 'path'}`, value: `${up}, not heard yet on the addresses set now`, level: 'bad' };
    return { label: `Heartbeat ${plain(p.name, 24) || 'path'}`, value: age === 'age not known' ? `${up}, age not known` : `${up}, last heard ${age}`, level: p.up === true ? 'ok' : p.up === false ? 'bad' : 'unknown' };
  }) : [{ label: 'Heartbeat', value: 'not reported', level: 'unknown' }];
  if (allPaths.length > paths.length) pathRows.push({ label: 'Heartbeat', value: `and ${allPaths.length - paths.length} more`, level: 'none' });
  const rw = roleWord(h0.role);
  const pw = roleWord(peer.role);
  const pstate = ['online', 'degraded', 'offline'].includes(peer.state) ? peer.state : 'not known';
  const sw = isObj(h0.switchover) ? h0.switchover : {};
  let banner = null;
  if (sw.state === 'in_progress') banner = { level: 'warn', text: `Switchover in progress${typeof sw.since === 'string' && formatTime(sw.since) !== '—' ? ` since ${formatTime(sw.since)}` : ''}: the active role is moving to the other node.` };
  else if (sw.state === 'failed') banner = { level: 'bad', text: `Switchover failed${typeof sw.since === 'string' && formatTime(sw.since) !== '—' ? ` (started ${formatTime(sw.since)})` : ''}: look at the alarms.` };
  else if (unprovenPaths(h0)) banner = { level: 'warn', text: `The two nodes have not heard each other on the addresses set now for ${unprovenPaths(h0)}. Until they have, neither node powers the other off or takes over by itself: if the active node dies, a person has to take over by hand. Set the same change on both nodes, and look at the cables.` };
  const f = isObj(h0.fence) ? h0.fence : null;
  let fence = 'fence: not reported';
  if (f && f.configured === true) fence = `Fence configured${plain(f.method, 40) ? `: ${plain(f.method, 40)}` : ''}.`;
  else if (f && f.configured === false) {
    fence = h0.on_fence_failure === 'hold' ? 'No fence: on failure the standby will hold (it stays standby until a person takes over by hand).' : h0.on_fence_failure === 'promote' ? 'No fence: on failure the standby will promote itself, without knowing the other node is down (once the two nodes have heard each other).' : 'No fence is configured; what the standby does on failure is not reported.';
  }
  const lc = isObj(h0.last_change) ? h0.last_change : null;
  const lcTime = lc && typeof lc.time === 'string' && formatTime(lc.time) !== '—' ? formatTime(lc.time) : '';
  const lastChange = lc && (lcTime || lc.reason) ? `${lcTime}${lcTime && lc.reason ? ': ' : ''}${plain(lc.reason, 200)}` : 'no role change reported';
  const vipList = (Array.isArray(h0.vips) ? h0.vips.slice(0, 9) : []).filter(v => typeof v === 'string').map(v => plain(v, 64)).filter(Boolean);
  return {
    banner,
    mine: { title: 'This node', rows: [
      { label: 'Role', value: rw, level: roleLevel(rw) }, takes(mine.taking_calls, rw), quiet(mine.quiesced),
      { label: 'Calls up', value: rw === 'STANDBY' && callsText !== 'not known' && calls > 0 ? `${callsText} (copies of the active node's)` : callsText, level: 'none' },
      { label: 'Holds the service address', value: holds || 'not known', level: holds === 'yes' ? 'ok' : holds === null ? 'unknown' : 'none' }, mediaRow(h0),
    ] },
    peer: { title: 'Peer', rows: [
      { label: 'Role', value: pw, level: roleLevel(pw) }, { label: 'State', value: pstate, level: peerStateLevel(peer.state) },
      { label: 'Address', value: plain(peer.address, 64) || 'not known', level: 'none' }, takes(peer.taking_calls, pw), quiet(peer.quiesced),
      { label: 'Calls up', value: 'not shown for the peer', level: 'none' }, ...pathRows,
      { label: 'Holds the service address', value: holds === 'yes' ? 'no' : 'not shown for the peer', level: 'none' },
    ] },
    vips: { service: vipList, management: typeof h0.management_vip === 'string' && h0.management_vip !== '' ? plain(h0.management_vip, 64) : null },
    term: termOf(h0) === null ? 'not known' : String(termOf(h0)),
    fence, lastChange,
  };
}

// ---- the operator's actions on a pair, said for the node the page is on

const otherName = ha => (Number.isInteger(ha.node_id) && (ha.node_id === 1 || ha.node_id === 2) ? `Node ${3 - ha.node_id}` : 'the other node');
const hostOnly = a => {
  const x = typeof a === 'string' ? a.replace(/\/\d{1,3}$/, '') : '';
  return /^[A-Za-z0-9.:[\]%_-]{1,80}$/.test(x) ? x : null;
};

// What the Maintenance page offers for a switchover on this node: it works from either node. On the active node the role goes to the standby; on the standby
// the pair is asked to hand the role to this node. `target` is the role this node has when it is done.
export function switchoverPlan(ha) {
  if (!isObj(ha) || ha.configured !== true) return { available: false, intro: 'This node is not part of a pair: there is nothing to switch over.' };
  const me = nodeName(ha), other = otherName(ha);
  const role = roleWord(ha.role);
  if (role === 'ACTIVE') {
    return { available: true, target: 'standby', me, other,
      intro: `You are on ${me}, the active node. A switchover hands the active role to ${other}, the standby; ${me} becomes the standby. Calls and media are not kept yet (docs/MAINTENANCE.md).`,
      button: 'Switch over to the standby…', confirm: `Hand the active role to ${other} (the standby) now? ${me} becomes the standby. Calls that are up are not kept.` };
  }
  if (role === 'STANDBY') {
    return { available: true, target: 'active', me, other,
      intro: `You are on ${me}, the standby. This asks the pair to hand the active role to this node: ${other}, the active node, becomes the standby. The pair checks that this node is ready first. Calls and media are not kept yet (docs/MAINTENANCE.md).`,
      button: 'Switch over: hand the active role to this node…', confirm: `Make ${me} the active node? ${other}, now active, becomes the standby. Calls that are up are not kept.` };
  }
  return { available: false, intro: `The role of ${me} is not known now (${role === 'UNKNOWN' ? 'the HA service has not said' : role.toLowerCase()}): a switchover is not offered until it is.` };
}

// The phrase that a refused switchover names (calls would lose their audio), or null: any other refusal has no way around it here.
export function switchoverPhrase(body) {
  const m = /confirm with "(CALLS MAY LOSE THEIR AUDIO|1 CALL LOSES ITS AUDIO|[0-9]{1,6} CALLS LOSE THEIR AUDIO|CUT THE 911 AUDIO IF IN USE)"/.exec(isObj(body) && isObj(body.error) && typeof body.error.message === 'string' ? body.error.message : '');
  return m ? m[1] : null;
}

// The phrase that a commit or a rollback refused because it would cut live audio names, or null.
export function audioPhrase(body) {
  return isObj(body) && isObj(body.error) && body.error.code === 'audio_at_risk' ? switchoverPhrase(body) : null;
}

// What goes over the refusal of a commit or a rollback: the phrase it names and the field of the request it is sent in, or null. It is refused while it would cut
// live audio, or a 911 call that is still ringing.
export function cutPhrase(body) {
  const audio = audioPhrase(body);
  if (audio) return { field: 'confirm_audio', phrase: audio };
  const ringing = isObj(body) && isObj(body.error) && body.error.code === 'ringing_911' && typeof body.error.message === 'string'
    && body.error.message.includes('confirm with "CUT THE RINGING 911 CALL"');
  return ringing ? { field: 'confirm_ringing', phrase: 'CUT THE RINGING 911 CALL' } : null;
}

// Whether the standby has the media of every call that is up, as a row of the pair.
export function mediaRow(ha) {
  const m = isObj(ha) && isObj(ha.media) ? ha.media : {};
  if (m.state === 'complete') return { label: 'Media of the calls', value: 'on both nodes', level: 'ok' };
  if (m.state === 'incomplete' && Number.isInteger(m.missing) && m.missing > 0) return { label: 'Media of the calls', value: `${m.missing} missing on the standby: no audio after a takeover`, level: 'bad' };
  return { label: 'Media of the calls', value: 'not compared', level: 'unknown' };
}

// How a switchover that was asked ends, read from the answers of /v1/overview. `plan` is switchoverPlan of the node when it was asked. Not done: still waiting.
export function switchoverProgress(plan, o) {
  const ha = isObj(o) && isObj(o.ha) && o.ha.configured === true ? o.ha : null;
  if (!ha || !plan || !plan.target) return { done: false, level: 'info', text: 'Waiting for the pair to switch over…' };
  const now = roleWord(ha.role).toLowerCase();
  const sw = isObj(ha.switchover) ? ha.switchover.state : '';
  if (now === plan.target) return { done: true, level: 'good', text: `The pair switched over: ${plan.me} is now the ${plan.target === 'active' ? 'active node' : 'standby'}${plan.target === 'active' ? `, ${plan.other} the standby` : `, ${plan.other} the active node`}.` };
  if (sw === 'failed') return { done: true, level: 'error', text: 'The switchover did not happen: the standby did not take the role in time. The pair is as it was; look at the alarms.' };
  return { done: false, level: 'info', text: sw === 'in_progress' ? 'The switchover is in progress…' : 'Asked. Waiting for the pair to switch over…' };
}

// ---- taking over by hand: this node waits because the other one is silent, and a person says that it is powered off

export const TAKEOVER_PHRASE = 'THE OTHER NODE IS POWERED OFF';

// What the Maintenance page offers: null when this node does not wait for a person (the usual case).
export function takeoverPlan(ha) {
  if (!isObj(ha) || ha.configured !== true || !isObj(ha.takeover) || roleWord(ha.role) === 'ACTIVE') return null;
  const me = nodeName(ha), other = otherName(ha), tk = ha.takeover;
  return {
    me, other, running: tk.state === 'in_progress',
    intro: `${other} is silent, and ${me} does not take over by itself: nothing confirms that ${other} is off. If ${other} is dead, power it off, go and see that it is off, and then make ${me} the active node here.${unprovenPaths(ha) ? ` ${me} has not heard ${other} on the addresses set now for ${unprovenPaths(ha)}: a wrong address in ha.link or ha.second makes a healthy node silent, so compare them on both nodes first.` : ''}`,
    warning: `If ${other} still runs, two nodes are active at once and calls fail, 911 CALLS TOO. A node that is only silent may still run: a cut cable looks the same from here.`,
    last: tk.state === 'failed' ? `The last takeover did not happen: ${plain(tk.reason, 300) || 'the reason is not known'}.` : '',
  };
}

// When the last takeover that failed ended (null: none did). It is read right before a new one is asked, so that its end is not taken for the end of the new one.
export function takeoverFailedAt(o) {
  const tk = isObj(o) && isObj(o.ha) && isObj(o.ha.takeover) ? o.ha.takeover : null;
  return tk && tk.state === 'failed' && typeof tk.since === 'string' ? tk.since : null;
}

// How a takeover that was asked ends, read from the answers of /v1/overview; `before` is takeoverFailedAt from before it was asked.
export function takeoverProgress(plan, o, before = null) {
  const ha = isObj(o) && isObj(o.ha) && o.ha.configured === true ? o.ha : null;
  if (ha && roleWord(ha.role) === 'ACTIVE') return { done: true, level: 'good', text: `${plan.me} is the active node now. Keep ${plan.other} off until it is repaired; when it comes back it joins as the standby.` };
  if (ha && isObj(ha.takeover) && ha.takeover.state === 'failed' && (before === null || takeoverFailedAt(o) !== before)) return { done: true, level: 'error', text: `${plan.me} did not take over: ${plain(ha.takeover.reason, 300) || 'the reason is not known'}.` };
  return { done: false, level: 'info', text: `Asked. ${plan.me} listens for ${plan.other} once more, and then takes over…` };
}

// What Maintenance says about a quiesce on this node: the active node of a pair is not quiesced (it carries the calls), a standby is.
export function quiesceHelp(ha) {
  if (!isObj(ha) || ha.configured !== true) return { kind: 'none', text: '' };
  const me = nodeName(ha), other = otherName(ha);
  const role = roleWord(ha.role);
  if (role === 'ACTIVE') return { kind: 'active', text: `${me} is the active node of the pair: it carries the calls and is not quiesced. You can quiesce the standby (${other}) from here: it then refuses new calls and does not take over.` };
  if (role === 'STANDBY') return { kind: 'standby', text: `${me} is the standby. You can quiesce this standby (it refuses new calls and does not take over); calls stay on ${other}, the active node. Or hand the active role to this node: Switch over, below.` };
  return { kind: 'none', text: '' };
}

// What the active node of a pair can ask of its standby from Maintenance: quiesce it (with an answer code) or resume it. Only the active node asks (the address of the
// pair is always its); the standby carries it out with its own rules, so a standby that is not ready refuses and says why. `canQuiesce` and `canResume` are whether
// the buttons are shown: the standby is heard on a path and, for a quiesce, is seen as the standby and is not quiesced already.
export function peerQuiescePlan(ha) {
  const none = { available: false, canQuiesce: false, canResume: false, quiesced: false, text: '' };
  if (!isObj(ha) || ha.configured !== true || roleWord(ha.role) !== 'ACTIVE') return none;
  const other = otherName(ha);
  const p = peerOf(ha);
  const heard = p.state === 'online' || p.state === 'degraded';
  const quiesced = p.quiesced === true;
  const isStandby = p.role === 'standby';
  const out = { available: true, canQuiesce: false, canResume: false, quiesced, text: '' };
  if (!heard) {
    out.text = `The standby (${other}) is not online (no heartbeat is heard from it): it cannot be asked.`;
  } else if (quiesced) {
    out.canResume = true;
    out.text = `The standby (${other}) is quiesced: it refuses new calls and does not take over. The pair has no failover until it is resumed.`;
  } else if (!isStandby) {
    out.text = `${other} is not the standby (it is ${lowerRole(p.role)}): it cannot be asked to quiesce.`;
  } else {
    out.canQuiesce = true;
    out.canResume = true;
    out.text = `Quiesce the standby (${other}): it refuses new calls, emergency calls included, and does not take over while it is quiesced, so the pair has no failover. Calls stay on this node. The standby checks that it is ready and may refuse.`;
  }
  return out;
}

// What the Recordings page says on a standby: calls and recordings are held by the active node. `address` is where that node is (the pair's management address,
// else the peer's), null when none that is safe to show. Null on any node that is not a standby.
// Why a node with calls up lists no recording: the alarm of a recording client that no server answers. '' when the alarms do not say so.
export function recordingsWhy(alarms, calls) {
  const active = isObj(alarms) && Array.isArray(alarms.active) ? alarms.active : [];
  if (!(calls > 0) || !active.some(a => isObj(a) && a.id === 'siprec.no_server')) return '';
  return `${calls} calls are up but none is recorded: no recording server answered (alarm siprec.no_server). Check that the recording servers in the SIPREC section are reachable from this node.`;
}

// What is wrong with the sound of a recording that stands: the call uses a codec that no recording server took. '' when nothing is known to be.
export function recordingSound(rec) {
  const codec = isObj(rec) ? plain(rec.unheard_codec, 64) : '';
  return codec ? `may have no sound: the call uses the codec ${codec}, which the recording server did not take` : '';
}

export function recordingsPlace(ha) {
  if (!isObj(ha) || ha.configured !== true || roleWord(ha.role) !== 'STANDBY') return null;
  const other = otherName(ha);
  const address = hostOnly(ha.management_vip) || hostOnly(peerOf(ha).address);
  return { address, text: `This node is the standby; calls and recordings are on ${other}${address ? ` (${address})` : ''}.` };
}

// ---- the accounts of a node that joins a pair

const ACCOUNTS_NEWS_MS = 7 * 24 * 3600 * 1000;

// What the pair does to the users this node had of its own: {text, key} or null. Before it (the standby has not taken the active node's yet) the key is empty: the
// notice goes when it has happened. Afterwards it stays for a week or until it is closed; `closed` is the key of the one that was.
export function accountsNotice(ha, closed, now) {
  const a = isObj(ha) && ha.configured === true && isObj(ha.accounts) ? ha.accounts : null;
  if (!a) return null;
  if (a.state === 'pending') return { key: '', text: 'The users, passwords and API tokens of this node will be replaced by those of the active node as soon as the two nodes are connected. Users that only this node has are set aside. After that, sign in here with an account of the active node.' };
  const count = v => (Number.isInteger(v) && v > 0 ? v : 0);
  const at = typeof a.time === 'string' ? Date.parse(a.time) : NaN;
  const aside = count(a.set_aside), replaced = count(a.replaced);
  if (a.state !== 'taken' || Number.isNaN(at) || aside + replaced === 0 || a.time === closed || now - at > ACCOUNTS_NEWS_MS) return null;
  const parts = [];
  if (aside) parts.push(`${aside} ${aside === 1 ? 'user that only this node had was' : 'users that only this node had were'} set aside`);
  if (replaced) parts.push(`${replaced} ${replaced === 1 ? 'user has the password and the role' : 'users have the password and the role'} of the active node now`);
  return { key: a.time, text: `The users of this node were replaced by those of the active node of its pair on ${formatTime(a.time)}: ${parts.join(', and ')}.${aside ? ` The audit log (auth.sync) names them. ${a.kept === true ? 'The users as they were are kept in auth.json.dropped on this node.' : 'No copy of them was kept: the file auth.json.dropped is from an earlier time.'}` : ''}` };
}

// Whether a diff of the configuration puts the node into a pair: the section ha comes, and none goes.
export const addsAPair = diff => typeof diff === 'string' && /^\+ {2}"ha": \{/m.test(diff) && !/^- {2}"ha": \{/m.test(diff);

// The state of a quiesce, from the overview (the live one) and, when there is one, the report of /v1/maintenance. Calls that are up drain; they are not cut.
export function quiesceStatus(o, m) {
  if (!isObj(o)) return { kind: 'unknown', code: null, calls: null, text: '' };
  const calls = Number.isInteger(o.calls) && o.calls >= 0 ? o.calls : null;
  const rep = isObj(m) ? m : {};
  const code = Number.isInteger(o.refusing_code) ? o.refusing_code : Number.isInteger(rep.code) ? rep.code : null;
  const quiesced = rep.state === 'quiescing' || rep.state === 'drained' || (isObj(o.ha) && thisOf(o.ha).quiesced === true) || (o.taking_calls === 'no' && Number.isInteger(o.refusing_code));
  if (!quiesced) return { kind: ['yes', 'no', 'emergency_only'].includes(o.taking_calls) ? 'off' : 'unknown', code: null, calls, text: '' };
  const refuse = code === null ? 'refusing new calls' : `refusing new calls with ${code}`;
  if (calls === null) return { kind: 'quiesced', code, calls, text: `QUIESCED: ${refuse}. How many calls are up is not known.` };
  if (calls === 0) {
    // no call counted is not yet the end: only the service, which looks at the calls being set up and at the media too, says it is drained
    if (o.drained === true || rep.state === 'drained') return { kind: 'drained', code, calls, text: `Drained: ${refuse} and no calls are up.` };
    return { kind: 'draining', code, calls, text: `QUIESCED: ${refuse}. No calls are counted, but the node is not drained yet: a call may still be being set up or ending, or its media still flow.` };
  }
  return { kind: 'draining', code, calls, text: `QUIESCED: ${refuse}. ${calls} ${calls === 1 ? 'call is still up and drains; it is' : 'calls are still up and drain; they are'} not cut.` };
}

// What changed between two answers of /v1/overview, in words. The first answer (prev null) has nothing to compare to.
export function pairEvents(prev, next) {
  if (!isObj(prev) || !isObj(next)) return [];
  const ev = [];
  const say = (level, text) => ev.push({ level, text });
  const a = isObj(prev.ha) && prev.ha.configured === true ? prev.ha : null;
  const b = isObj(next.ha) && next.ha.configured === true ? next.ha : null;
  if (a && b) {
    const t = termOf(b) === null ? '' : ` (term ${termOf(b)})`;
    if (a.role !== b.role) {
      if (b.role === 'active') say('ok', `${nodeName(b)} became active${t}`);
      else if (b.role === 'standby') say('info', `${nodeName(b)} became standby${t}`);
      else say('warn', `${nodeName(b)} has no known role`);
    }
    const pa = peerOf(a), pb = peerOf(b);
    if (pa.state !== pb.state) {
      if (pb.state === 'offline') say('bad', 'Peer went offline');
      else if (pb.state === 'degraded') say('warn', 'Peer is degraded');
      else if (pb.state === 'online') say('ok', 'Peer is back online');
    }
    if (pa.role !== pb.role && (pb.role === 'active' || pb.role === 'standby')) say(pb.role === 'active' ? 'warn' : 'info', `Peer became ${pb.role}`);
    if (pa.quiesced !== true && pb.quiesced === true) say('warn', 'Peer is quiesced: it refuses new calls');
    else if (pa.quiesced === true && pb.quiesced === false) say('ok', 'Peer takes new calls again');
    const was = new Map((Array.isArray(pa.paths) ? pa.paths : []).filter(isObj).map(p => [p.name, p.up]));
    for (const p of (Array.isArray(pb.paths) ? pb.paths.slice(0, 8) : []).filter(isObj)) {
      if (was.get(p.name) === true && p.up === false) say('bad', `Heartbeat path ${plain(p.name, 24)} is down`);
      else if (was.get(p.name) === false && p.up === true) say('ok', `Heartbeat path ${plain(p.name, 24)} is up again`);
    }
    const sa = isObj(a.switchover) ? a.switchover.state : '', sb = isObj(b.switchover) ? b.switchover.state : '';
    if (sa !== sb) {
      if (sb === 'in_progress') say('warn', 'Switchover in progress');
      else if (sb === 'failed') say('bad', 'Switchover failed');
      else if (sb === 'idle' && sa === 'in_progress') say('ok', 'Switchover finished');
    }
  }
  const qa = quiesceStatus(prev, null), qb = quiesceStatus(next, null);
  const on = k => k === 'quiesced' || k === 'draining' || k === 'drained';
  if (!on(qa.kind) && on(qb.kind)) {
    const cnt = qb.calls === null ? '' : qb.calls === 0 ? ', no calls are up' : `, ${qb.calls} ${qb.calls === 1 ? 'call' : 'calls'} still up`;
    say('warn', `This node is quiesced: it refuses new calls${qb.code === null ? '' : ` with ${qb.code}`}${cnt}`);
  } else if (on(qa.kind) && qb.kind === 'off') say('ok', 'This node takes new calls again');
  else if (qa.kind === 'draining' && qb.kind === 'drained') say('ok', 'Draining finished: no calls are up');
  return ev;
}

// ---- the upgrade from the web interface

// Bytes as base64, in steps: a string made of a whole piece at once would not fit the call stack.
export function bytesToBase64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

// The [start, end) of each piece of a file of `size` bytes cut into pieces of at most `piece`.
export function chunkRanges(size, piece) {
  if (!Number.isFinite(size) || !Number.isFinite(piece) || size <= 0 || piece <= 0) return [];
  const out = [];
  for (let at = 0; at < size; at += piece) out.push([at, Math.min(at + piece, size)]);
  return out;
}

// What an administrator types to start an upgrade: the service wants exactly these words.
export const APPLY_PHRASE = 'UPGRADE THIS NODE';
export const APPLY_DROP_PHRASE = 'UPGRADE THIS NODE AND END CALLS';
export const applyPhrase = dropCalls => (dropCalls ? APPLY_DROP_PHRASE : APPLY_PHRASE);

// A forced upgrade: what the person reads and types (the same as internal/upgrade/force.go).
export const FORCE_UPGRADE_PHRASE = 'CUT ANY 911 AUDIO AND UPGRADE';
export const FORCE_UPGRADE_RISKS = [
  'FORCED UPGRADE. Read these risks before you accept them:',
  '- It cannot be known whether calls, including 911 calls, have audio right now: the media relay does not say.',
  '- Restarting the media relay cuts whatever audio it carries, 911 calls included.',
  '- New calls, 911 included, are refused while the upgrade runs.',
  '- Calls that are counted as up, and sessions of the media relay known to have recent audio, are still waited for.',
  '- If you also chose to end the calls that are left after the wait, they are ENDED then, 911 calls included.',
  '- When it ends, and also if the upgrade does not complete, check that the SBC and its audio work: make a test call.',
];

// What the page sends to start an upgrade. forcePhrase: what was typed for a forced one, or null when it was not chosen.
export function applyBody(sha256, confirm, minutes, dropCalls, forcePhrase) {
  const body = { sha256, confirm, drain_wait_seconds: minutes * 60, drop_calls: dropCalls };
  return forcePhrase === null ? body : { ...body, force: true, confirm_force: forcePhrase };
}

// What the helper last did, in words.
export function upgradeStatusText(st) {
  if (!st || typeof st !== 'object') return 'The state of the upgrade is not known.';
  const test = st.test === true ? 'This is a TEST MEDIUM: it can carry the keys of development and is not for an SBC in service. ' : '';
  switch (st.state) {
    case 'none': return 'Nothing has been checked or installed from here yet.';
    case 'running': return st.op === 'apply' ? 'The upgrade is running. The services restart during it; this page waits for the node to come back.' : 'The image is being checked.';
    case 'verified': return `${test}The image is good: it is a release this node may install.`;
    case 'done': return `${test}The upgrade is done and the node takes calls again.`;
    case 'failed': return `${test}It did not succeed: ${plain(st.detail, 300)}${st.test === true ? ' A node that runs a release takes a test medium only from osbc-upgrade on the host, as root, with -test-medium.' : ''}`;
    default: return 'The state of the upgrade is not known.';
  }
}

export function formatBytes(n) {
  if (typeof n !== 'number' || !Number.isFinite(n) || n < 0) return '—';
  if (n < 1024) return `${n} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let v = n / 1024, u = 0;
  while (v >= 1024 && u < units.length - 1) { v /= 1024; u++; }
  return `${v.toFixed(1)} ${units[u]}`;
}

export const validSha256 = s => typeof s === 'string' && /^[0-9a-fA-F]{64}$/.test(s);

// The active alarms of the answer of GET /v1/alarms: the service says null when there are none. Null for an answer that does not have the field.
export function activeAlarms(body) {
  if (!body || typeof body !== 'object' || !Object.hasOwn(body, 'active')) return null;
  if (body.active === null) return [];
  return Array.isArray(body.active) ? body.active : null;
}

// ---- single sign-on

// What the page is sent back with from a sign-in at a provider: a one-time code, or a short reason, in the fragment of the address (a fragment is
// not sent to any server). Anything else is nothing.
export function parseSsoHash(hash) {
  if (typeof hash !== 'string') return null;
  let m = hash.match(/^#sso=([A-Za-z0-9_-]{20,100})$/);
  if (m) return { code: m[1] };
  m = hash.match(/^#sso_error=([a-z_]{1,24})$/);
  return m ? { error: m[1] } : null;
}

const SSO_REASONS = {
  denied: 'The sign-in was refused. Try again, or sign in with a local account.',
  no_role: 'You signed in, but none of your groups is given a role here. Ask an administrator.',
  unavailable: 'The sign-in service could not be reached or did not answer as expected. Try again later, or sign in with a local account.',
  disabled: 'That sign-in is not switched on.',
  busy: 'Too many sign-ins were started from this address. Wait a minute and try again.',
  failed: 'The sign-in failed. Try again, or sign in with a local account.',
};

export function ssoReasonText(code) {
  return Object.hasOwn(SSO_REASONS, code) ? SSO_REASONS[code] : SSO_REASONS.failed;
}

const MAX_MAP_ENTRIES = 200;
const MAX_MAP_KEY = 512;

// A role map as the text of a box: one line for each value, "value => role".
export function roleMapToText(map) {
  if (map === null || typeof map !== 'object') return '';
  return Object.entries(map).map(([k, v]) => `${k} => ${v}`).join('\n');
}

// The text of the box as a role map, or the first mistake. A value that is a name of a property of every object (__proto__) is only a key.
export function textToRoleMap(text) {
  const map = {};
  const seen = new Set();
  const lines = String(text === undefined || text === null ? '' : text).split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (line === '') continue;
    const at = line.lastIndexOf('=>');
    if (at < 0) return { ok: false, error: `Line ${i + 1}: write the group or value, then " => ", then the role.` };
    const key = line.slice(0, at).trim();
    const role = line.slice(at + 2).trim();
    if (key === '' || key.length > MAX_MAP_KEY) return { ok: false, error: `Line ${i + 1}: the group or value is empty or too long.` };
    if (!ROLES.includes(role)) return { ok: false, error: `Line ${i + 1}: "${plain(role, 30)}" is not a role (${ROLES.join(', ')}).` };
    if (seen.has(key)) return { ok: false, error: `Line ${i + 1}: that group or value is listed twice.` };
    if (seen.size >= MAX_MAP_ENTRIES) return { ok: false, error: `At most ${MAX_MAP_ENTRIES} lines.` };
    seen.add(key);
    Object.defineProperty(map, key, { value: role, enumerable: true, writable: true, configurable: true });
  }
  return { ok: true, map };
}

export function splitWords(text) {
  return typeof text === 'string' ? text.split(/\s+/).filter(Boolean) : [];
}

// The sign-ins the login page offers: the two it knows, each by a name that is text.
export function loginProviders(body) {
  const list = body && Array.isArray(body.providers) ? body.providers : [];
  const out = [];
  for (const p of list) {
    if (!p || typeof p !== 'object' || (p.id !== 'oidc' && p.id !== 'ldap')) continue;
    out.push({ id: p.id, name: plain(p.name, 60) || 'single sign-on' });
  }
  return out;
}

// The address the provider sends the browser back to, which is registered at the provider: this page's own origin, and only when it is https.
export function callbackUrl(origin) {
  return typeof origin === 'string' && /^https:\/\/[^/?#\s]+$/.test(origin) ? `${origin}/v1/sso/oidc/callback` : '';
}

// ---- files the page can upload, and fields that depend on the kind of link

// The key of a field in the schema from its place in the form: the numbers of list entries become "[]".
export function schemaKey(path) {
  let key = '';
  for (const seg of path) {
    if (typeof seg === 'number') key += '[]';
    else key += key ? `.${seg}` : String(seg);
  }
  return key;
}

const FILE_FIELDS = {
  'tls_contexts[].certificate_file': { area: 'tls', kind: 'certificate' },
  'tls_contexts[].private_key_file': { area: 'tls', kind: 'key' },
  'tls_contexts[].ca_file': { area: 'tls', kind: 'certificate' },
  'tls_contexts[].ocsp_cert_files[]': { area: 'tls', kind: 'certificate' },
  'i3_logging.signing.key': { area: 'tls', kind: 'key' },
  'i3_logging.signing.cert': { area: 'tls', kind: 'certificate' },
  'ha.fence.credentials_file': { area: 'ha', kind: 'secret' },
  'ha.fence.ca_file': { area: 'ha', kind: 'certificate' },
  'capture.feeds[].auth_key_file': { area: 'capture', kind: 'secret' },
  'snmp.users[].auth_password_file': { area: 'snmp', kind: 'secret' },
  'snmp.users[].priv_password_file': { area: 'snmp', kind: 'secret' },
  // the single sign-on page (not the configuration form) uses these keys
  'sso.oidc.client_secret_file': { area: 'sso', kind: 'secret' },
  'sso.oidc.ca_file': { area: 'sso', kind: 'certificate' },
  'sso.ldap.ca_file': { area: 'sso', kind: 'certificate' },
  'sso.ldap.bind_password_file': { area: 'sso', kind: 'secret' },
};
export const AREA_DIRS = { tls: '/etc/osbc/tls', ha: '/etc/osbc-ha', channels: '/etc/osbc-api', capture: '/etc/osbc-capture', sso: '/etc/osbc-api/sso', snmp: '/etc/osbc-snmp-keys' };

// Whether a field names a file on the host that the page can upload, and where such a file goes (null when it is not one).
export function fileField(key) {
  return Object.hasOwn(FILE_FIELDS, key) ? { ...FILE_FIELDS[key] } : null;
}

// The path on the host of a file the listing names (null for an area this page does not know).
export function listedPath(info) {
  return info && typeof info === 'object' && Object.hasOwn(AREA_DIRS, info.area) && typeof info.name === 'string' ? `${AREA_DIRS[info.area]}/${info.name}` : null;
}

// The files that decide how the management service starts: the host refuses to replace them (internal/filesweb, StartFile).
const START_FILE = /^(osbc-api\.conf|api\.key|api\.crt)$/i;
const CERT_END = /\.(pem|crt)$/;

// What the host's helper takes as a name in an area, and how to make a chosen file's name into one: the same rules as the helper (internal/filesweb), so that the
// helper never has to refuse a name this page made.
function nameRule(spec) {
  const key = spec.kind === 'key';
  const cert = spec.kind === 'certificate';
  switch (spec.area) {
    case 'tls':
      return {
        re: /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}\.(pem|crt|key)$/,
        keepOk: n => key === n.endsWith('.key'),
        fix: b => { b = b.slice(0, 90); return key ? `${b.replace(/\.(pem|crt|key)$/, '') || 'private'}.key` : CERT_END.test(b) ? b : `${b.replace(/\.key$/, '') || 'certificate'}.pem`; },
      };
    case 'ha':
      if (cert) return { re: /^[A-Za-z0-9][A-Za-z0-9._-]{0,58}\.pem$/, keepOk: () => true, fix: b => `${b.slice(0, 58).replace(/\.(pem|crt|key)$/, '') || 'ca'}.pem` };
      return { re: /^[A-Za-z0-9][A-Za-z0-9._-]{0,58}\.cred$/, keepOk: () => true, fix: b => { b = b.slice(0, 58) || 'credential'; return b.endsWith('.cred') ? b : `${b}.cred`; } };
    case 'capture':
    case 'snmp':
      return { re: /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.secret$/, keepOk: () => true, fix: b => `${b.replace(/\.secret$/, '').slice(0, 64).replace(/^[._-]+/, '') || 'receiver'}.secret` };
    case 'sso':
      if (cert) return { re: /^[A-Za-z0-9][A-Za-z0-9._-]{0,59}\.(pem|crt)$/, keepOk: () => true, fix: b => { b = b.slice(0, 58); return CERT_END.test(b) ? b : `${b.replace(/\.key$/, '') || 'ca'}.pem`; } };
      return { re: /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/, keepOk: n => !/\.(pem|crt|key)$/.test(n), fix: b => b.slice(0, 64).replace(/\.(pem|crt|key)$/, '') || 'secret' }; // a secret never has a certificate's name
    default: { // channels
      const ends = key || cert;
      return {
        re: /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/,
        keepOk: n => n !== 'alarms.json' && !START_FILE.test(n) && (!ends || key === n.endsWith('.key')),
        fix: b => {
          if (!ends) return (b.slice(0, 64) || 'credential').replace(/^alarms\.json$/, 'credential');
          b = b.slice(0, 90);
          return key ? `${b.replace(/\.(pem|crt|key)$/, '') || 'private'}.key` : CERT_END.test(b) ? b : `${b.replace(/\.key$/, '') || 'certificate'}.pem`;
        },
      };
    }
  }
}

// Where an uploaded file goes: under the name the field already has when it is in the folder, else the name of the chosen file made safe (and ending as its kind needs).
export function uploadTarget(spec, current, chosen, suggested) {
  const dir = AREA_DIRS[spec.area];
  const rule = nameRule(spec);
  const keep = typeof current === 'string' && current.startsWith(`${dir}/`) ? current.slice(dir.length + 1) : '';
  if (keep && rule.re.test(keep) && rule.keepOk(keep)) return { area: spec.area, name: keep, path: `${dir}/${keep}` };
  const base = String(suggested || chosen || '').split(/[\\/]/).pop().replace(/[^A-Za-z0-9._-]/g, '_').replace(/^[._-]+/, '');
  let name = rule.fix(base);
  if (spec.area === 'channels' && START_FILE.test(name)) name = `channel-${name}`;
  return { area: spec.area, name, path: `${dir}/${name}` };
}

// uploadedText is what the page says after an upload: in place, or kept aside until the other file of the pair the signalling service uses has come.
export function uploadedText(path, body) {
  const waits = body && body.waiting === true ? listOf(body.waits_for).map(n => plain(n, 100)).join(', ') : '';
  if (waits === '') return { kind: 'good', text: `Uploaded to ${path}. Save the configuration to use it.` };
  return { kind: 'warn', text: `Kept aside: this file does not match ${waits}, which the signalling service uses together with it, so it is not in use yet. Upload ${waits} too: both are then put in place together.` };
}

// What to say under a certificate field: until when it is valid, in words, and how worrying that is.
export function certStatus(info, nowMs) {
  if (!info) return null;
  const end = typeof info.not_after === 'string' ? Date.parse(info.not_after) : NaN;
  if (!Number.isFinite(end)) return { level: 'warn', text: 'the file is not a certificate this page can read' };
  const days = (end - nowMs) / 86400000;
  const date = new Date(end).toISOString().slice(0, 10);
  if (days < 0) {
    const n = Math.max(1, Math.round(-days));
    return { level: 'bad', text: `EXPIRED ${n} day${n === 1 ? '' : 's'} ago (${date})` };
  }
  const n = Math.round(days);
  if (days < 30) return { level: 'warn', text: `expires in ${n} day${n === 1 ? '' : 's'} (${date})` };
  return { level: 'ok', text: `valid until ${date} (in ${n} days)` };
}

// Fields the form does not ask for: the MAC address of a link is not needed (the name of the NIC names it).
export function hiddenField(key) {
  return key === 'interfaces[].mac';
}

const KIND_FIELDS = {
  'interfaces[].parent': 'vlan',
  'interfaces[].vlan_id': 'vlan',
  'interfaces[].members': 'bond',
  'interfaces[].bond_mode': 'bond',
};

// The fields of ha.fence each method uses, in the order the form shows them. A field the schema does not have yet is simply never asked.
const FENCE_FIELDS = {
  ipmi: ['address', 'user', 'credentials_file', 'system_guid', 'cipher_suite'],
  redfish: ['address', 'port', 'user', 'credentials_file', 'system_id', 'system_uuid', 'ca_file'],
  proxmox: ['address', 'port', 'node', 'vmid', 'user', 'credentials_file', 'ca_file', 'system_uuid'],
};
export const FENCE_METHODS = Object.keys(FENCE_FIELDS);
const FENCE_ALL = new Set(Object.values(FENCE_FIELDS).flat());

// The fields a fence method asks for (null for a method this page does not know).
export function fenceKeys(method) {
  return Object.hasOwn(FENCE_FIELDS, method) ? [...FENCE_FIELDS[method]] : null;
}

// The fence without the fields its method does not use (what is left behind when the method is changed); other fields stay.
export function pruneFence(fence) {
  if (!fence || typeof fence !== 'object') return fence ?? null;
  const keys = fenceKeys(fence.method);
  if (!keys) return fence;
  const out = {};
  for (const [k, v] of Object.entries(fence)) if (!FENCE_ALL.has(k) || keys.includes(k)) out[k] = v;
  return out;
}

// What a node reads of itself to give to the other one, by the method of the fence: the system GUID of its BMC (ipmi), or the SMBIOS system UUID (redfish, proxmox).
export function hostIdentity(method) {
  if (method === undefined || method === null || method === '' || method === 'ipmi') {
    return { path: '/v1/host/bmc-guid', field: 'guid', button: 'Read this node\'s BMC GUID', shown: 'The system GUID of THIS node\'s BMC: ', help: 'Enter it as the system GUID in the OTHER node\'s configuration. This node\'s own configuration needs the other node\'s GUID: read it on that node, or here with \'Read the GUID from the BMC address\' (over the network, with the address and credential file above). A virtual machine whose guest cannot read its own BMC can use the network read, or the redfish or the proxmox method.' };
  }
  if (method === 'redfish') {
    return { path: '/v1/host/system-uuid', field: 'uuid', button: 'Read this node\'s system UUID', shown: 'The system UUID of THIS node: ', help: 'Enter it as system_uuid in the OTHER node\'s configuration (this node\'s own configuration needs the other node\'s UUID, read the same way on that node). It is the UUID the Redfish service reports for this node; on a virtual machine it is the one the hypervisor gives the machine.' };
  }
  if (method === 'proxmox') {
    return { path: '/v1/host/system-uuid', field: 'uuid', button: 'Read this node\'s system UUID', shown: 'The system UUID of THIS node: ', help: 'Enter it as system_uuid in the OTHER node\'s configuration (this node\'s own configuration needs the other node\'s UUID, read the same way on that node). On a Proxmox virtual machine it equals the smbios1 uuid of the VM.' };
  }
  return null;
}

// The fields that name a trunk, a classification rule or a proxy set of the configuration: what they may name is what the draft holds now.
const REFERENCE_FIELDS = {
  'lost.default_trunk': { source: 'trunks', multi: false },
  'trunks[].proxy_sets': { source: 'proxy_sets', multi: true },
  'routing[].from_trunks': { source: 'trunks', multi: true },
  'routing[].from_rules': { source: 'rules', multi: true },
  'number_rules[].from_trunks': { source: 'trunks', multi: true },
  'number_rules[].from_rules': { source: 'rules', multi: true },
  'number_rules[].to_trunks': { source: 'trunks', multi: true },
};

// What a field names (a trunk or a rule, one or several), or null for a field that names neither.
export function referenceField(skey) {
  return typeof skey === 'string' && Object.hasOwn(REFERENCE_FIELDS, skey) ? { ...REFERENCE_FIELDS[skey] } : null;
}

// The names the draft has now of a kind of thing: the trunks, or the classification rules. In the order of the draft, each once.
export function referenceNames(draft, source) {
  const list = !draft || typeof draft !== 'object' ? [] : source === 'trunks' ? draft.trunks : source === 'rules' ? draft.classification : source === 'proxy_sets' ? draft.proxy_sets : [];
  const out = [];
  for (const it of listOf(list)) if (it && typeof it === 'object' && typeof it.name === 'string' && it.name !== '' && !out.includes(it.name)) out.push(it.name);
  return out;
}

// The options of such a field: every configured name, then what the field holds that is not configured (a trunk that was renamed or removed), flagged so the
// page can say so instead of dropping it. A value may be one string or a list.
export function referenceOptions(names, current) {
  const out = listOf(names).map(value => ({ value, known: true }));
  const have = Array.isArray(current) ? current : [current];
  for (const v of have) if (typeof v === 'string' && v !== '' && !out.some(o => o.value === v)) out.push({ value: v, known: false });
  return out;
}

const HA_CRED_DIR = '/etc/osbc-ha/';

// What the form needs to read the peer's BMC GUID over the network: the address, the user and the credential file (in /etc/osbc-ha) the operator gave; the cipher suite when set.
export function bmcNetworkRead(fence) {
  const f = fence && typeof fence === 'object' ? fence : {};
  const address = typeof f.address === 'string' ? f.address.trim() : '';
  const user = typeof f.user === 'string' ? f.user.trim() : '';
  const file = typeof f.credentials_file === 'string' ? f.credentials_file.trim() : '';
  if (address === '') return { ok: false, reason: 'Enter the BMC address first.' };
  if (user === '') return { ok: false, reason: 'Enter the BMC user first.' };
  if (file === '') return { ok: false, reason: 'Upload the credential file first.' };
  if (!file.startsWith(HA_CRED_DIR) || file.length === HA_CRED_DIR.length) return { ok: false, reason: `The credential file must be one uploaded to ${HA_CRED_DIR}.` };
  const body = { address, user, credentials_file: file };
  if (f.cipher_suite === 3 || f.cipher_suite === 17) body.cipher_suite = f.cipher_suite;
  return { ok: true, body };
}

// Whether a field applies to the object it is in (a VLAN has a parent and a tag; a bond has members and a mode; a fence has the fields of its method).
export function fieldVisible(key, obj) {
  if (key.startsWith('ha.fence.')) {
    const f = key.slice('ha.fence.'.length);
    if (!FENCE_ALL.has(f)) return true;
    const keys = fenceKeys(obj && obj.method ? obj.method : 'ipmi');
    return !keys || keys.includes(f);
  }
  const kind = KIND_FIELDS[key];
  return !kind || (obj && obj.kind === kind);
}

// The links a VLAN may run on: the other ones that are not VLANs.
export function parentChoices(interfaces, self) {
  return listOf(interfaces).filter(i => i && typeof i.name === 'string' && i.name !== '' && i.name !== self && i.kind !== 'vlan').map(i => i.name);
}

// The names of NICs to choose from: those of the host, and the one the configuration already has.
export function nicChoices(hostLinks, current) {
  const names = new Set(listOf(hostLinks).filter(i => i && i.kind === 'ethernet' && typeof i.name === 'string').map(i => i.name));
  if (typeof current === 'string' && current !== '') names.add(current);
  return [...names].sort();
}

// ---- the alarm and metric channels (the channels file)

export const CHANNEL_TYPES = [
  { id: 'otlp', title: 'OpenTelemetry (OTLP/HTTP): Grafana, Elastic and others through a collector' },
  { id: 'influxdb', title: 'InfluxDB (v2)' },
  { id: 'syslog', title: 'Syslog over TLS (RFC 5424)' },
  { id: 'webhook', title: 'Webhook (HTTPS, signed)' },
  { id: 'snmpv3', title: 'SNMPv3 traps' },
];

const TLS_FIELDS = [
  { key: 'server_name', label: 'Server name', kind: 'text', help: 'The name the server\'s certificate must be valid for, when it is not the host in the address (the certificate is always checked; there is no way to switch that off).' },
  { key: 'ca_file', label: 'CA certificate', kind: 'file', fileKind: 'certificate', help: 'The certificate authority that signs the server\'s certificate (PEM). Empty trusts the system\'s authorities.' },
  { key: 'cert_file', label: 'Client certificate', kind: 'file', fileKind: 'certificate', help: 'The certificate this SBC presents to a server that asks for one (mutual TLS; PEM). Goes with the client key.' },
  { key: 'key_file', label: 'Client key', kind: 'file', fileKind: 'key', help: 'The private key of the client certificate (PEM, not encrypted). It is kept on the SBC and never shown again.' },
];
const URL_FIELD = (what) => ({ key: 'url', label: 'URL', kind: 'text', placeholder: 'https://collector.example.org:4318', help: `${what} Always https; the certificate is always checked.` });
const METRICS_FIELD = { key: 'metrics_every_seconds', label: 'Send the metrics every (seconds)', kind: 'int', help: 'Also sends the SBC\'s metrics (calls, media, memory, trunks, HA) to this channel this often: 10 to 3600. Empty or 0 sends alarms only.' };

const CHANNEL_FIELDS = {
  otlp: [URL_FIELD('The base address of the collector\'s OTLP/HTTP receiver (port 4318), for example an OpenTelemetry Collector that exports to Grafana, Tempo, Loki, Elastic (ECK) or any other backend.'),
    { key: 'bearer_file', label: 'Bearer token', kind: 'file', fileKind: 'secret', help: 'A file with the token the collector expects in the Authorization header. Optional.' }, ...TLS_FIELDS, METRICS_FIELD],
  influxdb: [URL_FIELD('The address of the InfluxDB 2 server.'),
    { key: 'org', label: 'Organization', kind: 'text', help: 'The InfluxDB organization the data is written to.' },
    { key: 'bucket', label: 'Bucket', kind: 'text', help: 'The bucket the alarm events (and the metrics, when asked for) are written to.' },
    { key: 'token_file', label: 'API token', kind: 'file', fileKind: 'secret', help: 'A file with an InfluxDB API token that may write to the bucket.' }, ...TLS_FIELDS, METRICS_FIELD],
  syslog: [{ key: 'addr', label: 'Address', kind: 'text', placeholder: 'logs.example.org:6514', help: 'The syslog server as host:port (TLS, RFC 5425; usually port 6514). Alarm events are sent as RFC 5424 messages.' }, ...TLS_FIELDS],
  webhook: [URL_FIELD('Where each alarm event is posted as JSON.'),
    { key: 'secret_file', label: 'Signing secret', kind: 'file', fileKind: 'secret', help: 'A file with the secret the SBC signs each post with (an HMAC the receiver can check). Optional.' },
    { key: 'bearer_file', label: 'Bearer token', kind: 'file', fileKind: 'secret', help: 'A file with a token sent in the Authorization header. Optional.' }, ...TLS_FIELDS],
  snmpv3: [{ key: 'addr', label: 'Address', kind: 'text', placeholder: 'nms.example.org:162', help: 'The trap receiver as host:port (UDP, usually 162).' },
    { key: 'user', label: 'User name', kind: 'text', help: 'The SNMPv3 user the receiver knows.' },
    { key: 'notify', label: 'Notification', kind: 'select', choices: ['trap', 'inform'], help: 'trap (no answer expected, the default) or inform (the receiver confirms each one).' },
    { key: 'auth', label: 'Authentication', kind: 'select', choices: ['sha1', 'sha224', 'sha256', 'sha384', 'sha512'], help: 'How the messages are signed.' },
    { key: 'auth_password_file', label: 'Authentication password', kind: 'file', fileKind: 'secret', help: 'A file with the authentication password.' },
    { key: 'priv', label: 'Privacy', kind: 'select', choices: ['aes128', 'none'], help: 'aes128 (the default) hides the content; none only signs it.' },
    { key: 'priv_password_file', label: 'Privacy password', kind: 'file', fileKind: 'secret', help: 'A file with the privacy password (when privacy is on).' },
    { key: 'engine_id', label: 'Engine ID', kind: 'text', help: 'The SNMP engine id in hexadecimal. Empty makes one at the first start.' },
    { key: 'enterprise', label: 'Enterprise OID', kind: 'text', help: 'The enterprise object id the traps are sent under. Empty uses the product\'s own.' },
    { key: 'context_name', label: 'Context name', kind: 'text', help: 'The SNMP context name, when the receiver needs one.' }],
};

export function channelFields(type) {
  return Object.hasOwn(CHANNEL_FIELDS, type) ? CHANNEL_FIELDS[type] : [];
}

// A new channel of a type, named after it and unique among the others.
export function newChannel(type, existing) {
  const taken = new Set(listOf(existing).map(c => c && c.name));
  let name = type, n = 1;
  while (taken.has(name)) name = `${type}${++n}`;
  return { name, type };
}

// A channel as the service takes it: only what its type takes, trimmed, numbers as numbers, nothing empty.
export function cleanChannel(ch) {
  const out = { name: String(ch.name || '').trim(), type: ch.type };
  const sev = typeof ch.min_severity === 'string' ? ch.min_severity.trim() : '';
  if (sev) out.min_severity = sev;
  for (const f of channelFields(ch.type)) {
    const v = ch[f.key];
    if (v === undefined || v === null) continue;
    if (f.kind === 'int') {
      const n = typeof v === 'number' ? v : Number(String(v).trim());
      if (String(v).trim() !== '' && Number.isInteger(n) && n !== 0) out[f.key] = n;
    } else if (String(v).trim() !== '') out[f.key] = String(v).trim();
  }
  return out;
}

// The name a channel's uploaded file is given: the channel and what the file is for.
export function channelFileName(channel, field) {
  const stem = String(field).replace(/_file$/, '');
  const base = `${String(channel).replace(/[^A-Za-z0-9_-]/g, '_')}-${stem}`;
  if (field === 'ca_file' || field === 'cert_file') return `${base}.pem`;
  if (field === 'key_file') return `${base}.key`;
  return base;
}

// What the page says under a file field of a channel.
export function channelFileState(path, kind, files) {
  if (typeof path !== 'string' || path === '' || !(files instanceof Map)) return null;
  const info = files.get(path);
  if (!info) return { level: 'warn', text: 'no file of that name is on this host yet' };
  if (kind === 'certificate') return certStatus(info, Date.now());
  return { level: 'ok', text: `a file is on this host (${info.size} bytes; its content is never shown)` };
}

// ---- the search of the whole interface
// The index is made from what the page already knows after the login: its pages (by role), their sections and actions (a list kept here), and the schema of the
// configuration. A query is matched by words (prefix, a letter or two wrong, letters in order, synonyms): plain loops over capped lists, no regular expression
// that can backtrack, so no query can make it slow.

export const SEARCH_MAX = 4000; // entries in the index
const QUERY_MAX = 100; // characters of a query that count
const WORD_MAX = 32; // characters of a word that count
const WORDS_MAX = 64; // words of a text that count
const SCHEMA_DEPTH = 8;

// tokenise: the words of a text, lower case, split at every mark (a dot, an underscore, a bracket, a dash).
export function tokenise(text, maxWords = WORDS_MAX) {
  if (typeof text !== 'string') return [];
  const out = [];
  for (const m of text.slice(0, 2000).toLowerCase().matchAll(/[a-z0-9]+/g)) {
    out.push(m[0].slice(0, WORD_MAX));
    if (out.length >= maxWords) break;
  }
  return out;
}

// the distance between two words: a change, an insertion, a removal, or two letters swapped, each 1 (the words are short and capped)
function distance(a, b) {
  const n = a.length;
  const m = b.length;
  if (Math.abs(n - m) > 2) return 3;
  let prev2 = [];
  let prev = Array.from({ length: m + 1 }, (_, j) => j);
  for (let i = 1; i <= n; i++) {
    const cur = [i];
    for (let j = 1; j <= m; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let v = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) v = Math.min(v, prev2[j - 2] + 1);
      cur.push(v);
    }
    prev2 = prev;
    prev = cur;
  }
  return prev[m];
}

function inOrder(q, t) {
  if (q.length > t.length || q[0] !== t[0]) return false;
  let i = 0;
  for (let j = 0; j < t.length && i < q.length; j++) if (t[j] === q[i]) i++;
  return i === q.length;
}

// how well one word of the query is found in one word of the text: 0 (not), up to 1 (the same)
function wordScore(q, t) {
  if (q === t) return 1;
  if (t.startsWith(q)) return q.length === 1 ? 0.6 : 0.9;
  if (q.length >= 3 && t.includes(q)) return 0.7;
  if (q.length < 3) return 0;
  const k = q.length >= 8 ? 2 : q.length >= 4 ? 1 : 0;
  if (k > 0) {
    const d = Math.min(distance(q, t), distance(q, t.slice(0, q.length)));
    if (d <= k) return 0.8 - 0.15 * d;
  }
  if (inOrder(q, t)) return 0.35 + 0.1 * (q.length / t.length);
  return 0;
}

// Words that mean the same to the person who types: asked for one, the others are looked for too (a little lower).
const SYNONYM_GROUPS = [
  ['failover', 'switchover', 'takeover', 'standby'], ['password', 'credentials', 'secret', 'passphrase'], ['cert', 'certificate', 'tls'], ['ip', 'address', 'addr'],
  ['sso', 'single', 'oidc', 'ldap', 'openid'], ['user', 'users', 'account', 'login'], ['log', 'logs', 'audit'], ['shutdown', 'quiesce', 'drain'], ['vip', 'virtual'],
  ['mgmt', 'management'], ['carrier', 'trunk', 'trunks'], ['alert', 'alarm', 'alarms', 'notification'], ['record', 'recording', 'recordings', 'capture'], ['update', 'upgrade'],
  ['time', 'clock', 'ntp'], ['cdr', 'call', 'calls', 'history'], ['backup', 'export', 'import'], ['rollback', 'history', 'revert'], ['token', 'tokens', 'api'], ['stat', 'stats', 'metric', 'metrics', 'statistics'],
];
const SYNONYMS = new Map();
for (const g of SYNONYM_GROUPS) for (const w of g) SYNONYMS.set(w, [...(SYNONYMS.get(w) || []), ...g.filter(x => x !== w)]);

// the best score of a query word against a list of text words, with the synonyms of the query word (at 0.85)
function bestWord(q, words) {
  let best = 0;
  for (const t of words) { const s = wordScore(q, t); if (s > best) best = s; if (best === 1) return 1; }
  for (const alt of SYNONYMS.get(q) || []) {
    for (const t of words) { const s = 0.85 * wordScore(alt, t); if (s > best) best = s; }
  }
  return best;
}

// fuzzyScore: 0 when a word of the query is not found in the text, else the mean of the words' scores (1 is the same text).
export function fuzzyScore(query, text) {
  const qs = tokenise(typeof query === 'string' ? query.slice(0, QUERY_MAX) : '', 8);
  if (!qs.length) return 0;
  const words = tokenise(text);
  let sum = 0;
  for (const q of qs) {
    const s = bestWord(q, words);
    if (s === 0) return 0;
    sum += s;
  }
  return sum / qs.length;
}

// The sections and actions of the pages that are not in the schema. `heading` is the text of the heading on the page that the result goes to; `act` says the
// result is the button under it.
const SECTIONS = [
  { page: 'dashboard', title: 'Version', help: 'The version of the software that runs on this node.', heading: 'Version' },
  { page: 'dashboard', title: 'License', help: 'The license state, edition and the number of sessions it allows.', heading: 'License' },
  { page: 'dashboard', title: 'Alarms summary', help: 'How many alarms are raised and how many are not acknowledged.', heading: 'Alarms' },
  { page: 'dashboard', title: 'Pair', help: 'The two nodes of the pair: which one is active, the standby, the peer link and the replication.', heading: 'Pair', needs: 'status.read' },
  { page: 'alarms', title: 'Active alarms', help: 'Alarms that are raised now. Acknowledge one when it has been seen.', heading: 'Active' },
  { page: 'alarms', title: 'Recently cleared alarms', help: 'Alarms that have cleared lately.', heading: 'Recently cleared' },
  { page: 'maintenance', title: 'Quiesce', help: 'Refuse new calls while the calls that are up go on, before maintenance. Emergency calls are refused too.', heading: 'Quiesce', act: true, needs: 'maintenance.manage' },
  { page: 'maintenance', title: 'Take calls again', help: 'End a quiesce and accept new calls again.', heading: 'Take calls again', act: true, needs: 'maintenance.manage' },
  { page: 'maintenance', title: 'End the calls that are left', help: 'Force every call that is still up to end. Emergency calls included. Cannot be undone.', heading: 'End the calls that are left', act: true, needs: 'maintenance.manage' },
  { page: 'maintenance', title: 'Pair switchover', help: 'Hand the active role to the standby node of a pair (failover on purpose). Calls and media are not kept yet.', heading: 'Pair switchover', act: true, needs: 'maintenance.manage' },
  { page: 'maintenance', title: 'Take over by hand', help: 'On a standby that waits because the other node is dead: say that the other node is powered off, and make this node the active one.', heading: 'Take over by hand', act: true, needs: 'maintenance.manage' },
  { page: 'maintenance', title: 'Files of the console', help: 'Download captures and encrypted backups that were made in the console of this node.', heading: 'Files of the console', needs: 'console.files' },
  { page: 'maintenance', title: 'System clock', help: 'Say that the system clock is right after a clock rollback, so that the license lock and grace are cleared.', heading: 'System clock', act: true, needs: 'license.manage' },
  { page: 'recordings', title: 'Record a call', help: 'Start recording a call that is up, by its Call-ID.', heading: 'Record a call', act: true, needs: 'recordings.manage' },
  { page: 'calls', title: 'Call history filters', help: 'Filter the calls by time range, number, direction, end cause, trunk, emergency, result or Call-ID.', heading: 'Filters' },
  { page: 'calls', title: 'Export calls as CSV', help: 'Download the calls that match the filters as a CSV file.', heading: 'Filters', act: true, needs: 'cdr.export' },
  { page: 'trace', title: 'Trace a call', help: 'Catch the SIP messages of the calls of a number, a trunk or a Call-ID, and see them as a ladder.', heading: 'Start a trace', act: true, needs: 'trace.manage' },
  { page: 'support', title: 'Make a support bundle', help: 'One encrypted file with the state, the logs, the configuration and the call records of this node, for the support of the maker.', heading: 'Make a bundle', act: true, needs: 'support.manage' },
  { page: 'support', title: 'What a support bundle holds', help: 'The list of its parts, and what is never in it.', heading: 'What it holds', needs: 'support.manage' },
  { page: 'upgrade', title: 'How an upgrade is made', help: 'The steps of an upgrade of this node, and what stands in its way.', heading: 'How an upgrade is made' },
  { page: 'upgrade', title: 'Install from this page', help: 'Stage a release image, check it against the installed keys and apply it to this node.', heading: 'Install from this page', act: true, needs: 'upgrade.manage' },
  { page: 'users', title: 'Users', help: 'The accounts of this SBC and their roles.', heading: 'Users' },
  { page: 'users', title: 'Add a user', help: 'Create an account with a role and a first password.', heading: 'Add a user', act: true },
  { page: 'users', title: 'SSH keys', help: 'The public keys with which a user opens the console of the SBC.', heading: 'Users' },
  { page: 'users', title: 'API tokens', help: 'Tokens for programs that call the API.', heading: 'API tokens' },
  { page: 'users', title: 'Issue a token', help: 'Create an API token for a role. It is shown once.', heading: 'Issue a token', act: true },
  { page: 'sso', title: 'OpenID Connect', help: 'Sign in through Keycloak or another OpenID Connect provider: issuer, client, secret file and role mapping.', heading: 'OpenID Connect (Keycloak and other providers)' },
  { page: 'sso', title: 'LDAP and Active Directory', help: 'Sign in with a directory account: server, bind user, password file, search base and group to role mapping.', heading: 'LDAP and Active Directory' },
  { page: 'metrics', title: 'Prometheus scrape job', help: 'The job to add to Prometheus so that it scrapes this SBC, for the optional Grafana dashboards.', heading: 'Prometheus scrape job', tab: 'dashboards' },
  { page: 'metrics', title: 'Download the Grafana dashboards', help: 'The prebuilt dashboards as JSON files to import into Grafana (optional).', heading: 'Download the dashboards', tab: 'dashboards' },
  { page: 'account', title: 'Change the password', help: 'Change the password of the account you are signed in with.', heading: 'Password', act: true },
];
const TAB_ENTRIES = [
  ['edit', 'Edit', 'Change the candidate configuration with a form made from the schema.'],
  ['review', 'Review and commit', 'See the difference between the candidate and the running configuration, and commit it with a confirmation window.'],
  ['history', 'History', 'Earlier committed versions of the configuration. Roll back to one.'],
  ['transfer', 'Export and import', 'Download the configuration as a file or load one from a file.'],
];
const METRICS_TAB_ENTRIES = [
  ['metrics', 'Metrics table', 'The Prometheus metrics of the services as a table that can be filtered by name or label: counters and gauges.'],
  ['dashboards', 'Dashboards (charts)', 'Charts of the SBC drawn by this page, with nothing else installed: overview and health, calls and capacity, signalling and media relay, alarms and the pair; last hour or last 24 hours. With monitoring.demo_history on, the history is filled with generic example data (labelled demo, never measured). Grafana is optional.'],
];
const PAGE_HELP = {
  dashboard: 'The state of this node: version, license, alarms and the pair.', alarms: 'Raised and cleared alarms, to acknowledge.', metrics: 'The counters and gauges of the services, and the dashboards as charts (Grafana is optional).', calls: 'Call history (CDR): every call that reached this SBC, with its result, filters and a CSV export.',
  config: 'The configuration of the SBC: edit, review and commit, history, export and import.', maintenance: 'Quiesce, switchover and the system clock.', recordings: 'The calls that are being recorded.',
  upgrade: 'Upgrade this node from a release image.', support: 'An encrypted file for the support of the maker: state, logs, configuration, call records.', channels: 'Where alerts and metrics are sent: webhooks, mail, syslog and others.', users: 'Accounts, roles and API tokens.',
  sso: 'Sign in through OpenID Connect or LDAP.', audit: 'Who changed what, and when.', account: 'Your account and your password.',
};

// buildIndex: the entries a person with these permissions can reach. `pages` is what pagesFor gives; `schema` is the answer of GET /v1/config/schema (or null).
export function buildIndex(pages, schema, permissions) {
  const held = Array.isArray(permissions) ? permissions : [];
  const out = [];
  const add = e => { if (out.length < SEARCH_MAX) out.push({ ...e, id: `e${out.length}`, key: e.key || '', help: plain(e.help || '', 300) }); };
  const shown = new Set();
  for (const p of Array.isArray(pages) ? pages : []) {
    if (!p || typeof p.id !== 'string') continue;
    shown.add(p.id);
    add({ kind: 'page', title: plain(p.title, 80), crumbs: [], help: PAGE_HELP[p.id] || '', key: p.id, page: p.id });
  }
  for (const s of SECTIONS) {
    if (shown.has(s.page) && (!s.needs || held.includes(s.needs))) add({ kind: s.act ? 'action' : 'section', title: s.title, crumbs: [PAGES.find(p => p.id === s.page).title], help: s.help, key: '', page: s.page, heading: s.heading, act: Boolean(s.act), tab: s.tab });
  }
  if (shown.has('metrics')) {
    for (const [tab, title, help] of METRICS_TAB_ENTRIES) add({ kind: 'tab', title, crumbs: ['Metrics'], help, key: '', page: 'metrics', tab });
  }
  if (shown.has('config')) {
    for (const [tab, title, help] of TAB_ENTRIES) add({ kind: 'tab', title, crumbs: ['Configuration'], help, key: '', page: 'config', tab });
    if (schema && typeof schema === 'object') walkSchema(schema, [], ['Configuration'], 0, add);
  }
  return out;
}

const CRUMB_WORDS = { ha: 'High availability' };

function walkSchema(node, path, crumbs, depth, add) {
  if (!node || typeof node !== 'object' || depth > SCHEMA_DEPTH) return;
  if (node.kind === 'array') {
    if (node.item && node.item.kind === 'object') walkSchema(node.item, [...path, 0], crumbs, depth + 1, add);
    return;
  }
  if (node.kind !== 'object' || !Array.isArray(node.fields)) return;
  for (const f of node.fields) {
    if (!f || typeof f !== 'object' || typeof f.name !== 'string' || f.name === '' || !f.schema || typeof f.schema !== 'object') continue;
    const p = [...path, f.name];
    const key = schemaKey(p);
    if (hiddenField(key)) continue;
    const title = titleOf(f.name);
    const complex = f.schema.kind === 'object' || f.schema.kind === 'array';
    const alias = CRUMB_WORDS[f.name] && path.length === 0 ? ` ${CRUMB_WORDS[f.name]}` : '';
    add({ kind: complex ? 'section' : 'field', title, crumbs, help: `${typeof f.help === 'string' ? f.help : ''}${alias}`, key, page: 'config', tab: 'edit' });
    if (complex) walkSchema(f.schema, p, [...crumbs, title], depth + 1, add);
  }
}

const KIND_RANK = { page: 0, action: 0, tab: 0, section: 1, field: 2 };
const FIELD_WEIGHTS = [['t', 1], ['k', 0.9], ['c', 0.6], ['h', 0.45]];
const SHOWN_MAX = 20;
const cache = new WeakMap(); // the words of each entry, made once

function wordsOf(e) {
  let w = cache.get(e);
  if (!w) {
    w = { t: tokenise(e.title), k: tokenise(e.key), c: tokenise(e.crumbs.join(' ')), h: tokenise(e.help) };
    cache.set(e, w);
  }
  return w;
}

// search: the entries that match, the best first, at most `limit` (never more than 20). Every word of the query has to be found in the title, the key, the
// breadcrumb or the help.
export function search(index, query, limit = 10) {
  if (!Array.isArray(index) || typeof query !== 'string') return [];
  const qs = tokenise(query.slice(0, QUERY_MAX), 8);
  if (!qs.length) return [];
  const max = Math.max(0, Math.min(SHOWN_MAX, Number.isInteger(limit) ? limit : 10));
  const scored = [];
  for (const e of index) {
    const w = wordsOf(e);
    let sum = 0;
    let inTitle = 0;
    for (const q of qs) {
      let best = 0;
      for (const [f, weight] of FIELD_WEIGHTS) {
        const s = bestWord(q, w[f]) * weight;
        if (s > best) best = s;
        if (f === 't' && s >= 0.7) inTitle++;
      }
      if (best < 0.2) { sum = -1; break; }
      sum += best;
    }
    if (sum < 0) continue;
    scored.push({ e, score: sum / qs.length + (inTitle === qs.length ? 0.05 : 0) });
  }
  scored.sort((a, b) => b.score - a.score || KIND_RANK[a.e.kind] - KIND_RANK[b.e.kind] || a.e.crumbs.length - b.e.crumbs.length || (a.e.title < b.e.title ? -1 : a.e.title > b.e.title ? 1 : 0));
  return scored.slice(0, max).map(s => s.e);
}

// pathToTarget: where a result goes. A field is found on the form by the chain of keys from its section to itself (an item of a list is the key with []).
export function pathToTarget(entry) {
  if (!entry || typeof entry.page !== 'string' || !PAGES.some(p => p.id === entry.page)) return null;
  if (entry.page === 'config' && entry.key && entry.tab === 'edit') {
    const chain = [];
    let key = '';
    for (const seg of entry.key.split('.')) {
      const m = seg.match(/^([^[\]]*)((?:\[\])*)$/);
      if (!m) return null;
      key += (key ? '.' : '') + m[1];
      chain.push(key);
      for (let i = 0; i < m[2].length / 2; i++) { key += '[]'; chain.push(key); }
    }
    return { hash: '#/config', tab: 'edit', heading: '', action: false, chain };
  }
  if (entry.page === 'config' && !entry.tab && !entry.heading) return null; // a configuration key without its form
  return { hash: `#/${entry.page}`, tab: entry.tab || null, heading: entry.heading || '', action: Boolean(entry.act), chain: [] };
}

// deepestPresent: of a chain of keys (from the outside in), the last one the page has, every one before it present too.
export function deepestPresent(chain, exists) {
  let found = null;
  for (const k of Array.isArray(chain) ? chain : []) {
    if (!exists(k)) break;
    found = k;
  }
  return found;
}

// ---- call history (docs/CDR.md): plain functions on the filters and on the records of GET /v1/cdrs

// The closed set of end causes the service gives. `symbol` and `label` say it in text: colour (the class) is never the only sign.
export const CDR_CAUSES = [
  { id: 'caller_hangup', label: 'Caller hung up', symbol: '✔', cls: 'cause-ok' },
  { id: 'callee_hangup', label: 'Called party hung up', symbol: '✔', cls: 'cause-ok' },
  { id: 'cancelled', label: 'Cancelled by caller', symbol: '⊘', cls: 'cause-warn' },
  { id: 'rejected', label: 'Rejected by the far side', symbol: '✖', cls: 'cause-bad' },
  { id: 'no_answer', label: 'No answer', symbol: '…', cls: 'cause-warn' },
  { id: 'busy', label: 'Busy', symbol: '⏸', cls: 'cause-warn' },
  { id: 'sbc_refused', label: 'Refused by the SBC', symbol: '⛔', cls: 'cause-bad' },
  { id: 'preempted', label: 'Ended for an emergency call', symbol: '⚑', cls: 'cause-major' },
  { id: 'forced', label: 'Ended by an operator', symbol: '⏻', cls: 'cause-major' },
  { id: 'max_duration', label: 'Reached the call length limit', symbol: '⏱', cls: 'cause-major' },
  { id: 'media_failed', label: 'Media failure', symbol: '✖', cls: 'cause-bad' },
  { id: 'error', label: 'Error', symbol: '!', cls: 'cause-bad' },
];

export function cdrCause(id) {
  const c = typeof id === 'string' ? CDR_CAUSES.find(x => x.id === id) : undefined;
  if (c) return { ...c, known: true };
  const label = plain(id, 60);
  return { id: label, label: label || 'Unknown', symbol: '?', cls: 'cause-unknown', known: false };
}

const CDR_DIRECTIONS = {
  inbound: 'Inbound (from a trunk)',
  outbound: 'Outbound (from an allowed source, to a trunk)',
  internal: 'Internal',
  unknown: 'Unknown (refused before it was routed, from a source that is not a trunk)',
};
export function cdrDirection(d) {
  if (typeof d === 'string' && Object.hasOwn(CDR_DIRECTIONS, d)) return CDR_DIRECTIONS[d];
  return plain(d, 40) || '—';
}

// hh:mm:ss of a whole number of seconds; a call that was not answered has no duration.
export function cdrDuration(seconds, answered) {
  if (!answered || !Number.isInteger(seconds) || seconds < 0) return '-';
  const p = n => String(n).padStart(2, '0');
  return `${p(Math.floor(seconds / 3600))}:${p(Math.floor(seconds / 60) % 60)}:${p(seconds % 60)}`;
}

// the text of a field, or that the SBC that wrote the record did not have it (docs/CDR.md): an empty or zero value there is not a value
export function cdrKnown(rec, field, text) { return isObj(rec) && Array.isArray(rec.unknown) && rec.unknown.includes(field) ? 'not known' : text; }

// the trunk the table shows: where an inbound call came from, else where the call went
export function cdrTrunkOf(rec) {
  if (!isObj(rec)) return '—';
  const pick = rec.direction === 'inbound' ? [rec.ingress_trunk, rec.egress_trunk] : [rec.egress_trunk, rec.ingress_trunk];
  const found = pick.map(t => plain(t, 80)).find(t => t !== '');
  return rec.direction === 'inbound' ? (found || '—') : (plain(pick[0], 80) || '—');
}

export const CDR_RANGES = [
  { id: '1h', label: 'Last hour', ms: 3600e3 },
  { id: '24h', label: 'Last 24 hours', ms: 24 * 3600e3 },
  { id: '7d', label: 'Last 7 days', ms: 7 * 86400e3 },
  { id: '30d', label: 'Last 30 days', ms: 30 * 86400e3 },
  { id: 'custom', label: 'Custom', ms: 0 },
];
const CDR_LIMIT = 50;
const CDR_LIMIT_MAX = 200;
const isoSec = ms => new Date(ms).toISOString().slice(0, 19) + 'Z';

// cdrQuery: the query of GET /v1/cdrs (and the export) from the state of the filter bar. `now` is the clock in milliseconds. Returns {ok, query, exportQuery}
// or {ok: false, error}; nothing it is given can make it throw. Letters are dropped from a number (the service takes digits and +).
export function cdrQuery(f, now) {
  const bad = error => ({ ok: false, error });
  if (!isObj(f)) return bad('The filters are not valid.');
  const q = {};
  const range = CDR_RANGES.find(r => r.id === f.range);
  if (!range) return bad('Choose a time range.');
  if (range.id === 'custom') {
    for (const k of ['from', 'to']) {
      if (f[k] === undefined || f[k] === null || f[k] === '') continue;
      const ms = typeof f[k] === 'string' && /^\d{4}-\d{2}-\d{2}T/.test(f[k]) ? Date.parse(f[k]) : NaN;
      if (!Number.isFinite(ms)) return bad(`The ${k === 'from' ? 'start' : 'end'} of the time range is not a date and time.`);
      q[k] = isoSec(ms);
    }
    if (q.from && q.to && q.from > q.to) return bad('The time range ends before it starts.');
  } else {
    if (typeof now !== 'number' || !Number.isFinite(now)) return bad('The clock of this browser is not usable.');
    q.from = isoSec(now - range.ms);
    q.to = isoSec(now);
  }
  if (typeof f.number === 'string' && f.number.trim() !== '') {
    const n = f.number.replace(/[^0-9+]/g, '');
    if (n.length > 32) return bad('A number to look for is at most 32 digits.');
    if (n !== '') q.number = n;
    if (f.match !== undefined && f.match !== '' && f.match !== 'substring' && f.match !== 'prefix') return bad('Match a number as a prefix or as part of a number.');
    if (n !== '' && f.match === 'prefix') q.match = 'prefix';
  }
  if (f.direction) { if (!Object.hasOwn(CDR_DIRECTIONS, f.direction)) return bad('That direction is not one the SBC records.'); q.direction = f.direction; }
  if (f.end_cause) { if (!CDR_CAUSES.some(c => c.id === f.end_cause)) return bad('That end cause is not one the SBC records.'); q.end_cause = f.end_cause; }
  if (typeof f.trunk === 'string' && f.trunk.trim() !== '') {
    const t = f.trunk.trim();
    if (t.length > 64 || /[\u0000-\u0020\u007f]/.test(t)) return bad('A trunk name is at most 64 characters, with no space.');
    q.trunk = t;
  }
  if (f.emergency === true) q.emergency = 'true';
  if (f.result) { if (f.result !== 'answered' && f.result !== 'failed') return bad('A result is answered or failed.'); q.result = f.result; }
  if (f.call_id !== undefined && f.call_id !== null && f.call_id !== '') {
    if (!validCallId(f.call_id)) return bad('A Call-ID is 1 to 256 printable characters with no space.');
    q.call_id = f.call_id;
  }
  const exportQuery = { ...q };
  const lim = Number.isInteger(f.limit) && f.limit > 0 ? Math.min(f.limit, CDR_LIMIT_MAX) : CDR_LIMIT;
  q.limit = String(lim);
  return { ok: true, query: q, exportQuery };
}

// The name of the file the export is saved as, from the clock.
export function cdrExportName(now) {
  if (typeof now !== 'number' || !Number.isFinite(now)) return 'osbc-calls.csv';
  const s = new Date(now).toISOString();
  return `osbc-calls-${s.slice(0, 10).replaceAll('-', '')}-${s.slice(11, 19).replaceAll(':', '')}.csv`;
}

// The stack of cursors of the pages left behind (the newest page has the empty cursor); it is bounded and never changed in place.
const CURSOR_DEPTH = 200;
export function cursorPush(stack, cursor) {
  const base = Array.isArray(stack) ? stack.filter(x => typeof x === 'string') : [];
  return [...base, typeof cursor === 'string' ? cursor : ''].slice(-CURSOR_DEPTH);
}
export function cursorPop(stack) {
  const base = Array.isArray(stack) ? stack.filter(x => typeof x === 'string') : [];
  if (!base.length) return { cursor: '', stack: [] };
  return { cursor: base[base.length - 1], stack: base.slice(0, -1) };
}

// The records of a reply that can be shown: objects with an id, at most the largest page.
// The one warning the list can carry: lines of the store that were not records were left out. (peer is only a flag: the copy of the other node's records was read too.)
export function cdrNote(body) {
  return isObj(body) && body.partial === true ? 'Part of the history could not be read: the list may be incomplete.' : '';
}

export function cdrRows(body) {
  const l = isObj(body) ? listOf(body.records) : [];
  return l.filter(r => isObj(r) && typeof r.id === 'string' && r.id !== '').slice(0, CDR_LIMIT_MAX);
}

// ---- The SIP trace (docs/TRACE.md) ----

const TRACE_KINDS = { number: 'the number', call_id: 'the Call-ID', trunk: 'the trunk' };

// The side of a message that is not the SBC. A TCP or TLS connection has a port of its own each time, so there the host alone names the side.
function traceSide(end) {
  const m = /^(udp|tcp|tls|ws|wss|sctp):(.+):(\d+)$/.exec(plain(end, 100));
  if (!m) return plain(end, 100) || 'unknown';
  return `${m[1] === 'udp' ? `${m[2]}:${m[3]}` : m[2]} (${m[1].toUpperCase()})`;
}

// The ladder of a call: a column for each side, with the SBC after the first one, and for each message the two columns its arrow joins and the way it points.
export function traceLadder(call) {
  const all = (isObj(call) && Array.isArray(call.ladder) ? call.ladder : []).filter(m => isObj(m) && typeof m.from === 'string' && typeof m.to === 'string');
  const sides = [];
  const who = all.map(m => { const s = traceSide(m.out === true ? m.to : m.from); if (!sides.includes(s)) sides.push(s); return s; });
  const col = s => { const i = sides.indexOf(s); return i === 0 ? 0 : i + 1; }; // the SBC is column 1
  const t0 = all.length ? Date.parse(all[0].time) : NaN;
  const rows = all.map((m, i) => {
    const c = col(who[i]);
    const ms = Date.parse(m.time) - t0;
    return {
      left: Math.min(c, 1), right: Math.max(c, 1), dir: (m.out === true) === (c > 1) ? 'right' : 'left',
      summary: plain(m.summary, 100), time: plain(m.time, 40), after: Number.isFinite(ms) ? `${ms < 0 ? '−' : '+'}${(Math.abs(ms) / 1000).toFixed(3)} s` : '',
      from: m.out === true ? 'This SBC' : who[i], to: m.out === true ? who[i] : 'This SBC',
      text: String(typeof m.text === 'string' ? m.text : '').slice(0, 65536).split('\n').map(l => plain(l, 4000)).join('\n'),
    };
  });
  return { columns: sides.length ? [sides[0], 'This SBC', ...sides.slice(1)] : [], rows };
}

// Why a trace cannot be started with these, or ''. The service checks again.
export function traceProblem(kind, value, minutes) {
  if (kind === 'number' && !/^\+?[0-9]{3,15}$/.test(value)) return 'A number is 3 to 15 digits, with or without a + before them.';
  if (kind === 'call_id' && !/^[\x21-\x7e]{1,256}$/.test(value)) return 'A Call-ID is 1 to 256 characters with no space.';
  if (kind === 'trunk' && !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(value)) return 'Choose a trunk.';
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > 60) return 'The time is 1 to 60 minutes.';
  return '';
}

export function traceStatus(s, nowMs) {
  if (!isObj(s) || !isObj(s.filter)) return 'No trace is running.';
  const what = `${TRACE_KINDS[s.filter.filter] || 'the filter'} ${plain(s.filter.value, 256)}`;
  if (s.running !== true) return `The trace of ${what} is over: ${s.ended === 'restart' ? 'the signalling service was restarted' : 'its time is up'}. What it caught is kept until you clear it.`;
  const left = Math.max(0, Math.round((Date.parse(s.ends) - nowMs) / 1000)) || 0;
  const text = `Tracing calls of ${what}: ${left >= 60 ? `${Math.floor(left / 60)} min ` : ''}${left % 60} s left.`;
  return s.problem ? `${text} The signalling service does not answer at the moment.` : text;
}

// What the limits of a trace kept out of it, or ''.
export function traceLeftOut(s) {
  const n = v => (Number.isInteger(v) && v > 0 ? v : 0);
  const st = isObj(s) && isObj(s.stats) ? s.stats : {};
  const q = isObj(s) && isObj(s.queue) ? s.queue : {};
  const messages = n(st.dropped_calls) + n(st.dropped_messages) + n(st.dropped_long) + n(st.dropped_full) + n(q.long) + n(q.full);
  const parts = [];
  if (n(q.calls)) parts.push('the calls after the first 200'); // how many is not known: the counter sees each INVITE, also one sent again
  if (messages) parts.push(`${messages} message${messages === 1 ? '' : 's'}`);
  return parts.length ? `Not everything was kept: ${parts.join(' and ')} went over the limits of a trace. Choose a narrower filter.` : '';
}

// ---- The freeze of the configuration during an upgrade (docs/UPGRADE.md) ----

export const LIFT_PHRASE = 'CHANGE DURING UPGRADE';

// What the configuration page says of the freeze: null when there is none, else the text, and whether changes are refused now.
export function freezeNote(st) {
  if (!isObj(st) || !st.reason) return null;
  const peer = plain(st.peer_release, 40);
  const own = plain(st.release, 40);
  const why = {
    this_node: 'this node is being upgraded, or its upgrade did not end',
    peer: 'the other node of the pair is being upgraded, or its upgrade did not end',
    releases: `the nodes of the pair run different releases (this one ${own || 'unknown'}, the other ${peer || 'unknown'})`,
  }[st.reason] || 'the SBC is being upgraded';
  if (st.frozen === true) return { frozen: true, text: `The configuration is frozen: ${why}. Changes are refused until both nodes run the same release.` };
  if (!st.lifted_until) return null;
  return { frozen: false, text: `${plain(st.lifted_by, 64) || 'An administrator'} lifted the freeze until ${formatTime(st.lifted_until)}: ${why}. A change made now can be lost if the upgrade is undone.` };
}

// ---- What the answer of a commit or a rollback says beside the version: the configuration is live, and something is left to do.
export function commitWarning(body) {
  return body && typeof body === 'object' && typeof body.warning === 'string' && body.warning ? `Version ${Number(body.version && body.version.n) || ''} is live. ${plain(body.warning, 1000)}` : '';
}

// ---- The support bundle (docs/SUPPORT-BUNDLE.md).

export const SUPPORT_HOURS = [[1, 'The last hour'], [2, 'The last 2 hours'], [6, 'The last 6 hours'], [24, 'The last day'], [72, 'The last 3 days'], [168, 'The last 7 days']];

// supportRequest is the body for a bundle, or what is wrong with the form. until is the local time of the browser (empty: now).
export function supportRequest(form, now) {
  const hours = Number(form.hours);
  if (!SUPPORT_HOURS.some(x => x[0] === hours)) return { error: 'Choose how much time the bundle covers.' };
  const to = form.until ? Date.parse(form.until) : now;
  if (!Number.isFinite(to)) return { error: 'The time "until" is not a date and a time.' };
  if (to > now + 60000) return { error: 'The time "until" is in the future.' };
  const body = { from: new Date(to - hours * 3600000).toISOString(), to: new Date(to).toISOString() };
  const id = String(form.call_id || '').trim();
  if (/\s/.test(id) || id.length > 255) return { error: 'A Call-ID has no spaces and at most 255 characters.' };
  if (id) body.call_id = id;
  for (const k of ['what', 'when', 'expected']) {
    const v = String(form[k] || '').trim();
    if (Array.from(v).length > 4000) return { error: 'Each text has at most 4000 characters.' };
    if (v) body[k] = v;
  }
  return { body };
}

// supportBusy says that a bundle is being made.
export function supportBusy(st) { return Boolean(st) && (st.state === 'waiting' || st.state === 'running'); }

// supportStatus is the state of the bundle in words. contents gives the titles of the parts.
export function supportStatus(st, contents) {
  if (!st || typeof st !== 'object') return '';
  const part = listOf(contents).find(p => p && p.id === st.part);
  switch (st.state) {
    case 'waiting': return st.detail ? `The bundle was asked for, but ${plain(st.detail, 200)}` : 'The bundle was asked for.';
    case 'running': return `The bundle is being made${part ? `: ${plain(part.title, 80)}` : ''}. Calls are not disturbed.`;
    case 'done': return `The bundle is ready: ${formatBytes(st.size)}, of ${formatTime(st.from)} to ${formatTime(st.to)}. It is deleted at ${formatTime(st.expires)}.`;
    case 'failed': return `The bundle was not made: ${plain(st.detail, 300) || 'no reason was given'}.`;
    default: return 'There is no bundle on this node.';
  }
}

// supportRefused says that the last request was refused, and that the bundle that is shown is an older one.
export function supportRefused(x) {
  const r = x && x.refused;
  return r ? `A newer bundle, asked for by ${plain(r.by, 200)} at ${formatTime(r.at)}, was not made: ${plain(r.detail, 300) || 'no reason was given'}. The one before it stays.` : '';
}

// supportNode says of which node the bundle is.
export function supportNode(x) {
  const host = plain(x && x.host, 253) || 'this node';
  if (!x || !(Number(x.node_id) > 0)) return `The bundle is of this SBC (${host}).`;
  const peer = plain(x.peer, 64);
  return `The bundle is of this node only: ${host}, node ${Number(x.node_id)} of the pair. Make one on the other node too${peer ? ` (${peer})` : ''}, on its own address.`;
}

// supportNotes are the lines about what a bundle does not hold as expected.
export function supportNotes(st, contents) {
  const title = id => { const p = listOf(contents).find(c => c && c.id === id); return plain(p ? p.title : id, 80); };
  return listOf(st && st.parts).filter(p => p && typeof p === 'object').flatMap(p => [
    ...(Number(p.removed) > 0 ? [`${title(p.id)}: ${Number(p.removed)} places were cut, because they held a secret or looked like one`] : []),
    ...listOf(p.notes).map(n => `${title(p.id)}: ${plain(n, 400)}`)]);
}
