// SPDX-License-Identifier: AGPL-3.0-only
// The parts of the page that are plain functions of their input: no DOM, no network. They are tested with node (lib_test.mjs).

const PAGES = [
  { id: 'dashboard', title: 'Dashboard', needs: 'status.read' },
  { id: 'alarms', title: 'Alarms', needs: 'status.read' },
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
  if (typeof m === 'string' && m.length > 0) return m.replace(/[\u0000-\u001f\u007f-\u009f]+/g, ' ').slice(0, 300);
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
    return encodeURIComponent(String(params[k]));
  });
}
