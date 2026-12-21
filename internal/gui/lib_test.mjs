// SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import { plain, maintenanceText, QUIESCE_CODES, FORCE_PHRASE, validCallId, filterRecords, ROLES, detailText, blankFor, getAt, setAt, removeAt, prune, parseScalar, diffClass, secondsLeft, titleOf, listOf, endsSession, pagesFor, severityRank, formatTime, errorText, sessionLive, authHeader, alarmCounts, safePath } from './assets/ui/lib.js';

test('the pages a user sees follow the permissions of the role', () => {
  assert.deepEqual(pagesFor(['status.read']).map(p => p.id), ['dashboard', 'alarms', 'account']);
  assert.deepEqual(pagesFor([]).map(p => p.id), ['account']);
  assert.deepEqual(pagesFor(undefined).map(p => p.id), ['account']);
  assert.deepEqual(pagesFor('status.read').map(p => p.id), ['account']); // not a list: nothing is shown but the account
  assert.ok(pagesFor(['status.read', 'x']).every(p => typeof p.title === 'string'));
});

test('alarms are ordered with the worst first', () => {
  const order = ['critical', 'major', 'minor', 'warning', 'info'].map(severityRank);
  assert.deepEqual(order, [...order].sort((a, b) => a - b));
  assert.ok(severityRank('nonsense') > severityRank('info'));
});

test('a time is shown in UTC, and a time that is not one is shown as a dash', () => {
  assert.equal(formatTime('2026-12-21T07:05:09Z'), '2026-12-21 07:05:09 UTC');
  assert.equal(formatTime('2026-12-21T07:05:09.123456+02:00'), '2026-12-21 05:05:09 UTC');
  for (const bad of ['', 'x', null, undefined, 5, {}, '0001-01-01T00:00:00Z']) assert.equal(formatTime(bad), '—');
});

test('an error of the API is shown by its message, and never as markup or as an object', () => {
  assert.equal(errorText(401, { error: { code: 'unauthorized', message: 'login again' } }), 'login again');
  assert.equal(errorText(500, null), 'The service answered with an error (500).');
  assert.equal(errorText(0, null), 'The service cannot be reached.');
  assert.equal(errorText(403, { error: { message: 'x'.repeat(5000) } }).length <= 300, true);
  assert.equal(errorText(429, { error: { message: 5 } }), 'The service answered with an error (429).');
  assert.equal(errorText(400, { error: { message: 'bad\u0000\u001b[31m value' } }), 'bad [31m value');
});

test('a session is live only before its end', () => {
  const now = Date.parse('2026-12-21T07:00:00Z');
  assert.equal(sessionLive('2026-12-21T07:00:01Z', now), true);
  assert.equal(sessionLive('2026-12-21T07:00:00Z', now), false);
  assert.equal(sessionLive('x', now), false);
  assert.equal(sessionLive(undefined, now), false);
});

test('the token goes only in the header of an API request', () => {
  assert.deepEqual(authHeader('abc'), { Authorization: 'Bearer abc' });
  assert.deepEqual(authHeader(''), {});
  assert.deepEqual(authHeader(null), {});
  assert.deepEqual(authHeader('a b'), {}); // not a token
  assert.deepEqual(authHeader('a\r\nX: y'), {});
});

test('the alarm counts are of the known severities only', () => {
  assert.deepEqual(alarmCounts({ critical: 1, major: 2, minor: 0, warning: 3, info: 4, unacknowledged: 5 }).map(c => c.n), [1, 2, 0, 3, 4]);
  assert.deepEqual(alarmCounts(undefined).map(c => c.n), [0, 0, 0, 0, 0]);
  assert.deepEqual(alarmCounts({ critical: 'x', major: -1, minor: 1.5 }).map(c => c.n), [0, 0, 0, 0, 0]);
});

test('a path of a request is built from known parts only', () => {
  assert.equal(safePath('/v1/alarms', {}), '/v1/alarms');
  assert.equal(safePath('/v1/alarms/{seq}/ack', { seq: 12 }), '/v1/alarms/12/ack');
  assert.equal(safePath('/v1/users/{name}', { name: 'a/b ?#' }), '/v1/users/a%2Fb%20%3F%23');
  assert.throws(() => safePath('/v1/alarms/{seq}/ack', {}));
  assert.throws(() => safePath('v1/x', {}));
  assert.throws(() => safePath('//evil.example/x', {}));
});

test('a list from the service is a list, and anything else is an empty one', () => {
  assert.deepEqual(listOf([1, 2]), [1, 2]);
  for (const bad of [undefined, null, {}, 'x', 5, { length: 2 }]) assert.deepEqual(listOf(bad), []);
});

test('only an answer of 401 to a request that held the session ends it, and not a wrong password', () => {
  assert.equal(endsSession(401, '/v1/status', true), true);
  assert.equal(endsSession(401, '/v1/password', true), false); // a typo in the current password is not the end of the session
  assert.equal(endsSession(401, '/v1/login', false), false);
  assert.equal(endsSession(401, '/v1/status', false), false);
  assert.equal(endsSession(403, '/v1/status', true), false);
  assert.equal(endsSession(200, '/v1/status', true), false);
});

const SCHEMA = {
  kind: 'object', fields: [
    { name: 'name', schema: { kind: 'string' } },
    { name: 'port', schema: { kind: 'integer' } },
    { name: 'on', schema: { kind: 'boolean' } },
    { name: 'note', optional: true, schema: { kind: 'string' } },
    { name: 'hosts', schema: { kind: 'array', item: { kind: 'string' } } },
    { name: 'trunks', optional: true, schema: { kind: 'array', item: { kind: 'object', fields: [{ name: 'host', schema: { kind: 'string' } }, { name: 'tls', optional: true, schema: { kind: 'object', fields: [{ name: 'ctx', schema: { kind: 'string' } }] } }] } } },
    { name: 'ha', optional: true, schema: { kind: 'object', fields: [{ name: 'id', schema: { kind: 'integer' } }] } },
  ],
};

test('a blank value has the shape of its schema, without the parts that may be left out', () => {
  assert.deepEqual(blankFor(SCHEMA), { name: '', port: 0, on: false, hosts: [] });
  assert.deepEqual(blankFor(SCHEMA.fields[5].schema.item), { host: '' });
  assert.equal(blankFor({ kind: 'any' }), null);
  assert.equal(blankFor({ kind: 'number' }), 0);
  assert.equal(blankFor(undefined), null);
});

test('a value is read and changed by its path, and the original stays as it was', () => {
  const doc = { a: { b: [{ c: 1 }, { c: 2 }] } };
  assert.equal(getAt(doc, ['a', 'b', 1, 'c']), 2);
  assert.equal(getAt(doc, ['a', 'x', 1]), undefined);
  const next = setAt(doc, ['a', 'b', 1, 'c'], 9);
  assert.equal(getAt(next, ['a', 'b', 1, 'c']), 9);
  assert.equal(getAt(doc, ['a', 'b', 1, 'c']), 2);
  assert.deepEqual(setAt({}, ['x', 'y'], 1), { x: { y: 1 } });
  assert.deepEqual(removeAt(doc, ['a', 'b', 0]), { a: { b: [{ c: 2 }] } });
  assert.deepEqual(removeAt({ a: 1, b: 2 }, ['a']), { b: 2 });
  assert.throws(() => setAt(doc, ['__proto__', 'x'], 1));
  assert.throws(() => setAt(doc, ['constructor', 'prototype'], 1));
  assert.equal({}.x, undefined);
});

test('what may be left out is left out when it is empty, and nothing else is touched', () => {
  const doc = { name: 'a', port: 0, on: false, note: '', hosts: [], trunks: [], ha: null };
  assert.deepEqual(prune(doc, SCHEMA), { name: 'a', port: 0, on: false, hosts: [] });
  const full = { name: 'a', port: 5, on: true, note: 'n', hosts: ['x'], trunks: [{ host: 'h', tls: { ctx: '' } }], ha: { id: 1 } };
  assert.deepEqual(prune(full, SCHEMA), full);
  assert.deepEqual(prune({ name: 'a', trunks: [{ host: 'h', tls: null }] }, SCHEMA), { name: 'a', trunks: [{ host: 'h' }] });
});

test('a key that would change the prototype is not carried into a pruned document', () => {
  const doc = JSON.parse('{"name":"a","__proto__":{"polluted":true},"constructor":{"x":1}}');
  const out = prune(doc, SCHEMA);
  assert.equal(Object.getPrototypeOf(out), Object.prototype);
  assert.equal(out.polluted, undefined);
  assert.deepEqual(Object.keys(out), ['name']);
});

test('a number typed into a field is a number or an error, never a guess', () => {
  assert.deepEqual(parseScalar({ kind: 'integer' }, '5060'), { ok: true, value: 5060 });
  assert.deepEqual(parseScalar({ kind: 'integer' }, ' -3 '), { ok: true, value: -3 });
  for (const bad of ['', 'x', '1.5', '1e3', '0x10', '99999999999999999999']) assert.equal(parseScalar({ kind: 'integer' }, bad).ok, false, bad);
  assert.deepEqual(parseScalar({ kind: 'number' }, '1.5'), { ok: true, value: 1.5 });
  assert.equal(parseScalar({ kind: 'number' }, 'NaN').ok, false);
  assert.deepEqual(parseScalar({ kind: 'string' }, ' a b '), { ok: true, value: ' a b ' });
  assert.deepEqual(parseScalar({ kind: 'any' }, '{"a":[1]}'), { ok: true, value: { a: [1] } });
  assert.equal(parseScalar({ kind: 'any' }, '{').ok, false);
});

test('the lines of a diff are classed by their first character', () => {
  assert.equal(diffClass('+added'), 'add');
  assert.equal(diffClass('-removed'), 'del');
  assert.equal(diffClass('@@ -1 +1 @@'), 'hunk');
  assert.equal(diffClass(' same'), '');
  assert.equal(diffClass('+++ b/x'), 'hunk');
  assert.equal(diffClass('--- a/x'), 'hunk');
  assert.equal(diffClass(''), '');
});

test('the time left to confirm a commit is whole seconds and never below zero', () => {
  const now = Date.parse('2026-12-21T07:00:00Z');
  assert.equal(secondsLeft('2026-12-21T07:01:30Z', now), 90);
  assert.equal(secondsLeft('2026-12-21T07:00:00.400Z', now), 1);
  assert.equal(secondsLeft('2026-12-21T06:59:00Z', now), 0);
  assert.equal(secondsLeft('x', now), 0);
  assert.equal(secondsLeft(undefined, now), 0);
});

test('a field name is shown as a title', () => {
  assert.equal(titleOf('allowed_sources'), 'Allowed sources');
  assert.equal(titleOf('i3_logging'), 'I3 logging');
  assert.equal(titleOf(''), '');
  assert.equal(titleOf(7), '');
  assert.equal(titleOf('tls_contexts'), 'TLS contexts');
  assert.equal(titleOf('ha'), 'HA');
  assert.equal(titleOf('udp_port'), 'UDP port');
  assert.equal(titleOf('rtpengine'), 'RTPengine');
  assert.equal(titleOf('msrp'), 'MSRP');
  assert.equal(titleOf('lost'), 'LoST');
  assert.equal(titleOf('siprec'), 'SIPREC');
  assert.equal(titleOf('trunk_ip_address'), 'Trunk IP address');
});

test('the configuration pages are for those who may read it', () => {
  assert.deepEqual(pagesFor(['status.read', 'config.read']).map(p => p.id), ['dashboard', 'alarms', 'config', 'account']);
  assert.deepEqual(pagesFor(['config.read']).map(p => p.id), ['config', 'account']);
  assert.deepEqual(pagesFor(['users.manage', 'audit.read']).map(p => p.id), ['users', 'audit', 'account']);
  assert.deepEqual(pagesFor(['maintenance.read', 'recordings.read']).map(p => p.id), ['maintenance', 'recordings', 'account']);
});

test('the audit records are filtered by what is typed, in the fields a person looks at', () => {
  const recs = [
    { seq: 3, actor: 'alice', action: 'config.commit', target: 'v4', result: 'ok', detail: { revision: '2' } },
    { seq: 2, actor: 'bob', action: 'login', target: '', result: 'denied', source: '10.0.0.9' },
    { seq: 1, actor: 'alice', action: 'users.create', target: 'carol', result: 'ok' },
  ];
  assert.deepEqual(filterRecords(recs, '').map(r => r.seq), [3, 2, 1]);
  assert.deepEqual(filterRecords(recs, 'ALICE').map(r => r.seq), [3, 1]);
  assert.deepEqual(filterRecords(recs, 'denied').map(r => r.seq), [2]);
  assert.deepEqual(filterRecords(recs, '10.0.0.9').map(r => r.seq), [2]);
  assert.deepEqual(filterRecords(recs, 'revision').map(r => r.seq), [3]);
  assert.deepEqual(filterRecords(recs, 'nothing like it'), []);
  assert.deepEqual(filterRecords(undefined, 'x'), []);
  assert.deepEqual(filterRecords([null, 5, { seq: 1, actor: 'a' }], 'a').map(r => r.seq), [1]);
});

test('the roles are those of the service, and a detail is shown as plain text', () => {
  assert.deepEqual(ROLES, ['viewer', 'operator', 'auditor', 'admin']);
  assert.equal(detailText({ b: '2', a: '1' }), 'a=1 b=2');
  assert.equal(detailText(undefined), '');
  assert.equal(detailText({ x: 'a\nb\u001b' }), 'x=a b');
  assert.equal(detailText({ k: 5 }), 'k=5');
});

test('the state of maintenance is said in words, and a count that is not known is not shown as zero', () => {
  assert.match(maintenanceText({ state: 'in-service' }), /taking calls/i);
  const q = maintenanceText({ state: 'quiescing', code: 503, calls: 4, since: '2026-12-21T07:00:00Z' });
  assert.match(q, /refus/i); assert.match(q, /503/); assert.match(q, /4 calls/);
  assert.match(maintenanceText({ state: 'quiescing', code: 503 }), /not known/i);
  assert.match(maintenanceText({ state: 'drained', code: 503, calls: 0 }), /no calls/i);
  assert.match(maintenanceText({ state: 'quiescing', code: 503, calls: 1 }), /1 call\b/);
  assert.match(maintenanceText({ state: 'unknown', detail: 'x\u001by' }), /x y/);
  assert.equal(maintenanceText(null), '');
  assert.match(maintenanceText({ state: 'something new' }), /something new/);
});

test('the quiesce answer codes and the phrase that ends all calls are the service\'s', () => {
  assert.deepEqual(QUIESCE_CODES, [503, 480, 486, 488, 500, 502, 504]);
  assert.equal(FORCE_PHRASE, 'END ALL CALLS');
});

test('a call id is 1 to 256 printable characters without a space', () => {
  assert.equal(validCallId('abc@host'), true);
  assert.equal(validCallId(''), false);
  assert.equal(validCallId('a b'), false);
  assert.equal(validCallId('a\u0000b'), false);
  assert.equal(validCallId('x'.repeat(256)), true);
  assert.equal(validCallId('x'.repeat(257)), false);
  assert.equal(validCallId(5), false);
});

test('text of the audit log has its direction and invisible characters removed and its length capped', () => {
  assert.equal(plain('ad\u202Emin'), 'ad min');
  assert.equal(plain('a\u200Bb\uFEFFc\u2066d'), 'a b c d');
  assert.equal(plain('line\none'), 'line one');
  assert.equal(plain(undefined), '');
  assert.equal(plain('x'.repeat(1000)).length, 300);
  assert.equal(plain('x'.repeat(10), 4), 'xxxx');
  assert.match(errorText(400, { error: { message: 'bad\u202Ename' } }), /^bad name$/);
  assert.equal(detailText({ k: 'a\u202Eb' }), 'k=a b');
});

test('a path part of . or .. is refused', () => {
  assert.throws(() => safePath('/v1/users/{name}', { name: '..' }));
  assert.throws(() => safePath('/v1/users/{name}', { name: '.' }));
  assert.equal(safePath('/v1/users/{name}', { name: 'a.b' }), '/v1/users/a.b');
});
