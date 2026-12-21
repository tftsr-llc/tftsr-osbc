// SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import { listOf, endsSession, pagesFor, severityRank, formatTime, errorText, sessionLive, authHeader, alarmCounts, safePath } from './assets/ui/lib.js';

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
