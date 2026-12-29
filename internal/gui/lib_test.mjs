// SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { applyBody, FORCE_UPGRADE_PHRASE, FORCE_UPGRADE_RISKS, recordingSound, accountsNotice, addsAPair, configWarnings, sshKeyProblem, commitWarning, takeoverPlan, takeoverProgress, takeoverFailedAt, TAKEOVER_PHRASE, freezeNote, LIFT_PHRASE, traceLadder, traceProblem, traceStatus, traceLeftOut, cutAtLine, parseMetrics, formatMetric, upgradeReadiness, UPGRADE_STEPS, plain, maintenanceText, QUIESCE_CODES, FORCE_PHRASE, validCallId, filterRecords, ROLES, detailText, blankFor, getAt, setAt, removeAt, prune, parseScalar, diffClass, secondsLeft, titleOf, listOf, endsSession, pagesFor, severityRank, formatTime, errorText, sessionLive, authHeader, alarmCounts, safePath, startValue, newItem, placeholderOf, isOpen, toggleOpen, overviewDiagram, bytesToBase64, chunkRanges, applyPhrase, upgradeStatusText, formatBytes, validSha256, activeAlarms, ssoReasonText, parseSsoHash, roleMapToText, textToRoleMap, splitWords, loginProviders, callbackUrl, schemaKey, fileField, uploadTarget, uploadedText, certStatus, hiddenField, fieldVisible, parentChoices, nicChoices, CHANNEL_TYPES, channelFields, newChannel, cleanChannel, channelFileName, channelFileState, peerStateLevel, pairStrip, nodeLines, pairEvents, quiesceStatus, ageText, listedPath, fenceKeys, pruneFence, FENCE_METHODS, hostIdentity, switchoverPlan, switchoverProgress, quiesceHelp, recordingsPlace, recordingsWhy, tokenise, fuzzyScore, buildIndex, search, pathToTarget, deepestPresent, SEARCH_MAX, bmcNetworkRead, referenceField, referenceNames, referenceOptions, peerQuiescePlan, cdrCause, CDR_CAUSES, cdrDirection, cdrDuration, cdrKnown, cdrQuery, cdrExportName, cdrTrunkOf, cursorPush, cursorPop, cdrRows, cdrNote, CDR_RANGES, supportRequest, supportBusy, supportStatus, supportRefused, supportNode, supportNotes, mediaRow, switchoverPhrase, audioPhrase, cutPhrase, impactLines } from './assets/ui/lib.js';
import { niceTicks, scaleLinear, yDomain, linePath, downsample, nearestIndex, formatValue, timeTicks, timeLabel, seriesStats, cleanHistory, seriesStyle, markerPath, HISTORY_RANGES, pickRange, chartMode, HISTORY_UNITS, demoNotice, demoLineX, demoLabelX, DEMO_LABEL, measuredOnly } from './assets/ui/lib.js';
import { grafanaOrigin, grafanaBase, grafanaFrameUrl, grafanaTheme, cleanDashboards, pickDashboard, scrapeJob, hostForScrape, METRICS_TABS, GRAFANA_SETUP, grafanaSameOrigin, frameSrcOk } from './assets/ui/lib.js';

test('the pages a user sees follow the permissions of the role', () => {
  assert.deepEqual(pagesFor(['status.read']).map(p => p.id), ['dashboard', 'alarms', 'metrics', 'account']);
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
  assert.equal(titleOf('snmp'), 'SNMP');
  assert.equal(titleOf('trunk_ip_address'), 'Trunk IP address');
});

test('the configuration pages are for those who may read it', () => {
  assert.deepEqual(pagesFor(['status.read', 'config.read']).map(p => p.id), ['dashboard', 'alarms', 'metrics', 'config', 'account']);
  assert.deepEqual(pagesFor(['config.read']).map(p => p.id), ['config', 'account']);
  assert.deepEqual(pagesFor(['users.manage', 'audit.read']).map(p => p.id), ['users', 'audit', 'account']);
  assert.deepEqual(pagesFor(['maintenance.read', 'recordings.read']).map(p => p.id), ['maintenance', 'recordings', 'upgrade', 'account']);
  assert.deepEqual(pagesFor(['cdr.read']).map(p => p.id), ['calls', 'account']);
  assert.deepEqual(pagesFor(['maintenance.read']).map(p => p.id), ['maintenance', 'upgrade', 'account']);
  assert.deepEqual(pagesFor(['status.read']).map(p => p.id), ['dashboard', 'alarms', 'metrics', 'account']);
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
  assert.match(maintenanceText({ state: 'quiescing', code: 503, calls: 1, calls_up: 0 }), /no calls are up, and 1 is being set up or has just ended/);
  assert.match(maintenanceText({ state: 'quiescing', code: 503, calls: 5, calls_up: 2 }), /2 calls are still up, and 3 are being set up or have just ended/);
  assert.match(maintenanceText({ state: 'quiescing', code: 503, calls: 3 }), /3 calls are still up\./, 'a service that does not say how many are up');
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

test('what stands in the way of an upgrade is said before anyone starts one', () => {
  const ok = upgradeReadiness('1.4.2', { state: 'in-service' }, []);
  assert.equal(ok.ready, true); assert.deepEqual(ok.problems, []);
  const q = upgradeReadiness('1.4.2', { state: 'quiescing', code: 503 }, []);
  assert.equal(q.ready, false); assert.match(q.problems.join(' '), /quiesced/i);
  const d = upgradeReadiness('dev', { state: 'in-service' }, []);
  assert.equal(d.ready, false); assert.match(d.problems.join(' '), /release/i);
  const a = upgradeReadiness('1.4.2', { state: 'in-service' }, [{ severity: 'critical', state: 'active', text: 'x' }]);
  assert.equal(a.ready, false); assert.match(a.problems.join(' '), /critical alarm/i);
  const u = upgradeReadiness('1.4.2', null, []);
  assert.equal(u.ready, false); assert.match(u.problems.join(' '), /maintenance/i);
  assert.equal(upgradeReadiness('1.4.2', { state: 'in-service' }, [{ severity: 'warning' }]).ready, true);
});

test('the steps name the tool, and never a remote trigger', () => {
  const all = UPGRADE_STEPS.join('\n');
  assert.match(all, /upgrade apply usb/);
  assert.match(all, /standby/);
  assert.ok(UPGRADE_STEPS.length >= 5);
});

test('the metrics text is read into families with labels and values', () => {
  const text = [
    '# HELP osbc_up Whether the API is up',
    '# TYPE osbc_up gauge',
    'osbc_up 1',
    '# HELP osbc_alarm_active An active alarm',
    '# TYPE osbc_alarm_active gauge',
    'osbc_alarm_active{id="a.b",severity="critical"} 1',
    'osbc_alarm_active{id="q \\"x\\" \\\\ z",severity="minor"} 2',
    'osbc_signalling_events_total{kind="invite"} 12.5',
    'bad line here',
    'osbc_nan NaN',
    '',
  ].join('\n');
  const fam = parseMetrics(text);
  const up = fam.find(f => f.name === 'osbc_up');
  assert.equal(up.help, 'Whether the API is up'); assert.equal(up.type, 'gauge'); assert.deepEqual(up.samples, [{ labels: {}, value: 1 }]);
  const al = fam.find(f => f.name === 'osbc_alarm_active');
  assert.equal(al.samples.length, 2);
  assert.deepEqual(al.samples[0].labels, { id: 'a.b', severity: 'critical' });
  assert.equal(al.samples[1].labels.id, 'q "x" \\ z');
  assert.equal(fam.find(f => f.name === 'osbc_signalling_events_total').samples[0].value, 12.5);
  assert.equal(fam.find(f => f.name === 'osbc_nan'), undefined); // a value that is not a number is dropped
  assert.deepEqual(parseMetrics(undefined), []);
  assert.deepEqual(parseMetrics(5), []);
});

test('the metrics reader is bounded and does not trust a name', () => {
  const many = Array.from({ length: 20000 }, (_, i) => `m_${i} 1`).join('\n');
  assert.ok(parseMetrics(many).length <= 2000);
  const fam = parseMetrics('__proto__ 1\nconstructor{a="b"} 2');
  assert.ok(Array.isArray(fam));
  assert.equal(Object.getPrototypeOf(fam[0] ? fam[0].samples[0].labels : {}), Object.prototype);
});

test('a metric value is shown plainly', () => {
  assert.equal(formatMetric(1), '1');
  assert.equal(formatMetric(12.5), '12.5');
  assert.equal(formatMetric(1234567890123), '1234567890123');
  assert.equal(formatMetric(0.1 + 0.2), '0.3');
});

test('a label block that is not well formed costs little time and gives no labels past the fault', () => {
  const t0 = Date.now();
  parseMetrics('m{' + 'x'.repeat(200000) + '} 1');
  parseMetrics('m{a="' + 'x'.repeat(200000) + '} 1');
  assert.ok(Date.now() - t0 < 500, 'linear in the length');
  const f = parseMetrics('m{a="1",b="2"} 3')[0];
  assert.deepEqual(f.samples[0].labels, { a: '1', b: '2' });
  assert.deepEqual(parseMetrics('m{a="1",b=2} 3')[0].samples[0].labels, { a: '1' }); // stops at the first fault
  assert.deepEqual(parseMetrics('m{a="1" b="2"} 3')[0].samples[0].labels, {}); // a pair with no comma is not well formed
});

test('families that have no samples do not use up the room for those that have', () => {
  const junk = Array.from({ length: 3000 }, (_, i) => `# HELP junk_${i} x`).join('\n');
  const f = parseMetrics(junk + '\nosbc_up 1');
  assert.equal(f.length, 1); assert.equal(f[0].name, 'osbc_up');
});

test('a text that is cut is cut at the end of a line, and the cut is known', () => {
  assert.deepEqual(cutAtLine('a 1\nb 2\n', 100), { text: 'a 1\nb 2\n', cut: false });
  const r = cutAtLine('a 1\nb 12345\n', 8);
  assert.equal(r.cut, true); assert.equal(r.text, 'a 1\n');
  assert.deepEqual(cutAtLine('abcdefghij', 4), { text: '', cut: true });
});

test('tag characters and the like are removed, and a cut never splits a character', () => {
  assert.equal(plain('a\u{E0041}\u{E0042}b'), 'a b');
  assert.equal(plain('a\u{E0100}b'), 'a b');
  assert.equal(plain('a\uFFFCb'), 'a b');
  const s = '\u{1F600}'.repeat(10);
  assert.equal(plain(s, 3), '\u{1F600}'.repeat(3));
});

test('a metric value of any size is shown', () => {
  assert.equal(formatMetric(1e305), String(1e305));
  assert.equal(formatMetric(-2.5), '-2.5');
});

test('an upgrade is ready only when the state says in service and the alarms were read', () => {
  assert.equal(upgradeReadiness('1.4.2', {}, []).ready, false);
  assert.equal(upgradeReadiness('1.4.2', { state: 'draining' }, []).ready, false);
  const n = upgradeReadiness('1.4.2', { state: 'in-service' }, null);
  assert.equal(n.ready, false); assert.match(n.problems.join(' '), /alarms cannot be read/i);
  assert.equal(upgradeReadiness('1.4.2', { state: 'in-service' }, []).ready, true);
});

test('a section ticked on, and a list entry added, start from the example of the schema, never share it, and fall back to a blank', () => {
  const f = { name: 'emergency', optional: true, example: { numbers: ['911'], max_invite_per_sec: 20 }, schema: { kind: 'object', fields: [{ name: 'numbers', schema: { kind: 'array', item: { kind: 'string' } } }] } };
  assert.deepEqual(startValue(f), { numbers: [] }, 'shipped: a section starts blank, the example is only a hint');
  const a = startValue(f, true);
  assert.deepEqual(a, { numbers: ['911'], max_invite_per_sec: 20 });
  a.numbers.push('112');
  assert.deepEqual(startValue(f, true).numbers, ['911'], 'a change to one start is not a change to the example');
  assert.deepEqual(startValue({ name: 'x', optional: true, schema: { kind: 'object', fields: [{ name: 'n', schema: { kind: 'integer' } }] } }), { n: 0 });
  const list = { name: 'trunks', schema: { kind: 'array', item: { kind: 'object', fields: [] } }, example: [{ name: 'carrier-a', port: 5060 }] };
  assert.deepEqual(newItem(list), {}, 'shipped: an entry starts blank');
  assert.deepEqual(newItem(list, true), { name: 'carrier-a', port: 5060 });
  assert.deepEqual(newItem({ name: 'sources', schema: { kind: 'array', item: { kind: 'string' } } }), '');
  assert.deepEqual(newItem({ name: 'sources', schema: { kind: 'array', item: { kind: 'string' } }, example: ['203.0.113.5'] }, true), '203.0.113.5');
  assert.deepEqual(newItem({ name: 'sources', schema: { kind: 'array', item: { kind: 'string' } }, example: ['203.0.113.5'] }), '');
  assert.deepEqual(newItem({ name: 'bad', schema: { kind: 'array', item: { kind: 'string' } }, example: 'nope' }, true), '', 'an example of the wrong shape is not used');
});

test('the example is shown as a hint in an empty field, as text only', () => {
  assert.equal(placeholderOf({ example: '203.0.113.10' }), 'for example 203.0.113.10');
  assert.equal(placeholderOf({ example: 5060 }), 'for example 5060');
  assert.equal(placeholderOf({ example: ['a'] }), '');
  assert.equal(placeholderOf({}), '');
  assert.ok(placeholderOf({ example: 'x'.repeat(500) }).length < 120);
});

test('a section the person opened stays open after the form is drawn again, whatever it started as', () => {
  const open = new Set();
  assert.equal(isOpen(open, 'listen.addresses', false), false);
  assert.equal(isOpen(open, 'trunks.0', true), true);
  toggleOpen(open, 'listen.addresses', true);
  assert.equal(isOpen(open, 'listen.addresses', false), true);
  toggleOpen(open, 'trunks.0', false);
  assert.equal(isOpen(open, 'trunks.0', true), false, 'one that was closed on purpose stays closed');
  toggleOpen(open, 'trunks.0', true);
  assert.equal(isOpen(open, 'trunks.0', false), true);
});

test('the overview is drawn as a list of nodes, parts and states, with only what is known', () => {
  const d = overviewDiagram({ signalling: { state: 'up' }, media_relay: { state: 'down' }, calls: 7, ha: { configured: true, role: 'active' }, taking_calls: 'no', refusing_code: 503, memory_percent: 12, alarms: { critical: 1, major: 0, minor: 2, warning: 0, info: 0, unacknowledged: 3 } });
  assert.equal(d.role, 'active');
  assert.equal(d.takingCalls, false);
  assert.equal(d.calls, 7);
  assert.deepEqual(d.parts.map(p => [p.id, p.tone]), [['signalling', 'ok'], ['media_relay', 'bad']]);
  assert.equal(d.alarmTotal, 3);
  assert.equal(d.worst, 'critical');
  const u = overviewDiagram({ signalling: { state: 'unknown' }, media_relay: { state: 'unknown' }, ha: { configured: false } });
  assert.equal(u.role, 'single');
  assert.equal(u.calls, null);
  assert.equal(u.takingCalls, null);
  assert.equal(overviewDiagram({ signalling: { state: 'up' }, media_relay: { state: 'up' }, taking_calls: 'yes', ha: {} }).takingCalls, true);
  assert.equal(overviewDiagram({ signalling: { state: 'up' }, media_relay: { state: 'up' }, taking_calls: 'unknown', ha: {} }).takingCalls, null, 'up is not the same as taking calls');
  assert.equal(overviewDiagram({ signalling: { state: 'up' }, media_relay: { state: 'up' }, ha: {} }).takingCalls, null, 'an answer without it says nothing');
  const waits = overviewDiagram({ signalling: { state: 'stopping' }, media_relay: { state: 'up' }, taking_calls: 'emergency_only', ha: {} });
  assert.equal(waits.takingCalls, null);
  assert.equal(waits.emergencyOnly, true);
  assert.equal(quiesceStatus({ calls: 1, taking_calls: 'emergency_only' }, null).kind, 'off');
  assert.deepEqual(u.parts.map(p => p.tone), ['unknown', 'unknown']);
  assert.equal(overviewDiagram(null).role, 'unknown');
  assert.equal(overviewDiagram({ ha: { configured: true, role: 'evil<script>' }, signalling: {}, media_relay: {} }).role, 'unknown');
});

test('bytes go over the wire as base64, in any size', () => {
  assert.equal(bytesToBase64(new Uint8Array([])), '');
  assert.equal(bytesToBase64(new Uint8Array([104, 105])), 'aGk=');
  const big = new Uint8Array(200000).map((_, i) => i % 251);
  assert.equal(Buffer.from(bytesToBase64(big), 'base64').equals(Buffer.from(big)), true);
});

test('an image is cut into pieces that follow one another and add up to the file', () => {
  assert.deepEqual(chunkRanges(0, 10), []);
  assert.deepEqual(chunkRanges(10, 4), [[0, 4], [4, 8], [8, 10]]);
  assert.deepEqual(chunkRanges(8, 4), [[0, 4], [4, 8]]);
  const r = chunkRanges(1000003, 4096);
  assert.equal(r[0][0], 0);
  assert.equal(r.at(-1)[1], 1000003);
  assert.ok(r.every((c, i) => i === 0 || c[0] === r[i - 1][1]));
  assert.deepEqual(chunkRanges(5, 0), [], 'no piece size, no pieces');
  assert.deepEqual(chunkRanges(-1, 4), []);
  assert.deepEqual(chunkRanges(Number.NaN, 4), []);
});

test('the words to type to upgrade are the ones the service wants, and different when calls are to be ended', () => {
  assert.equal(applyPhrase(false), 'UPGRADE THIS NODE');
  assert.equal(applyPhrase(true), 'UPGRADE THIS NODE AND END CALLS');
});

test('what the helper did is said in words, and what it printed is plain text', () => {
  assert.match(upgradeStatusText({ state: 'none' }), /nothing/i);
  assert.match(upgradeStatusText({ state: 'running', op: 'apply' }), /upgrad/i);
  assert.match(upgradeStatusText({ state: 'running', op: 'verify' }), /check/i);
  assert.match(upgradeStatusText({ state: 'verified' }), /may install/i);
  assert.match(upgradeStatusText({ state: 'done' }), /done/i);
  assert.match(upgradeStatusText({ state: 'failed', detail: 'the signature does not verify' }), /signature/);
  assert.equal(upgradeStatusText(null), 'The state of the upgrade is not known.');
  for (const state of ['verified', 'done', 'failed']) assert.match(upgradeStatusText({ state, test: true }), /test medium/i);
  assert.ok(!/test medium/i.test(upgradeStatusText({ state: 'verified' })));
  assert.match(upgradeStatusText({ state: 'failed', test: true }), /osbc-upgrade/);
  assert.ok(!/‮/.test(upgradeStatusText({ state: 'failed', detail: 'a‮b' })));
  assert.match(upgradeStatusText({ state: 'bogus' }), /not known/);
});

test('sizes and hashes are shown and checked', () => {
  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(1536), '1.5 KiB');
  assert.equal(formatBytes(5 * 1024 ** 3), '5.0 GiB');
  assert.equal(formatBytes(-1), '—');
  assert.equal(formatBytes('x'), '—');
  assert.equal(validSha256('a'.repeat(64)), true);
  assert.equal(validSha256('A'.repeat(64)), true, 'a hash is written in either case');
  assert.equal(validSha256('a'.repeat(63)), false);
  assert.equal(validSha256('g'.repeat(64)), false);
  assert.equal(validSha256(5), false);
});

test('no active alarms (the service says null) is an empty list, and an answer that is not the list is not read', () => {
  assert.deepEqual(activeAlarms({ active: null, history: [] }), []);
  assert.deepEqual(activeAlarms({ active: [{ id: 'a' }] }), [{ id: 'a' }]);
  assert.equal(activeAlarms(null), null);
  assert.equal(activeAlarms({}), null, 'a body without the field is not an answer');
  assert.equal(activeAlarms({ active: 'x' }), null);
  assert.equal(upgradeReadiness('1.2.3', { state: 'in-service' }, activeAlarms({ active: null })).ready, true);
});

// ---- single sign-on

test('the page after a sign-in at a provider reads a one-time code or a short reason from the address, and nothing else', () => {
  const code = 'A'.repeat(43);
  assert.deepEqual(parseSsoHash(`#sso=${code}`), { code });
  assert.deepEqual(parseSsoHash('#sso_error=no_role'), { error: 'no_role' });
  for (const bad of ['', '#', '#/dashboard', '#sso=', '#sso=short', `#sso=${'A'.repeat(300)}`, `#sso=${code}&x=1`, '#sso=a b', '#sso_error=', '#sso_error=<script>', `#sso_error=${'a'.repeat(40)}`, '#sso=%41%41%41%41%41%41%41%41%41%41%41%41%41%41%41%41%41%41%41%41%41%41', null, undefined, 5]) {
    assert.equal(parseSsoHash(bad), null, String(bad));
  }
});

test('a reason from the sign-in is said in words, and an unknown one in the general words', () => {
  for (const r of ['denied', 'no_role', 'unavailable', 'disabled', 'busy', 'failed']) assert.ok(ssoReasonText(r).length > 10, r);
  assert.match(ssoReasonText('no_role'), /role/);
  assert.equal(ssoReasonText('something else'), ssoReasonText('failed'));
  assert.equal(ssoReasonText(undefined), ssoReasonText('failed'));
});

test('a role map is written as one line for each value, and read back with its mistakes named', () => {
  const map = { 'cn=admins,ou=groups,dc=example,dc=com': 'admin', ops: 'operator' };
  assert.equal(roleMapToText(map), 'cn=admins,ou=groups,dc=example,dc=com => admin\nops => operator');
  assert.deepEqual(textToRoleMap(roleMapToText(map)), { ok: true, map });
  assert.deepEqual(textToRoleMap('  \n\n'), { ok: true, map: {} });
  assert.deepEqual(textToRoleMap(' a => viewer \r\n'), { ok: true, map: { a: 'viewer' } });
  assert.deepEqual(textToRoleMap('a=b => auditor'), { ok: true, map: { 'a=b': 'auditor' } });
  for (const bad of ['a', 'a => root', ' => admin', 'a => admin\na => viewer', '__proto__ => admin x', 'a =>']) assert.equal(textToRoleMap(bad).ok, false, bad);
  assert.equal(textToRoleMap('__proto__ => admin').ok, true);
  const m = textToRoleMap('__proto__ => admin').map; // a name of that kind is a key, not a way into the object
  assert.equal(Object.getPrototypeOf(m), Object.prototype);
  assert.deepEqual(Object.keys(m), ['__proto__']);
  assert.equal(JSON.stringify(m), '{"__proto__":"admin"}');
  assert.equal(textToRoleMap(`${'x'.repeat(600)} => admin`).ok, false);
  assert.equal(textToRoleMap(Array.from({ length: 300 }, (_, i) => `g${i} => viewer`).join('\n')).ok, false);
  assert.equal(roleMapToText(null), '');
  assert.equal(roleMapToText({ a: 5 }), 'a => 5'); // shown as it is: the service refuses it
});

test('words are split on white space, and an empty text has none', () => {
  assert.deepEqual(splitWords(' openid  profile\nemail '), ['openid', 'profile', 'email']);
  assert.deepEqual(splitWords(''), []);
  assert.deepEqual(splitWords(undefined), []);
});

test('the login page offers only the providers it knows, by a name that is text', () => {
  assert.deepEqual(loginProviders({ providers: [{ id: 'oidc', name: 'Keycloak' }, { id: 'ldap', name: 'Corp' }] }), [{ id: 'oidc', name: 'Keycloak' }, { id: 'ldap', name: 'Corp' }]);
  assert.deepEqual(loginProviders({ providers: [{ id: 'saml', name: 'x' }, { id: 'oidc' }, { id: 'oidc', name: 'a\u0000b' }, null, 5] }), [{ id: 'oidc', name: 'single sign-on' }, { id: 'oidc', name: 'a b' }]);
  for (const bad of [null, undefined, {}, { providers: 'x' }, []]) assert.deepEqual(loginProviders(bad), []);
  assert.equal(loginProviders({ providers: [{ id: 'oidc', name: 'x'.repeat(500) }] })[0].name.length <= 60, true);
});

test('the address to register at the provider is made from the origin of the page, https only', () => {
  assert.equal(callbackUrl('https://sbc.example.com:8443'), 'https://sbc.example.com:8443/v1/sso/oidc/callback');
  for (const bad of ['http://sbc.example.com', '', null, undefined, 'https://', 'javascript:x']) assert.equal(callbackUrl(bad), '');
});

test('a path in the form is the key of the field in the schema', () => {
  assert.equal(schemaKey(['tls_contexts', 0, 'certificate_file']), 'tls_contexts[].certificate_file');
  assert.equal(schemaKey(['tls_contexts', 2, 'ocsp_cert_files', 1]), 'tls_contexts[].ocsp_cert_files[]');
  assert.equal(schemaKey(['ha', 'fence', 'credentials_file']), 'ha.fence.credentials_file');
});

test('which fields are files the page can upload, and where they go', () => {
  assert.deepEqual(fileField('tls_contexts[].certificate_file'), { area: 'tls', kind: 'certificate' });
  assert.deepEqual(fileField('tls_contexts[].private_key_file'), { area: 'tls', kind: 'key' });
  assert.deepEqual(fileField('tls_contexts[].ca_file'), { area: 'tls', kind: 'certificate' });
  assert.deepEqual(fileField('tls_contexts[].ocsp_cert_files[]'), { area: 'tls', kind: 'certificate' });
  assert.deepEqual(fileField('i3_logging.signing.key'), { area: 'tls', kind: 'key' });
  assert.deepEqual(fileField('i3_logging.signing.cert'), { area: 'tls', kind: 'certificate' });
  assert.deepEqual(fileField('ha.fence.credentials_file'), { area: 'ha', kind: 'secret' });
  assert.equal(fileField('trunks[].host'), null);
});

test('the name a file is put under: the one the field already has, else the chosen file made safe, with the right ending', () => {
  const cert = { area: 'tls', kind: 'certificate' }, key = { area: 'tls', kind: 'key' }, sec = { area: 'ha', kind: 'secret' };
  assert.deepEqual(uploadTarget(cert, '/etc/osbc/tls/sbc.pem', 'new.crt'), { area: 'tls', name: 'sbc.pem', path: '/etc/osbc/tls/sbc.pem' });
  assert.equal(uploadTarget(cert, '', 'My Cert (1).pem').name, 'My_Cert__1_.pem');
  assert.equal(uploadTarget(cert, '', 'bundle').name, 'bundle.pem');
  assert.equal(uploadTarget(cert, '', 'a.crt').name, 'a.crt');
  assert.equal(uploadTarget(key, '', 'server.pem').name, 'server.key');
  assert.equal(uploadTarget(key, '/etc/osbc/tls/x.key', 'y.key').path, '/etc/osbc/tls/x.key');
  assert.equal(uploadTarget(key, '/elsewhere/x.key', 'y.key').path, '/etc/osbc/tls/y.key', 'a value outside the folder is not kept');
  assert.equal(uploadTarget(sec, '', 'fence.cred').path, '/etc/osbc-ha/fence.cred');
  assert.equal(uploadTarget(sec, '', 'bmc password.txt').name, 'bmc_password.txt.cred');
  assert.equal(uploadTarget(sec, '/etc/osbc-ha/key', 'key').name, 'key.cred', 'the key of the pair is never a credential');
  assert.equal(uploadTarget(cert, '', '../../etc/passwd').name, 'passwd.pem');
  assert.equal(uploadTarget(cert, '', '.hidden').name, 'hidden.pem');
  assert.equal(uploadTarget(cert, '', '').name, 'certificate.pem');
});

test('what the page says after an upload: in place, or waiting for the other file of the pair', () => {
  assert.equal(uploadedText('/etc/osbc/tls/s.crt', { waiting: false }).kind, 'good');
  assert.equal(uploadedText('/etc/osbc/tls/s.crt', null).kind, 'good');
  const w = uploadedText('/etc/osbc/tls/s.crt', { waiting: true, waits_for: ['s.key'] });
  assert.equal(w.kind, 'warn');
  assert.match(w.text, /not in use yet\. Upload s\.key too/);
});

test('what the page says about a certificate and its end date', () => {
  const day = 86400000, now = Date.parse('2026-12-21T00:00:00Z');
  const c = n => ({ not_after: new Date(now + n * day).toISOString(), subject: 'sbc' });
  assert.deepEqual(certStatus(c(90), now), { level: 'ok', text: 'valid until 2027-03-21 (in 90 days)' });
  assert.equal(certStatus(c(20), now).level, 'warn');
  assert.match(certStatus(c(20), now).text, /expires in 20 days/);
  assert.equal(certStatus(c(-3), now).level, 'bad');
  assert.match(certStatus(c(-3), now).text, /EXPIRED 3 days ago/);
  assert.equal(certStatus(c(0.5), now).level, 'warn');
  assert.deepEqual(certStatus({ kind: 'certificate' }, now), { level: 'warn', text: 'the file is not a certificate this page can read' });
  assert.equal(certStatus(null, now), null);
});

test('fields that depend on the kind of link, and the one that is not asked', () => {
  assert.equal(hiddenField('interfaces[].mac'), true);
  assert.equal(hiddenField('interfaces[].name'), false);
  assert.equal(fieldVisible('interfaces[].parent', { kind: 'vlan' }), true);
  assert.equal(fieldVisible('interfaces[].parent', { kind: 'ethernet' }), false);
  assert.equal(fieldVisible('interfaces[].vlan_id', { kind: 'vlan' }), true);
  assert.equal(fieldVisible('interfaces[].members', { kind: 'bond' }), true);
  assert.equal(fieldVisible('interfaces[].bond_mode', { kind: 'vlan' }), false);
  assert.equal(fieldVisible('interfaces[].name', { kind: 'vlan' }), true);
  assert.equal(fieldVisible('trunks[].host', {}), true);
});

test('the names a VLAN may run on: the other links that are not VLANs', () => {
  const ifs = [{ name: 'eth0', kind: 'ethernet' }, { name: 'bond0', kind: 'bond' }, { name: 'eth0.100', kind: 'vlan' }, { name: '' }, null];
  assert.deepEqual(parentChoices(ifs, 'eth0.100'), ['eth0', 'bond0']);
  assert.deepEqual(parentChoices(undefined, ''), []);
});

test('the names of NICs to choose from', () => {
  const host = [{ name: 'eth1', kind: 'ethernet' }, { name: 'eth0', kind: 'ethernet' }, { name: 'bond0', kind: 'bond' }];
  assert.deepEqual(nicChoices(host, 'eth7'), ['eth0', 'eth1', 'eth7'], 'a name already in the configuration stays');
  assert.deepEqual(nicChoices(host, 'eth0'), ['eth0', 'eth1']);
  assert.deepEqual(nicChoices(null, 'eth0'), ['eth0']);
});

test('the channel types and what each takes', () => {
  assert.deepEqual(CHANNEL_TYPES.map(t => t.id), ['otlp', 'influxdb', 'syslog', 'webhook', 'snmpv3']);
  const keys = id => channelFields(id).map(f => f.key);
  assert.deepEqual(keys('otlp'), ['url', 'bearer_file', 'server_name', 'ca_file', 'cert_file', 'key_file', 'metrics_every_seconds']);
  assert.ok(keys('snmpv3').includes('auth_password_file') && !keys('snmpv3').includes('url'));
  assert.deepEqual(channelFields('nope'), []);
  for (const t of CHANNEL_TYPES) for (const f of channelFields(t.id)) assert.ok(f.help && f.help.length > 20, `${t.id}.${f.key} has help`);
});

test('a new channel is named so that it is unique, and a channel is cleaned of what its type does not take', () => {
  assert.equal(newChannel('otlp', []).name, 'otlp');
  assert.equal(newChannel('otlp', [{ name: 'otlp' }, { name: 'otlp2' }]).name, 'otlp3');
  assert.deepEqual(newChannel('syslog', []), { name: 'syslog', type: 'syslog' });
  const dirty = { name: 'g', type: 'otlp', url: ' https://o.example.org ', bearer_file: '', addr: 'x:1', metrics_every_seconds: '60', min_severity: '', heartbeat_seconds: null };
  assert.deepEqual(cleanChannel(dirty), { name: 'g', type: 'otlp', url: 'https://o.example.org', metrics_every_seconds: 60 });
  assert.deepEqual(cleanChannel({ name: 'g', type: 'snmpv3', addr: 'a:162', priv: 'none', min_severity: 'major' }), { name: 'g', type: 'snmpv3', addr: 'a:162', priv: 'none', min_severity: 'major' });
});

test('the file a channel field uploads goes under a name made from the channel and the field', () => {
  assert.equal(channelFileName('grafana', 'bearer_file'), 'grafana-bearer');
  assert.equal(channelFileName('grafana', 'ca_file'), 'grafana-ca.pem');
  assert.equal(channelFileName('grafana', 'cert_file'), 'grafana-cert.pem');
  assert.equal(channelFileName('grafana', 'key_file'), 'grafana-key.key');
  assert.equal(channelFileName('a-b_c', 'auth_password_file'), 'a-b_c-auth_password');
  const t = uploadTarget({ area: 'channels', kind: 'secret' }, '', 'whatever.txt', 'grafana-bearer');
  assert.deepEqual(t, { area: 'channels', name: 'grafana-bearer', path: '/etc/osbc-api/grafana-bearer' });
  assert.equal(uploadTarget({ area: 'channels', kind: 'secret' }, '/etc/osbc-api/old', 'x', 'grafana-bearer').path, '/etc/osbc-api/old');
  assert.equal(uploadTarget({ area: 'channels', kind: 'certificate' }, '', 'x.crt', 'g-ca.pem').name, 'g-ca.pem');
  // the service's own files are never the target: the host refuses them
  assert.equal(uploadTarget({ area: 'channels', kind: 'certificate' }, '/etc/osbc-api/api.crt', 'x.crt', 'g-ca.pem').name, 'g-ca.pem');
  assert.equal(uploadTarget({ area: 'channels', kind: 'certificate' }, '', 'API.crt').name, 'channel-API.crt');
  assert.equal(uploadTarget({ area: 'channels', kind: 'key' }, '', 'api.pem').name, 'channel-api.key');
  assert.equal(uploadTarget({ area: 'channels', kind: 'secret' }, '', 'osbc-api.conf').name, 'channel-osbc-api.conf');
});

test('what the page can say about the files of a channel', () => {
  assert.equal(channelFileState('/etc/osbc-api/g-bearer', 'secret', new Map([['/etc/osbc-api/g-bearer', { size: 12 }]])).level, 'ok');
  assert.equal(channelFileState('/etc/osbc-api/g-bearer', 'secret', new Map()).level, 'warn');
  assert.equal(channelFileState('', 'secret', new Map()), null);
  assert.equal(channelFileState('/etc/x', 'secret', null), null);
});

// ---- the pair: strip, panel, events

const HA = (over = {}) => ({ configured: true, role: 'active', node_id: 2, term: 3, this_node: { taking_calls: 'yes', quiesced: false }, peer: { address: '10.0.0.2', state: 'online', paths: [{ name: 'link', up: true, last_heard_ms: 120 }, { name: 'second', up: true, last_heard_ms: 300 }], role: 'standby', taking_calls: 'yes', quiesced: false }, vips: ['10.0.0.10'], management_vip: '10.0.0.11', holds_vips: true, fence: { configured: true, method: 'redfish' }, on_fence_failure: 'hold', switchover: { state: 'idle' }, last_change: { time: '2026-12-21T07:05:09Z', reason: 'switchover asked by alice' }, ...over });

test('the state of the peer is a level, and an unknown state is never ok', () => {
  assert.equal(peerStateLevel('online'), 'ok');
  assert.equal(peerStateLevel('degraded'), 'warn');
  assert.equal(peerStateLevel('offline'), 'bad');
  for (const x of ['unknown', '', undefined, null, 5, 'x<b>']) assert.equal(peerStateLevel(x), 'unknown');
});

test('an age is said in plain units, and one that is not known is said so', () => {
  assert.equal(ageText(120), '120 ms ago');
  assert.equal(ageText(4200), '4.2 s ago');
  assert.equal(ageText(125000), '2 min ago');
  for (const x of [undefined, null, -1, 1.5, 'x', NaN]) assert.equal(ageText(x), 'age not known');
});

test('the strip of the header says the place in the pair, and a single node says so', () => {
  const s = pairStrip(HA(), '10.0.0.1:8443');
  assert.equal(s.mode, 'pair');
  assert.equal(s.text, 'Node 2 of 2 · ACTIVE (term 3) · peer: standby, online');
  assert.equal(s.where, 'connected to 10.0.0.1:8443');
  assert.equal(s.level, 'ok');
  assert.deepEqual(s.flags, []);
  assert.equal(pairStrip({ configured: false }, 'h').text, 'Single node');
  assert.equal(pairStrip({ configured: false }, 'h').mode, 'single');
  assert.equal(pairStrip(null, 'h').mode, 'unknown');
  assert.equal(pairStrip(undefined, 'h').level, 'unknown');
  assert.equal(pairStrip(undefined, 'h').text, 'Pair state not known');
});

test('the strip turns amber or red, and says why in words', () => {
  const lv = (over, o) => pairStrip(HA(over), 'h', o);
  assert.equal(lv({ peer: { ...HA().peer, state: 'offline' } }).level, 'bad');
  assert.ok(lv({ peer: { ...HA().peer, state: 'offline' } }).flags.some(f => /peer offline/i.test(f.text)));
  assert.equal(lv({ peer: { ...HA().peer, state: 'degraded' } }).level, 'warn');
  assert.ok(lv({ this_node: { taking_calls: 'no', quiesced: true } }).flags.some(f => /quiesced/i.test(f.text)));
  assert.equal(lv({ this_node: { taking_calls: 'no', quiesced: true } }).level, 'warn');
  assert.ok(lv({ switchover: { state: 'in_progress' } }).flags.some(f => /switchover in progress/i.test(f.text)));
  assert.equal(lv({ switchover: { state: 'failed' } }).level, 'bad');
  assert.ok(lv({ fence: { configured: false } }).flags.some(f => /no fence/i.test(f.text)));
  assert.equal(lv({ fence: { configured: false } }).level, 'warn');
  assert.deepEqual(lv({ fence: undefined }).flags, [], 'a fence that is not reported is not said to be missing');
  assert.equal(lv({ peer: { ...HA().peer, role: 'active' } }).level, 'bad', 'two active nodes');
  assert.ok(lv({ peer: { ...HA().peer, role: 'active' } }).flags.some(f => /both/i.test(f.text)));
  assert.equal(lv({ role: 'standby', peer: { ...HA().peer, role: 'active' } }).text, 'Node 2 of 2 · STANDBY (term 3) · peer: active, online');
});

test('what the service did not say is not invented in the strip', () => {
  const s = pairStrip({ configured: true }, 'h');
  assert.equal(s.text, 'This node · ROLE UNKNOWN · peer: unknown, unknown');
  assert.equal(s.level, 'warn');
  const e = pairStrip({ configured: true, role: '<img onerror=x>', node_id: 'x', term: -1 }, 'a<b>');
  assert.ok(!/[<>]/.test(e.text + e.where), 'no markup characters survive');
  assert.equal(pairStrip(HA(), '').where, '');
});

test('the lines of the pair panel give both nodes side by side, and say when a number is not shown', () => {
  const n = nodeLines(HA(), 7);
  assert.equal(n.mine.title, 'This node');
  assert.equal(n.peer.title, 'Peer');
  const row = (side, label) => n[side].rows.find(r => r.label === label);
  assert.equal(row('mine', 'Role').value, 'ACTIVE');
  assert.equal(row('mine', 'Takes new calls').value, 'yes');
  assert.equal(row('mine', 'Calls up').value, '7');
  assert.equal(row('peer', 'Calls up').value, 'not shown for the peer');
  assert.equal(row('peer', 'Role').value, 'STANDBY');
  assert.equal(row('peer', 'State').value, 'online');
  assert.equal(row('peer', 'Address').value, '10.0.0.2');
  assert.equal(row('mine', 'Quiesced').value, 'no');
  assert.equal(row('peer', 'Heartbeat link').value, 'up, last heard 120 ms ago');
  assert.equal(row('peer', 'Heartbeat second').value, 'up, last heard 300 ms ago');
  assert.equal(row('mine', 'Holds the service address').value, 'yes');
  assert.equal(row('peer', 'Holds the service address').value, 'no');
  assert.deepEqual(n.vips, { service: ['10.0.0.10'], management: '10.0.0.11' });
  assert.equal(n.term, '3');
  assert.match(n.lastChange, /2026-12-21 07:05:09 UTC.*switchover asked by alice/);
  assert.match(n.fence, /redfish/);
  assert.equal(n.banner, null);
});

test('the pair panel says in plain words what happens without a fence', () => {
  assert.match(nodeLines(HA({ fence: { configured: false }, on_fence_failure: 'hold' }), 0).fence, /no fence.*standby will hold/i);
  assert.match(nodeLines(HA({ fence: { configured: false }, on_fence_failure: 'promote' }), 0).fence, /no fence.*standby will promote/i);
  assert.match(nodeLines(HA({ fence: { configured: false }, on_fence_failure: undefined }), 0).fence, /no fence/i);
  assert.equal(nodeLines(HA({ fence: undefined }), 0).fence, 'fence: not reported');
});

test('a switchover in progress or failed is a banner, and a peer that was not heard from is shown', () => {
  assert.equal(nodeLines(HA({ switchover: { state: 'in_progress', since: '2026-12-21T07:06:00Z' } }), 1).banner.level, 'warn');
  assert.match(nodeLines(HA({ switchover: { state: 'in_progress' } }), 1).banner.text, /switchover in progress/i);
  assert.equal(nodeLines(HA({ switchover: { state: 'failed' } }), 1).banner.level, 'bad');
  const off = nodeLines(HA({ peer: { address: '10.0.0.2', state: 'offline', paths: [{ name: 'link', up: false, last_heard_ms: 65000 }] } }), 1);
  assert.equal(off.peer.rows.find(r => r.label === 'Heartbeat link').value, 'down, last heard 1 min ago');
  assert.equal(off.peer.rows.find(r => r.label === 'Heartbeat link').level, 'bad');
  assert.equal(off.peer.rows.find(r => r.label === 'Role').value, 'UNKNOWN');
  const nul = nodeLines(null, null);
  assert.equal(nul.mine.rows.find(r => r.label === 'Calls up').value, 'not known');
});

test('a path whose addresses were never heard is named, and so is what follows from it', () => {
  const paths = [{ name: 'link', up: false, unproven: true }, { name: 'second', up: true, last_heard_ms: 300 }];
  const n = nodeLines(HA({ role: 'standby', peer: { state: 'degraded', role: 'active', paths } }), 0);
  const row = l => n.peer.rows.find(r => r.label === l);
  assert.match(row('Heartbeat link').value, /not heard yet on the addresses set now/);
  assert.equal(row('Heartbeat link').level, 'bad');
  assert.equal(row('Heartbeat second').value, 'up, last heard 300 ms ago');
  assert.equal(n.banner.level, 'warn');
  for (const w of [/the HA link/, /on both nodes/, /by hand/]) assert.match(n.banner.text, w);
  assert.doesNotMatch(n.banner.text, /second path/);
  // a switchover is said first, and nothing is said when all is proven or an older service does not know
  assert.match(nodeLines(HA({ switchover: { state: 'failed' }, peer: { paths } }), 0).banner.text, /Switchover failed/);
  assert.equal(nodeLines(HA(), 0).banner, null);
  const tk = takeoverPlan(HA({ role: 'standby', takeover: { state: 'offered' }, peer: { state: 'offline', paths: [{ name: 'link', unproven: true }, { name: 'second', unproven: true }] } }));
  assert.match(tk.intro, /not heard .* on the addresses set now for the HA link and the second path/);
  assert.doesNotMatch(takeoverPlan(HA({ role: 'standby', takeover: { state: 'offered' } })).intro, /addresses/);
});

test('the holder of the addresses is not guessed for the peer', () => {
  const n = nodeLines(HA({ holds_vips: false }), 0);
  assert.equal(n.mine.rows.find(r => r.label === 'Holds the service address').value, 'no');
  assert.equal(n.peer.rows.find(r => r.label === 'Holds the service address').value, 'not shown for the peer');
  assert.equal(nodeLines(HA({ holds_vips: undefined }), 0).mine.rows.find(r => r.label === 'Holds the service address').value, 'not known');
});

test('events between two polls are said in words', () => {
  const t = (a, b) => pairEvents(a, b).map(e => e.text);
  const o = (ha, x = {}) => ({ ha, calls: 3, taking_calls: 'yes', ...x });
  assert.deepEqual(t(null, o(HA())), [], 'the first poll has nothing to compare to');
  assert.deepEqual(t(o(HA()), o(HA())), []);
  assert.deepEqual(t(o(HA({ role: 'standby', term: 3 })), o(HA({ role: 'active', term: 4 }))), ['Node 2 became active (term 4)']);
  assert.deepEqual(t(o(HA({ role: 'active' })), o(HA({ role: 'standby', term: 4 }))), ['Node 2 became standby (term 4)']);
  const peerOff = o(HA({ peer: { ...HA().peer, state: 'offline' } }));
  assert.deepEqual(t(o(HA()), peerOff), ['Peer went offline']);
  assert.deepEqual(t(peerOff, o(HA())), ['Peer is back online']);
  assert.ok(pairEvents(o(HA()), peerOff)[0].level === 'bad');
  assert.deepEqual(t(o(HA({ peer: { ...HA().peer, role: 'standby' } })), o(HA({ peer: { ...HA().peer, role: 'active' } }))), ['Peer became active']);
  assert.deepEqual(t(o(HA()), o(HA({ switchover: { state: 'in_progress' } }))), ['Switchover in progress']);
  assert.deepEqual(t(o(HA({ switchover: { state: 'in_progress' } })), o(HA({ switchover: { state: 'idle' } }))), ['Switchover finished']);
  assert.deepEqual(t(o(HA({ switchover: { state: 'in_progress' } })), o(HA({ switchover: { state: 'failed' } }))), ['Switchover failed']);
  assert.deepEqual(t(o(HA({ peer: { ...HA().peer, paths: [{ name: 'link', up: true }] } })), o(HA({ peer: { ...HA().peer, paths: [{ name: 'link', up: false }] } }))), ['Heartbeat path link is down']);
  assert.deepEqual(t(o(HA({ peer: { ...HA().peer, quiesced: false } })), o(HA({ peer: { ...HA().peer, quiesced: true } }))), ['Peer is quiesced: it refuses new calls']);
});

test('a quiesce is told when it starts, drains and ends', () => {
  const q = (calls, quiesced = true) => ({ ha: HA({ this_node: { taking_calls: quiesced ? 'no' : 'yes', quiesced } }), calls, taking_calls: quiesced ? 'no' : 'yes', refusing_code: quiesced ? 503 : undefined, drained: quiesced ? calls === 0 : undefined });
  const t = (a, b) => pairEvents(a, b).map(e => e.text);
  assert.deepEqual(t(q(3, false), q(3)), ['This node is quiesced: it refuses new calls with 503, 3 calls still up']);
  assert.deepEqual(t(q(3), q(0)), ['Draining finished: no calls are up']);
  assert.deepEqual(t(q(3), { ...q(0), drained: false }), [], 'a call is still being set up');
  assert.deepEqual(t(q(0), q(0, false)), ['This node takes new calls again']);
  assert.deepEqual(t(q(3), q(2)), [], 'a count that moves is not an event');
  assert.deepEqual(pairEvents({ calls: 1, taking_calls: 'yes' }, { calls: 1, taking_calls: 'no', refusing_code: 503 }).map(e => e.text), ['This node is quiesced: it refuses new calls with 503, 1 call still up'], 'no pair needed');
});

test('the quiesce status is read from the overview and the maintenance report', () => {
  assert.deepEqual(quiesceStatus({ calls: 4, taking_calls: 'no', refusing_code: 503 }, null), { kind: 'draining', code: 503, calls: 4, text: 'QUIESCED: refusing new calls with 503. 4 calls are still up and drain; they are not cut.' });
  assert.equal(quiesceStatus({ calls: 0, taking_calls: 'no', refusing_code: 486, drained: true }, null).kind, 'drained');
  assert.match(quiesceStatus({ calls: 0, taking_calls: 'no', refusing_code: 486, drained: true }, null).text, /Drained.*no calls are up/);
  for (const drained of [false, undefined, 'yes']) { // no call is counted, and the service does not say it is drained: a call may be being set up
    const q = quiesceStatus({ calls: 0, taking_calls: 'no', refusing_code: 503, drained }, null);
    assert.equal(q.kind, 'draining');
    assert.match(q.text, /not drained yet/);
  }
  assert.equal(quiesceStatus({ calls: 0, taking_calls: 'no', refusing_code: 503 }, { state: 'drained', code: 503 }).kind, 'drained', 'the maintenance report says so');
  assert.equal(quiesceStatus({ calls: 1, taking_calls: 'yes' }, null).kind, 'off');
  assert.equal(quiesceStatus({ calls: 1, taking_calls: 'yes' }, { state: 'quiescing', code: 503 }).kind, 'draining', 'the maintenance report counts');
  assert.equal(quiesceStatus({ taking_calls: 'no', refusing_code: 503 }, null).kind, 'quiesced', 'calls not known');
  assert.equal(quiesceStatus({ taking_calls: 'no' }, null).kind, 'off', 'refusing for another reason is not a quiesce');
  assert.equal(quiesceStatus(null, null).kind, 'unknown');
  assert.equal(quiesceStatus({ ha: { this_node: { quiesced: true } }, calls: 2 }, null).kind, 'draining');
});

test('a standby that takes no calls is as it should be, and an active node that takes none is not', () => {
  const sb = HA({ role: 'standby', this_node: { taking_calls: 'no', quiesced: false }, peer: { ...HA().peer, role: 'active' } });
  assert.equal(pairStrip(sb, 'h').level, 'ok');
  assert.deepEqual(pairStrip(sb, 'h').flags, []);
  assert.equal(nodeLines(sb, 0).mine.rows.find(r => r.label === 'Takes new calls').level, 'none');
  assert.equal(nodeLines(sb, 3).mine.rows.find(r => r.label === 'Calls up').value, "3 (copies of the active node's)", 'the calls of a pair are not counted twice');
  assert.equal(nodeLines(HA({ this_node: { taking_calls: 'no', quiesced: false } }), 0).mine.rows.find(r => r.label === 'Takes new calls').level, 'warn');
  assert.ok(pairStrip(HA({ this_node: { taking_calls: 'no', quiesced: false } }), 'h').flags.some(f => /not taking/.test(f.text)));
  const eo = HA({ this_node: { taking_calls: 'emergency_only', quiesced: false } });
  assert.ok(pairStrip(eo, 'h').flags.some(f => /emergency calls only/.test(f.text)));
  assert.deepEqual(nodeLines(eo, 0).mine.rows.find(r => r.label === 'Takes new calls'), { label: 'Takes new calls', value: 'emergency calls only', level: 'warn' });
});

test('hostile values from the service do not throw or flood', () => {
  const bad = JSON.parse('{"toString":1}');
  assert.equal(plain(bad), '');
  assert.doesNotThrow(() => nodeLines(HA({ fence: { configured: true, method: bad }, last_change: { time: 'x', reason: bad }, peer: { ...HA().peer, address: bad, paths: [{ name: bad, up: true }] } }), 1));
  const many = Array.from({ length: 10000 }, (_, i) => ({ name: `p${i}`, up: true, last_heard_ms: 1 }));
  const n = nodeLines(HA({ vips: many.map(p => p.name), peer: { ...HA().peer, paths: many } }), 1);
  assert.ok(n.peer.rows.length <= 20);
  assert.ok(n.vips.service.length <= 9);
  const down = many.map(p => ({ ...p, up: false }));
  assert.ok(pairEvents({ ha: HA({ peer: { ...HA().peer, paths: many } }) }, { ha: HA({ peer: { ...HA().peer, paths: down } }) }).length <= 8); // and the page says at most 4 of them
});

test('the fence form shows per method only the fields that apply', () => {
  const shown = m => ['address', 'port', 'user', 'credentials_file', 'system_guid', 'cipher_suite', 'system_id', 'system_uuid', 'ca_file', 'node', 'vmid'].filter(f => fieldVisible(`ha.fence.${f}`, { method: m }));
  assert.deepEqual(shown('ipmi'), ['address', 'user', 'credentials_file', 'system_guid', 'cipher_suite']);
  assert.deepEqual(shown('redfish'), ['address', 'port', 'user', 'credentials_file', 'system_id', 'system_uuid', 'ca_file']);
  assert.deepEqual(shown('proxmox'), ['address', 'port', 'user', 'credentials_file', 'system_uuid', 'ca_file', 'node', 'vmid']);
  assert.deepEqual(shown(undefined), shown('ipmi'), 'no method yet is the first one, ipmi');
  assert.deepEqual(shown(''), shown('ipmi'));
  assert.equal(fieldVisible('ha.fence.method', { method: 'redfish' }), true, 'the method itself is always asked');
  assert.equal(fieldVisible('ha.fence.future_field', { method: 'redfish' }), true, 'a field this table does not know is not hidden');
  assert.deepEqual(shown('something-new'), ['address', 'port', 'user', 'credentials_file', 'system_guid', 'cipher_suite', 'system_id', 'system_uuid', 'ca_file', 'node', 'vmid'], 'an unknown method hides nothing');
  assert.equal(fieldVisible('ha.on_fence_failure', { method: 'ipmi' }), true);
  assert.deepEqual(FENCE_METHODS, ['ipmi', 'redfish', 'proxmox']);
  assert.deepEqual(fenceKeys('proxmox'), ['address', 'port', 'node', 'vmid', 'user', 'credentials_file', 'ca_file', 'system_uuid']);
  assert.equal(fenceKeys('nope'), null);
});

test('changing the method drops the fields of the old one, and keeps the ones both use', () => {
  const f = { method: 'redfish', address: '10.0.0.5', port: 8443, user: 'fence', credentials_file: '/etc/osbc-ha/f.cred', system_id: '1', system_uuid: 'u', ca_file: '/etc/osbc-ha/ca.pem' };
  assert.deepEqual(pruneFence({ ...f, method: 'ipmi' }), { method: 'ipmi', address: '10.0.0.5', user: 'fence', credentials_file: '/etc/osbc-ha/f.cred' });
  assert.deepEqual(pruneFence({ method: 'redfish', system_guid: 'g', cipher_suite: 3, address: 'a' }), { method: 'redfish', address: 'a' });
  assert.deepEqual(pruneFence({ method: 'weird', x: 1 }), { method: 'weird', x: 1 });
  assert.equal(pruneFence(null), null);
});

test('this node\'s own identity: the BMC GUID for ipmi, the system UUID for redfish and proxmox', () => {
  assert.equal(hostIdentity('ipmi').path, '/v1/host/bmc-guid');
  assert.equal(hostIdentity('ipmi').field, 'guid');
  assert.equal(hostIdentity(undefined).path, '/v1/host/bmc-guid');
  assert.equal(hostIdentity('redfish').path, '/v1/host/system-uuid');
  assert.equal(hostIdentity('redfish').field, 'uuid');
  assert.equal(hostIdentity('proxmox').path, '/v1/host/system-uuid');
  assert.match(hostIdentity('redfish').button, /system UUID/);
  assert.match(hostIdentity('proxmox').help, /OTHER node/);
  assert.match(hostIdentity('proxmox').help, /smbios1/);
  assert.match(hostIdentity('redfish').help, /system_uuid/);
  assert.match(hostIdentity('ipmi').button, /BMC GUID/);
  assert.equal(hostIdentity('nope'), null);
});

test('every configuration field that names a file has an upload target', () => {
  assert.deepEqual(fileField('capture.feeds[].auth_key_file'), { area: 'capture', kind: 'secret' });
  assert.deepEqual(fileField('snmp.users[].auth_password_file'), { area: 'snmp', kind: 'secret' });
  assert.deepEqual(fileField('snmp.users[].priv_password_file'), { area: 'snmp', kind: 'secret' });
  assert.deepEqual(fileField('ha.fence.ca_file'), { area: 'ha', kind: 'certificate' });
  assert.deepEqual(fileField('sso.oidc.client_secret_file'), { area: 'sso', kind: 'secret' });
  assert.deepEqual(fileField('sso.oidc.ca_file'), { area: 'sso', kind: 'certificate' });
  assert.deepEqual(fileField('sso.ldap.ca_file'), { area: 'sso', kind: 'certificate' });
  assert.deepEqual(fileField('sso.ldap.bind_password_file'), { area: 'sso', kind: 'secret' });
});

test('the name of a capture password, a CA of the fence and a single sign-on file', () => {
  const cap = { area: 'capture', kind: 'secret' }, ca = { area: 'ha', kind: 'certificate' }, ssoSec = { area: 'sso', kind: 'secret' }, ssoCa = { area: 'sso', kind: 'certificate' };
  assert.deepEqual(uploadTarget(cap, '', 'homer.txt'), { area: 'capture', name: 'homer.txt.secret', path: '/etc/osbc-capture/homer.txt.secret' });
  assert.equal(uploadTarget(cap, '', 'ops.secret').name, 'ops.secret');
  assert.deepEqual(uploadTarget({ area: 'snmp', kind: 'secret' }, '', 'nms auth.txt'), { area: 'snmp', name: 'nms_auth.txt.secret', path: '/etc/osbc-snmp-keys/nms_auth.txt.secret' });
  assert.equal(uploadTarget(cap, '/etc/osbc-capture/ops.secret', 'other').path, '/etc/osbc-capture/ops.secret');
  assert.equal(uploadTarget(cap, '/etc/osbc-capture/ops.txt', 'other').name, 'other.secret', 'a name the helper would refuse is not kept');
  assert.equal(uploadTarget(cap, '', '../../x y').name, 'x_y.secret');
  assert.equal(uploadTarget(cap, '', '').name, 'receiver.secret');
  assert.ok(uploadTarget(cap, '', 'a'.repeat(200)).name.length <= 71);
  assert.equal(uploadTarget(ssoSec, '', 'client.pem').name, 'client', 'a secret is not named like a certificate');
  assert.equal(uploadTarget(ssoSec, '/etc/osbc-api/sso/old.crt', 'pw').name, 'pw');
  assert.equal(uploadTarget(ca, '', 'redfish ca.crt').name, 'redfish_ca.pem');
  assert.equal(uploadTarget(ca, '/etc/osbc-ha/ca.pem', 'x.pem').path, '/etc/osbc-ha/ca.pem');
  assert.equal(uploadTarget(ca, '/etc/osbc-ha/fence.cred', 'x.pem').name, 'x.pem', 'a credential is not kept as a CA');
  assert.equal(uploadTarget({ area: 'ha', kind: 'secret' }, '/etc/osbc-ha/ca.pem', 'f').name, 'f.cred');
  assert.equal(uploadTarget(ssoSec, '', 'client secret').path, '/etc/osbc-api/sso/client_secret');
  assert.equal(uploadTarget(ssoCa, '', 'idp').path, '/etc/osbc-api/sso/idp.pem');
  assert.equal(uploadTarget(ssoCa, '/etc/osbc-api/sso/idp-ca.crt', 'x').name, 'idp-ca.crt');
});

test('the path of a listed file is the folder of its area, whatever the area', () => {
  assert.equal(listedPath({ area: 'tls', name: 'a.pem' }), '/etc/osbc/tls/a.pem');
  assert.equal(listedPath({ area: 'ha', name: 'f.cred' }), '/etc/osbc-ha/f.cred');
  assert.equal(listedPath({ area: 'capture', name: 'ops.secret' }), '/etc/osbc-capture/ops.secret');
  assert.equal(listedPath({ area: 'sso', name: 'ca.pem' }), '/etc/osbc-api/sso/ca.pem');
  assert.equal(listedPath({ area: 'channels', name: 'tok' }), '/etc/osbc-api/tok');
  assert.equal(listedPath({ area: 'etc', name: 'x' }), null);
  assert.equal(listedPath({ area: 'toString', name: 'x' }), null);
  assert.equal(listedPath(null), null);
});

test('the switchover says which node it acts on and what will happen, from either node', () => {
  const act = switchoverPlan(HA({ role: 'active', node_id: 1 }));
  assert.equal(act.available, true);
  assert.equal(act.target, 'standby');
  assert.match(act.button, /Switch over to the standby/);
  assert.match(act.intro, /Node 1.*active/);
  assert.match(act.confirm, /Node 2/);
  const sb = switchoverPlan(HA({ role: 'standby', node_id: 1 }));
  assert.equal(sb.available, true);
  assert.equal(sb.target, 'active');
  assert.match(sb.button, /hand the active role to this node/i);
  assert.match(sb.confirm, /Make Node 1 the active node/);
  assert.match(sb.confirm, /Node 2.*standby/);
  assert.equal(switchoverPlan({ configured: false }).available, false);
  assert.equal(switchoverPlan(undefined).available, false);
  for (const role of ['promoting', 'unknown']) assert.equal(switchoverPlan(HA({ role })).available, false, role);
});

test('the result of a switchover is read from the overview, not from the alarms', () => {
  const o = ha => ({ ha });
  const sb = switchoverPlan(HA({ role: 'standby', node_id: 1 }));
  assert.equal(switchoverProgress(sb, o(HA({ role: 'standby', node_id: 1 }))).done, false);
  const done = switchoverProgress(sb, o(HA({ role: 'active', node_id: 1 })));
  assert.equal(done.done, true);
  assert.equal(done.level, 'good');
  assert.match(done.text, /Node 1 is now the active node/);
  const act = switchoverPlan(HA({ role: 'active', node_id: 1 }));
  assert.match(switchoverProgress(act, o(HA({ role: 'standby', node_id: 1 }))).text, /Node 1 is now the standby/);
  const failed = switchoverProgress(act, o(HA({ role: 'active', node_id: 1, switchover: { state: 'failed' } })));
  assert.equal(failed.done, true);
  assert.equal(failed.level, 'error');
  assert.equal(switchoverProgress(act, null).done, false);
  assert.equal(switchoverProgress(act, o(HA({ role: 'active', node_id: 1, switchover: { state: 'in_progress' } }))).done, false);
});

test('taking over by hand is offered only on a node that waits for a person, and says what a wrong statement does', () => {
  assert.equal(TAKEOVER_PHRASE, 'THE OTHER NODE IS POWERED OFF');
  for (const none of [undefined, null, { configured: false }, HA(), HA({ role: 'standby' }), HA({ role: 'active', takeover: { state: 'offered' } })]) assert.equal(takeoverPlan(none), null);
  const p = takeoverPlan(HA({ role: 'standby', node_id: 2, takeover: { state: 'offered' } }));
  assert.match(p.intro, /Node 1 is silent.*power it off.*make Node 2 the active node/);
  assert.match(p.warning, /two nodes are active.*911/);
  assert.equal(p.last, '');
  assert.equal(p.running, false);
  assert.equal(takeoverPlan(HA({ role: 'promoting', takeover: { state: 'in_progress' } })).running, true);
  assert.match(takeoverPlan(HA({ role: 'standby', takeover: { state: 'failed', reason: 'node 1 was heard' } })).last, /did not happen: node 1 was heard/);
  assert.ok(pairStrip(HA({ role: 'standby', takeover: { state: 'offered' } }), 'x').flags.some(f => /by hand/.test(f.text) && f.level === 'bad'));

  const o = ha => ({ ha });
  assert.equal(takeoverProgress(p, null).done, false);
  assert.equal(takeoverProgress(p, o(HA({ role: 'standby', takeover: { state: 'in_progress' } }))).done, false);
  const done = takeoverProgress(p, o(HA({ role: 'active', node_id: 2 })));
  assert.equal(done.level, 'good');
  assert.match(done.text, /Node 2 is the active node now.*Node 1/);
  const no = takeoverProgress(p, o(HA({ role: 'standby', takeover: { state: 'failed', reason: 'node 1 was heard' } })));
  assert.equal(no.level, 'error');
  assert.match(no.text, /did not take over: node 1 was heard/);
  // the end of an earlier one is not the end of this one
  const failed = since => o(HA({ role: 'standby', takeover: { state: 'failed', since, reason: 'x' } }));
  const before = takeoverFailedAt(failed('2026-12-23T10:00:00Z'));
  assert.equal(takeoverProgress(p, failed('2026-12-23T10:00:00Z'), before).done, false);
  assert.equal(takeoverProgress(p, failed('2026-12-23T10:05:00Z'), before).done, true);
  assert.equal(takeoverFailedAt(o(HA({ takeover: { state: 'offered' } }))), null);
  assert.equal(takeoverFailedAt(null), null);
});

test('maintenance says what a quiesce can do on each node of a pair', () => {
  assert.equal(quiesceHelp(undefined).kind, 'none');
  assert.equal(quiesceHelp({ configured: false }).kind, 'none');
  const a = quiesceHelp(HA({ role: 'active', node_id: 1 }));
  assert.equal(a.kind, 'active');
  assert.match(a.text, /quiesce the standby \(Node 2\) from here/);
  assert.doesNotMatch(a.text, /Switch over, then/);
  const s = quiesceHelp(HA({ role: 'standby', node_id: 1 }));
  assert.equal(s.kind, 'standby');
  assert.match(s.text, /this standby/);
  assert.match(s.text, /Node 2/);
});

test('the active node of a pair can ask for its standby to be quiesced or resumed, and says why when it cannot', () => {
  assert.equal(peerQuiescePlan(undefined).available, false);
  assert.equal(peerQuiescePlan({ configured: false }).available, false);
  assert.equal(peerQuiescePlan(HA({ role: 'standby' })).available, false); // only the active node asks
  assert.equal(peerQuiescePlan(HA({ role: 'unknown' })).available, false);
  const ok = peerQuiescePlan(HA({ role: 'active', node_id: 2 }));
  assert.equal(ok.available, true);
  assert.equal(ok.canQuiesce, true);
  assert.equal(ok.quiesced, false);
  assert.match(ok.text, /Node 1/);
  const q = peerQuiescePlan(HA({ role: 'active', node_id: 2, peer: { ...HA().peer, quiesced: true, taking_calls: 'no' } }));
  assert.equal(q.quiesced, true);
  assert.equal(q.canQuiesce, false); // already quiesced: the answer code is changed by quiescing again
  assert.match(q.text, /is quiesced/);
  const off = peerQuiescePlan(HA({ role: 'active', node_id: 2, peer: { ...HA().peer, state: 'offline' } }));
  assert.equal(off.canQuiesce, false);
  assert.equal(off.canResume, false);
  assert.match(off.text, /not online/);
  const notStandby = peerQuiescePlan(HA({ role: 'active', node_id: 2, peer: { ...HA().peer, role: 'active' } }));
  assert.equal(notStandby.canQuiesce, false);
  assert.match(notStandby.text, /not the standby/);
  const bad = peerQuiescePlan(HA({ role: 'active', node_id: 2, peer: { state: '<script>', role: '<b>' } }));
  assert.equal(bad.canQuiesce, false);
  assert.doesNotMatch(bad.text, /[<>]/);
});

test('the recordings page of a standby says where the calls are, and an active node says nothing extra', () => {
  const p = recordingsPlace(HA({ role: 'standby', node_id: 1, management_vip: '10.0.0.11/24' }));
  assert.match(p.text, /This node is the standby; calls and recordings are on Node 2 \(10\.0\.0\.11\)/);
  assert.equal(p.address, '10.0.0.11');
  const q = recordingsPlace(HA({ role: 'standby', node_id: 1, management_vip: undefined }));
  assert.equal(q.address, '10.0.0.2');
  const bad = recordingsPlace(HA({ role: 'standby', node_id: 1, management_vip: '<script>', peer: { address: '' } }));
  assert.equal(bad.address, null);
  assert.match(bad.text, /standby/);
  assert.equal(recordingsPlace(HA({ role: 'active' })), null);
  assert.equal(recordingsPlace({ configured: false }), null);
  assert.equal(recordingsPlace(undefined), null);
});

// ---- the search of the whole interface

const SEARCH_SCHEMA = { kind: 'object', fields: [
  { name: 'ha', help: 'The pair of two SBCs.', optional: true, schema: { kind: 'object', fields: [
    { name: 'management_vip', help: 'The virtual IP address of the management interface, held by the active node.', schema: { kind: 'string' } },
    { name: 'switchover_timeout', help: 'Seconds to wait for a planned switchover.', schema: { kind: 'integer' } },
    { name: 'fence', optional: true, help: 'How the peer is powered off.', schema: { kind: 'object', fields: [{ name: 'credentials_file', help: 'The file with the password of the BMC.', schema: { kind: 'string' } }] } },
  ] } },
  { name: 'trunks', help: 'The carriers.', schema: { kind: 'array', item: { kind: 'object', fields: [
    { name: 'name', help: 'The name of the trunk.', schema: { kind: 'string' } },
    { name: 'media_address', help: 'The address the media leaves from.', schema: { kind: 'string' } },
  ] } } },
  { name: 'interfaces', schema: { kind: 'array', item: { kind: 'object', fields: [{ name: 'mac', help: 'hidden', schema: { kind: 'string' } }, { name: 'name', schema: { kind: 'string' } }] } } },
  { name: 'tls_contexts', schema: { kind: 'array', item: { kind: 'object', fields: [{ name: 'certificate_file', help: 'The certificate chain.', schema: { kind: 'string' } }] } } },
] };
const ALL_PERMS = ['status.read', 'config.read', 'config.edit', 'maintenance.read', 'maintenance.manage', 'recordings.read', 'users.manage', 'license.manage', 'audit.read', 'files.manage', 'sso.manage', 'upgrade.manage'];
const sidx = (perms = ALL_PERMS, schema = SEARCH_SCHEMA) => buildIndex(pagesFor(perms), schema, perms);
const top = (index, q) => search(index, q, 10)[0];

test('the words of a text are lower case, split at every mark, and capped', () => {
  assert.deepEqual(tokenise('ha.management_vip'), ['ha', 'management', 'vip']);
  assert.deepEqual(tokenise('Pair  Switch-over!'), ['pair', 'switch', 'over']);
  assert.deepEqual(tokenise('trunks[].media_address'), ['trunks', 'media', 'address']);
  assert.deepEqual(tokenise(null), []);
  assert.deepEqual(tokenise({}), []);
  assert.ok(tokenise('a '.repeat(500)).length <= 64);
  assert.ok(tokenise('x'.repeat(5000)).every(t => t.length <= 32));
  assert.ok(tokenise('word '.repeat(10000)).length <= 64);
});

test('a fuzzy score is 0 for no match and rises with the closeness', () => {
  const exact = fuzzyScore('recordings', 'Recordings');
  const prefix = fuzzyScore('record', 'Recordings');
  const typo = fuzzyScore('reording', 'Recordings');
  const swap = fuzzyScore('recrodings', 'Recordings');
  const sub = fuzzyScore('mgmt', 'management');
  assert.equal(exact, 1);
  assert.ok(exact > prefix && prefix > typo && typo > 0, `${exact} ${prefix} ${typo}`);
  assert.ok(swap > 0);
  assert.ok(sub > 0 && sub < prefix);
  assert.equal(fuzzyScore('zebra', 'Recordings'), 0);
  assert.equal(fuzzyScore('', 'Recordings'), 0);
  assert.equal(fuzzyScore('record zebra', 'Recordings'), 0); // every word has to be found
  assert.ok(fuzzyScore('RECORD', 'recordings') > 0);
  assert.ok(fuzzyScore('manag vip', 'management vip') > 0.8);
});

test('the matcher is quick on hostile input', () => {
  const t0 = Date.now();
  for (let i = 0; i < 200; i++) fuzzyScore('a'.repeat(5000) + '!', 'a'.repeat(5000) + 'b '.repeat(3000));
  fuzzyScore('(a+)+$ '.repeat(500), 'aaaa '.repeat(500));
  search(sidx(), 'x'.repeat(100000), 10);
  assert.ok(Date.now() - t0 < 2000);
});

test('the index holds the pages the role may see, with their sections and actions', () => {
  const full = sidx();
  const titles = full.map(e => e.title);
  for (const t of ['Dashboard', 'Alarms', 'Metrics', 'Configuration', 'Maintenance', 'Recordings', 'Upgrade', 'Alerts and metrics', 'Users and tokens', 'Single sign-on', 'Audit log', 'Account', 'Pair switchover', 'Quiesce', 'System clock', 'Review and commit', 'History', 'Export and import', 'Edit']) assert.ok(titles.includes(t), t);
  const viewer = sidx(['status.read']).map(e => e.title);
  assert.ok(viewer.includes('Alarms') && viewer.includes('Account'));
  for (const t of ['Pair switchover', 'Users and tokens', 'Recordings', 'Configuration', 'Management VIP', 'Review and commit']) assert.ok(!viewer.includes(t), t);
  assert.ok(!sidx(['maintenance.read']).some(e => e.title === 'Pair switchover')); // read, not manage
  assert.ok(sidx(['maintenance.read']).some(e => e.title === 'Maintenance'));
  assert.ok(!sidx(ALL_PERMS, null).some(e => e.title === 'Management VIP')); // no schema yet
  assert.ok(sidx(ALL_PERMS, null).some(e => e.title === 'Alarms'));
  assert.ok(!sidx(ALL_PERMS, 'junk').some(e => e.kind === 'field'));
});

test('every field and section of the schema is in the index with its path and its help', () => {
  const full = sidx();
  const vip = full.find(e => e.key === 'ha.management_vip');
  assert.equal(vip.title, 'Management VIP');
  assert.equal(vip.kind, 'field');
  assert.deepEqual(vip.crumbs, ['Configuration', 'HA']);
  assert.match(vip.help, /virtual IP/);
  assert.equal(full.find(e => e.key === 'ha').kind, 'section');
  assert.ok(full.some(e => e.key === 'ha.fence.credentials_file'));
  const media = full.find(e => e.key === 'trunks[].media_address');
  assert.deepEqual(media.crumbs, ['Configuration', 'Trunks']);
  assert.ok(!full.some(e => e.key === 'interfaces[].mac')); // the form does not show it
  assert.ok(full.some(e => e.key === 'interfaces[].name'));
  assert.ok(full.every(e => typeof e.title === 'string' && Array.isArray(e.crumbs) && typeof e.help === 'string'));
});

test('a hostile schema cannot make the index large or deepSchema', () => {
  const deepSchema = { kind: 'object', fields: [] };
  let cur = deepSchema;
  for (let i = 0; i < 100; i++) { const n = { kind: 'object', fields: [] }; cur.fields.push({ name: `f${i}`, schema: n }); cur = n; }
  const wide = { kind: 'object', fields: Array.from({ length: 20000 }, (_, i) => ({ name: `w${i}`, schema: { kind: 'string' } })) };
  assert.ok(sidx(ALL_PERMS, deepSchema).length < 200);
  assert.ok(sidx(ALL_PERMS, wide).length <= SEARCH_MAX);
  const odd = { kind: 'object', fields: [null, 5, { name: 7 }, { name: 'ok', help: { x: 1 }, schema: null }, { name: '<img src=x onerror=1>', schema: { kind: 'string' } }] };
  assert.doesNotThrow(() => sidx(ALL_PERMS, odd));
});

test('the searches of the owner land where they should', () => {
  const index = sidx();
  assert.equal(top(index, 'manag vip').key, 'ha.management_vip');
  assert.equal(top(index, 'management_vip').key, 'ha.management_vip');
  assert.equal(top(index, 'ha.management_vip').key, 'ha.management_vip');
  assert.equal(top(index, 'switch').title, 'Pair switchover');
  assert.equal(top(index, 'failover').title, 'Pair switchover'); // a synonym
  assert.equal(top(index, 'reording').title, 'Recordings'); // a typo
  assert.equal(top(index, 'recrodings').title, 'Recordings');
  assert.equal(top(index, 'audit').title, 'Audit log');
  assert.equal(top(index, 'sso').title, 'Single sign-on');
  assert.equal(top(index, 'cert').key, 'tls_contexts[].certificate_file');
  assert.equal(top(index, 'password').title, 'Change the password');
  assert.ok(search(index, 'password', 10).some(e => e.key === 'ha.fence.credentials_file')); // credentials is a synonym and the help says password
  assert.equal(top(index, 'media address').key, 'trunks[].media_address');
});

test('a search answers a short ranked list, and nothing for nothing', () => {
  const index = sidx();
  assert.deepEqual(search(index, '', 10), []);
  assert.deepEqual(search(index, '   ', 10), []);
  assert.deepEqual(search(index, null, 10), []);
  assert.deepEqual(search(index, 'qqqqzzzz', 10), []);
  assert.deepEqual(search(null, 'alarm', 10), []);
  const r = search(index, 'a', 10);
  assert.ok(r.length <= 10);
  assert.ok(search(index, 'address', 3).length <= 3);
  assert.ok(search(index, 'address', 1000).length <= 20); // a cap that holds whatever is asked
  assert.equal(new Set(r.map(e => e.id)).size, r.length);
  assert.deepEqual(search(index, 'alarm', 10), search(index, 'alarm', 10));
});

test('a result says where to go: a page, a tab, a heading, or the chain of the field', () => {
  const index = sidx();
  const sw = pathToTarget(index.find(e => e.title === 'Pair switchover'));
  assert.deepEqual(sw, { hash: '#/maintenance', tab: null, heading: 'Pair switchover', action: true, chain: [] });
  const rev = pathToTarget(index.find(e => e.title === 'Review and commit'));
  assert.equal(rev.hash, '#/config');
  assert.equal(rev.tab, 'review');
  const f = pathToTarget(index.find(e => e.key === 'trunks[].media_address'));
  assert.equal(f.hash, '#/config');
  assert.equal(f.tab, 'edit');
  assert.deepEqual(f.chain, ['trunks', 'trunks[]', 'trunks[].media_address']);
  assert.deepEqual(pathToTarget(index.find(e => e.key === 'ha.management_vip')).chain, ['ha', 'ha.management_vip']);
  assert.equal(pathToTarget(index.find(e => e.title === 'Audit log')).hash, '#/audit');
  assert.equal(pathToTarget(null), null);
  assert.equal(pathToTarget({ kind: 'field' }), null);
});

test('the deepest key of a chain the page has is the one to go to', () => {
  const chain = ['trunks', 'trunks[]', 'trunks[].media_address'];
  assert.equal(deepestPresent(chain, k => true), 'trunks[].media_address');
  assert.equal(deepestPresent(chain, k => k === 'trunks'), 'trunks'); // no item yet: the list, to add one
  assert.equal(deepestPresent(chain, k => k === 'trunks[]'), null); // a child without its parent is not on the path
  assert.equal(deepestPresent(chain, () => false), null);
  assert.equal(deepestPresent([], () => true), null);
});

test('recordingSound names the codec that no recording server took', () => {
  assert.equal(recordingSound({ recording: true, unheard_codec: 'PCMA/8000' }), 'may have no sound: the call uses the codec PCMA/8000, which the recording server did not take');
  assert.match(recordingSound({ unheard_codec: 'PC\u202eMA' }), /codec PC MA,/);
  for (const none of [undefined, null, 'x', {}, { unheard_codec: '' }, { unheard_codec: {} }, { unheard_codec: ' \u202e ' }]) assert.equal(recordingSound(none), '');
});

test('recordingsWhy says why no call is recorded when the recording servers do not answer', () => {
  const body = { active: [{ id: 'alarm.delivery.failing', detail: 'x' }, { id: 'siprec.no_server', detail: 'a recording was asked for and no recording server answered' }] };
  const w = recordingsWhy(body, 33);
  assert.match(w, /no recording server/i);
  assert.match(w, /33 calls/);
  assert.equal(recordingsWhy({ active: [{ id: 'alarm.delivery.failing' }] }, 33), '');
  assert.equal(recordingsWhy({ active: [{ id: 'siprec.no_server' }] }, 0), '');
  assert.equal(recordingsWhy(null, 5), '');
  assert.equal(recordingsWhy({ active: 'x' }, 5), '');
});

// ---- the fields that name a trunk or a classification rule

test('the fields that name a trunk or a rule are known by their key in the schema', () => {
  assert.deepEqual(referenceField('lost.default_trunk'), { source: 'trunks', multi: false });
  for (const k of ['routing[].from_trunks', 'number_rules[].from_trunks', 'number_rules[].to_trunks']) assert.deepEqual(referenceField(k), { source: 'trunks', multi: true });
  for (const k of ['routing[].from_rules', 'number_rules[].from_rules']) assert.deepEqual(referenceField(k), { source: 'rules', multi: true });
  for (const k of ['trunks[].name', 'routing[].prefix', '', 'lost.servers', 'routing[].from_trunks[]', undefined, null, 'constructor', '__proto__']) assert.equal(referenceField(k), null);
});

test('a trunk picks its proxy sets from those the draft has', () => {
  assert.deepEqual(referenceField('trunks[].proxy_sets'), { source: 'proxy_sets', multi: true });
  assert.deepEqual(referenceNames({ proxy_sets: [{ name: 'nodes' }, { name: 'nodes' }, { elements: [] }] }, 'proxy_sets'), ['nodes']);
});

test('the names of the trunks and rules are those of the draft now, in order, once each', () => {
  const draft = { trunks: [{ name: 'carrier-a' }, { name: 'carrier-b' }, { name: 'carrier-a' }, { name: '' }, { host: 'x' }, null, 7], classification: [{ name: 'psap' }, { name: 'scanner' }] };
  assert.deepEqual(referenceNames(draft, 'trunks'), ['carrier-a', 'carrier-b']);
  assert.deepEqual(referenceNames(draft, 'rules'), ['psap', 'scanner']);
  const added = { ...draft, trunks: [...draft.trunks, { name: 'carrier-c' }] };
  assert.deepEqual(referenceNames(added, 'trunks'), ['carrier-a', 'carrier-b', 'carrier-c']); // a new trunk is there at once
});

test('names are read safely from a draft that is empty, odd or has other sources', () => {
  for (const d of [null, undefined, {}, { trunks: 'x' }, { trunks: {} }, { trunks: [null] }, []]) assert.deepEqual(referenceNames(d, 'trunks'), []);
  assert.deepEqual(referenceNames({ trunks: [{ name: 'a' }] }, 'nope'), []);
  assert.deepEqual(referenceNames({ trunks: [{ name: 5 }, { name: ['x'] }] }, 'trunks'), []);
});

test('the options are the configured names, and a value that is not configured stays, flagged', () => {
  assert.deepEqual(referenceOptions(['a', 'b'], ['b']), [{ value: 'a', known: true }, { value: 'b', known: true }]);
  assert.deepEqual(referenceOptions(['a', 'b'], ['b', 'gone', 'gone', 'a']), [{ value: 'a', known: true }, { value: 'b', known: true }, { value: 'gone', known: false }]);
  assert.deepEqual(referenceOptions(['a'], 'old'), [{ value: 'a', known: true }, { value: 'old', known: false }]); // a single value
  assert.deepEqual(referenceOptions(['a'], ''), [{ value: 'a', known: true }]);
  assert.deepEqual(referenceOptions(['a'], undefined), [{ value: 'a', known: true }]);
  assert.deepEqual(referenceOptions([], ['x']), [{ value: 'x', known: false }]);
  assert.deepEqual(referenceOptions(['a'], [5, null, {}, 'a']), [{ value: 'a', known: true }]); // what is not a string is not an option
});

test('a rename or a removal keeps the value in the options as not configured, and a new one is known', () => {
  const before = referenceNames({ trunks: [{ name: 'carrier-a' }] }, 'trunks');
  assert.equal(referenceOptions(before, ['carrier-a'])[0].known, true);
  const renamed = referenceNames({ trunks: [{ name: 'carrier-z' }] }, 'trunks');
  assert.deepEqual(referenceOptions(renamed, ['carrier-a']), [{ value: 'carrier-z', known: true }, { value: 'carrier-a', known: false }]);
  const removed = referenceNames({ trunks: [] }, 'trunks');
  assert.deepEqual(referenceOptions(removed, ['carrier-a']), [{ value: 'carrier-a', known: false }]);
});

// ---- the GUID of the peer's BMC

test('the GUID can be read from the BMC address, with what the form holds', () => {
  const fence = { method: 'ipmi', address: '192.0.2.50', user: 'fence', credentials_file: '/etc/osbc-ha/bmc.cred', cipher_suite: 3 };
  assert.deepEqual(bmcNetworkRead(fence), { ok: true, body: { address: '192.0.2.50', user: 'fence', credentials_file: '/etc/osbc-ha/bmc.cred', cipher_suite: 3 } });
  assert.deepEqual(bmcNetworkRead({ ...fence, cipher_suite: undefined }).body, { address: '192.0.2.50', user: 'fence', credentials_file: '/etc/osbc-ha/bmc.cred' });
  assert.deepEqual(bmcNetworkRead({ ...fence, address: ' 192.0.2.50 ' }).body.address, '192.0.2.50');
});

test('the network read says what the form lacks, and sends nothing then', () => {
  const fence = { method: 'ipmi', address: '192.0.2.50', user: 'fence', credentials_file: '/etc/osbc-ha/bmc.cred' };
  for (const [drop, word] of [['address', 'address'], ['user', 'user'], ['credentials_file', 'credential']]) {
    const f = { ...fence }; delete f[drop];
    const r = bmcNetworkRead(f);
    assert.equal(r.ok, false);
    assert.match(r.reason, new RegExp(word));
  }
  assert.equal(bmcNetworkRead(null).ok, false);
  assert.equal(bmcNetworkRead({ ...fence, credentials_file: '/etc/passwd' }).ok, false);
  assert.equal(bmcNetworkRead({ ...fence, credentials_file: '/etc/osbc-ha/' }).ok, false);
  assert.equal(bmcNetworkRead({ ...fence, address: 7 }).ok, false);
});

// ---- Grafana: the address, the frame and the setup help

test('the address of a Grafana is https, or http for this machine only, and plain', () => {
  assert.equal(grafanaBase('https://grafana.example.com'), 'https://grafana.example.com');
  assert.equal(grafanaBase('https://Grafana.example.com:3000/grafana/'), 'https://grafana.example.com:3000/grafana');
  assert.equal(grafanaOrigin('https://grafana.example.com:3000/grafana'), 'https://grafana.example.com:3000');
  assert.equal(grafanaOrigin('http://localhost:3000'), 'http://localhost:3000');
  assert.equal(grafanaOrigin('http://127.0.0.1:3000/g'), 'http://127.0.0.1:3000');
  assert.equal(grafanaOrigin('http://[::1]:3000'), 'http://[::1]:3000');
  assert.equal(grafanaOrigin('https://[2001:db8::5]:3000'), 'https://[2001:db8::5]:3000');
  for (const bad of [
    undefined, null, 42, '', ' ', 'grafana.example.com', '//grafana.example.com', 'http://grafana.example.com', 'http://10.0.0.5:3000', 'ftp://grafana.example.com',
    'javascript:alert(1)', 'data:text/html,x', 'https://', 'https://user@grafana.example.com', 'https://user:pw@grafana.example.com', 'https://grafana.example.com?x=1',
    'https://grafana.example.com/#x', 'https://grafana.example.com/%2e%2e/x', 'https://grafana.example.com/../x', 'https://grafana.example.com//x', 'https://grafana.example.com\\x',
    'https://*.example.com', 'https://grafana.example.com; script-src *', 'https://grafana.example.com\n', 'https://grafana.example.com:0', 'https://grafana.example.com:70000',
    'https://grafana.example.com:', 'https://grafana.example.com:08443', 'https://grafana.example.com:0443', 'http://[::1]:0080', 'https://gra_fana.example.com', 'https://0.0.0.0:3000', 'HTTPS://grafana.example.com', 'https://' + 'a'.repeat(300) + '.example.com',
    'https://grafana.example.com/' + 'a'.repeat(300), 'https://grafana.example.com/"', "https://grafana.example.com/'",
  ]) {
    assert.equal(grafanaOrigin(bad), '', String(bad));
    assert.equal(grafanaBase(bad), '', String(bad));
  }
});

test('the address of a dashboard in the frame is made from the base, a uid and a theme, or not at all', () => {
  assert.equal(grafanaFrameUrl('https://grafana.example.com', 'osbc-overview', 'dark'), 'https://grafana.example.com/d/osbc-overview?kiosk&theme=dark');
  assert.equal(grafanaFrameUrl('https://grafana.example.com:3000/g/', 'osbc-ha', 'light'), 'https://grafana.example.com:3000/g/d/osbc-ha?kiosk&theme=light');
  assert.equal(grafanaFrameUrl('http://localhost:3000', 'osbc-calls', 'dark'), 'http://localhost:3000/d/osbc-calls?kiosk&theme=dark');
  assert.equal(grafanaFrameUrl('https://grafana.example.com', 'osbc-overview', 'purple'), 'https://grafana.example.com/d/osbc-overview?kiosk&theme=dark'); // an unknown theme is the dark one
  for (const uid of ['', 'a/b', '../x', 'OSBC', 'a b', 'a?b=c', 'a#b', 'a%2f', 'x'.repeat(41), undefined, null, 7, 'a&kiosk=0']) {
    assert.equal(grafanaFrameUrl('https://grafana.example.com', uid, 'dark'), '', String(uid));
  }
  for (const base of ['', 'http://grafana.example.com', 'javascript:alert(1)', 'https://grafana.example.com?x', undefined]) {
    assert.equal(grafanaFrameUrl(base, 'osbc-overview', 'dark'), '', String(base));
  }
});

test('the frame follows the theme of the page: the one picked, else the one the system prefers', () => {
  assert.equal(grafanaTheme('dark', false), 'dark');
  assert.equal(grafanaTheme('light', true), 'light');
  assert.equal(grafanaTheme(null, true), 'dark');
  assert.equal(grafanaTheme(null, false), 'light');
  assert.equal(grafanaTheme('whatever', false), 'light');
});

test('the list of dashboards that the service gives is read with care', () => {
  const body = { grafana_url: 'https://grafana.example.com/g/', dashboards: [
    { uid: 'osbc-overview', title: 'OSBC: overview', description: 'Is it working.', tags: ['osbc'] },
    { uid: '../evil', title: 'x', description: 'y', tags: [] },
    { uid: 'osbc-ha', title: 'A'.repeat(300), description: 7, tags: 'x' },
    { uid: 'osbc-ha', title: 'again', description: '', tags: [] },
    null, 'text', { title: 'no uid' },
  ] };
  const r = cleanDashboards(body);
  assert.equal(r.grafana, 'https://grafana.example.com/g');
  assert.deepEqual(r.dashboards.map(d => d.uid), ['osbc-overview', 'osbc-ha']);
  assert.ok(r.dashboards[1].title.length <= 100);
  assert.equal(r.dashboards[1].description, '');
  assert.deepEqual(cleanDashboards({ grafana_url: 'http://remote.example.com', dashboards: [] }), { grafana: '', dashboards: [] }); // an address that is not plain is none
  assert.deepEqual(cleanDashboards(null), { grafana: '', dashboards: [] });
  assert.deepEqual(cleanDashboards({ dashboards: 'x' }), { grafana: '', dashboards: [] });
  assert.equal(cleanDashboards({ dashboards: Array.from({ length: 500 }, (_, i) => ({ uid: `d${i}`, title: 't', description: '', tags: [] })) }).dashboards.length, 50);
});

test('the dashboard that was picked is remembered while it is still offered', () => {
  const list = [{ uid: 'osbc-overview' }, { uid: 'osbc-calls' }];
  assert.equal(pickDashboard(list, 'osbc-calls'), 'osbc-calls');
  assert.equal(pickDashboard(list, 'osbc-gone'), 'osbc-overview');
  assert.equal(pickDashboard(list, undefined), 'osbc-overview');
  assert.equal(pickDashboard([], 'osbc-calls'), '');
});

test('the scrape job names this SBC, with the token and the CA in files and nothing secret in the text', () => {
  const y = scrapeJob('sbc.example.com:8443');
  for (const want of ['job_name: osbc', 'scheme: https', 'metrics_path: /v1/metrics', 'credentials_file: /etc/prometheus/osbc.token', 'ca_file: /etc/prometheus/osbc-ca.pem', 'server_name: sbc.example.com', 'targets: ["sbc.example.com:8443"]']) {
    assert.ok(y.includes(want), want);
  }
  assert.ok(scrapeJob('[2001:db8::5]:8443').includes('targets: ["[2001:db8::5]:8443"]'));
  assert.ok(scrapeJob('[2001:db8::5]:8443').includes('server_name: 2001:db8::5'));
  assert.ok(scrapeJob('198.51.100.7').includes('targets: ["198.51.100.7"]'));
  for (const bad of ['', undefined, 'a b', 'x"y', 'x\ny', 'a:b:c', 'host/path', 'host:99999x', '*', 'host;rm', 'a'.repeat(300)]) {
    assert.equal(hostForScrape(bad), '', String(bad));
    assert.ok(scrapeJob(bad).includes('targets: ["<this-sbc>:8443"]'), String(bad)); // nothing that was typed into an address bar reaches the text
  }
  assert.ok(!/password|bearer [a-z0-9]/i.test(y.replace('type: Bearer', '')));
});

test('the Metrics page has two tabs, and the setup help names what Grafana needs', () => {
  assert.deepEqual(METRICS_TABS, [['metrics', 'Metrics'], ['dashboards', 'Dashboards']]);
  const all = GRAFANA_SETUP.join(' ');
  for (const word of ['allow_embedding', 'monitoring', 'grafana_url', 'import', 'Prometheus']) assert.ok(all.includes(word), word);
});

test('the search finds the dashboards and goes to their tab', () => {
  const index = buildIndex(pagesFor(['status.read']), null, ['status.read']);
  const hit = search(index, 'dashboards charts', 5)[0];
  assert.ok(hit && /Dashboards/.test(hit.title), JSON.stringify(hit));
  assert.deepEqual(pathToTarget(hit), { hash: '#/metrics', tab: 'dashboards', heading: '', action: false, chain: [] });
  assert.equal(pathToTarget(search(index, 'prometheus metrics table', 5).find(e => e.tab === 'metrics')).tab, 'metrics');
  assert.ok(search(index, 'scrape prometheus job', 5).some(e => e.page === 'metrics'));
  assert.ok(search(index, 'grafana dashboards', 5).some(e => e.page === 'metrics')); // Grafana is still found, as the optional way
  assert.ok(search(buildIndex(pagesFor([]), null, []), 'grafana dashboards', 5).every(e => e.page !== 'metrics')); // a role without the status does not see the page
});

// The frame is sandboxed with allow-scripts and allow-same-origin, which is safe only while the Grafana is another origin than this page: on the same origin the framed page could
// take the sandbox off itself. So such an address is not framed.
test('a Grafana on the origin of this page is not framed', () => {
  assert.equal(grafanaSameOrigin('https://sbc.example.com:8443/grafana', 'https://sbc.example.com:8443'), true);
  assert.equal(grafanaSameOrigin('https://sbc.example.com:8443', 'https://sbc.example.com:8443'), true);
  assert.equal(grafanaSameOrigin('https://grafana.example.com', 'https://sbc.example.com:8443'), false);
  assert.equal(grafanaSameOrigin('https://sbc.example.com:3000', 'https://sbc.example.com:8443'), false);
  assert.equal(grafanaSameOrigin('http://sbc.example.com', 'https://sbc.example.com'), true); // not a plain address: not framed
  assert.equal(grafanaSameOrigin('https://sbc.example.com:443', 'https://sbc.example.com'), true); // the default port is the same origin
  assert.equal(grafanaSameOrigin('not an address', 'https://sbc.example.com'), true); // what is not plain is treated as unsafe
  assert.equal(grafanaSameOrigin('https://grafana.example.com', ''), true); // an origin of the page that is not known is unsafe
});

test('only the address that the page makes is put in a frame', () => {
  assert.equal(frameSrcOk('https://grafana.example.com/d/osbc-ha?kiosk&theme=dark'), true);
  assert.equal(frameSrcOk('https://grafana.example.com:3000/g/d/osbc-ha?kiosk&theme=light'), true);
  for (const bad of ['', 'javascript:alert(1)', 'https://grafana.example.com/d/osbc-ha?kiosk&theme=dark&x=1', 'https://grafana.example.com/d/OSBC?kiosk&theme=dark', 'http://grafana.example.com/d/osbc-ha?kiosk&theme=dark',
    'https://grafana.example.com/d/osbc-ha', 'https://grafana.example.com/x?kiosk&theme=dark', '//grafana.example.com/d/osbc-ha?kiosk&theme=dark', 'https://u@grafana.example.com/d/osbc-ha?kiosk&theme=dark', undefined]) {
    assert.equal(frameSrcOk(bad), false, String(bad));
  }
});

// ---- call history

test('every end cause of the closed set has a label, a symbol and a class, and an unknown one is shown as plain text', () => {
  const ids = ['caller_hangup', 'callee_hangup', 'cancelled', 'rejected', 'no_answer', 'busy', 'sbc_refused', 'preempted', 'forced', 'max_duration', 'media_failed', 'error'];
  assert.deepEqual(CDR_CAUSES.map(c => c.id), ids);
  for (const id of ids) {
    const c = cdrCause(id);
    assert.ok(c.label && c.symbol && /^cause-[a-z]+$/.test(c.cls), id);
  }
  assert.equal(cdrCause('caller_hangup').label, 'Caller hung up');
  assert.equal(cdrCause('no_ack').known, false, 'a cause the service does not give is not one of the set');
  const odd = cdrCause('<b>new</b>');
  assert.equal(odd.known, false);
  assert.equal(odd.cls, 'cause-unknown');
  assert.equal(odd.label, '<b>new</b>'); // text: the page never parses it
  assert.equal(cdrCause(undefined).label, 'Unknown');
  assert.equal(cdrCause({}).label, 'Unknown');
  assert.notEqual(cdrCause('caller_hangup').symbol, cdrCause('error').symbol);
});

test('directions have their words and an unknown one is plain text', () => {
  assert.equal(cdrDirection('inbound'), 'Inbound (from a trunk)');
  assert.equal(cdrDirection('outbound'), 'Outbound (from an allowed source, to a trunk)');
  assert.equal(cdrDirection('internal'), 'Internal');
  assert.equal(cdrDirection('unknown'), 'Unknown (refused before it was routed, from a source that is not a trunk)');
  assert.equal(cdrDirection('x\u0000y'), 'x y');
  assert.equal(cdrDirection(null), '—');
});

test('a duration is hh:mm:ss, and a call that was not answered has none', () => {
  assert.equal(cdrDuration(0, true), '00:00:00');
  assert.equal(cdrDuration(75, true), '00:01:15');
  assert.equal(cdrDuration(3661, true), '01:01:01');
  assert.equal(cdrDuration(360000, true), '100:00:00');
  assert.equal(cdrDuration(75, false), '-');
  assert.equal(cdrDuration(-5, true), '-');
  assert.equal(cdrDuration('7', true), '-');
  assert.equal(cdrDuration(NaN, true), '-');
  assert.equal(cdrDuration(Infinity, true), '-');
  assert.equal(cdrDuration(undefined, true), '-');
});

test('a trunk name is at most what the service takes (64), with no space', () => {
  assert.equal(cdrQuery({ range: '1h', trunk: 'a'.repeat(64) }, NOW).ok, true);
  assert.equal(cdrQuery({ range: '1h', trunk: 'a'.repeat(65) }, NOW).ok, false);
  assert.equal(cdrQuery({ range: '1h', trunk: 'a b' }, NOW).ok, false);
});

test('the trunk column is the ingress trunk of an inbound call, else the egress one', () => {
  assert.equal(cdrTrunkOf({ direction: 'inbound', ingress_trunk: 'a', egress_trunk: 'b' }), 'a');
  assert.equal(cdrTrunkOf({ direction: 'outbound', ingress_trunk: 'a', egress_trunk: 'b' }), 'b');
  assert.equal(cdrTrunkOf({ direction: 'outbound' }), '—');
  assert.equal(cdrTrunkOf({ direction: 'inbound', egress_trunk: 'b' }), 'b');
  assert.equal(cdrTrunkOf(null), '—');
});

const NOW = Date.UTC(2026, 11, 22, 12, 0, 0);
test('the query is built from the filters, with presets from the clock, and junk is refused with a reason', () => {
  assert.deepEqual(CDR_RANGES.map(r => r.id), ['1h', '24h', '7d', '30d', 'custom']);
  const q = cdrQuery({ range: '1h' }, NOW);
  assert.equal(q.ok, true);
  assert.deepEqual(q.query, { from: '2026-12-22T11:00:00Z', to: '2026-12-22T12:00:00Z', limit: '50' });
  assert.equal(cdrQuery({ range: '24h' }, NOW).query.from, '2026-12-21T12:00:00Z');
  assert.equal(cdrQuery({ range: '7d' }, NOW).query.from, '2026-12-15T12:00:00Z');
  assert.equal(cdrQuery({ range: '30d' }, NOW).query.from, '2026-11-22T12:00:00Z');
  const all = cdrQuery({ range: '24h', number: '+1 (555) 01', match: 'prefix', direction: 'inbound', end_cause: 'busy', trunk: 'carrier-a', emergency: true, result: 'failed', call_id: 'abc@192.0.2.1', limit: 200 }, NOW);
  assert.equal(all.ok, true);
  assert.equal(all.query.number, '+155501');
  assert.equal(all.query.match, 'prefix');
  assert.equal(all.query.direction, 'inbound');
  assert.equal(all.query.end_cause, 'busy');
  assert.equal(all.query.trunk, 'carrier-a');
  assert.equal(all.query.emergency, 'true');
  assert.equal(all.query.result, 'failed');
  assert.equal(all.query.call_id, 'abc@192.0.2.1');
  assert.equal(all.query.limit, '200');
  const c = cdrQuery({ range: 'custom', from: '2026-12-01T00:00:00Z', to: '2026-12-02T00:00:00Z' }, NOW);
  assert.deepEqual([c.query.from, c.query.to], ['2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z']);
  assert.equal(cdrQuery({ range: 'custom', from: '2026-12-03T00:00:00Z', to: '2026-12-02T00:00:00Z' }, NOW).ok, false); // backwards
  assert.equal(cdrQuery({ range: 'custom', from: 'yesterday' }, NOW).ok, false);
  assert.equal(cdrQuery({ range: 'custom', from: '2026-12-01T00:00:00Z' }, NOW).ok, true); // an open end is fine
  assert.equal(cdrQuery({ range: '1h', number: 'abc' }, NOW).ok, true); // letters are dropped from a number
  assert.equal(cdrQuery({ range: '1h', number: 'abc' }, NOW).query.number, undefined);
  assert.equal(cdrQuery({ range: '1h', number: '1'.repeat(33) }, NOW).ok, false);
  assert.equal(cdrQuery({ range: '1h', call_id: 'has space' }, NOW).ok, false);
  assert.equal(cdrQuery({ range: '1h', call_id: 'x'.repeat(257) }, NOW).ok, false);
  assert.equal(cdrQuery({ range: '1h', direction: 'sideways' }, NOW).ok, false);
  assert.equal(cdrQuery({ range: '1h', end_cause: 'nope' }, NOW).ok, false);
  assert.equal(cdrQuery({ range: '1h', result: 'maybe' }, NOW).ok, false);
  assert.equal(cdrQuery({ range: '1h', match: 'regex', number: '5' }, NOW).ok, false);
  assert.equal(cdrQuery({ range: '1h', limit: 5000 }, NOW).query.limit, '200');
  assert.equal(cdrQuery({ range: '1h', limit: -3 }, NOW).query.limit, '50');
  assert.equal(cdrQuery({ range: 'weird' }, NOW).ok, false);
  for (const junk of [null, undefined, 5, 'x', [], {}]) assert.doesNotThrow(() => cdrQuery(junk, NOW));
  assert.doesNotThrow(() => cdrQuery({ range: '1h' }, 'not a time'));
  assert.equal(cdrQuery({ range: '1h' }, 'not a time').ok, false);
});

test('the export has the filters and no paging, and its file name is made from the clock', () => {
  const q = cdrQuery({ range: '24h', number: '911' }, NOW);
  assert.equal(q.exportQuery.number, '911');
  assert.equal(q.exportQuery.limit, undefined);
  assert.equal(q.exportQuery.cursor, undefined);
  assert.equal(cdrExportName(NOW), 'osbc-calls-20261222-120000.csv');
  assert.equal(cdrExportName('junk'), 'osbc-calls.csv');
});

test('the cursor stack keeps the pages that were left and never changes the list it is given', () => {
  const s0 = [];
  const s1 = cursorPush(s0, 'c1');
  assert.deepEqual(s0, []);
  assert.deepEqual(s1, ['c1']);
  assert.deepEqual(cursorPush(s1, ''), ['c1', '']); // the newest page has the empty cursor
  assert.deepEqual(cursorPop(['c1', 'c2']), { cursor: 'c2', stack: ['c1'] });
  assert.deepEqual(cursorPop([]), { cursor: '', stack: [] });
  assert.deepEqual(cursorPop(undefined), { cursor: '', stack: [] });
  assert.equal(cursorPush(new Array(1000).fill('x'), 'y').length <= 200, true);
  assert.deepEqual(cursorPush('junk', 'a'), ['a']);
});

test('the rows of a reply are the records that are objects with an id, and nothing else', () => {
  assert.deepEqual(cdrRows({ records: [{ id: 'a' }, null, 5, { x: 1 }, { id: 'b' }] }).map(r => r.id), ['a', 'b']);
  assert.deepEqual(cdrRows(null), []);
  assert.deepEqual(cdrRows({ records: 'x' }), []);
  assert.equal(cdrRows({ records: new Array(1000).fill({ id: 'a' }) }).length, 200);
});

test('the search index has the call history page and its filters, only for those who may read it', () => {
  const withCdr = sidx([...ALL_PERMS, 'cdr.read']);
  assert.ok(search(withCdr, 'call history', 10).some(r => r.page === 'calls'));
  assert.ok(search(withCdr, 'cdr', 10).some(r => r.page === 'calls'));
  assert.ok(search(withCdr, 'end cause', 10).some(r => r.page === 'calls'));
  assert.ok(!search(sidx(ALL_PERMS), 'call history', 10).some(r => r.page === 'calls'));
});

test('the list of the API holds its records under "records", and the note says only what is wrong', () => {
  assert.deepEqual(cdrRows({ records: [{ id: 'a' }, { id: 'b' }] }).map(r => r.id), ['a', 'b']);
  assert.equal(cdrNote({ records: [], peer: true, partial: false, masked: false }), ''); // a pair that is read whole is not a warning (peer is a flag, not text)
  assert.match(cdrNote({ records: [], peer: true, partial: true }), /incomplete/);
  assert.equal(cdrNote(null), '');
});

// ---- the built-in charts of the Dashboards tab

test('ticks of an axis are round numbers that cover the data', () => {
  assert.deepEqual(niceTicks(0, 100, 5), [0, 20, 40, 60, 80, 100]);
  assert.deepEqual(niceTicks(0, 7, 4), [0, 2, 4, 6, 8]);
  assert.deepEqual(niceTicks(0, 0.3, 3), [0, 0.1, 0.2, 0.3]);
  assert.deepEqual(niceTicks(0, 1, 2), [0, 0.5, 1]);
  assert.deepEqual(niceTicks(3, 3, 4), [3, 4]); // no spread: one step up
  assert.deepEqual(niceTicks(0, 0, 4), [0, 1]);
  assert.deepEqual(niceTicks(NaN, 5, 4), [0, 1]); // not numbers: a plain axis
  assert.ok(niceTicks(0, 1e9, 5).length <= 12);
});

test('the vertical axis starts at zero, and is 0 to 100 for a percentage and 0 to 1 for a state', () => {
  assert.deepEqual(yDomain('percent', [3, 40]).range, [0, 100]);
  for (const u of ['updown', 'yesno', 'active', 'failing']) assert.deepEqual(yDomain(u, [1, 0]).range, [0, 1]);
  const d = yDomain('count', [0, 7, 3]);
  assert.equal(d.range[0], 0);
  assert.ok(d.range[1] >= 7 && d.range[1] <= 10);
  assert.deepEqual(yDomain('count', []).range, [0, 1]);
  assert.deepEqual(yDomain('count', [0, 0]).range, [0, 1]);
  assert.deepEqual(yDomain('count', [-4, 2]).range[0] <= -4, true);
  assert.equal(yDomain('count', [0, 7]).ticks[0], 0);
});

test('a scale maps the data to the picture and copes with no spread', () => {
  const f = scaleLinear(0, 10, 100, 200);
  assert.equal(f(0), 100);
  assert.equal(f(10), 200);
  assert.equal(f(5), 150);
  assert.equal(scaleLinear(5, 5, 0, 10)(5), 5);
});

test('a line is cut where a value is missing, and a state is a step', () => {
  assert.equal(linePath([0, 10, 20], [5, 6, 7]), 'M0 5L10 6L20 7');
  assert.equal(linePath([0, 10, 20, 30], [5, null, 7, 8]), 'M0 5M20 7L30 8'); // a lone point is a dot only in the markers; no line is drawn through the gap
  assert.equal(linePath([0, 10, 20], [null, null, null]), '');
  assert.equal(linePath([0, 10, 20], [5, 6, 7], true), 'M0 5L10 5L10 6L20 6L20 7');
  assert.equal(linePath([0.123, 10.456], [1.25, 2.75]), 'M0.1 1.3L10.5 2.8'); // rounded to a tenth
  assert.equal(linePath([], []), '');
  assert.ok(!/NaN|undefined|Infinity/.test(linePath([0, 1], [NaN, Infinity])));
});

test('a long series is cut down to at most so many points by averaging', () => {
  const t = Array.from({ length: 1000 }, (_, i) => i);
  const v = t.map(i => i % 2);
  const d = downsample(t, v, 100);
  assert.ok(d.t.length <= 100 && d.t.length === d.v.length && d.t.length > 50);
  assert.ok(d.v.every(x => x === null || (x >= 0 && x <= 1)));
  assert.equal(d.t[d.t.length - 1], 999);
  const same = downsample([1, 2], [3, null], 100);
  assert.deepEqual(same, { t: [1, 2], v: [3, null] });
  const gap = downsample([1, 2, 3, 4], [null, null, 5, 7], 2);
  assert.deepEqual(gap, { t: [2, 4], v: [null, 6] });
  assert.deepEqual(downsample([], [], 10), { t: [], v: [] });
});

test('the point nearest to the cursor is found, and no point is no answer', () => {
  const xs = [0, 10, 20, 30];
  assert.equal(nearestIndex(xs, -5), 0);
  assert.equal(nearestIndex(xs, 4), 0);
  assert.equal(nearestIndex(xs, 6), 1);
  assert.equal(nearestIndex(xs, 100), 3);
  assert.equal(nearestIndex(xs, 5), 0); // half way: the earlier
  assert.equal(nearestIndex([], 5), -1);
  assert.equal(nearestIndex(xs, NaN), -1);
});

test('numbers are shown with their unit', () => {
  assert.equal(formatValue(null, 'count'), '–');
  assert.equal(formatValue(undefined, 'count'), '–');
  assert.equal(formatValue(NaN, 'count'), '–');
  assert.equal(formatValue(0, 'count'), '0');
  assert.equal(formatValue(3, 'count'), '3');
  assert.equal(formatValue(3.456, 'count'), '3.46');
  assert.equal(formatValue(42.345, 'count'), '42.3');
  assert.equal(formatValue(250.4, 'count'), '250');
  assert.equal(formatValue(1234, 'count'), '1.2k');
  assert.equal(formatValue(1500000, 'count'), '1.5M');
  assert.equal(formatValue(0.004, 'per_second'), '0.004/s');
  assert.equal(formatValue(2, 'per_second'), '2/s');
  assert.equal(formatValue(0, 'per_hour'), '0/h');
  assert.equal(formatValue(12, 'per_hour'), '12/h');
  assert.equal(formatValue(42.345, 'percent'), '42.3%');
  assert.equal(formatValue(100, 'percent'), '100%');
  assert.equal(formatValue(12, 'seconds'), '12 s');
  assert.equal(formatValue(150, 'seconds'), '2.5 min');
  assert.equal(formatValue(5400, 'seconds'), '1.5 h');
  assert.equal(formatValue(1, 'updown'), 'up');
  assert.equal(formatValue(0, 'updown'), 'down');
  assert.equal(formatValue(1, 'yesno'), 'yes');
  assert.equal(formatValue(0, 'yesno'), 'no');
  assert.equal(formatValue(1, 'active'), 'active');
  assert.equal(formatValue(0, 'active'), 'standby');
  assert.equal(formatValue(1, 'failing'), 'failing');
  assert.equal(formatValue(0, 'failing'), 'ok');
  assert.equal(formatValue(0.5, 'updown'), '50% up'); // an average of a day
  assert.equal(formatValue(5, 'unknown unit'), '5');
});

test('the time axis has round times in UTC', () => {
  const t0 = Date.UTC(2026, 11, 22, 12, 0, 0) / 1000;
  assert.deepEqual(timeTicks(t0, t0 + 3600, 5), [t0, t0 + 900, t0 + 1800, t0 + 2700, t0 + 3600]);
  const day = timeTicks(t0, t0 + 86400, 6);
  assert.ok(day.length >= 3 && day.length <= 9 && day.every(t => t % 3600 === 0 && t >= t0 && t <= t0 + 86400));
  assert.deepEqual(timeTicks(t0, t0, 5), []);
  assert.deepEqual(timeTicks(NaN, 5, 5), []);
  assert.equal(timeLabel(t0, 3600), '12:00');
  assert.equal(timeLabel(t0 + 9 * 60, 3600), '12:09');
  assert.equal(timeLabel(Date.UTC(2026, 11, 23, 0, 0, 0) / 1000, 86400), '12-23');
  assert.equal(timeLabel(NaN, 3600), '');
});

test('the lowest, the highest and the last value of a series', () => {
  assert.deepEqual(seriesStats([null, 2, 5, null, 3, null]), { min: 2, max: 5, last: 3 });
  assert.equal(seriesStats([null, null]), null);
  assert.equal(seriesStats([]), null);
  assert.equal(seriesStats('x'), null);
});

const goodHistory = () => ({
  dashboard: 'osbc-calls', title: 'OSBC: calls', range: '1h', step_seconds: 15, now: 1000,
  panels: [
    { id: 'calls', title: 'Calls up', unit: 'count', kind: 'line', series: [{ name: 'calls up', t: [1, 2, 3], v: [1, null, 3] }] },
    { id: 'lic', title: 'License', unit: 'text', kind: 'stat', text: 'valid', series: [] },
  ],
});

test('the history is read with care: only known units, plain texts, finite numbers, and a cap on everything', () => {
  const r = cleanHistory(goodHistory());
  assert.equal(r.panels.length, 2);
  assert.deepEqual(r.panels[0].series[0], { name: 'calls up', t: [1, 2, 3], v: [1, null, 3] });
  assert.equal(r.panels[1].text, 'valid');
  assert.equal(cleanHistory(null), null);
  assert.equal(cleanHistory({ panels: 'x' }), null);
  const bad = goodHistory();
  bad.panels[0].unit = 'furlongs';
  assert.equal(cleanHistory(bad).panels[0].unit, 'count');
  bad.panels[0].kind = 'script';
  bad.panels[0].title = '<img src=x onerror=alert(1)>'.repeat(20);
  const c = cleanHistory(bad);
  assert.equal(c.panels[0].kind, 'line');
  assert.ok(c.panels[0].title.length <= 100);
  const nums = goodHistory();
  nums.panels[0].series = [{ name: 'a', t: [1, 2, 3], v: [1, 'x', Infinity] }, { name: 'b', t: [1, 2], v: [1] }, { name: 'c', t: [3, 2, 1], v: [1, 2, 3] }, { name: 'd', t: [1.5, 2], v: [1, 2] }];
  const cn = cleanHistory(nums).panels[0].series;
  assert.deepEqual(cn.map(s => s.name), ['a']); // a series with times that do not grow, or lists of unequal length, is left out
  assert.deepEqual(cn[0].v, [1, null, null]);
  const big = goodHistory();
  big.panels = Array.from({ length: 100 }, (_, i) => ({ id: `p${i}`, title: 't', unit: 'count', kind: 'line', series: Array.from({ length: 100 }, (_, j) => ({ name: `s${j}`, t: Array.from({ length: 1000 }, (_, k) => k), v: Array.from({ length: 1000 }, () => 1) })) }));
  const cb = cleanHistory(big);
  assert.ok(cb.panels.length <= 40 && cb.panels[0].series.length <= 40 && cb.panels[0].series[0].t.length <= 300);
  const dup = goodHistory();
  dup.panels.push({ ...dup.panels[0] });
  assert.equal(cleanHistory(dup).panels.length, 2); // an id twice: the second is left out
});

test('each of the first eight lines differs in colour, dash and marker, so that no line depends on colour alone', () => {
  const st = Array.from({ length: 8 }, (_, i) => seriesStyle(i));
  assert.equal(new Set(st.map(s => s.cls)).size, 8);
  assert.equal(new Set(st.map(s => `${s.dash}|${s.marker}`)).size, 8);
  assert.equal(new Set(st.map(s => s.dash)).size >= 4, true);
  assert.deepEqual(seriesStyle(9), seriesStyle(1)); // then they repeat
  assert.deepEqual(seriesStyle(-1), seriesStyle(7)); // and a number below zero is still a style
  for (const s of st) assert.ok(/^(|[0-9 ]+)$/.test(s.dash));
});

test('a marker is a path', () => {
  for (const m of ['circle', 'square', 'triangle', 'diamond', 'cross', 'bar', 'plus', 'ring', 'nothing']) {
    const d = markerPath(m, 10, 10, 3);
    assert.ok(/^M[0-9. -]+[ A-Za-z0-9. -]*$/.test(d), d);
    assert.ok(!/NaN|undefined/.test(d));
  }
});

test('the ranges and the mode of the Dashboards tab', () => {
  assert.deepEqual(HISTORY_RANGES.map(r => r[0]), ['1h', '24h']);
  assert.equal(pickRange('24h'), '24h');
  assert.equal(pickRange('7d'), '1h');
  assert.equal(pickRange(null), '1h');
  assert.equal(chartMode('', 'grafana'), 'builtin'); // no Grafana: only the built-in charts
  assert.equal(chartMode('https://g.example.com', 'grafana'), 'grafana');
  assert.equal(chartMode('https://g.example.com', 'builtin'), 'builtin');
  assert.equal(chartMode('https://g.example.com', ''), 'builtin'); // built-in is the default
  assert.equal(chartMode('https://g.example.com', 'x'), 'builtin');
  assert.ok(HISTORY_UNITS.includes('percent') && HISTORY_UNITS.includes('text'));
});

test('the history says where the example part ends, and only a plain time is believed', () => {
  const b = goodHistory();
  assert.equal(cleanHistory(b).demoUntil, 0);
  b.demo_until = 940;
  assert.equal(cleanHistory(b).demoUntil, 940);
  for (const bad of [-1, 0, 1.5, '940', null, NaN, Infinity, 2e9 * 1e6, {}, [1]]) {
    b.demo_until = bad;
    assert.equal(cleanHistory(b).demoUntil, 0, String(bad));
  }
});

test('the notice of example data names the time it ends, and shows only while that is in the range shown', () => {
  const now = Date.UTC(2026, 11, 22, 12, 0, 0) / 1000;
  const until = Date.UTC(2026, 11, 22, 11, 45, 0) / 1000;
  assert.equal(demoNotice(until, now, '1h'), 'Example data: the history before 11:45 UTC is generic demo data, not measured on this SBC. Turn it off with monitoring.demo_history.');
  assert.equal(demoNotice(until, now, '24h'), demoNotice(until, now, '1h'));
  assert.equal(demoNotice(0, now, '24h'), '');
  assert.equal(demoNotice(undefined, now, '24h'), '');
  assert.equal(demoNotice(until - 7200, now, '1h'), ''); // older than the hour that is shown
  assert.notEqual(demoNotice(until - 7200, now, '24h'), '');
  assert.equal(demoNotice(now - 90000, now, '24h'), ''); // older than the day
  assert.equal(demoNotice(now + 5, now, '1h'), ''); // not from the future
});

test('the line where the example part ends is drawn only inside the chart, at the place of its time', () => {
  assert.equal(demoLineX(500, 0, 1000, 50, 450), 250);
  assert.equal(demoLineX(0, 0, 1000, 50, 450), null); // none
  assert.equal(demoLineX(0, 100, 1000, 50, 450), null);
  assert.equal(demoLineX(100, 100, 1000, 50, 450), null); // at the left edge: all of it is measured
  assert.equal(demoLineX(1000, 0, 1000, 50, 450), null); // at the right edge: all of it is example data (the notice says so)
  assert.equal(demoLineX(2000, 0, 1000, 50, 450), null);
  assert.equal(demoLineX(NaN, 0, 1000, 50, 450), null);
  assert.equal(demoLineX(500, 0, 0, 50, 450), null);
});

test('the label of the line stays inside the chart', () => {
  assert.equal(demoLabelX(250, 52, 460, 45), 250);
  assert.equal(demoLabelX(60, 52, 460, 45), 97);
  assert.equal(demoLabelX(455, 52, 460, 45), 415);
  assert.equal(DEMO_LABEL, 'demo | measured');
});

test('the header search finds the Dashboards tab for the example history', () => {
  const index = sidx();
  for (const q of ['demo', 'example data']) {
    const hit = top(index, q);
    assert.ok(hit && hit.page === 'metrics', q);
  }
});

test('a notice names the day too when the example part ended on another day', () => {
  const now = Date.UTC(2026, 11, 22, 1, 0, 0) / 1000;
  const until = Date.UTC(2026, 11, 21, 23, 10, 0) / 1000;
  assert.match(demoNotice(until, now, '24h'), /^Example data: the history before 12-21 23:10 UTC is generic demo data/);
});

test('statistics of a line count only what was measured', () => {
  assert.deepEqual(measuredOnly([1, 2, 3, 4], [10, 20, 30, 40], 2), [null, null, 30, 40]);
  assert.deepEqual(measuredOnly([1, 2], [5, null], 0), [5, null]);
  assert.deepEqual(measuredOnly([1, 2], [5, 6], 9), [null, null]);
});

test('the trace page is for those who may trace', () => {
  assert.deepEqual(pagesFor(['trace.manage']).map(p => p.id), ['trace', 'account']);
});

test('the ladder of a trace has the SBC between the two sides, and an arrow for each message', () => {
  const m = (out, from, to, summary, ms) => ({ out, from, to, summary, time: new Date(1800000000000 + ms).toISOString(), text: `${summary}\nCall-ID: a` });
  const A = 'udp:192.0.2.1:5060', S = 'udp:10.0.0.1:5060', B = 'tls:198.51.100.2:41000';
  const l = traceLadder({ ladder: [m(false, A, S, 'INVITE', 0), m(true, S, A, '100 Trying (INVITE)', 2), m(true, 'tls:10.0.0.1:38000', B, 'INVITE', 40), m(false, 'tls:198.51.100.2:5061', S, '200 OK (INVITE)', 1540)] });
  assert.deepEqual(l.columns, ['192.0.2.1:5060 (UDP)', 'This SBC', '198.51.100.2 (TLS)'], 'a connection has a port of its own each time: the host names the side');
  assert.deepEqual(l.rows.map(r => [r.left, r.right, r.dir]), [[0, 1, 'right'], [0, 1, 'left'], [1, 2, 'right'], [1, 2, 'left']]);
  assert.equal(l.rows[3].after, '+1.540 s');
  assert.equal(l.rows[0].text, 'INVITE\nCall-ID: a');
  assert.deepEqual(traceLadder(null), { columns: [], rows: [] });
  assert.deepEqual(traceLadder({ ladder: [null, 3, {}] }).rows, []);
  assert.equal(traceLadder({ ladder: [m(false, A, S, 'X\u202e\u0007', 0)] }).rows[0].summary.includes('\u202e'), false);
});

test('what a trace is started with is checked before it is sent', () => {
  assert.equal(traceProblem('number', '+13145551234', 10), '');
  assert.match(traceProblem('number', '12', 10), /3 to 15 digits/);
  assert.match(traceProblem('call_id', 'a b', 10), /space/);
  assert.match(traceProblem('trunk', '', 10), /trunk/i);
  assert.match(traceProblem('number', '911', 0), /1 to 60/);
  assert.match(traceProblem('number', '911', 61), /1 to 60/);
});

test('the state of a trace in words', () => {
  const now = Date.parse('2026-12-22T12:00:00Z');
  const f = { filter: 'number', value: '911', minutes: 10 };
  assert.match(traceStatus({}, now), /No trace/);
  assert.equal(traceStatus({ running: true, filter: f, ends: '2026-12-22T12:03:05Z' }, now), 'Tracing calls of the number 911: 3 min 5 s left.');
  assert.match(traceStatus({ running: false, filter: f, ended: 'time' }, now), /time is up/);
  assert.match(traceStatus({ running: false, filter: f, ended: 'restart' }, now), /restarted/);
  assert.match(traceStatus({ running: true, filter: f, ends: '2026-12-22T12:03:05Z', problem: 'x' }, now), /does not answer/);
  assert.equal(traceLeftOut({ stats: {}, queue: {} }), '');
  const t = traceLeftOut({ stats: { dropped_messages: 2, dropped_full: 1, dropped_long: 1 }, queue: { full: 3, calls: 4, long: 0 } });
  assert.match(t, /after the first 200/); assert.match(t, /7 messages/);
});

test('the note of a freeze says why, and what a change risks once it is lifted', () => {
  assert.equal(LIFT_PHRASE, 'CHANGE DURING UPGRADE');
  for (const none of [null, {}, { frozen: false, release: '1.2.0' }]) assert.equal(freezeNote(none), null);
  const a = freezeNote({ frozen: true, reason: 'releases', release: '1.2.0', peer_release: '1.3.0' });
  assert.equal(a.frozen, true);
  assert.match(a.text, /1\.2\.0.*1\.3\.0/);
  assert.match(freezeNote({ frozen: true, reason: 'peer', release: '1.2.0' }).text, /other node/);
  const b = freezeNote({ frozen: false, reason: 'releases', release: '1.2.0', peer_release: '1.3.0', lifted_by: 'alice', lifted_until: '2026-12-22T12:00:00Z' });
  assert.equal(b.frozen, false);
  assert.match(b.text, /alice.*lost/);
});

test('what a commit leaves to do is shown, and nothing when there is nothing', () => {
  for (const none of [null, {}, 'x', { version: { n: 3 } }, { version: { n: 3 }, warning: 7 }, { warning: '' }]) assert.equal(commitWarning(none), '');
  assert.equal(commitWarning({ version: { n: 3 }, warning: 'It could not be checked.' }), 'Version 3 is live. It could not be checked.');
});

// The page Account gives its form in a list within a list: one level less, and the first login shows "[object HTMLFormElement]" where the password is to be changed.
test('an element takes its children from lists within lists', async () => {
  class Node { constructor(text) { this.text = text; this.kids = []; } append(k) { this.kids.push(k); } }
  const before = { Node: globalThis.Node, document: globalThis.document };
  Object.assign(globalThis, { Node, document: { createElement: tag => new Node(tag), createTextNode: text => new Node(text) } });
  try {
    const { h } = await import('./assets/ui/dom.js');
    const form = h('form');
    assert.deepEqual(h('main', null, ['a', null, [h('h2', null, 'Password'), form, [false]]]).kids.map(k => k.text), ['a', 'h2', 'form']);
  } finally { Object.assign(globalThis, before); }
});

test('the operator is told before and after the accounts of a node are replaced by those of its pair', () => {
  const now = Date.parse('2026-12-23T12:00:00Z');
  const at = '2026-12-22T12:00:00Z';
  const ha = accounts => ({ configured: true, role: 'standby', accounts });
  const pending = accountsNotice(ha({ state: 'pending' }), '', now);
  assert.match(pending.text, /will be replaced by those of the active node/);
  assert.equal(pending.key, '', 'it goes when it has happened, not when it is closed');
  const taken = accountsNotice(ha({ state: 'taken', time: at, set_aside: 2, replaced: 1, kept: true }), '', now);
  assert.match(taken.text, /2 users that only this node had were set aside/);
  assert.match(taken.text, /1 user has the password and the role of the active node now/);
  assert.match(taken.text, /auth\.json\.dropped/);
  assert.equal(taken.key, at);
  for (const kept of [false, undefined, 'yes']) { // the file was there already: it does not have these users
    const later = accountsNotice(ha({ state: 'taken', time: at, set_aside: 1, replaced: 0, kept }), '', now).text;
    assert.match(later, /No copy of them was kept/);
    assert.match(later, /auth\.sync/);
  }
  assert.doesNotMatch(accountsNotice(ha({ state: 'taken', time: at, set_aside: 0, replaced: 1 }), '', now).text, /dropped|set aside/);
  assert.equal(accountsNotice(ha({ state: 'taken', time: at, set_aside: 2, replaced: 1 }), at, now), null, 'closed');
  assert.ok(accountsNotice(ha({ state: 'taken', time: '2026-12-23T11:00:00Z', set_aside: 2 }), at, now), 'another one is news');
  assert.equal(accountsNotice(ha({ state: 'taken', time: at, set_aside: 0, replaced: 0 }), '', now), null, 'nothing was replaced');
  assert.equal(accountsNotice(ha({ state: 'taken', time: '2026-12-10T12:00:00Z', set_aside: 2 }), '', now), null, 'old');
  for (const bad of [undefined, null, 'x', {}, { state: 'taken' }, { state: 'taken', time: 'x', set_aside: 3 }, { state: 'taken', time: at, set_aside: '<b>', replaced: -1 }]) assert.equal(accountsNotice(ha(bad), '', now), null);
  assert.equal(accountsNotice({ configured: false, accounts: { state: 'pending' } }, '', now), null);
  assert.equal(accountsNotice(null, '', now), null);
});

test('the warnings of a configuration are shown in full, those that ask for a change first', () => {
  const w = { code: 'emergency_no_route', level: 'warning', text: 'A call to 911 goes back.', do: 'Add a route.' };
  const n = { code: 'emergency_no_fallback', level: 'note', text: 'It does not move on.', do: 'Nothing.' };
  assert.deepEqual(configWarnings([n, w]), [{ kind: 'warning', title: 'Warning', text: w.text, todo: w.do }, { kind: 'note', title: 'Note', text: n.text, todo: n.do }]);
  assert.equal(configWarnings([{ ...w, level: 'something new' }])[0].kind, 'warning', 'a level this page does not know is not made small');
  const long = 'x'.repeat(900);
  assert.equal(configWarnings([{ ...w, text: long }])[0].text, long, 'not cut in the middle of what to do');
  assert.equal(configWarnings([{ ...w, text: 'a\u202eb' }])[0].text, 'a b');
  for (const bad of [undefined, null, 'x', {}, [null, 5, {}, { text: {} }, { text: '' }]]) assert.deepEqual(configWarnings(bad), []);
  assert.deepEqual(configWarnings([{ text: 'only this' }]), [{ kind: 'warning', title: 'Warning', text: 'only this', todo: '' }]);
});

test('the warnings of the candidate are on the review page before its commit button, and those of what runs on the overview', () => {
  const src = readFileSync(new URL('./assets/ui/config.js', import.meta.url), 'utf8');
  const review = src.slice(src.indexOf('async function reviewTab'), src.indexOf('async function historyTab'));
  const at = review.indexOf('warningNotices(d.body.warnings)');
  assert.ok(at > 0 && at < review.indexOf("can(ctx.state, 'config.commit')"), 'before the page ends for who may not commit, and before the button');
  assert.match(readFileSync(new URL('./assets/ui/overview.js', import.meta.url), 'utf8'), /warningNotices\(resp\.body\.config_warnings\)/);
});

test('a change that puts the node into a pair is seen in the diff', () => {
  assert.equal(addsAPair('   "drain": 1,\n+  "ha": {\n+    "node_id": 1\n+  },\n'), true);
  assert.equal(addsAPair('   "ha": {\n-    "node_id": 1\n+    "node_id": 2\n'), false, 'it is in one already');
  assert.equal(addsAPair('-  "ha": {\n+  "ha": {\n'), false, 'moved');
  assert.equal(addsAPair('+      "ha": {\n'), false, 'not the section');
  for (const bad of [undefined, null, 5, '']) assert.equal(addsAPair(bad), false);
});

test('what a commit does to the calls is said before it, and never left empty', () => {
  assert.deepEqual(impactLines(200, { text: ['The signalling service restarts.', 'Now: 4 calls are up.'] }), ['The signalling service restarts.', 'Now: 4 calls are up.']);
  for (const [status, body] of [[500, { text: ['x'] }], [200, null], [200, { text: [] }], [200, { text: [null, {}] }], [0, undefined]]) {
    assert.match(impactLines(status, body).join(), /not known/);
  }
  const src = readFileSync(new URL('./assets/ui/config.js', import.meta.url), 'utf8');
  const review = src.slice(src.indexOf('async function reviewTab'), src.indexOf('async function showImpact'));
  assert.ok(review.indexOf('showImpact(ctx, impact, {})') > 0 && /confirmPanel\.append\(impact,/.test(review), 'in the panel with the button that commits');
  assert.match(src.slice(src.indexOf('function rollButton')), /showImpact\(ctx, impact, \{ version: String\(n\) \}\)/);
});

test('a private key does not leave the browser', () => {
  for (const t of ['-----BEGIN OPENSSH PRIVATE KEY-----\nabc', '-----BEGIN RSA PRIVATE KEY-----', 'PuTTY-User-Key-File-3: ssh-ed25519']) assert.match(sshKeyProblem(t), /never paste that here/);
  assert.match(sshKeyProblem(' \n'), /Paste a public key/);
  assert.match(sshKeyProblem(undefined), /Paste a public key/);
  assert.match(sshKeyProblem('ssh-ed25519 AAAA\nssh-ed25519 BBBB'), /one line/);
  assert.equal(sshKeyProblem('ssh-ed25519 AAAA me@laptop\n'), '');
});

// A page small enough for the dialog of the SSH keys: what is taken out of it, or is switched off, has no focus any more, and a key goes to what has it and to all around it.
function smallPage() {
  class Node {
    constructor(tag) { Object.assign(this, { tag, kids: [], attrs: {}, listeners: {}, parentNode: null, value: '', off: false }); }
    get isConnected() { return this === body || Boolean(this.parentNode?.isConnected); }
    get textContent() { return this.kids.map(k => (k instanceof Node ? k.textContent : k)).join(''); }
    get disabled() { return this.off; }
    set disabled(v) { this.off = v; settle(); }
    setAttribute(k, v) { this.attrs[k] = v; }
    addEventListener(ev, fn) { this.listeners[ev] = fn; }
    append(...kids) { for (const k of kids) { if (k instanceof Node) k.parentNode = this; this.kids.push(k); } }
    replaceChildren(...kids) { for (const k of this.kids) if (k instanceof Node) k.parentNode = null; this.kids = []; this.append(...kids); settle(); }
    remove() { if (this.parentNode) { this.parentNode.kids = this.parentNode.kids.filter(k => k !== this); this.parentNode = null; } settle(); }
    contains(n) { for (let x = n; x; x = x.parentNode) if (x === this) return true; return false; }
    focus() { if (this.isConnected && !this.off && (/^(button|input|textarea|select)$/.test(this.tag) || 'tabindex' in this.attrs)) document.activeElement = this; }
    all() { return [this, ...this.kids.flatMap(k => (k instanceof Node ? k.all() : []))]; }
    button(text) { return this.all().find(n => n.tag === 'button' && n.textContent === text); }
  }
  const body = new Node('body');
  const document = { body, activeElement: body, createElement: tag => new Node(tag), createTextNode: text => { const n = new Node('#text'); n.kids = [text]; return n; } };
  const settle = () => { if (!document.activeElement.isConnected || document.activeElement.off) document.activeElement = body; };
  const press = key => { for (let n = document.activeElement, on = true; n && on; n = n.parentNode) n.listeners.keydown?.({ key, stopPropagation: () => { on = false; }, preventDefault() {} }); };
  return { Node, document, press };
}

test('the dialog of the SSH keys keeps the focus when what had it goes, so that Esc still closes it', async () => {
  const page = smallPage();
  const before = { Node: globalThis.Node, document: globalThis.document };
  Object.assign(globalThis, { Node: page.Node, document: page.document });
  try {
    const { openKeys } = await import('./assets/ui/keys.js');
    const settled = () => new Promise(resolve => { setImmediate(resolve); });
    const act = async (dialog, text) => { const b = dialog.button(text); b.focus(); assert.equal(page.document.activeElement, b); await b.listeners.click(); await settled(); };
    const cases = {
      'a key that was removed': [204, async d => { await act(d, 'Remove…'); await act(d, 'Remove the key'); }],
      'a removal that was refused': [403, async d => { await act(d, 'Remove…'); await act(d, 'Remove the key'); }],
      'a removal that was given up': [204, async d => { await act(d, 'Remove…'); await act(d, 'Cancel'); }],
      'a key that was added': [201, async d => {
        d.all().find(n => n.tag === 'textarea').value = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFl7a3mV0XWqkqkZQm0Q4y7tqTn0i6dJt5m2cJc7r2aX laptop';
        d.button('Add the key').focus();
        await d.all().find(n => n.tag === 'form').listeners.submit({ preventDefault() {} });
        await settled();
      }],
    };
    for (const [name, [status, run]] of Object.entries(cases)) {
      const main = page.document.createElement('main');
      page.document.body.replaceChildren(main);
      const api = async method => (method === 'GET' ? { status: 200, body: { max: 5, keys: [{ name: 'laptop', fingerprint: 'SHA256:x', added: '', added_by: 'vera' }] } } : { status, body: {} });
      openKeys({ state: { epoch: 1, me: { name: 'admin' } }, api, redraw() {} }, main, 'vera', null);
      await settled();
      const dialog = main.all().find(n => n.attrs.role === 'dialog');
      await run(dialog);
      assert.ok(dialog.contains(page.document.activeElement), `${name}: the focus left the dialog`);
      page.press('Escape');
      assert.equal(dialog.isConnected, false, `${name}: Esc does not close the dialog`);
    }
  } finally {
    Object.assign(globalThis, before);
  }
});

// A page builds its panels first and is put up then, which counts as a new view (mount in app.js). The answer that a panel waits for is one of the page all the same.
test('the panels of the console show what the service answers after the page was put up, and nothing once the page is left', async () => {
  const page = smallPage();
  const before = { Node: globalThis.Node, document: globalThis.document };
  Object.assign(globalThis, { Node: page.Node, document: page.document });
  try {
    const { sshKeysPanel, adminKeysPanel } = await import('./assets/ui/keys.js');
    const { consoleFilesPanel } = await import('./assets/ui/files.js');
    const settled = () => new Promise(resolve => { setImmediate(resolve); });
    const panels = {
      'the keys of osbcadmin': [ctx => adminKeysPanel(ctx), { keys: [{ comment: 'laptop-7', fingerprint: 'SHA256:x' }] }, 'laptop-7'],
      'the own keys on the page Account': [ctx => sshKeysPanel(ctx, 'vera', () => {}), { max: 5, keys: [{ name: 'laptop-7', fingerprint: 'SHA256:x' }] }, 'laptop-7'],
      'the files of the console': [ctx => consoleFilesPanel(ctx), { files: [{ name: 'osbc-capture-a-1.pcap', kind: 'capture', size: 1 }] }, 'osbc-capture-a-1.pcap'],
    };
    for (const [name, [make, body, want]] of Object.entries(panels)) {
      for (const left of [false, true]) {
        const main = page.document.createElement('main');
        page.document.body.replaceChildren(main);
        const state = { epoch: 1, me: { name: 'vera' } };
        const panel = make({ state, api: async () => ({ status: 200, body }) });
        state.epoch++;
        main.append(panel);
        if (left) { state.epoch++; page.document.body.replaceChildren(); }
        await settled();
        assert.equal(panel.textContent.includes(want), !left, `${name}, page left: ${left}`);
      }
    }
  } finally {
    Object.assign(globalThis, before);
  }
});

test('the table of the recordings has a header over each column, and says which recording may have no sound', async () => {
  const page = smallPage();
  const before = { Node: globalThis.Node, document: globalThis.document };
  Object.assign(globalThis, { Node: page.Node, document: page.document });
  try {
    const { recordingsView } = await import('./assets/ui/ops.js');
    const recordings = [
      { call_id: 'a@x', recording: true, servers: ['rec1'], since: '2026-12-24T07:05:09Z', emergency: true, unheard_codec: 'PCMA/8000' },
      { call_id: 'b@x', recording: true, servers: ['rec1'], since: '2026-12-24T07:05:09Z' },
    ];
    for (const manage of [true, false]) {
      let shown;
      const ctx = {
        state: { epoch: 1, me: { permissions: manage ? ['recordings.read', 'recordings.manage'] : ['recordings.read'] } },
        api: async (method, path) => (path === '/v1/recordings' ? { status: 200, body: { recordings } } : { status: 200, body: {} }),
        shell: (name, body) => { shown = page.document.createElement('main'); shown.append(...body); },
      };
      await recordingsView(ctx);
      const heads = shown.all().filter(n => n.tag === 'th').map(n => n.textContent);
      const rows = shown.all().filter(n => n.tag === 'tbody')[0].kids.map(r => r.kids.map(c => c.textContent));
      assert.deepEqual(heads, ['Call-ID', 'State', 'Sound', 'Recording servers', 'Since', 'Emergency', ...(manage ? ['Actions'] : [])]);
      for (const r of rows) assert.equal(r.length, heads.length, 'a cell under each header');
      const cell = (row, head) => rows[row][heads.indexOf(head)];
      assert.match(cell(0, 'Sound'), /may have no sound.*PCMA\/8000/);
      assert.equal(cell(1, 'Sound'), '');
      assert.deepEqual([cell(0, 'Emergency'), cell(1, 'Emergency')], ['emergency', '']);
      assert.deepEqual([cell(0, 'State'), cell(0, 'Recording servers'), cell(0, 'Since')], ['recording', 'rec1', '2026-12-24 07:05:09 UTC']);
      if (manage) assert.equal(cell(0, 'Actions'), 'End…');
    }
  } finally {
    Object.assign(globalThis, before);
  }
});

test('the form of a support bundle becomes a request, or says what is wrong', () => {
  const now = Date.parse('2026-12-23T12:00:00Z');
  assert.deepEqual(supportRequest({ hours: '2', until: '', call_id: ' a@b ', what: ' no sound ', when: '', expected: '' }, now), { body: { from: '2026-12-23T10:00:00.000Z', to: '2026-12-23T12:00:00.000Z', call_id: 'a@b', what: 'no sound' } });
  assert.equal(supportRequest({ hours: '24', until: '2026-12-22T12:00:00Z' }, now).body.from, '2026-12-21T12:00:00.000Z');
  assert.match(supportRequest({ hours: '3' }, now).error, /how much time/);
  assert.match(supportRequest({ hours: '2', until: 'x' }, now).error, /not a date/);
  assert.match(supportRequest({ hours: '2', until: '2026-12-24T12:00:00Z' }, now).error, /future/);
  assert.match(supportRequest({ hours: '2', call_id: 'a b' }, now).error, /Call-ID/);
  assert.match(supportRequest({ hours: '2', what: 'x'.repeat(4001) }, now).error, /4000/);
});

test('the state of a support bundle in words', () => {
  const parts = [{ id: 'journal', title: 'Journal' }];
  assert.equal(supportStatus(null), '');
  assert.match(supportStatus({ state: 'none' }), /no bundle/);
  assert.match(supportStatus({ state: 'waiting', detail: 'the helper has not begun' }), /not begun/);
  assert.match(supportStatus({ state: 'running', part: 'journal' }, parts), /Journal/);
  assert.match(supportStatus({ state: 'done', size: 2048, from: '2026-12-23T10:00:00Z', to: '2026-12-23T12:00:00Z', expires: '2026-12-24T12:00:00Z' }), /2\.0 KiB.*deleted at 2026-12-24/);
  assert.match(supportStatus({ state: 'failed', detail: 'the disk' }), /the disk/);
  assert.equal(supportRefused({}), '');
  assert.match(supportRefused({ refused: { by: 'alice', at: '2026-12-23T10:00:00Z', detail: 'less than 1 GB' } }), /alice at 2026-12-23.*less than 1 GB\. The one before it stays/);
  assert.equal(supportBusy({ state: 'running' }), true);
  assert.equal(supportBusy({ state: 'done' }), false);
  assert.match(supportNode({ host: 'sbc-1', node_id: 1, peer: '10.0.0.6' }), /sbc-1, node 1 .*other node too \(10\.0\.0\.6\)/);
  assert.match(supportNode({ host: 'sbc-1' }), /this SBC \(sbc-1\)/);
  assert.deepEqual(supportNotes({ parts: [{ id: 'journal', removed: 2, notes: ['x\u0007y'] }, { id: 'z' }] }, parts), ['Journal: 2 places were cut, because they held a secret or looked like one', 'Journal: x y']);
  assert.deepEqual(supportNotes(null, null), []);
});

test('only who may make a support bundle sees its page', () => {
  assert.deepEqual(pagesFor(['support.manage']).map(p => p.id), ['support', 'account']);
});

test('the media of the calls on the standby, and the phrase that hands the role over all the same', () => {
  assert.deepEqual(mediaRow({ media: { state: 'complete', missing: 0 } }).level, 'ok');
  assert.match(mediaRow({ media: { state: 'incomplete', missing: 3 } }).value, /^3 missing/);
  for (const ha of [null, {}, { media: { state: 'not_compared' } }, { media: { state: 'incomplete', missing: '<b>' } }]) assert.equal(mediaRow(ha).value, 'not compared');
  const refusal = m => ({ error: { code: 'refused', message: m } });
  assert.equal(switchoverPhrase(refusal('… confirm with "3 CALLS LOSE THEIR AUDIO"')), '3 CALLS LOSE THEIR AUDIO');
  assert.equal(switchoverPhrase(refusal('… confirm with "CALLS MAY LOSE THEIR AUDIO"')), 'CALLS MAY LOSE THEIR AUDIO');
  for (const b of [null, {}, refusal('the standby is not ready'), refusal('confirm with "ANYTHING"')]) assert.equal(switchoverPhrase(b), null);
});

test('a field of a call record that the node did not have is said to be not known, not shown as a value', () => {
  const r = { answered: true, duration_seconds: 0, recorded: false, unknown: ['duration_seconds', 'recorded'] };
  assert.equal(cdrKnown(r, 'recorded', 'no'), 'not known');
  assert.equal(cdrKnown(r, 'dst', 'x'), 'x');
  assert.equal(cdrKnown({}, 'dst', 'x'), 'x');
  assert.equal(cdrKnown({ unknown: 'dst' }, 'dst', 'x'), 'x', 'not a list');
  assert.equal(cdrKnown(null, 'dst', 'x'), 'x');
});

test('a commit or a rollback that would cut live audio names the phrase that allows it, and no other refusal does', () => {
  const body = (code, message) => ({ error: { code, message } });
  assert.equal(audioPhrase(body('audio_at_risk', 'nothing was done: 3 calls lose their audio. To go on all the same, confirm with "3 CALLS LOSE THEIR AUDIO"')), '3 CALLS LOSE THEIR AUDIO');
  assert.equal(audioPhrase(body('audio_at_risk', 'a 911 session carries audio. To go on all the same, confirm with "CUT THE 911 AUDIO IF IN USE"')), 'CUT THE 911 AUDIO IF IN USE');
  for (const b of [null, {}, body('refused', 'confirm with "3 CALLS LOSE THEIR AUDIO"'), body('audio_at_risk', 'confirm with "ANYTHING"')]) assert.equal(audioPhrase(b), null);
});

test('a change refused for live audio or for a ringing 911 call names the phrase and the field it goes in', () => {
  const body = (code, message) => ({ error: { code, message } });
  const ringing = 'nothing was changed: a 911 call is still ringing, and the restart would cut it. Try again, or to cut it, confirm with "CUT THE RINGING 911 CALL"';
  assert.deepEqual(cutPhrase(body('ringing_911', ringing)), { field: 'confirm_ringing', phrase: 'CUT THE RINGING 911 CALL' });
  assert.deepEqual(cutPhrase(body('audio_at_risk', 'confirm with "3 CALLS LOSE THEIR AUDIO"')), { field: 'confirm_audio', phrase: '3 CALLS LOSE THEIR AUDIO' });
  for (const b of [null, {}, body('refused', ringing), body('ringing_911', 'confirm with "ANYTHING"'), body('audio_at_risk', ringing)]) assert.equal(cutPhrase(b), null);
});

test('a forced upgrade is asked for only when chosen, with its own words', () => {
  const plainBody = applyBody('aa', 'UPGRADE THIS NODE', 5, false, null);
  assert.deepEqual(plainBody, { sha256: 'aa', confirm: 'UPGRADE THIS NODE', drain_wait_seconds: 300, drop_calls: false });
  assert.deepEqual(applyBody('aa', 'UPGRADE THIS NODE', 5, false, FORCE_UPGRADE_PHRASE), { ...plainBody, force: true, confirm_force: FORCE_UPGRADE_PHRASE });
  assert.match(FORCE_UPGRADE_RISKS.join(' '), /911/);
});

test('the upgrade page shows the risks of a forced upgrade only when it is chosen', async () => {
  const page = smallPage();
  const before = { Node: globalThis.Node, document: globalThis.document };
  Object.assign(globalThis, { Node: page.Node, document: page.document });
  try {
    const { upgradeView } = await import('./assets/ui/ops.js');
    const sha = 'a'.repeat(64);
    let shown;
    const ctx = {
      state: { epoch: 1, me: { permissions: ['upgrade.manage'] } },
      api: async (method, path) => ({ status: 200, body: path === '/v1/upgrade' ? { status: { state: 'verified', sha256: sha }, medium: { sha256: sha, size: 1 }, max_size: 1, chunk_size: 1 } : {} }),
      shell: (name, body) => { shown = page.document.createElement('main'); shown.append(...body); },
    };
    await upgradeView(ctx);
    const text = shown.textContent;
    assert.match(text, /Forced upgrade/);
    for (const line of FORCE_UPGRADE_RISKS) assert.ok(text.includes(line), line);
    const risks = shown.all().find(n => n.tag === 'div' && n.kids.length && n.textContent.startsWith(FORCE_UPGRADE_RISKS[0]));
    assert.equal(risks.hidden, true);
  } finally {
    Object.assign(globalThis, before);
  }
});
