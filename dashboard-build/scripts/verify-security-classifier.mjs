import test from 'node:test';
import assert from 'node:assert/strict';
import { classify } from '../../supabase/functions/_shared/security-classifier.ts';
import { allowedSecurityEventTypes } from '../../supabase/functions/_shared/security-event-contract.ts';

test('ransomware signal is critical and requires approved response', () => {
  const result = classify('endpoint.ransomware_signal', {});
  assert.equal(result.severity, 'critical');
  assert.equal(result.confidence, 0.96);
  assert.match(result.explanation, /approved response workflow/);
});

test('single failed login is low severity; documented thresholds are enforced', () => {
  assert.equal(classify('auth.failed_login', { failure_count: 1 }).severity, 'low');
  assert.equal(classify('auth.failed_login', { failure_count: 4 }).severity, 'low');
  assert.equal(classify('auth.failed_login', { failure_count: 5 }).severity, 'medium');
  assert.equal(classify('auth.failed_login', { failure_count: 9 }).severity, 'medium');
  assert.equal(classify('auth.failed_login', { failure_count: 10 }).severity, 'high');
});

test('one failed login remains low confidence', () => {
  const result = classify('auth.failed_login', { failure_count: 1 });
  assert.equal(result.severity, 'low');
  assert.equal(result.confidence, 0.52);
});

test('repeated failed logins are escalated for investigation', () => {
  const result = classify('auth.failed_login', { failure_count: 10 });
  assert.equal(result.severity, 'high');
  assert.match(result.explanation, /password guessing/);
});

test('a single DNS event is informational and not evidence of compromise', () => {
  const result = classify('network.dns_query', {});
  assert.equal(result.severity, 'low');
  assert.match(result.explanation, /not evidence of compromise/);
});

test('cloud privilege escalation is high severity for investigation', () => {
  const result = classify('cloud.privilege_escalation', {});
  assert.equal(result.severity, 'high');
  assert.match(result.explanation, /Verify the actor/);
});

test('malformed failed-login counts cannot inflate severity', () => {
  for (const failure_count of ['100', 'not-a-number', null, -1, -0.5, 5.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
    assert.equal(classify('auth.failed_login', { failure_count }).severity, 'low');
  }
  assert.equal(classify('auth.failed_login', { failure_count: 0 }).severity, 'low');
});

test('Android severity is derived only from allowlisted finding codes', () => {
  const result = classify('android.app_risk', {
    severity: 'critical',
    findings: [{ code: 'DEVICE_LOCK_MISSING' }, { code: 'UNTRUSTED_CODE', severity: 'critical' }],
  });
  assert.equal(result.severity, 'high');
  assert.match(result.explanation, /no secure screen lock/);
  assert.doesNotMatch(result.explanation, /UNTRUSTED_CODE/);
});

test('unknown Android findings do not imply compromise', () => {
  const result = classify('android.os_integrity', { findings: [{ code: 'UNKNOWN' }] });
  assert.equal(result.severity, 'low');
  assert.equal(result.confidence, 0.35);
  assert.match(result.explanation, /No device compromise is inferred/);
});

test('caller-controlled Android labels and actions are ignored', () => {
  const result = classify('android.app_risk', {
    findings: [{ code: 'ANDROID_DEVELOPER_OPTIONS', title: 'Critical compromise', recommended_action: 'Delete system files', severity: 'critical' }],
  });
  assert.equal(result.severity, 'low');
  assert.match(result.explanation, /Developer options are enabled/);
  assert.doesNotMatch(result.explanation, /Delete system files/);
});

test('single network observations do not imply compromise', () => {
  assert.equal(classify('network.dns_query', {}).severity, 'low');
  assert.equal(classify('network.connection', {}).severity, 'low');
});

test('documented event contract includes supported event families and rejects unknown events', () => {
  for (const type of ['auth.failed_login', 'endpoint.malware_detected', 'endpoint.ransomware_signal', 'android.app_risk', 'network.c2_indicator', 'cloud.privilege_escalation', 'security.policy_changed']) {
    assert.equal(allowedSecurityEventTypes.has(type), true, type);
  }
  assert.equal(allowedSecurityEventTypes.has('endpoint.fake_detection'), false);
});
