import assert from 'node:assert/strict';
import test from 'node:test';
import {
  buildWebDiagnosticsFallback,
  DEFAULT_KILL_SWITCH_ENABLED,
  evaluateWatchdogFailover,
  stripProtocolJargon,
} from './smartConnect';

test('DEFAULT_KILL_SWITCH_ENABLED defaults strictly to false so users are never locked out', () => {
  assert.equal(DEFAULT_KILL_SWITCH_ENABLED, false);
});

test('stripProtocolJargon removes raw protocol terms (VLESS, Reality, Hysteria2, TUIC, ProxyPass) from primary server titles', () => {
  assert.equal(
    stripProtocolJargon('Frankfurt #1 - VLESS Reality XTLS-RPRX-Vision', 'Optimal Server'),
    'Frankfurt #1'
  );
  assert.equal(
    stripProtocolJargon('Amsterdam (Hysteria2 / TUIC)', 'Optimal Server'),
    'Amsterdam'
  );
  assert.equal(
    stripProtocolJargon('Edge Relay ProxyPass', 'Optimal Server'),
    'Edge Relay'
  );
  assert.equal(stripProtocolJargon('VLESS Reality', 'Optimal Server'), 'Optimal Server');
  assert.equal(stripProtocolJargon('', 'Optimal Server'), 'Optimal Server');
});

test('evaluateWatchdogFailover hot-swaps to next healthy node on 2 consecutive probe failures and resets on recovery', () => {
  // 1st failure: increments counter to 1, no failover yet
  const step1 = evaluateWatchdogFailover(0, false, 3, 0);
  assert.equal(step1.shouldFailover, false);
  assert.equal(step1.nextConsecutiveFailures, 1);
  assert.equal(step1.nextIndex, 0);

  // 2nd consecutive failure: triggers failover to index 1 and resets counter
  const step2 = evaluateWatchdogFailover(step1.nextConsecutiveFailures, false, 3, step1.nextIndex);
  assert.equal(step2.shouldFailover, true);
  assert.equal(step2.nextConsecutiveFailures, 0);
  assert.equal(step2.nextIndex, 1);

  // Healthy probe resets failure counter back to 0
  const step3 = evaluateWatchdogFailover(1, true, 3, step2.nextIndex);
  assert.equal(step3.shouldFailover, false);
  assert.equal(step3.nextConsecutiveFailures, 0);
  assert.equal(step3.nextIndex, 1);
});

test('buildWebDiagnosticsFallback returns a clean 3-step report in Web mode without throwing', () => {
  const reportHealthy = buildWebDiagnosticsFallback(5);
  assert.equal(reportHealthy.all_healthy, true);
  assert.equal(reportHealthy.runtime, 'web');
  assert.equal(reportHealthy.steps.length, 3);
  assert.deepEqual(
    reportHealthy.steps.map((s) => s.id),
    ['clock_drift', 'system_proxy', 'tun_reset']
  );

  const reportDrifted = buildWebDiagnosticsFallback(125);
  assert.equal(reportDrifted.all_healthy, false);
  assert.equal(reportDrifted.steps[0].status, 'warn');
});
