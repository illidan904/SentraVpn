import assert from 'node:assert/strict';
import test from 'node:test';
import {
  buildSingboxProfileNative,
  detectIranIspNative,
  getIranIspProfilesNative,
  raceServerLatenciesNative,
  runFastPathSelfTestNative,
} from '../services/nativeCore';

test('getIranIspProfilesNative returns all 20 Iranian ISPs with tci as fixed in Web fallback mode', async () => {
  const profiles = await getIranIspProfilesNative();
  assert.ok(profiles.length >= 20, `expected >= 20 ISPs, got ${profiles.length}`);
  const tci = profiles.find((p) => p.id === 'tci');
  assert.equal(tci?.type, 'fixed');
  const hiweb = profiles.find((p) => p.id === 'hiweb');
  assert.ok(hiweb?.asns.includes(25124));
});

test('detectIranIspNative resolves known Iranian ASNs and synthesizes adaptive_unknown fallback', async () => {
  const mci = await detectIranIspNative({ asn: 197207 });
  assert.equal(mci.profile.id, 'mci');
  assert.equal(mci.isAdaptiveFallback, false);

  const unknown = await detectIranIspNative({ asn: 64512, asOrganization: 'Custom Fiber' });
  assert.equal(unknown.profile.id, 'adaptive_unknown');
  assert.equal(unknown.profile.mtu, 1360);
  assert.equal(unknown.isAdaptiveFallback, true);
});

test('native-only Rust helpers return null cleanly outside Tauri runtime', async () => {
  const built = await buildSingboxProfileNative({ outbounds: [] });
  assert.equal(built, null);

  const selfTest = await runFastPathSelfTestNative();
  assert.equal(selfTest, null);

  const emptyRace = await raceServerLatenciesNative([]);
  assert.deepEqual(emptyRace, []);
});
