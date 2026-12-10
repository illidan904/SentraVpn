import assert from 'node:assert/strict';
import test from 'node:test';
import {
  formatIosV2BoxConfigList,
  formatIosV2BoxUri,
  GLOBAL_SERVER_LABEL,
  resolveOfficialIosLocationLabel,
} from './iosV2Box';

test('formatIosV2BoxUri keeps standard V2Box params, strips non-standard JSON/fragment extensions, and encodes official location remark', () => {
  const raw =
    'vless://11111111-1111-4111-8111-111111111111@fra.example.com:443?security=reality&sni=www.google.com&fp=chrome&pbk=Key123&sid=aa11&type=grpc&serviceName=grpc&fragment=%7B%22length%22%3A%2210-30%22%7D&noise=1#@FreeV2Ray_Germany_barry-far';
  const formatted = formatIosV2BoxUri(raw, '🇩🇪 Germany');

  assert.ok(formatted);
  assert.ok(formatted.includes('security=reality'));
  assert.ok(formatted.includes('sni=www.google.com'));
  assert.ok(formatted.includes('fp=chrome'));
  assert.ok(formatted.includes('pbk=Key123'));
  assert.ok(formatted.includes('sid=aa11'));
  assert.ok(formatted.includes('type=grpc'));
  assert.ok(formatted.includes('serviceName=grpc'));
  assert.equal(formatted.includes('fragment='), false);
  assert.equal(formatted.includes('noise='), false);
  assert.equal(formatted.includes('FreeV2Ray'), false);
  assert.equal(formatted.includes('barry-far'), false);
  assert.ok(formatted.endsWith(`#${encodeURIComponent('🇩🇪 Germany')}`));
});

test('formatIosV2BoxConfigList formats clean official country names, numbers duplicates only, and falls back to Global Server', () => {
  const entries = formatIosV2BoxConfigList([
    {
      id: 'n1',
      countryCode: 'DE',
      uri: 'vless://aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa@de1.example.com:443?security=tls&sni=de1.example.com#@RepoTag_DE_1',
    },
    {
      id: 'n2',
      countryName: 'Frankfurt',
      uri: 'trojan://pass@de2.example.com:443?security=tls&sni=de2.example.com#@Promo_DE_2',
    },
    {
      id: 'n3',
      uri: 'hy2://pass@ams.example.com:443?sni=ams.example.com&alpn=h3#Netherlands-Fast-Channel',
    },
    {
      id: 'n4',
      uri: 'trojan://pass@mystery.example.com:443?security=tls#Unmapped_Tag_99',
    },
  ]);

  assert.equal(entries.length, 4);
  assert.equal(entries[0].label, '🇩🇪 Germany 1');
  assert.equal(entries[1].label, '🇩🇪 Germany 2');
  assert.equal(entries[2].label, '🇳🇱 Netherlands');
  assert.equal(entries[3].label, GLOBAL_SERVER_LABEL);
  assert.ok(entries[2].uri.endsWith(`#${encodeURIComponent('🇳🇱 Netherlands')}`));
  assert.ok(entries[3].uri.endsWith(`#${encodeURIComponent(GLOBAL_SERVER_LABEL)}`));
  assert.equal(resolveOfficialIosLocationLabel({ countryCode: 'AE' }).label, '🇦🇪 UAE');
  assert.equal(resolveOfficialIosLocationLabel({ countryName: 'Helsinki' }).label, '🇫🇮 Finland');
});
