import assert from 'node:assert/strict';
import test from 'node:test';
import {
  normalizeHiddifyOutboundForSingbox,
  splitWsEarlyDataPath,
} from './proxyParser.ts';

test('splitWsEarlyDataPath strips ?ed=2048 and preserves other query parameters', () => {
  assert.deepEqual(splitWsEarlyDataPath('/ws?ed=2048'), {
    path: '/ws',
    maxEarlyData: 2048,
    earlyDataHeaderName: 'Sec-WebSocket-Protocol',
  });
  assert.deepEqual(splitWsEarlyDataPath('/ray?foo=bar&ed=2048&baz=1'), {
    path: '/ray?foo=bar&baz=1',
    maxEarlyData: 2048,
    earlyDataHeaderName: 'Sec-WebSocket-Protocol',
  });
  assert.deepEqual(splitWsEarlyDataPath('?ed=2560'), {
    path: '/',
    maxEarlyData: 2560,
    earlyDataHeaderName: 'Sec-WebSocket-Protocol',
  });
  assert.deepEqual(splitWsEarlyDataPath('/plain'), {
    path: '/plain',
    maxEarlyData: null,
    earlyDataHeaderName: null,
  });
});

test('normalizeHiddifyOutboundForSingbox normalizes WS early data, VLESS Reality/xudp, and chrome uTLS', () => {
  const wsOutbound = normalizeHiddifyOutboundForSingbox({
    type: 'vless',
    tag: 'DE-WS',
    server: 'cdn.example.com',
    server_port: 443,
    uuid: '11111111-2222-4333-8444-555555555555',
    tls: {
      enabled: true,
      server_name: 'cdn.example.com',
      alpn: 'h2,http/1.1',
      utls: { enabled: true, fingerprint: 'randomized' },
    },
    transport: {
      type: 'ws',
      path: '/ws?ed=2048',
      headers: { Host: 'cdn.example.com' },
    },
  });

  assert.equal(wsOutbound.packet_encoding, 'xudp');
  assert.equal((wsOutbound.transport as any).path, '/ws');
  assert.equal((wsOutbound.transport as any).max_early_data, 2048);
  assert.equal((wsOutbound.transport as any).early_data_header_name, 'Sec-WebSocket-Protocol');
  assert.deepEqual((wsOutbound.tls as any).alpn, ['h2', 'http/1.1']);
  assert.deepEqual((wsOutbound.tls as any).utls, { enabled: true, fingerprint: 'chrome' });

  // QUIC hysteria2 outbound should NOT get uTLS injected
  const hy2 = normalizeHiddifyOutboundForSingbox({
    type: 'hysteria2',
    tag: 'FI-HY2',
    server: '198.51.100.30',
    server_port: 443,
    password: 'secret',
    tls: { enabled: true, server_name: 'cdn.example.com' },
  });
  assert.equal((hy2.tls as any).utls, undefined);
});
