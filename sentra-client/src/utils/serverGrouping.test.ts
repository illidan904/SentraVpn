import test from 'node:test';
import assert from 'node:assert/strict';
import type { LiveOutboundNode } from '../types/sentra';
import {
  buildGroupedCountryServers,
  normalizeOutboundsDisplayNames,
} from './serverGrouping';

function makeNode(overrides: Partial<LiveOutboundNode> & { id: string }): LiveOutboundNode {
  return {
    db_id: 1,
    name: overrides.id,
    tag: overrides.id,
    protocol: 'VLESS',
    category: 'web_browsing',
    country_code: 'DE',
    country_name: 'Germany',
    flag: '🇩🇪',
    latency_ms: 100,
    health_score: 90,
    is_official: true,
    is_online: true,
    server_address: '1.2.3.4',
    server_port: 443,
    ...overrides,
  };
}

test('groups healthy servers by country, sorts by health_score then latency, caps at Top 5, omits offline countries, and standardizes names', () => {
  const nodes: LiveOutboundNode[] = [
    // Germany: 6 healthy + 1 offline -> should cap at 5 sorted by score desc, then latency asc
    makeNode({ id: 'de-1', name: '@SpamChannel_VPN_1', health_score: 70, latency_ms: 50 }),
    makeNode({ id: 'de-2', name: 't.me/free_proxy_de', health_score: 95, latency_ms: 90 }),
    makeNode({ id: 'de-3', name: '🔥 AD CHANNEL DE', health_score: 95, latency_ms: 45 }),
    makeNode({ id: 'de-4', name: 'Messy_Label_#99', health_score: 88, latency_ms: 60 }),
    makeNode({ id: 'de-5', name: '@PromoBot_5', health_score: 82, latency_ms: 70 }),
    makeNode({ id: 'de-6', name: '@AdsEverywhere_Top', health_score: 99, latency_ms: 80 }),
    makeNode({ id: 'de-offline', name: 'DE-OFF', health_score: 100, latency_ms: 10, is_online: false }),
    // Netherlands: 1 healthy node with fastest live ping
    makeNode({
      id: 'nl-1',
      name: '@ChannelNL_Spam',
      country_code: 'NL',
      country_name: 'Netherlands 🇳🇱',
      flag: '🇳🇱',
      health_score: 92,
      latency_ms: 110,
    }),
    // France: only offline -> must be omitted completely
    makeNode({
      id: 'fr-off',
      name: 'FR-OFF',
      country_code: 'FR',
      country_name: 'France',
      flag: '🇫🇷',
      health_score: 99,
      latency_ms: 30,
      is_online: false,
    }),
  ];

  const result = buildGroupedCountryServers(nodes, { 'nl-1': 32 });

  assert.equal(result.groups.length, 2);
  assert.deepEqual(
    result.groups.map((g) => g.countryCode),
    ['DE', 'NL']
  );

  const deGroup = result.groups[0];
  assert.equal(deGroup.countryName, 'Germany');
  assert.equal(deGroup.totalHealthyCount, 6);
  assert.equal(deGroup.nodes.length, 5);
  assert.deepEqual(
    deGroup.nodes.map((n) => n.id),
    ['de-6', 'de-3', 'de-2', 'de-4', 'de-5']
  );
  assert.deepEqual(
    deGroup.nodes.map((n) => n.name),
    ['Germany #1', 'Germany #2', 'Germany #3', 'Germany #4', 'Germany #5']
  );
  // Internal sing-box tag stays untouched
  assert.deepEqual(
    deGroup.nodes.map((n) => n.tag),
    ['de-6', 'de-3', 'de-2', 'de-4', 'de-5']
  );

  const nlGroup = result.groups[1];
  assert.equal(nlGroup.countryName, 'Netherlands');
  assert.equal(nlGroup.nodes[0].name, 'Netherlands #1');
  assert.equal(nlGroup.nodes[0].tag, 'nl-1');

  assert.equal(result.fastestNodeId, 'nl-1');
  assert.equal(result.totalVisibleNodes, 6);
});

test('normalizeOutboundsDisplayNames strips donated ad remarks across flat outbound lists while keeping ids and tags intact', () => {
  const raw: LiveOutboundNode[] = [
    makeNode({ id: 'donated_10', tag: 'DE-RAW-10', name: '@ChannelPromo DE Low', health_score: 80 }),
    makeNode({ id: 'donated_11', tag: 'DE-RAW-11', name: 't.me/v2ray_spam DE Best', health_score: 98 }),
    makeNode({
      id: 'donated_12',
      tag: 'NL-RAW-12',
      name: '🔥 @FreeNetNL',
      country_code: 'NL',
      country_name: 'Netherlands 🇳🇱',
      health_score: 91,
    }),
  ];

  const normalized = normalizeOutboundsDisplayNames(raw);
  const byId = new Map(normalized.map((n) => [n.id, n]));

  assert.equal(byId.get('donated_11')?.name, 'Germany #1');
  assert.equal(byId.get('donated_11')?.tag, 'DE-RAW-11');
  assert.equal(byId.get('donated_10')?.name, 'Germany #2');
  assert.equal(byId.get('donated_10')?.tag, 'DE-RAW-10');
  assert.equal(byId.get('donated_12')?.name, 'Netherlands #1');
  assert.equal(byId.get('donated_12')?.tag, 'NL-RAW-12');
});
