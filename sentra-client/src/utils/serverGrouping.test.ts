import test from 'node:test';
import assert from 'node:assert/strict';
import type { LiveOutboundNode } from '../types/sentra';
import { buildGroupedCountryServers } from './serverGrouping';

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

test('groups healthy servers by country, sorts by health_score then latency, caps at Top 5, and omits offline countries', () => {
  const nodes: LiveOutboundNode[] = [
    // Germany: 6 healthy + 1 offline -> should cap at 5 sorted by score desc, then latency asc
    makeNode({ id: 'de-1', name: 'DE-1', health_score: 70, latency_ms: 50 }),
    makeNode({ id: 'de-2', name: 'DE-2', health_score: 95, latency_ms: 90 }),
    makeNode({ id: 'de-3', name: 'DE-3', health_score: 95, latency_ms: 45 }),
    makeNode({ id: 'de-4', name: 'DE-4', health_score: 88, latency_ms: 60 }),
    makeNode({ id: 'de-5', name: 'DE-5', health_score: 82, latency_ms: 70 }),
    makeNode({ id: 'de-6', name: 'DE-6', health_score: 99, latency_ms: 80 }),
    makeNode({ id: 'de-offline', name: 'DE-OFF', health_score: 100, latency_ms: 10, is_online: false }),
    // Netherlands: 1 healthy node with fastest live ping
    makeNode({
      id: 'nl-1',
      name: 'NL-1',
      country_code: 'NL',
      country_name: 'Netherlands',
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
  assert.equal(deGroup.totalHealthyCount, 6);
  assert.equal(deGroup.nodes.length, 5);
  assert.deepEqual(
    deGroup.nodes.map((n) => n.id),
    ['de-6', 'de-3', 'de-2', 'de-4', 'de-5']
  );

  assert.equal(result.fastestNodeId, 'nl-1');
  assert.equal(result.totalVisibleNodes, 6);
});
