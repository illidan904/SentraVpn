import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildDefaultIntelligenceSnapshot } from '../shared/intelligenceCatalog.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, '..');

export interface StaticIntelligenceExportPayload {
  success: true;
  storage: 'static-edge';
  schema_version: number;
  version: string;
  updated_at: string;
  source: string;
  dns: ReturnType<typeof buildDefaultIntelligenceSnapshot>['dns'];
  isps: ReturnType<typeof buildDefaultIntelligenceSnapshot>['isps'];
  games: ReturnType<typeof buildDefaultIntelligenceSnapshot>['games'];
  game_auth_registry: ReturnType<typeof buildDefaultIntelligenceSnapshot>['game_auth_registry'];
  iran_cidrs: string[];
  smart_dns: ReturnType<typeof buildDefaultIntelligenceSnapshot>['dns'];
  iran_isps: ReturnType<typeof buildDefaultIntelligenceSnapshot>['isps'];
  game_profiles: ReturnType<typeof buildDefaultIntelligenceSnapshot>['games'];
}

export function buildStaticIntelligenceExportPayload(
  nowIso: string = new Date().toISOString()
): StaticIntelligenceExportPayload {
  const snapshot = buildDefaultIntelligenceSnapshot(nowIso);
  return {
    success: true,
    storage: 'static-edge',
    ...snapshot,
    smart_dns: snapshot.dns,
    iran_isps: snapshot.isps,
    game_profiles: snapshot.games,
  };
}

async function main(): Promise<void> {
  const outArg = process.argv[2];
  const outputPath = outArg
    ? path.resolve(process.cwd(), outArg)
    : path.join(repoRoot, 'edge-static', 'v1', 'intelligence.json');

  const payload = buildStaticIntelligenceExportPayload();
  await mkdir(path.dirname(outputPath), { recursive: true });
  await writeFile(outputPath, `${JSON.stringify(payload, null, 2)}\n`, 'utf8');
  console.log(
    `[export-static-intelligence] Wrote ${outputPath} (version=${payload.version}, dns=${payload.dns.anti_sanction_registry.length}, isps=${payload.isps.length}, games=${payload.games.length}, cidrs=${payload.iran_cidrs.length}).`
  );
}

const isDirectExecution =
  process.argv[1] !== undefined && path.resolve(process.argv[1]) === __filename;

if (isDirectExecution) {
  main().catch((err) => {
    console.error('[export-static-intelligence] Failed:', err);
    process.exit(1);
  });
}
