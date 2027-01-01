import { randomBytes } from 'node:crypto';
import { lstatSync, realpathSync } from 'node:fs';
import { mkdir, rename, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildDefaultIntelligenceSnapshot } from '../shared/intelligenceCatalog.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, '..');
const defaultOutputPath = path.join(repoRoot, 'edge-static', 'v1', 'intelligence.json');
const allowedRootPrefix = path.join(repoRoot, 'edge-static');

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

function isWithinDirectory(candidatePath: string, rootDir: string): boolean {
  const normalizedRoot = path.resolve(rootDir);
  const normalizedCandidate = path.resolve(candidatePath);
  const prefix = normalizedRoot.endsWith(path.sep) ? normalizedRoot : `${normalizedRoot}${path.sep}`;
  return normalizedCandidate.startsWith(prefix);
}

function findDeepestExistingAncestor(targetPath: string): string {
  let cursor = path.resolve(targetPath);
  while (true) {
    try {
      lstatSync(cursor);
      return cursor;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== 'ENOENT') {
        throw err;
      }
      const parent = path.dirname(cursor);
      if (parent === cursor) {
        return cursor;
      }
      cursor = parent;
    }
  }
}

export function resolveSafeOutputPath(
  outArg: string | undefined,
  allowedBaseDir: string = allowedRootPrefix,
  cwd: string = process.cwd()
): string {
  const resolvedBase = path.resolve(allowedBaseDir);
  let canonicalBase = resolvedBase;
  try {
    canonicalBase = realpathSync(resolvedBase);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
      throw err;
    }
  }

  if (outArg === undefined) {
    const defaultTarget = path.resolve(defaultOutputPath);
    if (allowedBaseDir === allowedRootPrefix && !isWithinDirectory(defaultTarget, resolvedBase)) {
      throw new Error('Default output path escapes allowed base directory');
    }
    return defaultTarget;
  }

  const trimmed = outArg.trim();
  if (!trimmed || trimmed.includes('\0')) {
    throw new Error('Invalid output path argument');
  }

  // Reject explicit parent-directory traversal segments before resolving.
  if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(trimmed)) {
    throw new Error(`Refusing path traversal segment in output path: ${trimmed}`);
  }

  const resolvedTarget = path.isAbsolute(trimmed)
    ? path.resolve(trimmed)
    : path.resolve(cwd, trimmed);

  if (!isWithinDirectory(resolvedTarget, resolvedBase) && !isWithinDirectory(resolvedTarget, canonicalBase)) {
    throw new Error(`Output path must stay inside ${resolvedBase}`);
  }

  if (path.extname(resolvedTarget).toLowerCase() !== '.json') {
    throw new Error('Output path must end with .json');
  }

  // Verify no existing target file is a symlink and no existing ancestor symlink escapes canonicalBase.
  try {
    const targetStat = lstatSync(resolvedTarget);
    if (targetStat.isSymbolicLink() || targetStat.isDirectory()) {
      throw new Error('Output path cannot be a symlink or directory');
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
      throw err;
    }
  }

  const ancestor = findDeepestExistingAncestor(path.dirname(resolvedTarget));
  const canonicalAncestor = realpathSync(ancestor);
  if (canonicalAncestor !== canonicalBase && !isWithinDirectory(canonicalAncestor, canonicalBase)) {
    throw new Error(`Output path ancestor escapes ${canonicalBase} via symlink`);
  }

  const relFromAncestor = path.relative(ancestor, resolvedTarget);
  const canonicalTarget = path.resolve(canonicalAncestor, relFromAncestor);
  if (!isWithinDirectory(canonicalTarget, canonicalBase)) {
    throw new Error(`Resolved output path escapes ${canonicalBase}`);
  }

  return canonicalTarget;
}

async function writeFileAtomic(targetPath: string, content: string, allowedBaseDir: string): Promise<void> {
  const dir = path.dirname(targetPath);
  await mkdir(dir, { recursive: true });

  const canonicalBase = realpathSync(path.resolve(allowedBaseDir));
  const canonicalDir = realpathSync(dir);
  if (canonicalDir !== canonicalBase && !isWithinDirectory(canonicalDir, canonicalBase)) {
    throw new Error(`Target directory escapes ${canonicalBase} via symlink`);
  }

  const tmpPath = path.join(
    canonicalDir,
    `.${path.basename(targetPath)}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`
  );
  try {
    await writeFile(tmpPath, content, { encoding: 'utf8', flag: 'wx', mode: 0o644 });
    await rename(tmpPath, path.join(canonicalDir, path.basename(targetPath)));
  } catch (err) {
    await rm(tmpPath, { force: true }).catch(() => {});
    throw err;
  }
}

async function main(): Promise<void> {
  const outArg = process.argv[2];
  const outputPath = resolveSafeOutputPath(outArg, allowedRootPrefix, process.cwd());
  const payload = buildStaticIntelligenceExportPayload();
  await writeFileAtomic(outputPath, `${JSON.stringify(payload, null, 2)}\n`, allowedRootPrefix);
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
