import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { resolveSafeOutputPath } from '../../../scripts/export-static-intelligence.ts';

test('resolveSafeOutputPath allows valid .json paths inside base directory and rejects traversal/symlink escapes', () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sentra-export-test-'));
  const allowedDir = path.join(tmpRoot, 'edge-static');
  const outsideDir = path.join(tmpRoot, 'outside');
  fs.mkdirSync(allowedDir, { recursive: true });
  fs.mkdirSync(outsideDir, { recursive: true });

  try {
    // 1. Valid nested path inside allowedDir succeeds.
    const valid = resolveSafeOutputPath('v1/intelligence.json', allowedDir, allowedDir);
    assert.equal(valid, path.join(fs.realpathSync(allowedDir), 'v1', 'intelligence.json'));

    // 2. Parent traversal segments are rejected.
    assert.throws(
      () => resolveSafeOutputPath('../outside/evil.json', allowedDir, allowedDir),
      /traversal|inside/i
    );

    // 3. Absolute path outside allowedDir is rejected.
    assert.throws(
      () => resolveSafeOutputPath(path.join(outsideDir, 'evil.json'), allowedDir, allowedDir),
      /inside/i
    );

    // 4. Non-.json file extension is rejected.
    assert.throws(
      () => resolveSafeOutputPath('v1/script.sh', allowedDir, allowedDir),
      /\.json/i
    );

    // 5. Symlink directory escaping allowedDir is rejected.
    const escapeLink = path.join(allowedDir, 'escape-link');
    fs.symlinkSync(outsideDir, escapeLink, 'dir');
    assert.throws(
      () => resolveSafeOutputPath('escape-link/pwn.json', allowedDir, allowedDir),
      /symlink|escapes/i
    );

    // 6. Symlink file target is rejected.
    const outsideFile = path.join(outsideDir, 'target.json');
    fs.writeFileSync(outsideFile, '{}', 'utf8');
    const fileLink = path.join(allowedDir, 'link.json');
    fs.symlinkSync(outsideFile, fileLink, 'file');
    assert.throws(
      () => resolveSafeOutputPath('link.json', allowedDir, allowedDir),
      /symlink/i
    );

    // 7. Null byte / empty arguments are rejected.
    assert.throws(() => resolveSafeOutputPath('', allowedDir, allowedDir), /Invalid/i);
    assert.throws(() => resolveSafeOutputPath('v1/a\0.json', allowedDir, allowedDir), /Invalid/i);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});
