import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';

const WORKFLOW_PATH = path.resolve(
  import.meta.dirname,
  '../../../.github/workflows/client-e2e-qa.yml'
);

function extractFoldedEmulatorScript(workflowContent: string): string {
  const lines = workflowContent.split(/\r?\n/);
  const startIdx = lines.findIndex((line) => line.trim() === 'script: >-');
  assert.ok(startIdx >= 0, 'Expected android-emulator-runner to use folded single-line `script: >-`');

  const collected: string[] = [];
  for (let i = startIdx + 1; i < lines.length; i += 1) {
    const line = lines[i];
    if (line.trim() === '') break;
    if (!line.startsWith('            ')) break;
    collected.push(line.slice(12));
  }
  assert.ok(collected.length > 0, 'Expected non-empty folded emulator script');
  return collected.join(' ');
}

test('client-e2e-qa.yml installs Maestro before emulator runner, exports PATH, captures logcat, and passes POSIX sh syntax check', () => {
  const content = fs.readFileSync(WORKFLOW_PATH, 'utf8');

  // Basic YAML hygiene & untouched release trigger scope
  assert.equal(/\t/.test(content), false, 'YAML must not contain tab characters');
  assert.ok(content.includes('workflow_dispatch:'), 'Must preserve workflow_dispatch trigger');
  assert.ok(content.includes("- 'v*.*.*'"), 'Must preserve v*.*.* tag trigger');
  assert.ok(content.includes('pull_request:'), 'Must preserve pull_request trigger');

  // 1. Dedicated Maestro install step MUST run before reactivecircus/android-emulator-runner
  const installStepIdx = content.indexOf('- name: Install Maestro CLI');
  const emulatorStepIdx = content.indexOf('uses: reactivecircus/android-emulator-runner@v2');
  assert.ok(installStepIdx > 0, 'Expected dedicated Install Maestro CLI step');
  assert.ok(emulatorStepIdx > installStepIdx, 'Install Maestro CLI must run before android-emulator-runner');

  const installBlock = content.slice(installStepIdx, emulatorStepIdx);
  assert.ok(
    installBlock.includes('curl -Ls "https://get.maestro.mobile.dev" | bash'),
    'Must install Maestro via official install script'
  );
  assert.ok(
    installBlock.includes('echo "$HOME/.maestro/bin" >> "$GITHUB_PATH"'),
    'Must append $HOME/.maestro/bin to $GITHUB_PATH'
  );

  // 2. Folded single-line POSIX sh script inside android-emulator-runner
  const foldedScript = extractFoldedEmulatorScript(content);
  assert.equal(foldedScript.includes('\n'), false, 'Folded script must be a single line for sh -c');
  assert.equal(
    foldedScript.includes('pipefail'),
    false,
    'POSIX /usr/bin/sh script must not rely on bash-only pipefail'
  );
  assert.ok(
    foldedScript.includes('export PATH="$HOME/.maestro/bin:$PATH"'),
    'Emulator script must explicitly export $HOME/.maestro/bin in PATH'
  );
  assert.ok(
    foldedScript.includes('command -v maestro'),
    'Emulator script must verify maestro is resolvable'
  );
  assert.ok(
    foldedScript.includes('adb logcat -c'),
    'Emulator script must clear logcat before running Maestro'
  );
  assert.ok(
    foldedScript.includes('"$HOME/.maestro/bin/maestro" test'),
    'Emulator script must invoke Maestro via absolute path $HOME/.maestro/bin/maestro'
  );
  assert.ok(
    foldedScript.includes('adb logcat -d > /tmp/android-e2e-logcat.txt'),
    'Emulator script must dump logcat to /tmp/android-e2e-logcat.txt while emulator is running'
  );
  for (const sig of ['FATAL EXCEPTION', 'ANR in', 'SingboxAutoRollback', 'bad file descriptor']) {
    assert.ok(
      foldedScript.includes(sig),
      `Logcat crash gate must assert against forbidden signature: ${sig}`
    );
  }

  // 3. Always upload /tmp/android-e2e-logcat.txt as CI artifact
  const uploadIdx = content.indexOf('uses: actions/upload-artifact@v4');
  assert.ok(uploadIdx > emulatorStepIdx, 'Upload artifact step must follow emulator runner');
  const uploadBlock = content.slice(uploadIdx - 120, uploadIdx + 260);
  assert.ok(uploadBlock.includes('if: always()'), 'Artifact upload must run with if: always()');
  assert.ok(
    uploadBlock.includes('/tmp/android-e2e-logcat.txt'),
    'Artifact upload must include /tmp/android-e2e-logcat.txt'
  );

  // 4. Verify real POSIX /bin/sh syntax parsing on Linux/macOS
  if (process.platform !== 'win32' && fs.existsSync('/bin/sh')) {
    execFileSync('/bin/sh', ['-n', '-c', foldedScript], { stdio: 'pipe' });
  }
});
