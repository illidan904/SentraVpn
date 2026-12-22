import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';

const TAURI_DIR = path.resolve(import.meta.dirname, '../../src-tauri');
const TAURI_CONF_PATH = path.join(TAURI_DIR, 'tauri.conf.json');
const HOOKS_PATH = path.join(TAURI_DIR, 'windows/hooks.nsh');
const RELEASE_WORKFLOW_PATH = path.resolve(
  import.meta.dirname,
  '../../../.github/workflows/release-clients.yml'
);

test('tauri.conf.json locks Windows identity, NSIS-only bundle, currentUser installMode, hooks.nsh, and passive updater', () => {
  const conf = JSON.parse(fs.readFileSync(TAURI_CONF_PATH, 'utf8')) as {
    $schema?: string;
    productName?: string;
    identifier?: string;
    bundle?: {
      active?: boolean;
      createUpdaterArtifacts?: boolean;
      targets?: string[];
      windows?: {
        nsis?: {
          installMode?: string;
          displayLanguageSelector?: boolean;
          installerHooks?: string;
        };
      };
    };
    plugins?: {
      updater?: {
        windows?: {
          installMode?: string;
        };
      };
    };
  };

  assert.equal(conf.$schema, 'https://schema.tauri.app/config/2');
  assert.equal(conf.productName, 'Sentra Connect');
  assert.equal(conf.identifier, 'com.sentra.connect');
  assert.equal(conf.bundle?.active, true);
  assert.equal(conf.bundle?.createUpdaterArtifacts, true);
  assert.deepEqual(conf.bundle?.targets, ['nsis']);

  const nsis = conf.bundle?.windows?.nsis;
  assert.ok(nsis, 'Expected bundle.windows.nsis configuration');
  assert.equal(nsis.installMode, 'currentUser');
  assert.equal(nsis.displayLanguageSelector, false);
  assert.equal(nsis.installerHooks, 'windows/hooks.nsh');
  assert.equal(fs.existsSync(path.join(TAURI_DIR, nsis.installerHooks)), true);

  assert.equal(conf.plugins?.updater?.windows?.installMode, 'passive');
});

test('windows/hooks.nsh stops running processes, removes legacy HKLM/WOW6432Node & MSI duplicates without deleting user data, and has balanced NSIS syntax', () => {
  const nsh = fs.readFileSync(HOOKS_PATH, 'utf8');

  assert.ok(nsh.includes('!include "LogicLib.nsh"'), 'Must include LogicLib.nsh');
  assert.ok(nsh.includes('!macro NSIS_HOOK_PREINSTALL'), 'Must define NSIS_HOOK_PREINSTALL');
  assert.ok(nsh.includes('!macro NSIS_HOOK_PREUNINSTALL'), 'Must define NSIS_HOOK_PREUNINSTALL');

  // Never declare NSIS Function inside a hook file included in Section Install
  assert.equal(/^\s*Function\s+/m.test(nsh), false, 'Must not declare Function inside NSIS hook macros');

  // Must stop running app & sing-box sidecar processes
  assert.ok(nsh.includes('taskkill /F /T /IM "sing-box.exe"'));
  assert.ok(nsh.includes('taskkill /F /T /IM "sing-box-x86_64-pc-windows-msvc.exe"'));
  assert.ok(nsh.includes('taskkill /F /T /IM "Sentra Connect.exe"'));

  // Must clean up legacy HKLM 64-bit & WOW6432Node entries (NSIS /S and MSI msiexec /x /qn)
  assert.ok(nsh.includes('Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall'));
  assert.ok(nsh.includes('Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall'));
  assert.ok(nsh.includes('ExecShellWait "runas" "$SYSDIR\\msiexec.exe" "/x $R1 /qn /norestart" SW_HIDE'));
  assert.ok(nsh.includes('ExecShellWait "runas" "$R5" "/S" SW_HIDE'));

  // Must NEVER wipe user settings or pass /DELETEAPPDATA in executable instructions
  const codeOnly = nsh
    .split(/\r?\n/)
    .filter((line) => !line.trim().startsWith(';'))
    .join('\n');
  assert.equal(codeOnly.includes('/DELETEAPPDATA'), false, 'Must never pass /DELETEAPPDATA');
  assert.equal(
    /RMDir\s+.*(APPDATA|LOCALAPPDATA)/i.test(codeOnly),
    false,
    'Must never delete %APPDATA% or %LOCALAPPDATA%'
  );

  // Static balance checks for NSIS directives, LogicLib blocks, and stack discipline
  const countMatches = (re: RegExp) => (codeOnly.match(re) || []).length;
  assert.equal(countMatches(/^\s*!macro\s+/gm), countMatches(/^\s*!macroend\b/gm), 'Balanced !macro / !macroend');
  assert.equal(
    countMatches(/\$\{(?:If|IfNot)\}/g),
    countMatches(/\$\{EndIf\}/g),
    'Balanced ${If}/${IfNot} and ${EndIf}'
  );
  assert.equal(countMatches(/\$\{Do\}/g), countMatches(/\$\{Loop\}/g), 'Balanced ${Do} / ${Loop}');
  assert.equal(
    countMatches(/^\s*Push\s+\$/gm) + countMatches(/nsExec::ExecToLog/g),
    countMatches(/^\s*Pop\s+\$/gm),
    'Balanced NSIS stack pushes (Push + nsExec return codes) and Pops'
  );
});

test('release-clients.yml builds Windows strictly with --bundles nsis and validates installer invariants', () => {
  const yml = fs.readFileSync(RELEASE_WORKFLOW_PATH, 'utf8');
  assert.equal(/\t/.test(yml), false, 'Workflow YAML must not contain tabs');
  assert.ok(
    yml.includes('npx tauri build --bundles nsis --target x86_64-pc-windows-msvc'),
    'Must build Windows strictly with --bundles nsis'
  );
  assert.equal(
    yml.includes('--bundles msi'),
    false,
    'Must never build conflicting WiX MSI bundles'
  );
  assert.ok(
    yml.includes('bundle.windows.nsis.installMode must be "currentUser"'),
    'Must assert currentUser installMode before Windows release build'
  );
});
