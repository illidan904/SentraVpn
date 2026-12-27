import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';

const ANDROID_DIR = path.resolve(import.meta.dirname, '../../src-tauri/gen/android');
const APP_GRADLE_PATH = path.join(ANDROID_DIR, 'app/build.gradle.kts');
const BUILDSRC_GRADLE_PATH = path.join(ANDROID_DIR, 'buildSrc/build.gradle.kts');
const DEPENDABOT_PATH = path.resolve(import.meta.dirname, '../../../.github/dependabot.yml');

function parseSemver(version: string): [number, number, number] {
  const [major = 0, minor = 0, patch = 0] = version
    .split('-')[0]
    .split('.')
    .map((part) => Number.parseInt(part, 10));
  return [major, minor, patch];
}

function compareSemver(a: string, b: string): number {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  for (let i = 0; i < 3; i += 1) {
    if (pa[i] !== pb[i]) return pa[i] - pb[i];
  }
  return 0;
}

test('Android app/build.gradle.kts pins androidx.core to 1.15.0 for compileSdk 35 / AGP 8.5.2 compatibility without weakening lint or minSdk', () => {
  const gradle = fs.readFileSync(APP_GRADLE_PATH, 'utf8');
  const buildSrc = fs.readFileSync(BUILDSRC_GRADLE_PATH, 'utf8');

  // Preserve Tauri v2 Android toolchain & minSdk/lint guardrails
  assert.match(gradle, /\bcompileSdk\s*=\s*35\b/, 'compileSdk must remain 35');
  assert.match(gradle, /\bminSdk\s*=\s*24\b/, 'minSdk must remain 24');
  assert.match(buildSrc, /com\.android\.tools\.build:gradle:8\.5\.2/, 'AGP must remain 8.5.2');
  assert.equal(/abortOnError\s*=\s*false/.test(gradle), false, 'Android Lint abortOnError must not be disabled');

  // Explicit androidx.core pins compatible with API 35 & AGP 8.5.2
  assert.ok(
    gradle.includes('implementation("androidx.core:core:1.15.0")'),
    'Must explicitly pin androidx.core:core:1.15.0'
  );
  assert.ok(
    gradle.includes('implementation("androidx.core:core-ktx:1.15.0")'),
    'Must explicitly pin androidx.core:core-ktx:1.15.0'
  );

  // Guard against transitive bumps (e.g. androidx.core 1.20.0 requiring API 37 / AGP 9.1.0+)
  assert.match(
    gradle,
    /configurations\.all\s*\{[\s\S]*resolutionStrategy\s*\{[\s\S]*force\([\s\S]*"androidx\.core:core:1\.15\.0"[\s\S]*"androidx\.core:core-ktx:1\.15\.0"[\s\S]*\)/,
    'Must enforce androidx.core:1.15.0 via configurations.all resolutionStrategy.force'
  );

  // Verify no androidx.core declaration exceeds 1.15.x
  const coreMatches = [...gradle.matchAll(/androidx\.core:core(?:-ktx)?:([0-9]+\.[0-9]+\.[0-9]+)/g)];
  assert.ok(coreMatches.length >= 4, 'Expected explicit implementation and force coordinates for androidx.core');
  for (const match of coreMatches) {
    assert.ok(
      compareSemver(match[1], '1.16.0') < 0,
      `androidx.core version ${match[1]} must stay below 1.16.0 for compileSdk 35 / AGP 8.5.2`
    );
  }

  // Balanced delimiters check for Kotlin DSL sanity
  let parens = 0;
  let braces = 0;
  for (const ch of gradle) {
    if (ch === '(') parens += 1;
    else if (ch === ')') parens -= 1;
    else if (ch === '{') braces += 1;
    else if (ch === '}') braces -= 1;
    assert.ok(parens >= 0, 'Unmatched closing parenthesis in app/build.gradle.kts');
    assert.ok(braces >= 0, 'Unmatched closing brace in app/build.gradle.kts');
  }
  assert.equal(parens, 0, 'Unbalanced parentheses in app/build.gradle.kts');
  assert.equal(braces, 0, 'Unbalanced braces in app/build.gradle.kts');
});

test('.github/dependabot.yml ignores incompatible androidx.core (>= 1.16.0) and AGP (>= 9.0.0) upgrades in Gradle', () => {
  const yml = fs.readFileSync(DEPENDABOT_PATH, 'utf8');

  assert.equal(/\t/.test(yml), false, 'dependabot.yml must not contain tabs');

  const gradleIdx = yml.indexOf('package-ecosystem: "gradle"');
  assert.ok(gradleIdx >= 0, 'Expected gradle ecosystem entry in dependabot.yml');
  const gradleSection = yml.slice(gradleIdx);

  assert.ok(
    gradleSection.includes('directory: "/sentra-client/src-tauri/gen/android"'),
    'Gradle Dependabot directory must target Android project'
  );

  for (const dep of ['androidx.core:core', 'androidx.core:core-ktx']) {
    assert.match(
      gradleSection,
      new RegExp(`dependency-name:\\s*"${dep.replace('.', '\\.')}"\\s*\\n\\s*versions:\\s*\\n\\s*-\\s*">= 1\\.16\\.0"`),
      `Dependabot gradle config must ignore ${dep} >= 1.16.0`
    );
  }

  for (const agp of [
    'com.android.tools.build:gradle',
    'com.android.application',
    'com.android.library',
  ]) {
    assert.match(
      gradleSection,
      new RegExp(`dependency-name:\\s*"${agp.replace(/\./g, '\\.')}"\\s*\\n\\s*versions:\\s*\\n\\s*-\\s*">= 9\\.0\\.0"`),
      `Dependabot gradle config must ignore ${agp} >= 9.0.0`
    );
  }
});
