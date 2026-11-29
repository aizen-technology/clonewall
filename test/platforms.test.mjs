import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { project, ids } from './helpers.mjs';
import { scan } from '../src/scan.mjs';

const gradle = (release) => `plugins { id 'com.android.application' }\nandroid {\n  buildTypes {\n${release}\n  }\n}\n`;

test('an Android app that is debuggable, allows cleartext and ships unminified is flagged on each', () => {
  const root = project({
    'app/build.gradle': gradle('    release {\n      minifyEnabled false\n    }'),
    'app/src/main/AndroidManifest.xml': '<application android:debuggable="true" android:usesCleartextTraffic="true" android:allowBackup="true">',
  });
  const found = ids(root);
  for (const id of ['CW-AND-001', 'CW-AND-002', 'CW-AND-003', 'CW-AND-004', 'CW-AND-005', 'CW-AND-006']) assert.ok(found.includes(id), id);
  assert.deepEqual(scan(root).platforms, ['android']);
});

test('a hardened Android app (R8 on, Play Integrity, pinning) raises none of those findings', () => {
  const root = project({
    'app/build.gradle.kts': 'plugins { id("com.android.application") }\nandroid { buildTypes { getByName("release") { isMinifyEnabled = true\n isShrinkResources = true } } }\ndependencies { implementation("com.google.android.play:integrity:1.4.0") }',
    'app/src/main/AndroidManifest.xml': '<application android:allowBackup="false" android:networkSecurityConfig="@xml/nsc">',
    'app/src/main/res/xml/nsc.xml': '<network-security-config><domain-config><pin-set><pin digest="SHA-256">x</pin><pin digest="SHA-256">backup</pin></pin-set></domain-config></network-security-config>',
  });
  assert.deepEqual(ids(root).filter((i) => i.startsWith('CW-AND')), []);
});

test('an Android app with no release build type is flagged for missing minification', () => {
  const root = project({ 'app/build.gradle': gradle('    debug { }') });
  const hit = scan(root).findings.find((f) => f.id === 'CW-AND-001');
  assert.match(hit.detail, /no release build type/);
});

test('an iOS app with ATS off and no App Attest is flagged', () => {
  const root = project({
    'ios/App/Info.plist': '<dict><key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key>\n<true/></dict></dict>',
    'ios/App/AppDelegate.swift': 'import UIKit',
  });
  const found = ids(root);
  assert.ok(found.includes('CW-IOS-001') && found.includes('CW-IOS-003'));
  const attested = project({ 'ios/App/Info.plist': '<dict/>', 'ios/App/Attest.swift': 'let s = DCAppAttestService.shared' });
  assert.ok(!ids(attested).includes('CW-IOS-003'));
});

test('an Electron app with asar off, Node in the renderer, no fuses and unguarded DevTools is flagged on each', () => {
  const root = project({
    'package.json': { devDependencies: { electron: '33.0.0' }, build: { asar: false } },
    'src/main.js': 'new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false } });\nwin.webContents.openDevTools();',
  });
  const found = ids(root);
  for (const id of ['CW-ELE-001', 'CW-ELE-002', 'CW-ELE-003', 'CW-ELE-004']) assert.ok(found.includes(id), id);
  assert.ok(scan(root).platforms.includes('desktop'));
});

const SAFE_FUSES = `new FusesPlugin({
  version: FuseVersion.V1,
  [FuseV1Options.RunAsNode]: false,
  [FuseV1Options.EnableCookieEncryption]: true,
  [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false,
  [FuseV1Options.EnableNodeCliInspectArguments]: false,
  [FuseV1Options.EnableEmbeddedAsarIntegrityValidation]: true,
  [FuseV1Options.OnlyLoadAppFromAsar]: true,
  [FuseV1Options.GrantFileProtocolExtraPrivileges]: false,
})`;

test('an Electron app with every fuse set safely and guarded DevTools is not flagged for them', () => {
  const root = project({
    'package.json': { devDependencies: { electron: '33.0.0', '@electron-forge/plugin-fuses': '7.0.0' } },
    'forge.config.js': `module.exports = { plugins: [${SAFE_FUSES}] };`,
    'src/main.js': 'if (!app.isPackaged) win.webContents.openDevTools();',
  });
  const found = ids(root);
  assert.ok(!found.includes('CW-ELE-003') && !found.includes('CW-ELE-004'));
});

test('installing the fuses plugin is not enough: each fuse left at its unsafe default is flagged', () => {
  const root = project({
    'package.json': { devDependencies: { electron: '33.0.0', '@electron-forge/plugin-fuses': '7.0.0' } },
    'forge.config.js': 'module.exports = { plugins: [new FusesPlugin({ version: FuseVersion.V1, [FuseV1Options.RunAsNode]: false })] };',
  });
  const hits = scan(root).findings.filter((f) => f.id === 'CW-ELE-003');
  assert.ok(!hits.some((h) => /^RunAsNode/.test(h.detail)), 'RunAsNode is set safely');
  assert.ok(hits.some((h) => /^EnableNodeCliInspectArguments is not set/.test(h.detail) && h.severity === 'high'));
  assert.ok(hits.some((h) => /^OnlyLoadAppFromAsar/.test(h.detail)));
  const builder = project({
    'package.json': { devDependencies: { electron: '33.0.0' }, build: { electronFuses: { runAsNode: true } } },
  });
  assert.ok(scan(builder).findings.some((f) => f.id === 'CW-ELE-003' && f.detail.startsWith('RunAsNode is true')));
});

test('an Express API with login routes but no rate limit or bot challenge gets two unknown findings', () => {
  const root = project({ 'package.json': { dependencies: { express: '5.0.0' } }, 'src/routes/login.js': 'router.post("/login")' });
  const hits = scan(root).findings.filter((f) => f.id.startsWith('CW-API'));
  assert.deepEqual(hits.map((h) => h.id).sort(), ['CW-API-001', 'CW-API-002']);
  assert.ok(hits.every((h) => h.evidence === 'unknown'), 'absence in code is not proof of absence');
  const limited = project({
    'package.json': { dependencies: { express: '5.0.0', 'express-rate-limit': '7.0.0', 'react-google-recaptcha': '3.0.0' } },
    'src/routes/login.js': "await fetch('https://www.google.com/recaptcha/api/siteverify', { method: 'POST' })",
  });
  assert.ok(!ids(limited).some((i) => i.startsWith('CW-API')));
});

test('a home-grown rate limiter is noted as info, asking whether it covers data endpoints', () => {
  const root = project({
    'package.json': { dependencies: { '@nestjs/core': '11.0.0' } },
    'src/common/rate-limit/rate-limit.guard.ts': 'export class RateLimitGuard {}',
    'src/common/rate-limit/rate-limit.guard.spec.ts': 'describe("RateLimitGuard")',
  });
  const hit = scan(root).findings.find((f) => f.id === 'CW-API-001');
  assert.equal(hit.severity, 'info');
  assert.equal(hit.file, 'src/common/rate-limit/rate-limit.guard.ts');
});

test('a Dockerfile that copies the whole folder needs .env in .dockerignore', () => {
  assert.ok(ids(project({ Dockerfile: 'FROM node:22\nCOPY . .\n' })).includes('CW-DEP-001'));
  assert.ok(ids(project({ Dockerfile: 'FROM node:22\nCOPY . .\n', '.dockerignore': 'node_modules\n' })).includes('CW-DEP-001'));
  assert.ok(!ids(project({ Dockerfile: 'FROM node:22\nCOPY . .\n', '.dockerignore': 'node_modules\n.env\n.env.*\n!.env.example\n' })).includes('CW-DEP-001'));
});

test('a local .env that git would commit is flagged; an ignored one is not', () => {
  const root = project({ '.env': 'X=1', '.env.local': 'Y=2', '.gitignore': '.env.local\n' });
  execFileSync('git', ['init', '-q', root]);
  const hits = scan(root).findings.filter((f) => f.id === 'CW-DEP-002').map((f) => f.file);
  assert.deepEqual(hits, ['.env']);
});

test('min severity and platform filters narrow the findings', () => {
  const root = project({
    'app/build.gradle': gradle('    release { minifyEnabled false }'),
    'app/src/main/AndroidManifest.xml': '<application android:debuggable="true">',
    'src/main.js': 'nodeIntegration: true',
    'package.json': { devDependencies: { electron: '33.0.0' } },
  });
  const high = scan(root, { minSeverity: 'high' }).findings;
  assert.ok(high.length && high.every((f) => ['critical', 'high'].includes(f.severity)));
  const androidOnly = scan(root, { platforms: ['android'] }).findings;
  assert.ok(androidOnly.length && androidOnly.every((f) => f.platform === 'android' || f.platform === 'any'));
});

test('a project with nothing to report still lists what the scan cannot decide', () => {
  const result = scan(project({ 'README.md': '# hi' }));
  assert.equal(result.findings.length, 0);
  assert.ok(result.notCovered.length >= 4);
});
