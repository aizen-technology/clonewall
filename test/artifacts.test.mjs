import { test } from 'node:test';
import assert from 'node:assert/strict';
import { project, ids, zip, asar, writeArtifact, FAKE_AWS } from './helpers.mjs';
import { scan } from '../src/scan.mjs';

const find = (result, id) => result.findings.filter((f) => f.id === id);
const HERMES = Buffer.from([0xc6, 0x1f, 0xbc, 0x03, 0xc1, 0x03, 0x19, 0x1f, 0, 0, 0, 0]);

test('an APK is scanned in place: plain RN bundle, shipped map, key, model and Mono Unity code are found', () => {
  const apk = writeArtifact('shop.apk', zip({
    'AndroidManifest.xml': Buffer.from([3, 0, 8, 0, 0, 0]),
    'classes.dex': Buffer.from('dex\n035\0'),
    'assets/index.android.bundle': `var __BUNDLE_START_TIME__=1;const k="${FAKE_AWS}";`,
    'assets/index.android.bundle.map': JSON.stringify({ version: 3, sources: ['App.tsx'], sourcesContent: ['export default App'], mappings: 'AAAA' }),
    'assets/models/ranker.tflite': Buffer.from('TFL3\0\0'),
    'assets/bin/Data/Managed/Assembly-CSharp.dll': Buffer.from('MZ\0\0'),
    '../evil.txt': 'zip slip',
  }));
  const r = scan(apk);
  assert.equal(r.artifact, 'android');
  assert.ok(r.platforms.includes('android'));
  for (const id of ['CW-RN-001', 'CW-WEB-001', 'CW-SEC-001', 'CW-ML-001', 'CW-UNI-001']) assert.ok(find(r, id).length, id);
  assert.equal(find(r, 'CW-SEC-001')[0].severity, 'critical');
  assert.ok(!r.findings.some((f) => f.file.includes('..')), 'members that climb out of the archive are dropped');
});

test('a Hermes bytecode bundle is not reported as plain JavaScript', () => {
  const apk = writeArtifact('ok.apk', zip({ 'assets/index.android.bundle': HERMES }));
  assert.ok(!find(scan(apk), 'CW-RN-001').length);
});

test('an IPA with a dSYM and Mach-O app is read, and its debug companion flagged', () => {
  const ipa = writeArtifact('shop.ipa', zip({
    'Payload/Shop.app/Shop': Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 0, 0]),
    'Payload/Shop.app/Shop.app.dSYM/Contents/Resources/DWARF/Shop': Buffer.from([0xcf, 0xfa, 0xed, 0xfe]),
    'Payload/Shop.app/main.jsbundle': 'console.log("plain")',
  }));
  const r = scan(ipa);
  assert.equal(r.artifact, 'ipa');
  assert.ok(find(r, 'CW-PKG-003').some((f) => /dSYM/.test(f.detail)));
  assert.ok(find(r, 'CW-RN-001').length);
});

test('an asar is scanned as shipped code: renderer settings, debug switches and secrets inside it are found', () => {
  const file = writeArtifact('app.asar', asar({
    'package.json': '{"name":"desk","main":"main.js"}',
    'main.js': `new BrowserWindow({ webPreferences: { nodeIntegration: true, sandbox: false } });\napp.commandLine.appendSwitch('remote-debugging-port', '9222');\nconst key = "${FAKE_AWS}";`,
    'node_modules/dep/index.js.map': '{"version":3,"mappings":"","sourcesContent":["x"]}',
  }));
  const r = scan(file);
  assert.equal(r.artifact, 'asar');
  for (const id of ['CW-ELE-002', 'CW-ELE-005', 'CW-ELE-006', 'CW-SEC-001']) assert.ok(find(r, id).length, id);
  assert.ok(!find(r, 'CW-WEB-001').length, 'third-party maps in node_modules are not your source');
});

test('a folder with an installed Electron app reads the asar inside it and the fuse wire of the binary', () => {
  // Wire: sentinel, version 1, 9 fuses. RunAsNode on, cookies off, NODE_OPTIONS off, inspect on, integrity on, only-asar off.
  const wire = Buffer.concat([Buffer.from('dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX'), Buffer.from([1, 9]), Buffer.from('100110r00')]);
  const root = project({
    'release/win-unpacked/Desk.exe': Buffer.concat([Buffer.from('MZ'), Buffer.alloc(1000), wire, Buffer.alloc(100)]),
    'release/win-unpacked/resources/app.asar': asar({ 'main.js': 'win.loadURL(x)', 'dist/app.js.map': '{"version":3,"mappings":"","sourcesContent":["secret"]}' }),
  });
  const r = scan(root);
  const fuses = find(r, 'CW-ELE-007').map((f) => f.detail.split(' ')[0]);
  assert.deepEqual(fuses.sort(), ['EnableCookieEncryption', 'EnableNodeCliInspectArguments', 'OnlyLoadAppFromAsar', 'RunAsNode'].sort());
  assert.ok(find(r, 'CW-WEB-001').some((f) => f.file.startsWith('release/win-unpacked/resources/app.asar/')));
});

test('packaging pitfalls: PyInstaller key, deno --env-file, PDBs in publish, Go without -trimpath, bun sourcemap', () => {
  const root = project({
    'build.spec': 'block_cipher = pyi_crypto.PyiBlockCipher(key="x")',
    'scripts/build.sh': 'deno compile --allow-net --env-file=.env main.ts\ngo build -o bin/app ./cmd\nbun build ./cli.ts --compile --sourcemap --outfile cli',
    'publish/App.pdb': Buffer.from('Microsoft C/C++ MSF 7.00\0'),
    'App/App.csproj': '<Project><PropertyGroup><PublishSingleFile>true</PublishSingleFile></PropertyGroup></Project>',
  });
  const found = ids(root);
  for (const id of ['CW-PKG-001', 'CW-PKG-002', 'CW-PKG-003', 'CW-PKG-004', 'CW-PKG-005', 'CW-PKG-006']) assert.ok(found.includes(id), id);
  assert.equal(scan(root).findings.find((f) => f.id === 'CW-PKG-006').severity, 'medium');
});

test('a shipped WebAssembly module with DWARF is flagged; a stripped one is not', () => {
  const custom = (name) => {
    const n = Buffer.from(name);
    const body = Buffer.concat([Buffer.from([n.length]), n, Buffer.from([0])]);
    return Buffer.concat([Buffer.from([0, body.length]), body]);
  };
  const header = Buffer.from([0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0]);
  const root = project({ 'dist/debug.wasm': Buffer.concat([header, custom('.debug_info'), custom('name')]), 'dist/clean.wasm': header });
  const hits = scan(root).findings.filter((f) => f.id === 'CW-WASM-001');
  assert.deepEqual(hits.map((h) => [h.file, h.severity]), [['dist/debug.wasm', 'medium']]);
});

test('Tauri without CSP or with devtools on, and a TF.js model in public/, are flagged', () => {
  const root = project({
    'src-tauri/tauri.conf.json': { app: { security: { csp: null } } },
    'src-tauri/Cargo.toml': '[dependencies]\ntauri = { version = "2", features = ["devtools"] }',
    'public/model/model.json': { modelTopology: {}, weightsManifest: [] },
  });
  const found = ids(root);
  for (const id of ['CW-TAU-001', 'CW-TAU-002', 'CW-ML-001']) assert.ok(found.includes(id), id);
});

test('a missing path and an unsupported file give clear errors', () => {
  assert.throws(() => scan('/no/such/thing'), /not found/);
  const txt = writeArtifact('notes.txt', 'hi');
  assert.throws(() => scan(txt), /supported artifact/);
  assert.throws(() => scan(writeArtifact('broken.apk', 'not a zip')), /Not a ZIP/);
});
