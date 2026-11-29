import { test } from 'node:test';
import assert from 'node:assert/strict';
import { project, ids } from './helpers.mjs';
import { scan } from '../src/scan.mjs';

const find = (root, id) => scan(root).findings.filter((f) => f.id === id);
const app = (release, extra = {}) => ({ 'app/build.gradle.kts': `plugins { id("com.android.application") }\nandroid {\n namespace = "com.acme.shop"\n buildTypes {\n  release {\n${release}\n  }\n }\n}\n`, ...extra });

test('AGP 9.3 optimization { enable = true } counts as minified (regression: CW-AND-001 false positive)', () => {
  assert.ok(!ids(project(app('   optimization {\n     enable = true\n   }'))).includes('CW-AND-001'));
  assert.ok(ids(project(app('   optimization {\n     enable = false\n   }'))).includes('CW-AND-001'));
});

test('a release type defined in a convention plugin is unknown, not a failure', () => {
  const root = project({ 'app/build.gradle.kts': 'plugins { id("com.android.application"); id("acme.android.app") }', 'build-logic/convention/AndroidApp.kt': 'class AndroidApp' });
  const hit = find(root, 'CW-AND-001')[0];
  assert.equal(hit.evidence, 'unknown');
  assert.equal(hit.severity, 'info');
});

test('keep rules that undo R8 are flagged, but only in the app module', () => {
  const root = project({
    ...app('   isMinifyEnabled = true\n   proguardFiles(getDefaultProguardFile("proguard-android.txt"))'),
    'app/proguard-rules.pro': '-dontobfuscate\n-keep class com.acme.shop.** { *; }\n-keep class com.squareup.moshi.** { *; }',
    'gradle.properties': 'android.enableR8.fullMode=false',
    'lib/proguard-rules.pro': '-dontobfuscate',
  });
  const found = scan(root).findings;
  assert.ok(found.some((f) => f.id === 'CW-AND-008' && f.detail === '-dontobfuscate' && f.file === 'app/proguard-rules.pro'));
  assert.ok(!found.some((f) => f.id === 'CW-AND-008' && f.file === 'lib/proguard-rules.pro'), 'library rules are filtered by AGP 9');
  assert.ok(found.some((f) => f.id === 'CW-AND-008' && /proguard-android\.txt/.test(f.detail)));
  const keeps = found.filter((f) => f.id === 'CW-AND-009');
  assert.equal(keeps.length, 1, 'only the package-wide keep on the app\'s own package');
  assert.ok(found.some((f) => f.id === 'CW-AND-007'));
});

test('user CAs outside debug-overrides, overridable and single pins are flagged', () => {
  const nsc = `<network-security-config>
  <base-config><trust-anchors><certificates src="system"/><certificates src="user"/></trust-anchors></base-config>
  <domain-config><domain>api.acme.com</domain><pin-set expiration="2020-01-01"><pin digest="SHA-256">a</pin></pin-set>
  <trust-anchors><certificates src="system" overridePins="true"/></trust-anchors></domain-config>
  <debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides>
</network-security-config>`;
  const root = project(app('   isMinifyEnabled = true', { 'app/src/main/res/xml/network_security_config.xml': nsc }));
  assert.equal(find(root, 'CW-AND-010').length, 1, 'the debug-overrides entry is safe');
  const pins = find(root, 'CW-AND-011').map((h) => h.detail).join(' | ');
  assert.match(pins, /overridePins/);
  assert.match(pins, /expired on 2020-01-01/);
  assert.match(pins, /no backup pin/);
});

test('unguarded WebView debugging, exported components and unbound integrity requests are flagged', () => {
  const root = project(app('   isMinifyEnabled = true', {
    'app/src/main/AndroidManifest.xml': `<manifest><application>
<activity android:name=".Main" android:exported="true"><intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity>
<service android:name=".Sync" android:exported="true"/>
<receiver android:name=".Safe" android:exported="true" android:permission="com.acme.SIGNATURE"/>
</application></manifest>`,
    'app/src/main/java/com/acme/Web.kt': 'WebView.setWebContentsDebuggingEnabled(true)',
    'app/src/main/java/com/acme/Guarded.kt': 'if (BuildConfig.DEBUG) {\n  WebView.setWebContentsDebuggingEnabled(true)\n}',
    'app/src/main/java/com/acme/Integrity.kt': 'val req = StandardIntegrityTokenRequest.builder().build()',
  }));
  assert.deepEqual(find(root, 'CW-AND-012').map((h) => h.file), ['app/src/main/java/com/acme/Web.kt']);
  const exported = find(root, 'CW-AND-013').map((h) => h.detail);
  assert.deepEqual(exported, ['exported service .Sync with no android:permission']);
  assert.ok(ids(root).includes('CW-AND-014'));
});

test('a mapping file inside app assets is high; one in build output is ignored', () => {
  const mapping = '# compiler: R8\ncom.acme.Price -> a.b:\n';
  const root = project(app('   isMinifyEnabled = true', { 'app/src/main/assets/mapping.txt': mapping, 'app/build/outputs/mapping/release/mapping.txt': mapping }));
  const hits = find(root, 'CW-AND-015');
  assert.deepEqual(hits.map((h) => [h.file, h.severity]), [['app/src/main/assets/mapping.txt', 'high']]);
});

test('attestation with no server verification, on-device decoding and shipped debug providers are flagged', () => {
  const root = project(app('   isMinifyEnabled = true', {
    'app/build.gradle.kts': 'plugins { id("com.android.application") }\nandroid { buildTypes { release { isMinifyEnabled = true } } }\ndependencies { implementation("com.google.firebase:firebase-appcheck-debug:18.0.0") }',
    'app/src/main/java/com/acme/Check.kt': 'Firebase.appCheck.installAppCheckProviderFactory(DebugAppCheckProviderFactory.getInstance())\nval m = IntegrityManagerFactory.createStandard(ctx)\nplayintegrity.decodeIntegrityToken(token)',
    'server/api.ts': 'export const handler = () => {}',
  }));
  const att = find(root, 'CW-ATT-001');
  assert.ok(att.some((h) => h.severity === 'critical' && /decodes its own/.test(h.detail)));
  assert.ok(att.some((h) => /Firebase App Check is requested/.test(h.detail) && h.severity === 'low'));
  const dbg = find(root, 'CW-ATT-002').map((h) => h.detail).join(' | ');
  assert.match(dbg, /implementation dependency/);
  assert.match(dbg, /DebugAppCheckProviderFactory installed/);
  const verified = project({
    'app/src/main/java/com/acme/Check.kt': 'val m = IntegrityManagerFactory.createStandard(ctx)',
    'server/verify.ts': "await fetch('https://playintegrity.googleapis.com/v1/x:decodeIntegrityToken')",
  });
  assert.ok(!ids(verified).includes('CW-ATT-001'));
});

test('iOS: inspectable WebViews, plist secrets and tokens in UserDefaults are flagged', () => {
  const root = project({
    'ios/App/Info.plist': '<dict><key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoadsInWebContent</key><true/></dict><key>StripeSecretKey</key><string>abcdefghijklmnop</string><key>ApiBase</key><string>$(API_BASE)</string></dict>',
    'ios/App/Config/Release.xcconfig': 'API_SECRET = s3cr3tvalue\nAPI_BASE = https://api',
    'ios/App/Web.swift': 'webView.isInspectable = true\n#if DEBUG\nother.isInspectable = true\n#endif\nUserDefaults.standard.set(jwt, forKey: "authToken")',
    'ios/App/AppDelegate.swift': 'import UIKit\nAppCheck.setAppCheckProviderFactory(AppCheckDebugProviderFactory())',
  });
  assert.equal(find(root, 'CW-IOS-004').length, 1);
  assert.equal(find(root, 'CW-IOS-005').length, 2);
  assert.ok(ids(root).includes('CW-IOS-006'));
  assert.ok(find(root, 'CW-IOS-001').some((h) => /InWebContent/.test(h.detail) && h.severity === 'low'));
  assert.ok(ids(root).includes('CW-ATT-002'));
  assert.ok(!JSON.stringify(scan(root)).includes('s3cr3tvalue'));
});

test('React Native with Hermes off, an unobfuscated Flutter release and Capacitor debug settings are flagged', () => {
  const root = project({
    'package.json': { dependencies: { 'react-native': '0.84.0', '@capacitor/core': '7.0.0' } },
    'android/gradle.properties': 'hermesEnabled=false',
    'mobile/pubspec.yaml': 'name: shop\nflutter:\n  uses-material-design: true\n',
    '.github/workflows/release.yml': 'steps:\n  - run: flutter build appbundle --release \\\n      --obfuscate\n  - run: flutter build ipa --obfuscate --split-debug-info=build/symbols\n  - run: flutter build apk --dart-define=STRIPE_SECRET=sk_test_abc',
    'mobile/lib/env.dart': "const k = String.fromEnvironment('API_SECRET');",
    'capacitor.config.ts': "export default { server: { url: 'http://192.168.1.5:5173', cleartext: true }, android: { webContentsDebuggingEnabled: true } }",
  });
  assert.ok(ids(root).includes('CW-RN-001'));
  const fl = find(root, 'CW-FL-001').map((h) => h.detail);
  assert.ok(fl.includes('release build without --split-debug-info'), 'line continuations are joined');
  assert.ok(fl.some((d) => /--obfuscate and --split-debug-info/.test(d)));
  assert.equal(fl.length, 2, 'the fully flagged ipa build passes');
  assert.ok(find(root, 'CW-FL-003').some((h) => /STRIPE_SECRET/.test(h.detail)));
  assert.ok(find(root, 'CW-FL-003').some((h) => h.file === 'mobile/lib/env.dart'));
  assert.equal(find(root, 'CW-CAP-001').length, 3);
  assert.ok(!JSON.stringify(scan(root)).includes('sk_test_abc'));
});

test('--platform android includes the cross-platform mobile checks', () => {
  const root = project({ 'package.json': { dependencies: { 'react-native': '0.84.0' } }, 'android/gradle.properties': 'hermesEnabled=false' });
  assert.ok(ids(root, { platforms: ['android'] }).includes('CW-RN-001'));
  assert.ok(!ids(root, { platforms: ['web'] }).includes('CW-RN-001'));
});
