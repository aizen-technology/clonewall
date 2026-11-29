import { basename } from 'node:path';
import { isTest, serverCode, lineOf } from './util.mjs';

const manifests = (ctx) => ctx.textFiles.filter((f) => basename(f) === 'AndroidManifest.xml' && !/\/build\//.test(f));
const gradleFiles = (ctx) => ctx.textFiles.filter((f) => /^build\.gradle(\.kts)?$/.test(basename(f)));
const appModules = (ctx) => gradleFiles(ctx).filter((f) => /com\.android\.application/.test(ctx.read(f) ?? ''));
const moduleDir = (f) => f.split('/').slice(0, -1).join('/');
const plists = (ctx) => ctx.textFiles.filter((f) => basename(f) === 'Info.plist' && !/\/build\//.test(f));
const hasIos = (ctx) => plists(ctx).length > 0 && ctx.files.some((f) => /\.(swift|m|mm|xcodeproj\/project\.pbxproj)$/.test(f));
const anyFileMatches = (ctx, filter, re) => ctx.textFiles.filter(filter).some((f) => re.test(ctx.read(f) ?? ''));
const netConfigs = (ctx) => ctx.textFiles.filter((f) => /res\/xml\/[^/]+\.xml$/.test(f) && !/(^|\/)src\/debug\//.test(f) && /<network-security-config/.test(ctx.read(f) ?? ''));
const appCode = (ctx, re = /\.(kt|java)$/) => ctx.textFiles.filter((f) => re.test(f) && !isTest(f) && !/(^|\/)src\/(debug|test|androidTest)\//.test(f));
const releaseRules = (ctx) => {
  const dirs = appModules(ctx).map(moduleDir);
  return ctx.textFiles.filter((f) => /\.(pro|keep)$|proguard[^/]*\.txt$/.test(f) && !/\/build\/|(^|\/)src\/(debug|test|androidTest)\//.test(f) && dirs.some((d) => !d || f.startsWith(d + '/')));
};

/** True when `index` sits between a <debug-overrides> and its closing tag. */
function inDebugOverrides(text, index) {
  const before = text.slice(0, index);
  return before.lastIndexOf('<debug-overrides') > before.lastIndexOf('</debug-overrides>');
}

/** True when `index` is inside an `#if DEBUG` block that has not been closed. */
function inIfDebug(text, index) {
  const before = text.slice(0, index);
  const open = Math.max(before.lastIndexOf('#if DEBUG'), before.lastIndexOf('#if targetEnvironment(simulator)'));
  return open > before.lastIndexOf('#endif') && open > before.lastIndexOf('#else');
}

/** Returns the text of the first `release { ... }` block, matching braces. */
function releaseBlock(text) {
  const m = /\brelease\s*(?:\{|\(\s*\)\s*\{)|getByName\(\s*["']release["']\s*\)\s*\{/.exec(text);
  if (!m) return null;
  let depth = 0;
  for (let i = m.index; i < text.length; i++) {
    if (text[i] === '{') depth++;
    else if (text[i] === '}' && --depth === 0) return { body: text.slice(m.index, i + 1), line: text.slice(0, m.index).split('\n').length };
  }
  return null;
}

const ATTESTATION = [
  {
    name: 'Play Integrity',
    client: /IntegrityManagerFactory|StandardIntegrityManager|requestIntegrityToken|react-native-google-play-integrity|play_integrity/,
    server: /decodeIntegrityToken|playintegrity\.googleapis\.com|playintegrity\s*\(|google-play-integrity|playintegrity_v1/,
  },
  {
    name: 'App Attest',
    client: /DCAppAttestService|generateAssertion|attestKey\s*\(/,
    server: /1\.2\.840\.113635\.100\.8\.2|App ?Attest(ation)? ?Root|appattest|app-attest|verifyAttestation|verifyAssertion/i,
  },
  {
    name: 'Firebase App Check',
    client: /firebase-appcheck|FirebaseAppCheck|initializeAppCheck|@react-native-firebase\/app-check|firebase_app_check|AppCheck\.appCheck|getAppCheckToken/,
    server: /appCheck\(\)\.verifyToken|getAppCheck\(\)\.verifyToken|verifyAppCheckToken|X-Firebase-AppCheck|enforceAppCheck\s*:\s*true|consumeAppCheckToken|app_check\.verify_token/i,
  },
];

export default [
  {
    id: 'CW-AND-001',
    platform: 'android',
    severity: 'medium',
    evidence: 'seen',
    title: 'Release build is not minified or obfuscated',
    why: 'Without R8, JADX gives an agent your class, method and field names, which makes tracing a feature fast. Minifying only buys time, but it is free.',
    fix: 'Turn on R8 for release: isMinifyEnabled = true (or AGP 9.3+ optimization { enable = true }) with resource shrinking, keep rules narrow, and upload mapping.txt only to your crash reporter.',
    run(ctx) {
      const out = [];
      const sharedLogic = ctx.files.some((f) => /(^|\/)(buildSrc|build-logic|convention)\//.test(f));
      for (const f of appModules(ctx)) {
        const text = ctx.read(f) ?? '';
        const block = releaseBlock(text);
        if (!block) {
          if (!/buildTypes/.test(text) && sharedLogic) out.push({ file: f, severity: 'info', evidence: 'unknown', detail: 'no release build type here; it may be set in a convention plugin (buildSrc / build-logic), so check there' });
          else out.push({ file: f, detail: 'no release build type, so release builds use the default (no minification)' });
          continue;
        }
        const minify = /(isMinifyEnabled\s*=|minifyEnabled\s*[=(]?)\s*true/.test(block.body);
        const optimize = /\boptimization\s*\{[^}]*\benable\s*=\s*true/.test(block.body);
        if (!minify && !optimize) out.push({ file: f, line: block.line, detail: 'release build type enables neither minifyEnabled nor optimization { enable = true }' });
      }
      return out;
    },
  },
  {
    id: 'CW-AND-002',
    platform: 'android',
    severity: 'high',
    evidence: 'seen',
    title: 'App is marked debuggable',
    why: 'A debuggable app lets anyone attach a debugger, read memory and bypass checks on a stock device, with no root needed.',
    fix: 'Remove android:debuggable from the manifest and debuggable true from release build types; the build system sets it for debug builds only.',
    run(ctx) {
      const out = manifests(ctx).flatMap((f) => ctx.grep(f, /android:debuggable\s*=\s*"true"/).map((m) => ({ file: f, line: m.line, detail: m.match })));
      for (const f of appModules(ctx)) {
        const block = releaseBlock(ctx.read(f) ?? '');
        if (block && /\b(isDebuggable\s*=|debuggable\s*[=(]?)\s*true/.test(block.body)) out.push({ file: f, line: block.line, detail: 'release build type sets debuggable true' });
      }
      return out;
    },
  },
  {
    id: 'CW-AND-003',
    platform: 'android',
    severity: 'low',
    evidence: 'seen',
    title: 'App data can be extracted with adb backup',
    why: 'allowBackup lets anyone with the device pull the app\'s private files, tokens and cached content.',
    fix: 'Set android:allowBackup="false", or limit what is backed up with dataExtractionRules / fullBackupContent.',
    run(ctx) {
      return manifests(ctx).flatMap((f) => ctx.grep(f, /android:allowBackup\s*=\s*"true"/).map((m) => ({ file: f, line: m.line, detail: m.match })));
    },
  },
  {
    id: 'CW-AND-004',
    platform: 'android',
    severity: 'medium',
    evidence: 'seen',
    title: 'Cleartext HTTP traffic is allowed',
    why: 'Plain HTTP lets anyone on the network read and replay your API calls without even installing a certificate.',
    fix: 'Remove usesCleartextTraffic="true" and cleartextTrafficPermitted="true", and serve every endpoint over HTTPS.',
    run(ctx) {
      const files = [...manifests(ctx), ...ctx.textFiles.filter((f) => /res\/xml\/.*\.xml$/.test(f) && !/(^|\/)src\/debug\//.test(f))];
      return files.flatMap((f) =>
        ctx.grep(f, /android:usesCleartextTraffic\s*=\s*"true"|cleartextTrafficPermitted\s*=\s*"true"/).map((m) => ({ file: f, line: m.line, detail: m.match })),
      );
    },
  },
  {
    id: 'CW-AND-005',
    platform: 'android',
    severity: 'low',
    evidence: 'unknown',
    title: 'No app attestation (Play Integrity / App Check) found',
    why: 'Attestation lets your server refuse calls that do not come from your genuine, unmodified app. It only works if the server verifies the token.',
    fix: 'Request a Play Integrity token (or Firebase App Check) for sensitive calls and verify it on your server. Never trust a verdict the device reports by itself.',
    run(ctx) {
      if (!appModules(ctx).length) return [];
      const re = /play[:.-]integrity|IntegrityManager|firebase-appcheck|app-check|appcheck/i;
      if (anyFileMatches(ctx, (f) => /\.(gradle|kts|kt|java|json|ts|tsx|js|dart|yaml)$/.test(f), re)) return [];
      return [{ file: appModules(ctx)[0], detail: 'no Play Integrity or App Check usage found' }];
    },
  },
  {
    id: 'CW-AND-006',
    platform: 'android',
    severity: 'low',
    evidence: 'unknown',
    title: 'No certificate pinning found',
    why: 'Without pinning, a user-installed CA certificate is enough to capture every API call in a proxy. Pinning is bypassed with Frida in minutes, so it only raises the cost; attestation the server checks does more.',
    fix: 'Pin your API host in network_security_config (<pin-set>) or with OkHttp CertificatePinner, always with a backup pin. Google warns that a pin-set expiration lets pinning lapse after that date, so treat expiry as a tradeoff, not a default.',
    run(ctx) {
      if (!appModules(ctx).length) return [];
      if (anyFileMatches(ctx, (f) => /\.(xml|kt|java|ts|tsx|js|json|dart)$/.test(f), /<pin-set|CertificatePinner|react-native-ssl-pinning|ssl-public-key-pinning|http_certificate_pinning/)) return [];
      return [{ file: appModules(ctx)[0], detail: 'no <pin-set> or CertificatePinner found' }];
    },
  },
  {
    id: 'CW-AND-007',
    platform: 'android',
    severity: 'low',
    evidence: 'seen',
    title: 'R8 full mode is switched off',
    why: 'Full mode is the default since AGP 8.0 and renames and removes more. Opting out leaves more of your structure readable in JADX.',
    fix: 'Remove android.enableR8.fullMode=false from gradle.properties and fix the keep rules that needed it.',
    run(ctx) {
      return ctx.textFiles.filter((f) => basename(f) === 'gradle.properties').flatMap((f) =>
        ctx.grep(f, /^\s*android\.enableR8\.fullMode\s*=\s*false/m).map((m) => ({ file: f, line: m.line, detail: m.match.trim() })));
    },
  },
  {
    id: 'CW-AND-008',
    platform: 'android',
    severity: 'medium',
    evidence: 'seen',
    title: 'App keep rules turn obfuscation off',
    why: '-dontobfuscate in the app module keeps every name, so minifyEnabled true gives a false sense of protection. AGP 9 ignores it in library consumer rules, which makes the app\'s own rules the ones that count.',
    fix: 'Remove -dontobfuscate (and -dontoptimize / -dontshrink) from the app\'s release rules; keep only the specific classes that reflection or serialization needs.',
    run(ctx) {
      const out = [];
      for (const f of releaseRules(ctx)) {
        for (const m of ctx.grep(f, /^\s*-dontobfuscate\b/m)) out.push({ file: f, line: m.line, detail: '-dontobfuscate' });
        for (const m of ctx.grep(f, /^\s*-(dontoptimize|dontshrink)\b/m)) out.push({ file: f, line: m.line, severity: 'low', detail: m.match.trim() });
      }
      for (const f of appModules(ctx)) {
        for (const m of ctx.grep(f, /getDefaultProguardFile\(\s*["']proguard-android\.txt["']\s*\)/)) out.push({ file: f, line: m.line, severity: 'low', detail: 'proguard-android.txt includes -dontoptimize; use proguard-android-optimize.txt' });
      }
      return out;
    },
  },
  {
    id: 'CW-AND-009',
    platform: 'android',
    severity: 'low',
    evidence: 'inferred',
    title: 'A keep rule exempts the whole app from R8',
    why: 'A rule like -keep class com.example.** { *; } keeps every name in your own package, which undoes obfuscation for exactly the code a cloner wants.',
    fix: 'Replace package-wide keeps with rules for the specific classes reflection, JNI or serialization needs (or annotate them with @Keep).',
    run(ctx) {
      const pkgs = new Set();
      for (const f of appModules(ctx)) for (const m of (ctx.read(f) ?? '').matchAll(/\b(?:namespace|applicationId)\s*=?\s*["']([\w.]+)["']/g)) pkgs.add(m[1]);
      const out = [];
      for (const f of releaseRules(ctx)) {
        const text = ctx.read(f) ?? '';
        for (const m of text.matchAll(/^\s*-keep(?:classmembers|names)?\s+(?:public\s+)?class\s+([\w.*]+)/gm)) {
          const target = m[1];
          const own = [...pkgs].some((p) => target === `${p}.**` || target === `${p}.*`);
          if (target === '**' || target === '*' || own) out.push({ file: f, line: lineOf(text, m.index), detail: m[0].trim() });
        }
      }
      return out;
    },
  },
  {
    id: 'CW-AND-010',
    platform: 'android',
    severity: 'high',
    evidence: 'seen',
    title: 'Release builds trust user-installed CA certificates',
    why: 'Trusting the user CA store lets anyone install a proxy certificate and read every API call in clear text, with no root and no Frida. It is only safe inside <debug-overrides>, which release builds ignore.',
    fix: 'Move <certificates src="user"/> inside <debug-overrides> (or into src/debug/), and keep only system trust anchors for release.',
    run(ctx) {
      const out = [];
      for (const f of netConfigs(ctx)) {
        const text = ctx.read(f) ?? '';
        for (const m of text.matchAll(/<certificates\s+[^>]*src\s*=\s*"user"/g)) {
          if (!inDebugOverrides(text, m.index)) out.push({ file: f, line: lineOf(text, m.index), detail: 'user CA trust outside <debug-overrides>' });
        }
      }
      return out;
    },
  },
  {
    id: 'CW-AND-011',
    platform: 'android',
    severity: 'low',
    evidence: 'seen',
    title: 'Certificate pins are overridable, expired or have no backup',
    why: 'overridePins="true" outside debug lets a user CA bypass the pins. An expired pin-set stops pinning silently. A single pin with no backup forces you to choose between an outage and turning pinning off.',
    fix: 'Keep overridePins only in <debug-overrides>, include at least one backup pin, and renew or remove past expirations.',
    run(ctx) {
      const out = [];
      const today = new Date().toISOString().slice(0, 10);
      for (const f of netConfigs(ctx)) {
        const text = ctx.read(f) ?? '';
        for (const m of text.matchAll(/overridePins\s*=\s*"true"/g)) if (!inDebugOverrides(text, m.index)) out.push({ file: f, line: lineOf(text, m.index), severity: 'medium', detail: 'overridePins="true" outside <debug-overrides>' });
        for (const m of text.matchAll(/<pin-set\b([^>]*)>([\s\S]*?)<\/pin-set>/g)) {
          const exp = /expiration\s*=\s*"(\d{4}-\d{2}-\d{2})"/.exec(m[1]);
          if (exp && exp[1] < today) out.push({ file: f, line: lineOf(text, m.index), detail: `pin-set expired on ${exp[1]}, so pinning is off` });
          if ((m[2].match(/<pin\b/g) ?? []).length < 2) out.push({ file: f, line: lineOf(text, m.index), detail: 'pin-set has no backup pin' });
        }
      }
      return out;
    },
  },
  {
    id: 'CW-AND-012',
    platform: 'android',
    severity: 'medium',
    evidence: 'seen',
    title: 'WebView debugging is enabled in release',
    why: 'setWebContentsDebuggingEnabled(true) lets anyone attach Chrome DevTools to the app\'s WebViews over USB and read the DOM, storage and network. OWASP MASTG-TEST-0227 fails it.',
    fix: 'Wrap it in if (BuildConfig.DEBUG), or check ApplicationInfo.FLAG_DEBUGGABLE.',
    run(ctx) {
      const out = [];
      for (const f of appCode(ctx, /\.(kt|java)$/)) {
        const text = ctx.read(f) ?? '';
        const lines = text.split('\n');
        for (const m of ctx.grep(f, /setWebContentsDebuggingEnabled\s*\(\s*true\s*\)/)) {
          const near = lines.slice(Math.max(0, m.line - 4), m.line + 3).join('\n');
          if (!/BuildConfig\.DEBUG|FLAG_DEBUGGABLE|isDebug|DEBUG\s*\)/.test(near)) out.push({ file: f, line: m.line, detail: m.match });
        }
      }
      return out;
    },
  },
  {
    id: 'CW-AND-013',
    platform: 'android',
    severity: 'low',
    evidence: 'inferred',
    title: 'An exported component has no permission',
    why: 'Any app on the device (or adb) can start an exported activity, service, receiver or provider directly, skipping your UI flow and its checks. Agents enumerate them from the manifest.',
    fix: 'Set android:exported="false" unless another app must call it; otherwise protect it with android:permission (signature level for your own apps).',
    run(ctx) {
      const out = [];
      for (const f of manifests(ctx)) {
        const text = ctx.read(f) ?? '';
        for (const m of text.matchAll(/<(activity|activity-alias|service|receiver|provider)\b([^>]*)>/g)) {
          const [, kind, attrs] = m;
          if (!/android:exported\s*=\s*"true"/.test(attrs) || /android:permission\s*=/.test(attrs)) continue;
          const body = attrs.trim().endsWith('/') ? '' : text.slice(m.index, text.indexOf(`</${kind}>`, m.index) + 1 || undefined);
          if (/android\.intent\.category\.LAUNCHER|android\.intent\.action\.MAIN/.test(body)) continue;
          const name = /android:name\s*=\s*"([^"]+)"/.exec(attrs)?.[1] ?? kind;
          out.push({ file: f, line: lineOf(text, m.index), detail: `exported ${kind} ${name} with no android:permission` });
        }
      }
      return out;
    },
  },
  {
    id: 'CW-AND-014',
    platform: 'android',
    severity: 'medium',
    evidence: 'inferred',
    title: 'Play Integrity token is not bound to the request',
    why: 'Google says a standard request without requestHash is bound only to the device, not to the request, so a token captured once can be replayed with different parameters.',
    fix: 'Hash the request (method, path, body digest, timestamp) and pass it with setRequestHash, then compare the hash in the decoded verdict on the server.',
    run(ctx) {
      return appCode(ctx, /\.(kt|java)$/).filter((f) => {
        const t = ctx.read(f) ?? '';
        return /StandardIntegrityTokenRequest/.test(t) && !/setRequestHash|requestHash/.test(t);
      }).map((f) => ({ file: f, line: ctx.grep(f, /StandardIntegrityTokenRequest/)[0].line, detail: 'StandardIntegrityTokenRequest built without setRequestHash' }));
    },
  },
  {
    id: 'CW-AND-015',
    platform: 'android',
    severity: 'high',
    evidence: 'seen',
    title: 'R8 mapping files are shipped or committed',
    why: 'mapping.txt reverses obfuscation: REA and JADX load it and every renamed class and method gets its real name back.',
    fix: 'Upload mapping.txt to your crash reporter (Play Console, Crashlytics, Sentry), keep it out of app assets, and git-ignore build/outputs/mapping.',
    run(ctx) {
      const out = [];
      for (const f of ctx.files.filter((f) => /^(mapping|seeds|usage)\.txt$/.test(basename(f)))) {
        if (basename(f) !== 'mapping.txt' && !ctx.files.includes(f.replace(/[^/]+$/, 'mapping.txt'))) continue;
        if (basename(f) === 'mapping.txt' && !/^# compiler: R8|^\S.* -> \S+:$/m.test((ctx.read(f) ?? '').slice(0, 4096))) continue;
        const shipped = ctx.isShipped(f) && !/(^|\/)build\/outputs\//.test(f);
        if (shipped) out.push({ file: f, detail: 'R8 mapping file ships inside the app' });
        else if (ctx.isIgnoredByGit(f) === false) out.push({ file: f, severity: 'medium', detail: 'R8 mapping file is not ignored by git' });
      }
      return out;
    },
  },
  {
    id: 'CW-IOS-001',
    platform: 'ios',
    severity: 'medium',
    evidence: 'seen',
    title: 'App Transport Security is disabled',
    why: 'NSAllowsArbitraryLoads lets the app talk plain HTTP, so API traffic can be read and replayed on the network.',
    fix: 'Remove NSAllowsArbitraryLoads, serve every endpoint over HTTPS, and use per-domain exceptions only where unavoidable.',
    run(ctx) {
      return plists(ctx).flatMap((f) => [
        ...ctx.grep(f, /<key>NSAllowsArbitraryLoads<\/key>\s*<true\s*\/>/).map((m) => ({ file: f, line: m.line, detail: 'NSAllowsArbitraryLoads = true' })),
        ...ctx.grep(f, /<key>(NSAllowsArbitraryLoadsInWebContent|NSExceptionAllowsInsecureHTTPLoads)<\/key>\s*<true\s*\/>/).map((m) => ({ file: f, line: m.line, severity: 'low', detail: `${/<key>(\w+)/.exec(m.match)[1]} = true` })),
      ]);
    },
  },
  {
    id: 'CW-IOS-002',
    platform: 'ios',
    severity: 'low',
    evidence: 'seen',
    title: 'An entitlements file allows debugger attachment',
    why: 'get-task-allow lets a debugger attach. It is normal for development builds, but a release build that keeps it can be inspected live.',
    fix: 'Make sure release and App Store builds use a distribution profile, where get-task-allow is false.',
    run(ctx) {
      return ctx.textFiles.filter((f) => f.endsWith('.entitlements')).flatMap((f) =>
        ctx.grep(f, /<key>get-task-allow<\/key>\s*<true\s*\/>/).map((m) => ({ file: f, line: m.line, detail: 'get-task-allow = true' })),
      );
    },
  },
  {
    id: 'CW-IOS-003',
    platform: 'ios',
    severity: 'low',
    evidence: 'unknown',
    title: 'No App Attest / DeviceCheck found',
    why: 'App Attest lets your server refuse calls from modified or emulated copies of your app. It only works if the server verifies the assertion.',
    fix: 'Use DCAppAttestService (or Firebase App Check with App Attest) for sensitive calls and verify assertions on your server.',
    run(ctx) {
      if (!hasIos(ctx)) return [];
      if (anyFileMatches(ctx, (f) => /\.(swift|m|mm|ts|tsx|js|json|dart)$/.test(f), /DCAppAttestService|DCDevice|AppAttest|AppCheck|app-check/)) return [];
      return [{ file: plists(ctx)[0], detail: 'no App Attest, DeviceCheck or App Check usage found' }];
    },
  },
  {
    id: 'CW-IOS-004',
    platform: 'ios',
    severity: 'medium',
    evidence: 'seen',
    title: 'A WebView or JSContext is inspectable in release',
    why: 'isInspectable = true lets Safari Web Inspector attach to the app\'s WebViews and JavaScript contexts on any device, with no jailbreak.',
    fix: 'Set isInspectable only inside #if DEBUG.',
    run(ctx) {
      const out = [];
      for (const f of ctx.textFiles.filter((f) => /\.(swift|m|mm)$/.test(f) && !isTest(f))) {
        const text = ctx.read(f) ?? '';
        for (const m of text.matchAll(/\.isInspectable\s*=\s*true|setInspectable:\s*YES/g)) if (!inIfDebug(text, m.index)) out.push({ file: f, line: lineOf(text, m.index), detail: m[0] });
      }
      return out;
    },
  },
  {
    id: 'CW-IOS-005',
    platform: 'ios',
    severity: 'medium',
    evidence: 'inferred',
    title: 'A secret is set in Info.plist or an xcconfig',
    why: 'Info.plist ships inside the app bundle as readable text, and xcconfig values are usually substituted into it. App Store encryption covers the binary, not the plist.',
    fix: 'Keep secrets on your server. If the app needs a key, use one restricted to the bundle ID, or fetch a short-lived token after attestation.',
    run(ctx) {
      const out = [];
      for (const f of ctx.textFiles.filter((f) => f.endsWith('.xcconfig'))) {
        for (const m of ctx.grep(f, /^\s*[A-Z0-9_]*(SECRET|PRIVATE_KEY|PASSWORD|CLIENT_SECRET|SERVICE_ROLE)[A-Z0-9_]*\s*=\s*[^\s$]\S*/m)) out.push({ file: f, line: m.line, detail: `${m.match.split('=')[0].trim()} has a value (redacted)` });
      }
      for (const f of plists(ctx).filter((f) => !/GoogleService-Info\.plist$/.test(f))) {
        for (const m of ctx.grep(f, /<key>[^<]*(Secret|SECRET|Password|PASSWORD|PrivateKey|PRIVATE_KEY|ClientSecret)[^<]*<\/key>\s*<string>(?!\$\()[^<]{8,}<\/string>/)) out.push({ file: f, line: m.line, detail: `${/<key>([^<]+)/.exec(m.match)[1]} has a literal value (redacted)` });
      }
      return out;
    },
  },
  {
    id: 'CW-IOS-006',
    platform: 'ios',
    severity: 'low',
    evidence: 'inferred',
    title: 'An auth token is stored in UserDefaults',
    why: 'UserDefaults is a plain plist in the app container; device backups and any tool with file access read it. A stolen session token is all a scraper needs.',
    fix: 'Store tokens in the Keychain with kSecAttrAccessibleWhenUnlockedThisDeviceOnly.',
    run(ctx) {
      const out = [];
      for (const f of ctx.textFiles.filter((f) => /\.(swift|m|mm)$/.test(f) && !isTest(f))) {
        for (const m of ctx.grep(f, /UserDefaults[\w.()]*\.set\([^)]*forKey:\s*"[^"]*(token|jwt|session|password|secret|apiKey)[^"]*"|@AppStorage\(\s*"[^"]*(token|jwt|session|password|secret)[^"]*"/i)) out.push({ file: f, line: m.line, detail: m.match.slice(0, 120) });
      }
      return out;
    },
  },
  {
    id: 'CW-ATT-001',
    platform: 'any',
    severity: 'low',
    evidence: 'unknown',
    title: 'Attestation tokens are requested but never verified on a server',
    why: 'A Play Integrity, App Attest or App Check token proves nothing until a server checks it. If the app asks for a token and no server verifies it, a modified app or a script just skips the call. Decoding a Play Integrity verdict on the device is worse: the key or service account ships with the app.',
    fix: 'Verify on your server: Play Integrity with decodeIntegrityToken (Play Integrity API), App Attest by validating the attestation chain to Apple\'s App Attest root and each assertion\'s counter, App Check with the Admin SDK verifyToken or enforceAppCheck. Bind tokens to the request and reject reuse.',
    run(ctx) {
      const out = [];
      const server = serverCode(ctx);
      const appFiles = ctx.textFiles.filter((f) => /\.(kt|java|swift|m|mm|dart|(m|c)?(j|t)sx?)$/.test(f) && !isTest(f) && !server.includes(f));
      for (const a of ATTESTATION) {
        const clientFile = appFiles.find((f) => a.client.test(ctx.read(f) ?? '')) ?? ctx.textFiles.find((f) => /\.(gradle|kts|yaml|json)$/.test(f) && a.client.test(ctx.read(f) ?? ''));
        if (!clientFile) continue;
        if (a.name === 'Play Integrity') {
          const onDevice = appFiles.find((f) => /decodeIntegrityToken/.test(ctx.read(f) ?? ''));
          if (onDevice) {
            out.push({ file: onDevice, severity: 'critical', evidence: 'seen', detail: 'the app decodes its own Play Integrity verdict, so the decoding credentials ship with it and the verdict can be patched' });
            continue;
          }
        }
        if (server.some((f) => a.server.test(ctx.read(f) ?? ''))) continue;
        out.push({ file: clientFile, severity: server.length ? 'low' : 'info', detail: `${a.name} is requested, but no server code in this repo verifies it${server.length ? '' : ' (the backend may live in another repo; confirm there)'}` });
      }
      return out;
    },
  },
  {
    id: 'CW-ATT-002',
    platform: 'any',
    severity: 'high',
    evidence: 'seen',
    title: 'Firebase App Check debug provider can ship in release',
    why: 'Firebase says not to ship the debug provider or a debug token. The backend accepts a registered debug token as valid, so anyone who pulls it from the app passes App Check from any script.',
    fix: 'Use debugImplementation for firebase-appcheck-debug, install the debug provider only under BuildConfig.DEBUG / #if DEBUG / kDebugMode / __DEV__, and revoke any debug token that was committed.',
    run(ctx) {
      const out = [];
      for (const f of gradleFiles(ctx)) {
        for (const m of ctx.grep(f, /\b(implementation|api)\s*\(?\s*["']com\.google\.firebase:firebase-appcheck-debug/)) out.push({ file: f, line: m.line, detail: 'firebase-appcheck-debug is an implementation dependency, so it ships in release' });
      }
      for (const f of appCode(ctx, /\.(kt|java)$/)) {
        if (!/(^|\/)src\/debug\//.test(f)) for (const m of ctx.grep(f, /DebugAppCheckProviderFactory/)) {
          const text = ctx.read(f) ?? '';
          if (!/BuildConfig\.DEBUG/.test(text)) out.push({ file: f, line: m.line, detail: 'DebugAppCheckProviderFactory installed outside a debug-only source set or BuildConfig.DEBUG' });
        }
      }
      for (const f of ctx.textFiles.filter((f) => /\.(swift|m|mm)$/.test(f) && !isTest(f))) {
        const text = ctx.read(f) ?? '';
        for (const m of text.matchAll(/AppCheckDebugProviderFactory/g)) if (!inIfDebug(text, m.index)) out.push({ file: f, line: lineOf(text, m.index), detail: 'AppCheckDebugProviderFactory outside #if DEBUG' });
      }
      for (const f of ctx.textFiles.filter((f) => /\.(dart|(m|c)?(j|t)sx?)$/.test(f) && !isTest(f) && !/(^|\/)node_modules\//.test(f))) {
        const text = ctx.read(f) ?? '';
        for (const m of ctx.grep(f, /FIREBASE_APPCHECK_DEBUG_TOKEN\s*=\s*(true|["'][0-9a-fA-F-]{36}["'])/)) out.push({ file: f, line: m.line, detail: 'App Check debug token enabled in code' });
        if (/AndroidProvider\.debug|AppleProvider\.debug/.test(text) && !/kDebugMode|kReleaseMode/.test(text)) out.push({ file: f, line: ctx.grep(f, /AndroidProvider\.debug|AppleProvider\.debug/)[0].line, severity: 'medium', evidence: 'inferred', detail: 'Flutter App Check debug provider with no kDebugMode guard in this file' });
        if (/provider\s*:\s*['"]debug['"]/.test(text) && /app-check|appCheck/.test(text) && !/__DEV__/.test(text)) out.push({ file: f, line: ctx.grep(f, /provider\s*:\s*['"]debug['"]/)[0].line, severity: 'medium', evidence: 'inferred', detail: 'React Native App Check debug provider with no __DEV__ guard in this file' });
      }
      for (const f of ctx.textFiles.filter((f) => !isTest(f) && !/(^|\/)node_modules\//.test(f))) {
        for (const m of ctx.grep(f, /(app_?check_?debug_?token|APPCHECK_DEBUG_TOKEN|debugToken)\s*["']?\s*[:=]\s*["'][0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}["']/i)) {
          if (!out.some((o) => o.file === f && o.line === m.line)) out.push({ file: f, line: m.line, detail: 'App Check debug token committed (value redacted); revoke it in the Firebase console' });
        }
      }
      return out;
    },
  },
];
