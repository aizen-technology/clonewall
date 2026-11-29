import { basename } from 'node:path';
import { isTest, buildScripts, commands, lineOf } from './util.mjs';

const isFlutter = (ctx) => ctx.files.some((f) => basename(f) === 'pubspec.yaml' && /\bflutter\s*:/.test(ctx.read(f) ?? ''));
const flutterRoots = (ctx) => ctx.files.filter((f) => basename(f) === 'pubspec.yaml').map((f) => f.slice(0, -'pubspec.yaml'.length));
const RN_BUNDLE = /(^|\/)(index\.android\.bundle|main\.jsbundle|[\w-]+\.(android|ios)\.bundle)$/;
const SECRETISH = /[A-Z0-9_]*(SECRET|PRIVATE|PASSWORD|PASSWD|TOKEN|API_KEY|APIKEY|SERVICE_ROLE)[A-Z0-9_]*/;

export default [
  {
    id: 'CW-RN-001',
    platform: 'mobile',
    severity: 'low',
    evidence: 'seen',
    title: 'React Native ships a plain JavaScript bundle (Hermes off)',
    why: 'Hermes has been the default since React Native 0.70 and JSC was removed from core in 0.81, so a plain-text bundle means Hermes was turned off on purpose. A plain bundle is readable source after one prettier pass. Hermes bytecode still decompiles (hermes-dec), so this only buys time.',
    fix: 'Re-enable Hermes (hermesEnabled=true, remove jsEngine "jsc"), ship no bundle source maps, and keep real logic and secrets on the server.',
    run(ctx) {
      const out = [];
      const flags = [
        [/gradle\.properties$/, /^\s*hermesEnabled\s*=\s*false/m],
        [/(^|\/)build\.gradle$/, /enableHermes\s*:\s*false/],
        [/(^|\/)app\.(json|config\.(j|t)s)$|Podfile\.properties\.json$/, /["']?(expo\.)?jsEngine["']?\s*:\s*["']jsc["']/],
        [/(^|\/)Podfile$/, /:hermes_enabled\s*=>\s*false/],
      ];
      for (const [file, re] of flags) for (const f of ctx.textFiles.filter((f) => file.test(f))) for (const m of ctx.grep(f, re)) out.push({ file: f, line: m.line, detail: m.match.trim() });
      for (const f of ctx.files.filter((f) => RN_BUNDLE.test(f) && ctx.isShipped(f))) {
        const head = ctx.head(f, 4096);
        if (head && head.indexOf(0) === -1) out.push({ file: f, detail: 'shipped bundle is plain JavaScript, not Hermes bytecode' });
      }
      return out;
    },
  },
  {
    id: 'CW-FL-001',
    platform: 'mobile',
    severity: 'medium',
    evidence: 'seen',
    title: 'Flutter release build is not obfuscated',
    why: 'Flutter obfuscates Dart symbols only when a release build gets both --obfuscate and --split-debug-info. Without them, blutter recovers class and function names from libapp.so and the code reads almost like source. Flutter\'s docs add that this does not encrypt resources.',
    fix: 'Build releases with `flutter build <target> --release --obfuscate --split-debug-info=<dir>`, keep that dir out of the app and out of git, and upload symbols to your crash reporter.',
    run(ctx) {
      if (!isFlutter(ctx)) return [];
      const out = [];
      let seen = 0;
      for (const f of buildScripts(ctx)) {
        for (const { line, cmd } of commands(ctx.read(f) ?? '')) {
          if (!/\bflutter\s+build\s+(apk|appbundle|aab|ipa|ios|macos|windows|linux|aar)\b/.test(cmd) || /--(debug|profile)\b/.test(cmd)) continue;
          seen++;
          const missing = ['--obfuscate', '--split-debug-info'].filter((flag) => !cmd.includes(flag));
          if (missing.length) out.push({ file: f, line, detail: `release build without ${missing.join(' and ')}` });
        }
      }
      if (!seen) out.push({ file: ctx.files.find((f) => basename(f) === 'pubspec.yaml'), severity: 'info', evidence: 'unknown', detail: 'no flutter build command in CI or scripts; confirm releases pass --obfuscate --split-debug-info' });
      return out;
    },
  },
  {
    id: 'CW-FL-002',
    platform: 'mobile',
    severity: 'high',
    evidence: 'seen',
    title: 'Flutter debug symbols are shipped or committed',
    why: 'The .symbols files written by --split-debug-info undo obfuscation: with them, every Dart name comes back.',
    fix: 'Write --split-debug-info outside assets/, git-ignore it, and upload it only to your crash reporter.',
    run(ctx) {
      const roots = flutterRoots(ctx);
      const out = [];
      for (const f of ctx.files.filter((f) => /\.symbols$/.test(f))) {
        const shipped = ctx.isShipped(f) || roots.some((r) => f.startsWith(`${r}assets/`));
        if (shipped) out.push({ file: f, detail: 'Dart symbols inside shipped assets' });
        else if (ctx.isIgnoredByGit(f) === false) out.push({ file: f, severity: 'medium', detail: 'Dart symbols are not ignored by git' });
      }
      return out;
    },
  },
  {
    id: 'CW-FL-003',
    platform: 'mobile',
    severity: 'high',
    evidence: 'inferred',
    title: 'A secret is compiled into a Flutter build with --dart-define',
    why: '--dart-define values become constants in libapp.so; strings on the binary or blutter print them. Flutter\'s docs say not to pass secrets this way.',
    fix: 'Keep the secret on your server and call it from there. If the app needs a key, use one restricted to the app or fetch a short-lived token after attestation.',
    run(ctx) {
      if (!isFlutter(ctx)) return [];
      const out = [];
      const define = new RegExp(`--dart-define(?:=|\\s+)(${SECRETISH.source})=(?!\\$)\\S+`);
      for (const f of buildScripts(ctx)) for (const m of ctx.grep(f, define)) out.push({ file: f, line: m.line, detail: `${define.exec(m.match)[1]} passed with --dart-define (value redacted)` });
      for (const f of buildScripts(ctx)) {
        for (const m of ctx.grep(f, /--dart-define-from-file(?:=|\s+)(\S+)/)) {
          const target = m.match.split(/=|\s+/).pop();
          const dir = f.split('/').slice(0, -1).join('/');
          const file = [target, dir ? `${dir}/${target}` : target].find((p) => ctx.files.includes(p));
          if (file && SECRETISH.test(ctx.read(file) ?? '')) out.push({ file, detail: 'file passed to --dart-define-from-file holds secret-named keys' });
        }
      }
      for (const f of ctx.textFiles.filter((f) => f.endsWith('.dart') && !isTest(f))) {
        for (const m of ctx.grep(f, new RegExp(`String\\.fromEnvironment\\(\\s*['"](${SECRETISH.source})['"]`))) out.push({ file: f, line: m.line, severity: 'medium', detail: `${m.match} compiles a secret-named value into the app` });
      }
      return out;
    },
  },
  {
    id: 'CW-CAP-001',
    platform: 'mobile',
    severity: 'medium',
    evidence: 'seen',
    title: 'Capacitor config weakens the release app',
    why: 'Capacitor apps ship their web build as plain files. Web debugging lets anyone attach DevTools; server.url loads the app from a remote URL; cleartext and mixed content let traffic be read and replayed.',
    fix: 'In capacitor.config, remove server.url and server.cleartext for release, keep webContentsDebuggingEnabled and allowMixedContent false, and ship no source maps in www/.',
    run(ctx) {
      const out = [];
      for (const f of ctx.textFiles.filter((f) => /(^|\/)capacitor\.config\.(ts|js|json)$/.test(f))) {
        const text = ctx.read(f) ?? '';
        for (const m of ctx.grep(f, /webContentsDebuggingEnabled["']?\s*:\s*true|allowMixedContent["']?\s*:\s*true|cleartext["']?\s*:\s*true/)) out.push({ file: f, line: m.line, detail: m.match });
        const server = /["']?server["']?\s*:\s*\{[^}]*\burl["']?\s*:\s*["'`]([^"'`]+)/.exec(text);
        if (server) out.push({ file: f, line: lineOf(text, server.index), detail: `server.url is set (${server[1]}): live reload or remote loading in the shipped app` });
      }
      return out;
    },
  },
  {
    id: 'CW-UNI-001',
    platform: 'mobile',
    severity: 'medium',
    evidence: 'seen',
    title: 'Unity game code ships as readable .NET or plain IL2CPP metadata',
    why: 'With the Mono backend, Assembly-CSharp.dll decompiles straight back to C# in ILSpy or dnSpy. With IL2CPP, an unencrypted global-metadata.dat still gives Il2CppDumper (and REA) every type, method and string literal. Unity does not present IL2CPP as code protection.',
    fix: 'Build with IL2CPP for release, keep server-authoritative logic (economy, matchmaking, anti-cheat decisions) on the server, and treat metadata protection from a commercial protector as buying time.',
    run(ctx) {
      const out = [];
      for (const f of ctx.files.filter((f) => /(^|\/)Managed\/Assembly-CSharp(-firstpass)?\.dll$/.test(f) && ctx.isShipped(f))) out.push({ file: f, detail: 'Mono backend: game code ships as .NET IL' });
      for (const f of ctx.files.filter((f) => /(^|\/)global-metadata\.dat$/.test(f))) {
        const head = ctx.head(f, 4);
        if (head && head.length === 4 && head.readUInt32LE(0) === 0xfab11baf) out.push({ file: f, severity: 'info', detail: 'IL2CPP metadata is unencrypted: type, method and string names are recoverable' });
      }
      for (const f of ctx.textFiles.filter((f) => /(^|\/)ProjectSettings\/ProjectSettings\.asset$/.test(f))) {
        const m = /scriptingBackend:\s*\n(?:\s+\w+:\s*\d+\n)*?\s+Android:\s*0\b/.exec(ctx.read(f) ?? '');
        if (m) out.push({ file: f, line: lineOf(ctx.read(f), m.index), evidence: 'inferred', detail: 'Android scripting backend is Mono (0)' });
      }
      return out;
    },
  },
];
