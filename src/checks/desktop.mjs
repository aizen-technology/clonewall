import { basename } from 'node:path';
import { isTest, lineOf } from './util.mjs';
import { findInFile, readFileRange } from '../archive.mjs';

const electronPkgs = (ctx) => ctx.packageJsons().filter(({ json }) => json.dependencies?.electron || json.devDependencies?.electron);
const isElectron = (ctx) => electronPkgs(ctx).length > 0 || ctx.artifact === 'asar' || ctx.files.some((f) => f.includes('.asar/'));
/** App code, including code packed inside an asar, which is the real code of a shipped Electron app. */
const sourceCode = (ctx) => ctx.textFiles.filter((f) => /\.(m|c)?(j|t)sx?$/.test(f) && !isTest(f) && !/(^|\/)node_modules\//.test(f) && !f.startsWith('.next/')
  && (!ctx.isShipped(f) || ctx.artifact === 'asar' || f.includes('.asar/')));

/** Fuse order on the wire (FuseV1), the safe value, and how bad the unsafe value is. */
const FUSES = [
  ['RunAsNode', false, 'high', 'anyone can run the binary as plain Node with ELECTRON_RUN_AS_NODE'],
  ['EnableCookieEncryption', true, 'low', 'cookies are stored unencrypted on disk'],
  ['EnableNodeOptionsEnvironmentVariable', false, 'medium', 'NODE_OPTIONS can inject code at start-up'],
  ['EnableNodeCliInspectArguments', false, 'high', '--inspect attaches a debugger to the main process'],
  ['EnableEmbeddedAsarIntegrityValidation', true, 'medium', 'a patched app.asar still loads'],
  ['OnlyLoadAppFromAsar', true, 'medium', 'the app loads from a plain folder placed next to app.asar'],
  ['LoadBrowserProcessSpecificV8Snapshot', null, null, null],
  ['GrantFileProtocolExtraPrivileges', false, 'low', 'file:// pages get extra privileges'],
];
const SENTINEL = Buffer.from('dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX', 'ascii');

export default [
  {
    id: 'CW-ELE-001',
    platform: 'desktop',
    severity: 'medium',
    evidence: 'seen',
    title: 'Electron app is packaged without asar',
    why: 'Without asar, the installed app is a plain folder of your JavaScript. asar is not encryption, but it is the minimum for integrity checks.',
    fix: 'Package with asar enabled and turn on asar integrity validation (the EnableEmbeddedAsarIntegrityValidation fuse).',
    run(ctx) {
      const out = [];
      for (const { file, json } of electronPkgs(ctx)) {
        if (json.build?.asar === false) out.push({ file, detail: 'build.asar is false' });
        if (json.config?.forge?.packagerConfig?.asar === false) out.push({ file, detail: 'forge packagerConfig.asar is false' });
      }
      for (const f of ctx.textFiles.filter((f) => /^(electron-builder\.(ya?ml|json)|forge\.config\.(m|c)?(j|t)s)$/.test(basename(f)))) {
        for (const m of ctx.grep(f, /\basar\s*:\s*false/)) out.push({ file: f, line: m.line, detail: m.match });
      }
      return out;
    },
  },
  {
    id: 'CW-ELE-002',
    platform: 'desktop',
    severity: 'high',
    evidence: 'seen',
    title: 'Renderer has Node access or no context isolation',
    why: 'nodeIntegration or disabled contextIsolation lets any script in the window, including an injected one, read files and call your internals.',
    fix: 'Set nodeIntegration: false, contextIsolation: true and sandbox: true, and expose a narrow API through a preload script with contextBridge.',
    run(ctx) {
      if (!isElectron(ctx)) return [];
      return sourceCode(ctx).flatMap((f) =>
        ctx.grep(f, /nodeIntegration\s*:\s*(true|!0)\b|contextIsolation\s*:\s*(false|!1)\b/).map((m) => ({ file: f, line: m.line, detail: m.match })),
      );
    },
  },
  {
    id: 'CW-ELE-003',
    platform: 'desktop',
    severity: 'medium',
    evidence: 'seen',
    title: 'Electron fuses leave runtime entry points open',
    why: 'Fuses are compiled into the Electron binary. Left at their defaults, anyone can run your binary as plain Node (RunAsNode), attach the inspector with --inspect, inject NODE_OPTIONS, or swap in a patched app.asar, all of which skip your app code. Having the fuses package installed is not the same as setting them.',
    fix: 'In FusesPlugin (Forge) or electronFuses (electron-builder) set RunAsNode, EnableNodeOptionsEnvironmentVariable, EnableNodeCliInspectArguments and GrantFileProtocolExtraPrivileges to false, and EnableEmbeddedAsarIntegrityValidation, OnlyLoadAppFromAsar and EnableCookieEncryption to true.',
    run(ctx) {
      const pkgs = electronPkgs(ctx);
      if (!pkgs.length) return [];
      const configs = ctx.textFiles.filter((f) => !isTest(f) && !/(^|\/)node_modules\//.test(f) && /FusesPlugin|flipFuses|electronFuses|FuseV1Options/.test(ctx.read(f) ?? ''));
      if (!configs.length) return [{ file: pkgs[0].file, evidence: 'unknown', detail: 'no fuse configuration found (FusesPlugin, electronFuses or flipFuses), so every fuse is at its default' }];
      const text = configs.map((f) => ctx.read(f) ?? '').join('\n');
      const out = [];
      for (const [name, safe, severity, risk] of FUSES) {
        if (safe === null) continue;
        const m = new RegExp(`(?:FuseV1Options\\.)?${name}\\]?["']?\\s*[:=]\\s*(true|false)`, 'i').exec(text);
        const value = m ? m[1] === 'true' : null;
        if (value !== safe) out.push({ file: configs[0], severity, detail: `${name} is ${value === null ? 'not set (default is unsafe)' : value}: ${risk}` });
      }
      return out;
    },
  },
  {
    id: 'CW-ELE-004',
    platform: 'desktop',
    severity: 'low',
    evidence: 'inferred',
    title: 'DevTools may open in packaged builds',
    why: 'Open DevTools in a shipped app give an agent a live console into your renderer.',
    fix: 'Only call openDevTools() behind app.isPackaged === false or a development flag.',
    run(ctx) {
      if (!isElectron(ctx)) return [];
      const out = [];
      for (const f of sourceCode(ctx)) {
        const text = ctx.read(f) ?? '';
        if (!/openDevTools\s*\(/.test(text) || /isPackaged|NODE_ENV|isDev|electron-is-dev|DEBUG/.test(text)) continue;
        out.push({ file: f, line: ctx.grep(f, /openDevTools\s*\(/)[0].line, detail: 'openDevTools() with no packaged/dev guard in this file' });
      }
      return out;
    },
  },
  {
    id: 'CW-ELE-005',
    platform: 'desktop',
    severity: 'medium',
    evidence: 'seen',
    title: 'A window turns off the sandbox or web security',
    why: 'sandbox: false, webSecurity: false and allowRunningInsecureContent: true remove the boundaries between your renderer, the file system and other origins, so injected or proxied content runs with your app\'s rights.',
    fix: 'Keep sandbox: true and webSecurity: true, never allow insecure content, and move privileged work to the main process behind a narrow IPC.',
    run(ctx) {
      if (!isElectron(ctx)) return [];
      return sourceCode(ctx).flatMap((f) =>
        ctx.grep(f, /\b(sandbox\s*:\s*(false|!1)|webSecurity\s*:\s*(false|!1)|allowRunningInsecureContent\s*:\s*(true|!0)|experimentalFeatures\s*:\s*(true|!0))\b/).map((m) => ({ file: f, line: m.line, detail: m.match })),
      );
    },
  },
  {
    id: 'CW-ELE-006',
    platform: 'desktop',
    severity: 'medium',
    evidence: 'seen',
    title: 'The app opens a remote debugging port',
    why: 'A remote-debugging or inspect switch in app code gives any local process (and any agent) a Chrome DevTools Protocol connection to your app, whatever the fuses say. REA notes fuse state cannot rule this out.',
    fix: 'Remove the switch, or add it only when !app.isPackaged.',
    run(ctx) {
      if (!isElectron(ctx)) return [];
      const out = [];
      for (const f of sourceCode(ctx)) {
        const text = ctx.read(f) ?? '';
        for (const m of text.matchAll(/appendSwitch\(\s*['"](remote-debugging-port|remote-debugging-pipe|inspect|inspect-brk)['"]/g)) {
          if (!/isPackaged|NODE_ENV|isDev|electron-is-dev/.test(text)) out.push({ file: f, line: lineOf(text, m.index), detail: m[0] });
        }
      }
      return out;
    },
  },
  {
    id: 'CW-ELE-007',
    platform: 'desktop',
    severity: 'medium',
    evidence: 'seen',
    title: 'A shipped Electron binary has unsafe fuses',
    why: 'This reads the fuse wire compiled into the binary you ship, the same bytes REA reads. It is the ground truth, whatever the build config says.',
    fix: 'Flip the listed fuses at package time (FusesPlugin, electronFuses or @electron/fuses flipFuses) and re-sign the binary.',
    run(ctx) {
      const out = [];
      const asarDirs = new Set(ctx.files.filter((f) => /(^|\/)resources\/app\.asar$|(^|\/)Resources\/app\.asar$/.test(f)).map((f) => f.split('/').slice(0, -2).join('/')));
      const candidates = ctx.files.filter((f) => {
        if (/(^|\/)Electron Framework$/.test(f)) return true;
        const dir = f.split('/').slice(0, -1).join('/');
        if (!asarDirs.has(dir)) return false;
        return /\.exe$/i.test(f) || (!basename(f).includes('.') && ctx.size(f) > 20 * 1024 * 1024);
      });
      for (const f of candidates) {
        const abs = ctx.abs(f);
        if (!abs) continue;
        const at = findInFile(abs, SENTINEL);
        if (at < 0) continue;
        const wire = readFileRange(abs, at + SENTINEL.length, 2 + FUSES.length + 4);
        if (wire[0] !== 1) {
          out.push({ file: f, severity: 'info', evidence: 'unknown', detail: `fuse wire version ${wire[0]} is not FuseV1; read it with @electron/fuses` });
          continue;
        }
        const count = wire[1];
        FUSES.forEach(([name, safe, severity, risk], i) => {
          if (safe === null || i >= count) return;
          const b = wire[2 + i];
          if (b === 0x72) return; // removed
          const enabled = b === 0x31;
          if (enabled !== safe) out.push({ file: f, severity, detail: `${name} is ${enabled ? 'enabled' : 'disabled'}: ${risk}` });
        });
      }
      return out;
    },
  },
  {
    id: 'CW-TAU-001',
    platform: 'desktop',
    severity: 'medium',
    evidence: 'seen',
    title: 'Tauri app has no Content Security Policy',
    why: 'Tauri enforces a CSP only when one is set in its config (it then adds nonces and hashes itself). Without it, injected script in the webview can call every command your capabilities allow.',
    fix: 'Set app.security.csp (Tauri 2) or tauri.security.csp (Tauri 1) to a strict policy, e.g. "default-src \'self\'; connect-src \'self\' https://api.example.com".',
    run(ctx) {
      const out = [];
      for (const f of ctx.textFiles.filter((f) => /(^|\/)tauri\.conf\.json$/.test(f))) {
        let conf;
        try {
          conf = JSON.parse(ctx.read(f) ?? '');
        } catch {
          continue;
        }
        const csp = conf?.app?.security?.csp ?? conf?.tauri?.security?.csp ?? null;
        if (csp === null || csp === '') out.push({ file: f, detail: 'security.csp is missing or null' });
      }
      return out;
    },
  },
  {
    id: 'CW-TAU-002',
    platform: 'desktop',
    severity: 'low',
    evidence: 'inferred',
    title: 'Tauri devtools feature is enabled for every build',
    why: 'The "devtools" Cargo feature on the tauri crate makes the webview inspector available in release builds, giving a live console into your frontend.',
    fix: 'Remove "devtools" from the tauri features, or enable it only through a debug-only Cargo feature.',
    run(ctx) {
      const out = [];
      for (const f of ctx.textFiles.filter((f) => /(^|\/)src-tauri\/Cargo\.toml$|(^|\/)Cargo\.toml$/.test(f))) {
        for (const m of ctx.grep(f, /^\s*tauri\s*=\s*\{[^}\n]*features\s*=\s*\[[^\]]*"devtools"/m)) out.push({ file: f, line: m.line, detail: 'tauri features include "devtools"' });
      }
      return out;
    },
  },
];
