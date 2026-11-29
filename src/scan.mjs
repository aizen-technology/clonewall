import { resolve } from 'node:path';
import { createContext } from './context.mjs';
import web from './checks/web.mjs';
import secrets from './checks/secrets.mjs';
import api from './checks/api.mjs';
import mobile from './checks/mobile.mjs';
import desktop from './checks/desktop.mjs';
import hybrid from './checks/hybrid.mjs';
import packaging from './checks/packaging.mjs';
import { stepOf } from './steps.mjs';

export const CHECKS = [...web, ...secrets, ...api, ...mobile, ...hybrid, ...desktop, ...packaging];
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
export const PLATFORMS = ['web', 'android', 'ios', 'mobile', 'desktop', 'backend', 'any'];

/** Cross-platform mobile checks (React Native, Flutter, Capacitor, Unity) run for android and ios too. */
const wants = (platforms, p) => p === 'any' || platforms.includes(p) || (p === 'mobile' && (platforms.includes('android') || platforms.includes('ios')));

export const rank = (s) => SEVERITIES.indexOf(s);

export function listChecks() {
  return CHECKS.map(({ id, platform, severity, evidence, title, why, fix }) => ({ id, platform, severity, evidence, title, why, fix, reaStep: stepOf(id) }));
}

function detectPlatforms(ctx) {
  const found = new Set();
  const deps = ctx.allDeps();
  if (ctx.packageJsons().length || ctx.files.some((f) => /\.html$/.test(f))) found.add('web');
  if (ctx.artifact === 'android' || ctx.files.some((f) => f.endsWith('AndroidManifest.xml'))) found.add('android');
  if (ctx.artifact === 'ipa' || ctx.files.some((f) => f.endsWith('Info.plist'))) found.add('ios');
  if (deps.has('react-native') || deps.has('@capacitor/core') || ctx.files.some((f) => /(^|\/)pubspec\.yaml$|(^|\/)ProjectSettings\/ProjectSettings\.asset$/.test(f))) found.add('mobile');
  if (ctx.artifact === 'asar' || deps.has('electron') || ctx.files.some((f) => /\.(csproj|vcxproj|asar)$|(^|\/)src-tauri\//.test(f))) found.add('desktop');
  return [...found];
}

/**
 * Scan a project folder.
 * @param {string} path
 * @param {{ platforms?: string[], minSeverity?: string, only?: string[] }} [opts]
 */
export function scan(path, opts = {}) {
  const root = resolve(path);
  const ctx = createContext(root);
  const min = rank(opts.minSeverity ?? 'info');
  const findings = [];
  const errors = [];

  for (const check of CHECKS) {
    if (opts.only?.length && !opts.only.includes(check.id)) continue;
    if (opts.platforms?.length && !wants(opts.platforms, check.platform)) continue;
    let hits;
    try {
      hits = check.run(ctx);
    } catch (err) {
      errors.push({ check: check.id, message: String(err?.message ?? err) });
      continue;
    }
    for (const h of hits) {
      const severity = h.severity ?? check.severity;
      if (rank(severity) > min) continue;
      findings.push({
        id: check.id,
        title: check.title,
        platform: check.platform,
        severity,
        evidence: h.evidence ?? check.evidence,
        file: h.file,
        line: h.line ?? null,
        detail: h.detail ?? '',
        reaStep: stepOf(check.id),
        why: check.why,
        fix: check.fix,
      });
    }
  }

  const platforms = detectPlatforms(ctx);
  ctx.close();
  findings.sort((a, b) => rank(a.severity) - rank(b.severity) || a.id.localeCompare(b.id) || a.file.localeCompare(b.file));
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length]));

  return {
    tool: 'clonewall',
    root,
    artifact: ctx.artifact,
    scannedFiles: ctx.files.length,
    truncated: ctx.truncated,
    platforms,
    counts,
    findings,
    errors,
    notCovered: NOT_COVERED,
  };
}

/** What a static scan cannot decide; the agent skill walks through these by hand. */
export const NOT_COVERED = [
  'Whether API responses return more than each screen needs (over-exposed fields, whole records, answer keys)',
  'Whether authorization is enforced on the server for every object (one user listing or fetching another\'s data)',
  'Which business logic, pricing, ranking or scoring runs on the client and could move to the server',
  'Whether attestation tokens and bot challenges are actually verified on the server',
  'Rate limits and anomaly alerts enforced outside the code (gateway, WAF, CDN)',
  'Whether a clone can replay recorded traffic: tokens bound to a device key or request hash, single-use nonces',
  'What a running app reveals to Frida, a debugger or Chrome DevTools (memory, live responses, hooks)',
  'Whether canary records or per-account watermarks exist to prove a clone copied your data',
];
