import { basename } from 'node:path';
import { CREDENTIALS, isExample } from './util.mjs';

// Fixture folders are meant to hold placeholders.
const isFixture = (f) => isExample(f) || /(^|\/)(__fixtures__|fixtures|__mocks__)\//.test(f);

export default [
  {
    id: 'CW-SEC-001',
    platform: 'any',
    severity: 'high',
    evidence: 'seen',
    title: 'A credential is hard-coded in the project',
    why: 'Agents grep bundles, APKs, asar archives and source maps for keys first; REA runs the same provider-prefix rules in its release audit. A key in shipped output is public; a key in source is one leak away.',
    fix: 'Revoke and rotate the key now, then load it from a secret manager or server-side environment. A key in client output must never be a secret: move the call behind your server.',
    run(ctx) {
      const out = [];
      for (const f of ctx.textFiles) {
        if (isFixture(f) || /(^|\/)node_modules\//.test(f)) continue;
        const shipped = ctx.isShipped(f);
        // Local env files and source maps are covered elsewhere unless they shipped.
        if (!shipped && (f.endsWith('.map') || basename(f).startsWith('.env'))) continue;
        for (const [rule, label, re] of CREDENTIALS) {
          const m = ctx.grep(f, re)[0];
          if (!m) continue;
          out.push({
            file: f,
            line: m.line,
            severity: shipped ? 'critical' : 'high',
            detail: `${label} [${rule}]${shipped ? ' in shipped output' : ''} (value redacted)`,
          });
        }
      }
      return out;
    },
  },
  {
    id: 'CW-SEC-002',
    platform: 'any',
    severity: 'low',
    evidence: 'inferred',
    title: 'A Google API key ships to the client',
    why: 'Google browser keys are often meant to be public, but an unrestricted key can be reused by a clone on your quota.',
    fix: 'Restrict the key to your app\'s referrers, bundle IDs or package signatures, and to the APIs it needs.',
    run(ctx) {
      const out = [];
      for (const f of ctx.textFiles.filter((f) => ctx.isShipped(f) && !f.endsWith('.map') && !/(^|\/)node_modules\//.test(f))) {
        const m = ctx.grep(f, /\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/)[0];
        if (m) out.push({ file: f, line: m.line, detail: 'Google API key (value redacted)' });
      }
      return out;
    },
  },
  {
    id: 'CW-SEC-003',
    platform: 'any',
    severity: 'medium',
    evidence: 'seen',
    title: 'Recorded network traffic is committed or shipped',
    why: 'HAR, SAZ, mitmproxy flows, pcaps and Playwright traces hold full requests and responses: headers, cookies, tokens and bodies. REA decodes all of them, protobuf and gRPC included, into an API map.',
    fix: 'Delete the capture, add *.har, *.saz, *.pcap*, *.flow and test-results/ to .gitignore, and rotate any session tokens or keys it contained.',
    run(ctx) {
      const out = [];
      for (const f of ctx.files) {
        if (!/\.(har|saz|pcap|pcapng|flow|mitm)$/i.test(f) && !/(^|\/)(test-results|playwright-report)\/.*trace\.zip$|(^|\/)trace\.zip$/.test(f)) continue;
        if (ctx.isIgnoredByGit(f) === true) continue;
        out.push({ file: f, severity: ctx.isShipped(f) ? 'high' : undefined, detail: ctx.isShipped(f) ? 'capture file in shipped output' : 'capture file not ignored by git' });
      }
      return out;
    },
  },
  {
    id: 'CW-SEC-004',
    platform: 'any',
    severity: 'high',
    evidence: 'seen',
    title: 'A Dockerfile bakes a secret into the image',
    why: 'ENV values and ARG defaults are stored in the image config and history. Anyone who pulls the image reads them with docker inspect; REA\'s OCI reader keeps image env values in its evidence.',
    fix: 'Pass secrets at run time (orchestrator secrets, env injection) or with RUN --mount=type=secret at build time. Never put them in ENV or ARG.',
    run(ctx) {
      const out = [];
      const re = /^[ \t]*(ENV|ARG)[ \t]+([A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|CREDENTIALS)[A-Z0-9_]*)(?:[ \t]*=[ \t]*|[ \t]+)?([^\s]*)/gim;
      for (const f of ctx.textFiles.filter((f) => /^(Dockerfile|Containerfile)(\..+)?$|\.Dockerfile$/.test(basename(f)))) {
        const text = ctx.read(f) ?? '';
        for (const m of text.matchAll(re)) {
          const [, kind, name, value] = m;
          const line = text.slice(0, m.index).split('\n').length;
          const literal = value && !/^\$|^["']?\$\{/.test(value) && !/^["']{2}$/.test(value);
          if (kind.toUpperCase() === 'ENV' && literal) out.push({ file: f, line, detail: `ENV ${name} has a literal value` });
          else if (kind.toUpperCase() === 'ARG' && literal) out.push({ file: f, line, detail: `ARG ${name} has a default value` });
          else if (kind.toUpperCase() === 'ARG') out.push({ file: f, line, severity: 'low', detail: `ARG ${name} passes a secret through build args, which land in image history` });
        }
      }
      return out;
    },
  },
];
