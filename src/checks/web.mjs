import { basename } from 'node:path';
import { isTest, isCode, sourceFiles, CREDENTIALS, lineOf } from './util.mjs';

const isSource = (ctx) => (f) => !ctx.isShipped(f) && !f.endsWith('.map') && !f.startsWith('.next/') && !isTest(f);
const isUseClient = (text) => /^\s*(\/\/[^\n]*\n|\/\*[\s\S]*?\*\/\s*)*['"]use client['"]/.test(text);
const isUseServer = (text) => /^\s*(\/\/[^\n]*\n|\/\*[\s\S]*?\*\/\s*)*['"]use server['"]/.test(text);
const PUBLIC_PREFIX = '(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|PUBLIC|STORYBOOK)';

/** Parse a source map; returns null when the text is not one. */
function parseMap(text) {
  if (!text || !/^\s*\{/.test(text) || !/"(mappings|sections)"/.test(text)) return null;
  try {
    const j = JSON.parse(text);
    if (typeof j.version !== 'number' || !(j.mappings !== undefined || j.sources || j.sections)) return null;
    const embedded = (j.sourcesContent ?? []).some((s) => typeof s === 'string' && s.length > 0)
      || (j.sections ?? []).some((s) => (s.map?.sourcesContent ?? []).some((c) => typeof c === 'string' && c.length > 0));
    return { embedded, sources: (j.sources ?? []).length };
  } catch {
    return null;
  }
}

export default [
  {
    id: 'CW-WEB-001',
    platform: 'web',
    severity: 'high',
    evidence: 'seen',
    title: 'Source maps are shipped or enabled for production',
    why: 'A source map hands an agent your original file layout and names. One with sourcesContent hands over the original source itself; REA\'s own release audit rates that high. Agents recognise maps by content, so renaming the file does not help.',
    fix: 'Turn production browser source maps off. If you need them for error reporting, upload them to the error tracker and delete them from the deploy output (Sentry: deleteSourcemapsAfterUpload / filesToDeleteAfterUpload). Strip inline data: maps from shipped bundles.',
    run(ctx) {
      const byDir = new Map();
      const add = (f, severity, what) => {
        const dir = f.split('/').slice(0, -1).join('/');
        const key = `${dir}|${severity}`;
        if (!byDir.has(key)) byDir.set(key, { file: f, severity, count: 0, what, dir });
        byDir.get(key).count++;
      };
      for (const f of ctx.textFiles) {
        if (!ctx.isShipped(f) || /(^|\/)node_modules\//.test(f)) continue;
        if (f.endsWith('.map') || (f.endsWith('.json') && ctx.size(f) < 4 * 1024 * 1024 && /"mappings"/.test(ctx.read(f) ?? ''))) {
          const text = ctx.read(f);
          const map = parseMap(text);
          if (text === null && f.endsWith('.map')) add(f, 'medium', 'source map(s) too large to inspect');
          else if (map) add(f, map.embedded ? 'high' : 'medium', map.embedded ? 'source map(s) with embedded original source' : 'source map(s) without embedded source');
        } else if (/\.(m|c)?js$|\.css$|\.jsbundle$|\.bundle$/.test(f)) {
          const m = /sourceMappingURL=data:application\/json[^,]*;base64,([A-Za-z0-9+/=]+)/.exec(ctx.read(f) ?? '');
          if (m) {
            const map = parseMap(Buffer.from(m[1], 'base64').toString('utf8'));
            add(f, map?.embedded === false ? 'medium' : 'high', 'inline data: source map(s) inside shipped code');
          }
        }
      }
      const out = [...byDir.values()].map((h) => ({ file: h.file, severity: h.severity, detail: `${h.count} ${h.what} in ${h.dir || '.'}/` }));

      for (const f of ctx.textFiles.filter((f) => /^next\.config\.(m|c)?(j|t)s$/.test(basename(f)))) {
        for (const m of ctx.grep(f, /productionBrowserSourceMaps\s*:\s*true/)) out.push({ file: f, line: m.line, detail: m.match });
      }
      for (const f of ctx.textFiles.filter((f) => /^vite\.config\.(m|c)?(j|t)s$/.test(basename(f)))) {
        for (const m of ctx.grep(f, /sourcemap\s*:\s*(true|['"]inline['"])/)) out.push({ file: f, line: m.line, detail: m.match });
      }
      for (const f of ctx.textFiles.filter((f) => /^webpack\.(prod\.)?config\.(m|c)?(j|t)s$/.test(basename(f)))) {
        for (const m of ctx.grep(f, /devtool\s*:\s*['"](source-map|inline-source-map|eval-source-map)['"]/)) {
          out.push({ file: f, line: m.line, detail: m.match, evidence: 'inferred' });
        }
      }
      return out;
    },
  },
  {
    id: 'CW-WEB-002',
    platform: 'web',
    severity: 'high',
    evidence: 'inferred',
    title: 'A secret-looking variable is exposed to the browser bundle',
    why: 'Variables prefixed NEXT_PUBLIC_, VITE_, REACT_APP_, EXPO_PUBLIC_ and similar are inlined into client code as plain text, where anyone can read them. Expo\'s docs say so explicitly.',
    fix: 'Rename the variable without the public prefix and read it only in server code. If the value must be public, make sure it is restricted (domain, scope, quota) and is not a real secret. If a real credential was exposed, rotate it.',
    run(ctx) {
      const name = new RegExp(`\\b${PUBLIC_PREFIX}_[A-Z0-9_]*(?:SECRET|PRIVATE|PASSWORD|PASSWD|SERVICE_ROLE|SIGNING|ADMIN_KEY|CLIENT_SECRET|MASTER_KEY)[A-Z0-9_]*\\b`);
      const assign = new RegExp(`^\\s*(?:export\\s+)?(${PUBLIC_PREFIX}_[A-Z0-9_]+)\\s*[=:]\\s*["']?([^"'\\s#]+)`, 'gm');
      const out = [];
      const seen = new Set();
      for (const f of ctx.textFiles.filter(isSource(ctx))) {
        for (const m of ctx.grep(f, name)) {
          const key = `${f}:${m.match}`;
          if (seen.has(key)) continue;
          seen.add(key);
          out.push({ file: f, line: m.line, detail: m.match });
        }
        if (!basename(f).startsWith('.env') && !/\.(ya?ml|json|toml)$|(^|\/)eas\.json$/.test(f)) continue;
        const text = ctx.read(f) ?? '';
        for (const m of text.matchAll(assign)) {
          const hit = CREDENTIALS.find(([, , re]) => re.test(m[2]));
          if (hit) out.push({ file: f, line: lineOf(text, m.index), severity: 'critical', evidence: 'seen', detail: `${m[1]} holds a ${hit[1]} (value redacted)` });
        }
      }
      return out;
    },
  },
  {
    id: 'CW-WEB-003',
    platform: 'web',
    severity: 'medium',
    evidence: 'inferred',
    title: 'A catch-all API proxy may forward any path to the backend',
    why: 'A proxy that forwards every path lets a browser reach backend routes the app never calls, including internal or admin ones, with the proxy\'s own credentials attached.',
    fix: 'Forward only an explicit list of route prefixes and methods the app uses, and answer everything else with 404 before it reaches the backend.',
    run(ctx) {
      const out = [];
      const catchAll = /(^|\/)(app|pages)\/api\/(.*\/)?\[\[?\.\.\.[^\]]+\]\]?(\/route)?\.(m|c)?(j|t)sx?$/;
      for (const f of ctx.textFiles.filter((f) => catchAll.test(f))) {
        const text = ctx.read(f) ?? '';
        if (!/fetch\(|axios|undici|http\.request|proxy/i.test(text)) continue;
        if (/allow[-_ ]?list|allowed|whitelist|isAllowed|ROUTE_GROUPS|ALLOWED_|permittedPaths/i.test(text)) continue;
        out.push({ file: f, line: 1, detail: 'catch-all API route forwards requests and has no visible path allowlist' });
      }
      for (const f of ctx.textFiles.filter((f) => /^next\.config\.(m|c)?(j|t)s$/.test(basename(f)))) {
        // Only rewrites proxy; a redirect to another host just sends the browser there.
        const text = ctx.read(f) ?? '';
        const start = text.search(/\brewrites\s*[(:]/);
        if (start < 0) continue;
        const rest = text.slice(start + 8);
        const end = rest.search(/\b(redirects|headers)\s*[(:]/);
        const section = end < 0 ? rest : rest.slice(0, end);
        for (const m of section.matchAll(/\{[^{}]*\}/g)) {
          if (/source\s*:\s*['"][^'"]*:path\*[^'"]*['"]/.test(m[0]) && /destination\s*:\s*[`'"](https?:|\$\{)/.test(m[0])) {
            const line = text.slice(0, start + 8 + m.index).split('\n').length;
            out.push({ file: f, line, detail: 'rewrite forwards /:path* to an external backend' });
          }
        }
      }
      return out;
    },
  },
  {
    id: 'CW-WEB-004',
    platform: 'web',
    severity: 'medium',
    evidence: 'seen',
    title: 'CORS allows any origin',
    why: 'A wildcard origin lets any site, including a clone, call your API from its own pages.',
    fix: 'Allow only your own origins, and never combine a reflected or wildcard origin with credentials.',
    run(ctx) {
      const out = [];
      const re = /Access-Control-Allow-Origin['"]?\s*[,:]\s*['"]\*['"]|\borigin\s*:\s*(['"]\*['"]|true\b)/;
      for (const f of ctx.textFiles.filter((f) => isSource(ctx)(f) && isCode(f))) {
        for (const m of ctx.grep(f, re)) out.push({ file: f, line: m.line, detail: m.match });
      }
      return out;
    },
  },
  {
    id: 'CW-WEB-005',
    platform: 'web',
    severity: 'medium',
    evidence: 'inferred',
    title: 'Answer keys or grading data ship to the client',
    why: 'Anything that decides a result in the browser can be read, and the result faked or copied along with the content.',
    fix: 'Keep answers, solutions and scoring rules on the server. Send the client only what the current screen shows, and grade on the server.',
    run(ctx) {
      const out = [];
      const re = /["']?\b(?:correctAnswer|correct_answer|answerKey|answer_key|isCorrect|is_correct|correctOption|correct_option|correctIndex)\b["']?\s*:/;
      for (const f of ctx.textFiles.filter((f) => ctx.isShipped(f) && !f.endsWith('.map') && !/(^|\/)node_modules\//.test(f))) {
        const hits = ctx.grep(f, re);
        if (hits.length) out.push({ file: f, line: hits[0].line, detail: `${hits.length} answer/grading field(s), e.g. ${hits[0].match}` });
      }
      return out;
    },
  },
  {
    id: 'CW-WEB-006',
    platform: 'web',
    severity: 'high',
    evidence: 'seen',
    title: 'Error-tracker upload keeps source maps in the deploy',
    why: 'Uploading maps to Sentry is fine; leaving them in the deployed output after upload publishes your source to anyone who fetches the .map URL.',
    fix: 'Next.js: leave sourcemaps.deleteSourcemapsAfterUpload at its default (true). Vite/webpack/esbuild/Rollup plugins: set sourcemaps.filesToDeleteAfterUpload to the emitted .map files.',
    run(ctx) {
      const out = [];
      for (const f of sourceFiles(ctx, isCode)) {
        for (const m of ctx.grep(f, /deleteSourcemapsAfterUpload\s*:\s*false/)) out.push({ file: f, line: m.line, detail: m.match });
        const text = ctx.read(f) ?? '';
        if (/sentry(Vite|Webpack|Esbuild|Rollup)Plugin\s*\(/.test(text) && /sourcemap\s*:\s*(true|['"]hidden['"])|devtool\s*:\s*['"](hidden-)?source-map['"]/.test(text) && !/filesToDeleteAfterUpload/.test(text)) {
          out.push({ file: f, line: ctx.grep(f, /sentry(Vite|Webpack|Esbuild|Rollup)Plugin\s*\(/)[0].line, severity: 'medium', evidence: 'inferred', detail: 'Sentry bundler plugin with source maps on and no filesToDeleteAfterUpload' });
        }
      }
      return out;
    },
  },
  {
    id: 'CW-WEB-007',
    platform: 'web',
    severity: 'medium',
    evidence: 'inferred',
    title: 'A Server Action writes data with no auth check inside it',
    why: 'Next.js documents that exported Server Actions are reachable by a direct POST, not just through your UI, and that a page-level auth check does not cover them. An agent that inventories your action IDs can call them directly.',
    fix: 'Check the session and the user\'s right to the object inside every Server Action (or a data-access layer it calls), validate inputs, and return only the fields the UI needs.',
    run(ctx) {
      const auth = /\b(auth|getServerSession|currentUser|getUser|getSession|verifySession|requireUser|requireAuth|checkAuth|validateRequest|getAuth|getKindeServerSession|withAuth|authorize|assertUser|getCurrentUser)\s*\(|auth\.getUser|clerk/;
      const write = /\.(create|createMany|update|updateMany|delete|deleteMany|upsert|insert|insertOne|insertMany|updateOne|deleteOne|save|destroy)\s*\(|\bdb\.(insert|update|delete)\b|\bsql`\s*(INSERT|UPDATE|DELETE)/i;
      const out = [];
      for (const f of sourceFiles(ctx, isCode)) {
        const text = ctx.read(f) ?? '';
        if (!isUseServer(text) || !write.test(text) || auth.test(text)) continue;
        if (!/export\s+(async\s+function|const\s+\w+\s*=\s*async)/.test(text)) continue;
        out.push({ file: f, line: 1, detail: '\'use server\' module exports actions that write data and calls no auth helper (check imports before dismissing)' });
      }
      return out;
    },
  },
  {
    id: 'CW-WEB-008',
    platform: 'web',
    severity: 'info',
    evidence: 'inferred',
    title: 'Server-only modules are not guarded against client import',
    why: 'Next.js recommends `import \'server-only\'` in modules that hold database access, secrets or business logic, so a mistaken client import fails the build instead of shipping that logic to the browser.',
    fix: 'Add `import \'server-only\'` (npm i server-only) to data-access and secret-holding modules.',
    run(ctx) {
      if (!ctx.allDeps().has('next') || ctx.allDeps().has('server-only')) return [];
      const sdk = /from\s+['"](@prisma\/client|drizzle-orm[^'"]*|pg|mysql2[^'"]*|mongoose|mongodb|stripe|openai|@anthropic-ai\/sdk|firebase-admin[^'"]*|@aws-sdk\/[^'"]+)['"]/;
      const hits = sourceFiles(ctx, isCode).filter((f) => {
        if (/(^|\/)(app\/.*\/route|pages\/api\/.*|middleware|instrumentation)\.(m|c)?(j|t)sx?$|\.server\.(j|t)sx?$|(^|\/)(scripts|prisma|server)\//.test(f)) return false;
        const text = ctx.read(f) ?? '';
        return sdk.test(text) && !isUseServer(text) && !/['"]server-only['"]/.test(text);
      });
      return hits.length ? [{ file: hits[0], detail: `${hits.length} module(s) import a database or secret SDK without 'server-only'` }] : [];
    },
  },
  {
    id: 'CW-WEB-009',
    platform: 'web',
    severity: 'high',
    evidence: 'seen',
    title: 'An AI provider is called, or its prompt shipped, from the client',
    why: 'A browser call to an LLM provider ships the key, the model choice and the system prompt: the parts of an AI feature that took the work. An agent lifts all three from the bundle in minutes.',
    fix: 'Call the model from your server, keep system prompts and tool definitions server-side, and give the client only the result. Meter calls per user.',
    run(ctx) {
      const out = [];
      for (const f of ctx.textFiles.filter((f) => isCode(f) || /\.(jsbundle|bundle)$/.test(f))) {
        if (isTest(f) || f.endsWith('.map') || /(^|\/)node_modules\//.test(f)) continue;
        const text = ctx.read(f) ?? '';
        const client = ctx.isShipped(f) || isUseClient(text);
        for (const m of ctx.grep(f, /dangerouslyAllowBrowser\s*:\s*true|['"]anthropic-dangerous-direct-browser-access['"]\s*:/)) out.push({ file: f, line: m.line, detail: m.match });
        if (!client) continue;
        const call = /https:\/\/(api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|api\.mistral\.ai|api\.groq\.com|openrouter\.ai\/api)/.exec(text);
        if (call) out.push({ file: f, line: lineOf(text, call.index), severity: 'medium', detail: `client code calls ${call[1]}` });
        const prompt = /role\s*:\s*["']system["']\s*,\s*content\s*:\s*[`"'][^`"']{200,}/.exec(text);
        if (prompt) out.push({ file: f, line: lineOf(text, prompt.index), severity: 'medium', evidence: 'inferred', detail: 'a long system prompt ships in client code' });
      }
      return out;
    },
  },
];
