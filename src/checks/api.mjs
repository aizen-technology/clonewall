import { basename } from 'node:path';
import { isTest, isCode, serverCode, sourceFiles, lineOf, blockAt } from './util.mjs';

const SERVER_FRAMEWORKS = ['next', 'express', 'fastify', 'koa', 'hono', '@nestjs/core', '@remix-run/node', '@sveltejs/kit', 'nuxt', 'astro', '@hapi/hapi'];
const RATE_LIMIT = ['express-rate-limit', 'rate-limiter-flexible', '@upstash/ratelimit', '@fastify/rate-limit', 'koa-ratelimit', 'hono-rate-limiter', '@nestjs/throttler', '@arcjet/next', '@arcjet/node', 'limiter', 'bottleneck', '@unkey/ratelimit'];
const BOT_FRICTION = ['@marsidev/react-turnstile', 'react-turnstile', 'react-google-recaptcha', 'react-google-recaptcha-v3', '@hcaptcha/react-hcaptcha', '@arcjet/next', '@arcjet/node', 'botid', '@vercel/firewall', 'altcha', '@cap.js/widget', 'friendly-challenge'];
const GRAPHQL_SERVER = /from\s+['"](@apollo\/server[^'"]*|apollo-server[^'"]*|graphql-yoga|@graphql-yoga\/[^'"]+|mercurius|@nestjs\/graphql|graphql-http[^'"]*|express-graphql)['"]|require\(\s*['"](apollo-server[^'"]*|@apollo\/server|graphql-yoga|mercurius)['"]\s*\)/;
const DEPTH_LIMIT = ['graphql-depth-limit', '@escape.tech/graphql-armor', '@escape.tech/graphql-armor-max-depth', 'graphql-query-complexity', 'graphql-validation-complexity', '@envelop/depth-limit', 'graphql-cost-analysis'];

function serverFramework(ctx) {
  const deps = ctx.allDeps();
  return { deps, fw: SERVER_FRAMEWORKS.find((d) => deps.has(d)) };
}

const graphqlServers = (ctx) => serverCode(ctx).filter((f) => isCode(f) && GRAPHQL_SERVER.test(ctx.read(f) ?? ''));

export default [
  {
    id: 'CW-API-001',
    platform: 'backend',
    severity: 'medium',
    evidence: 'unknown',
    title: 'No per-user rate limiting found in the app',
    why: 'Cloning a product\'s data means calling its API thousands of times. Without per-user quotas, one logged-in account can download everything.',
    fix: 'Add per-user and per-IP quotas on data endpoints (content, search, listings, exports), and alert on accounts that read far more than a human could. This may already live in a gateway or WAF; if so, mark this finding as not applicable.',
    run(ctx) {
      const { deps, fw } = serverFramework(ctx);
      if (!fw || RATE_LIMIT.some((d) => deps.has(d))) return [];
      const custom = ctx.textFiles.find(
        (f) => isCode(f) && !isTest(f) && !ctx.isShipped(f) && /\b(RateLimit|rateLimit|Throttle|throttle|RateLimiter)\w*/.test(ctx.read(f) ?? ''),
      );
      if (custom) {
        return [{ file: custom, severity: 'info', detail: 'custom rate limiting found; confirm it covers data endpoints (content, search, lists), not just auth' }];
      }
      const pj = ctx.packageJsons()[0]?.file ?? 'package.json';
      return [{ file: pj, detail: `${fw} app with no known rate-limit library in dependencies` }];
    },
  },
  {
    id: 'CW-API-002',
    platform: 'backend',
    severity: 'low',
    evidence: 'unknown',
    title: 'No bot challenge found on sign-up or login',
    why: 'Agents script logins and account creation to get the session a scraper needs. A challenge the server verifies makes each session cost something.',
    fix: 'Add a challenge (Turnstile, reCAPTCHA, hCaptcha or similar) on login and sign-up, and verify the token on the server. Back it with progressive delays on failed attempts.',
    run(ctx) {
      const { deps, fw } = serverFramework(ctx);
      if (!fw || BOT_FRICTION.some((d) => deps.has(d))) return [];
      const hasAuth = ctx.files.some((f) => /(^|\/)(login|signin|sign-in|signup|sign-up|register|auth)(\/|\.|$)/i.test(f) && !f.includes('node_modules'));
      if (!hasAuth) return [];
      const pj = ctx.packageJsons()[0]?.file ?? 'package.json';
      return [{ file: pj, detail: 'auth routes found, no known bot-challenge library in dependencies' }];
    },
  },
  {
    id: 'CW-API-003',
    platform: 'backend',
    severity: 'high',
    evidence: 'seen',
    title: 'GraphQL introspection is on in production',
    why: 'Introspection returns your whole schema: every type, field, query and mutation, including ones no screen uses. It is the fastest map of your API an agent can get.',
    fix: 'Turn introspection off in production (Apollo: introspection: false; Yoga: useDisableIntrospection; NestJS: introspection and playground off outside dev). Prefer persisted queries for first-party clients.',
    run(ctx) {
      const out = [];
      const allServer = graphqlServers(ctx).map((f) => ctx.read(f) ?? '').join('\n');
      for (const f of graphqlServers(ctx)) {
        const text = ctx.read(f) ?? '';
        for (const m of ctx.grep(f, /\bintrospection\s*:\s*true\b/)) out.push({ file: f, line: m.line, detail: m.match });
        for (const m of ctx.grep(f, /\bplayground\s*:\s*true\b|\bgraphiql\s*:\s*true\b/)) out.push({ file: f, line: m.line, severity: 'low', detail: `${m.match} (an explorer that runs introspection)` });
        if (/\bcreateYoga\s*\(/.test(text) && !/useDisableIntrospection|disableIntrospection/.test(allServer)) {
          out.push({ file: f, line: ctx.grep(f, /\bcreateYoga\s*\(/)[0].line, severity: 'medium', detail: 'graphql-yoga server with no useDisableIntrospection plugin' });
        }
        const apollo = /new\s+ApolloServer\s*\(/.exec(text);
        if (apollo && !/\bintrospection\s*:/.test(text)) {
          out.push({ file: f, line: lineOf(text, apollo.index), severity: 'low', evidence: 'inferred', detail: 'ApolloServer with no introspection setting: it is off only when NODE_ENV is exactly "production"' });
        }
      }
      return out;
    },
  },
  {
    id: 'CW-API-004',
    platform: 'backend',
    severity: 'low',
    evidence: 'seen',
    title: 'GraphQL leaks schema hints or has no query depth limit',
    why: 'With introspection off, "Did you mean ...?" suggestions still let an agent rebuild the schema field by field. Without depth or cost limits, one query can pull a whole graph of related records.',
    fix: 'Apollo: hideSchemaDetailsFromClientErrors: true. Yoga/Envelop: graphql-armor\'s blockFieldSuggestions. Add a depth and cost limit (graphql-armor, graphql-depth-limit, graphql-query-complexity).',
    run(ctx) {
      const out = [];
      const deps = ctx.allDeps();
      const hasLimit = DEPTH_LIMIT.some((d) => deps.has(d));
      for (const f of graphqlServers(ctx)) {
        const text = ctx.read(f) ?? '';
        const issues = [];
        if (/new\s+ApolloServer\s*\(/.test(text) && !/hideSchemaDetailsFromClientErrors\s*:\s*true/.test(text)) issues.push('Apollo returns field suggestions (hideSchemaDetailsFromClientErrors not set)');
        if (/\bcreateYoga\s*\(/.test(text) && !/blockFieldSuggestions/.test(text)) issues.push('Yoga returns field suggestions (no blockFieldSuggestions)');
        if (!hasLimit && !/maxDepth|depthLimit|costLimit|maxCost|complexity/i.test(text)) issues.push('no depth or cost limit');
        if (issues.length) out.push({ file: f, detail: issues.join('; ') });
      }
      return out;
    },
  },
  {
    id: 'CW-API-005',
    platform: 'backend',
    severity: 'high',
    evidence: 'seen',
    title: 'A Supabase table has no row-level security',
    why: 'The anon key ships in every client. Supabase documents that a table in an exposed schema without RLS is readable and writable by any role with a grant on it, so the anon key alone can page through the whole table.',
    fix: 'alter table <name> enable row level security; then add policies that scope rows to auth.uid() or the tenant. Never disable RLS on an exposed table.',
    run(ctx) {
      const sql = ctx.textFiles.filter((f) => /(^|\/)supabase\/.*\.sql$/.test(f));
      if (!sql.length) return [];
      const created = new Map();
      const enabled = new Set();
      const out = [];
      const name = (schema, table) => `${(schema ?? 'public').toLowerCase()}.${table.toLowerCase()}`;
      for (const f of sql) {
        const text = ctx.read(f) ?? '';
        for (const m of text.matchAll(/create\s+table\s+(?:if\s+not\s+exists\s+)?(?:"?(\w+)"?\.)?"?(\w+)"?/gi)) {
          const key = name(m[1], m[2]);
          if (key.startsWith('public.') && !created.has(key)) created.set(key, { file: f, line: lineOf(text, m.index) });
        }
        for (const m of text.matchAll(/alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?:"?(\w+)"?\.)?"?(\w+)"?\s+(enable|disable)\s+row\s+level\s+security/gi)) {
          const key = name(m[1], m[2]);
          if (m[3].toLowerCase() === 'enable') enabled.add(key);
          else {
            enabled.delete(key);
            out.push({ file: f, line: lineOf(text, m.index), detail: `row level security disabled on ${key}` });
          }
        }
        for (const m of text.matchAll(/drop\s+table\s+(?:if\s+exists\s+)?(?:"?(\w+)"?\.)?"?(\w+)"?/gi)) created.delete(name(m[1], m[2]));
      }
      for (const [key, at] of created) if (!enabled.has(key)) out.push({ file: at.file, line: at.line, detail: `${key} is created without enabling row level security` });
      return out;
    },
  },
  {
    id: 'CW-API-006',
    platform: 'backend',
    severity: 'high',
    evidence: 'seen',
    title: 'Firebase security rules let anyone read or write',
    why: 'Firebase config ships in every client. Rules that allow all reads let anyone with that config dump the database or bucket; test-mode rules do the same until their date passes.',
    fix: 'Scope every rule to the signed-in owner or tenant (request.auth.uid == resource.data.ownerId), validate writes, and replace test-mode rules before launch. Enforce App Check on the database.',
    run(ctx) {
      const out = [];
      for (const f of ctx.textFiles.filter((f) => /\.rules$/.test(f) && /service\s+(cloud\.firestore|firebase\.storage)/.test(ctx.read(f) ?? ''))) {
        for (const m of ctx.grep(f, /allow\s+[\w\s,]+:\s*if\s+true\s*;|allow\s+[\w\s,]+;/)) out.push({ file: f, line: m.line, detail: m.match });
        for (const m of ctx.grep(f, /request\.time\s*<\s*timestamp\.date\(/)) out.push({ file: f, line: m.line, detail: 'test-mode rule: open to everyone until the date' });
        for (const m of ctx.grep(f, /allow\s+[\w\s,]+:\s*if\s+request\.auth\s*!=\s*null\s*;/)) out.push({ file: f, line: m.line, severity: 'medium', detail: 'any signed-in user can access every document here' });
      }
      for (const f of ctx.textFiles.filter((f) => /(^|\/)(database\.rules\.json|database\.rules\.bolt)$/.test(f))) {
        const text = ctx.read(f) ?? '';
        const root = /"rules"\s*:\s*\{\s*"\.(read|write)"\s*:\s*(true|"true")/.exec(text);
        if (root) out.push({ file: f, line: lineOf(text, root.index), detail: `root ".${root[1]}" is true: the whole database is open` });
        else for (const m of ctx.grep(f, /"\.(read|write)"\s*:\s*(true|"true")/)) out.push({ file: f, line: m.line, severity: 'medium', detail: m.match });
      }
      return out;
    },
  },
  {
    id: 'CW-API-007',
    platform: 'backend',
    severity: 'medium',
    evidence: 'inferred',
    title: 'A bot challenge is shown but never verified on the server',
    why: 'Cloudflare\'s docs put it plainly: the client-side widget alone does not protect your forms. A scripted client skips the widget and posts the form; only a server-side siteverify call stops it.',
    fix: 'Verify every token on the server (Turnstile/hCaptcha siteverify, reCAPTCHA siteverify or Enterprise assessments), check success, hostname and action, reject reused tokens, and fail closed.',
    run(ctx) {
      const deps = ctx.allDeps();
      const widgetDep = ['@marsidev/react-turnstile', 'react-turnstile', 'react-google-recaptcha', 'react-google-recaptcha-v3', '@hcaptcha/react-hcaptcha', 'altcha', '@cap.js/widget'].find((d) => deps.has(d));
      const widgetFile = widgetDep ? null : sourceFiles(ctx, (f) => /\.(m|c)?(j|t)sx?$|\.(html|vue|svelte|astro)$/.test(f)).find((f) => /cf-turnstile|challenges\.cloudflare\.com\/turnstile|g-recaptcha|grecaptcha\.(execute|render)|h-captcha|altcha-widget/.test(ctx.read(f) ?? ''));
      const out = [];
      if (widgetDep || widgetFile) {
        const verified = serverCode(ctx).some((f) => /siteverify|recaptchaenterprise|createAssessment|verifySolution|hcaptcha\.com|verifyTurnstile|turnstile\.verify|verifyRecaptcha|verifyCaptcha/i.test(ctx.read(f) ?? ''));
        if (!verified) out.push({ file: widgetFile ?? ctx.packageJsons()[0]?.file ?? 'package.json', detail: `challenge widget (${widgetDep ?? 'script tag'}) found but no server-side verification call in this repo` });
      }
      // Documented always-pass test keys in non-test config.
      // Built from parts so this file does not match itself.
      const testKeys = new RegExp(['\\b[12]x0{20,}AA\\b', '6LeIxAcTAAAAA' + 'JcZVRqyHh4xQkUIvBCpLZ6mHUTn', '6LeIxAcTAAAAA' + 'GG-vFI1TnRWxMZNFuojJ4WifJWe'].join('|'));
      for (const f of sourceFiles(ctx).filter((f) => !/\.env\.(development|local|test)$|\.env\.development\.local$|\.(md|mdx|txt|rst)$/i.test(f))) {
        const m = ctx.grep(f, testKeys)[0];
        if (m) out.push({ file: f, line: m.line, severity: 'low', evidence: 'seen', detail: 'a documented always-pass challenge test key; make sure production uses real keys' });
      }
      return out;
    },
  },
  {
    id: 'CW-API-008',
    platform: 'backend',
    severity: 'low',
    evidence: 'inferred',
    title: 'Page size comes from the request with no maximum',
    why: 'If the client picks limit or pageSize, a scraper asks for 100000 and gets your table in one call, under any per-request rate limit.',
    fix: 'Clamp page size on the server (Math.min(requested, 100)), use cursor pagination, and set a schema max() on the parameter.',
    run(ctx) {
      const out = [];
      // Raw request access only: a validated DTO (query.limit with @Max) is already clamped.
      const read = /\b(take|limit|pageSize|page_size|perPage|per_page|first)\s*[:=]\s*(?:Number|parseInt|parseFloat|int|\+)?\s*\(?\s*(?:(?:req|request|ctx|ctx\.request|event)\.query\b|searchParams\.get\(|c\.req\.query\(|request\.(?:args|GET|query_params)\.get\()/;
      for (const f of serverCode(ctx)) {
        const text = ctx.read(f) ?? '';
        if (/Math\.min|clamp\(|\.max\(\s*\d|\bmin\(|MAX_(PAGE|LIMIT)|max_page_size|maxLimit/i.test(text)) continue;
        const m = ctx.grep(f, read)[0];
        if (m) out.push({ file: f, line: m.line, detail: m.match });
      }
      return out;
    },
  },
  {
    id: 'CW-API-009',
    platform: 'backend',
    severity: 'medium',
    evidence: 'seen',
    title: 'API documentation or schema is served publicly',
    why: 'A public OpenAPI file, GraphQL SDL or Swagger UI is a complete, typed list of your endpoints. REA has a dedicated reader that turns these contracts into an API map.',
    fix: 'Serve API docs only in development or behind auth, and keep schema files out of public/ and build output.',
    run(ctx) {
      const out = [];
      for (const f of ctx.files) {
        if (!ctx.isShipped(f) || /(^|\/)node_modules\//.test(f)) continue;
        if (/(^|\/)(openapi|swagger)[\w.-]*\.(json|ya?ml)$|\.(graphql|gql)$/i.test(f)) out.push({ file: f, detail: 'API contract in shipped output' });
        else if (basename(f) === 'schema.json' && /"__schema"/.test(ctx.read(f) ?? '')) out.push({ file: f, detail: 'GraphQL introspection result in shipped output' });
      }
      const guard = /NODE_ENV|isProd|isProduction|production|ENABLE_DOCS|SWAGGER_ENABLED|isDev/;
      for (const f of serverCode(ctx)) {
        const text = ctx.read(f) ?? '';
        const m = /SwaggerModule\.setup\s*\(|swaggerUi\.(serve|setup)\b|@fastify\/swagger-ui|scalar.*apiReference/.exec(text);
        if (m && !guard.test(text)) out.push({ file: f, line: lineOf(text, m.index), severity: 'low', evidence: 'inferred', detail: 'API docs UI mounted with no environment guard in this file' });
        if (f.endsWith('.py') && /\bFastAPI\s*\(/.test(text) && !/docs_url\s*=\s*None/.test(text)) out.push({ file: f, line: lineOf(text, text.search(/\bFastAPI\s*\(/)), severity: 'info', evidence: 'inferred', detail: 'FastAPI serves /docs and /openapi.json by default' });
      }
      return out;
    },
  },
  {
    id: 'CW-API-010',
    platform: 'backend',
    severity: 'low',
    evidence: 'inferred',
    title: 'Rate limiting keys on IP address only',
    why: 'Scrapers rotate through residential proxy pools, so a per-IP limit barely slows them, while one logged-in account can still read everything. With trust proxy set to true, clients can also forge their IP in X-Forwarded-For.',
    fix: 'Key limits on the user, API key or session (keyGenerator / getTracker), keep an IP limit only as a second layer, store counters in a shared store (Redis) when you run more than one instance, and set trust proxy to the exact number of proxy hops.',
    run(ctx) {
      const out = [];
      const deps = ctx.allDeps();
      const code = serverCode(ctx).filter(isCode);
      for (const f of code) {
        const text = ctx.read(f) ?? '';
        for (const m of text.matchAll(/\brateLimit\s*\(\s*\{/g)) {
          const block = blockAt(text, m.index) ?? '';
          if (!/keyGenerator/.test(block)) out.push({ file: f, line: lineOf(text, m.index), detail: 'express-rate-limit with no keyGenerator counts per IP' });
        }
        for (const m of ctx.grep(f, /\.limit\(\s*(ip|req\.ip|request\.ip|clientIp|[^)]*x-forwarded-for[^)]*)\)/i)) out.push({ file: f, line: m.line, detail: m.match });
        for (const m of ctx.grep(f, /set\(\s*['"]trust proxy['"]\s*,\s*true\s*\)/)) out.push({ file: f, line: m.line, severity: 'medium', detail: 'trust proxy is true: any client can set its own IP with X-Forwarded-For' });
      }
      if (deps.has('@nestjs/throttler') && !code.some((f) => /getTracker/.test(ctx.read(f) ?? ''))) {
        out.push({ file: ctx.packageJsons()[0]?.file ?? 'package.json', detail: '@nestjs/throttler with no getTracker override counts per IP' });
      }
      return out;
    },
  },
  {
    id: 'CW-DEP-001',
    platform: 'any',
    severity: 'medium',
    evidence: 'seen',
    title: 'Docker build context can copy local env files into the image',
    why: 'A COPY . with no .dockerignore entry for .env puts local secrets into an image layer, where anyone with the image can extract them.',
    fix: 'Add .env and .env.* to .dockerignore (keep !.env.example if you need it).',
    run(ctx) {
      const out = [];
      for (const f of ctx.files.filter((f) => basename(f) === 'Dockerfile' || /\.Dockerfile$|^Dockerfile\./.test(basename(f)))) {
        if (!ctx.grep(f, /^\s*(COPY|ADD)\s+(--[^\s]+\s+)*\.\s/m).length) continue;
        const dir = f.split('/').slice(0, -1).join('/');
        const ignore = (dir ? dir + '/' : '') + '.dockerignore';
        const text = ctx.files.includes(ignore) ? ctx.read(ignore) ?? '' : null;
        if (text === null) out.push({ file: f, detail: 'COPY . with no .dockerignore next to it' });
        else if (!/^\s*(\*\*\/)?\.env(\*|\.\*)?\s*$/m.test(text)) out.push({ file: ignore, detail: '.dockerignore does not exclude .env files' });
      }
      return out;
    },
  },
  {
    id: 'CW-DEP-002',
    platform: 'any',
    severity: 'high',
    evidence: 'seen',
    title: 'A local env file is not ignored by git',
    why: 'An env file that can be committed ends up in the repo history, and from there in forks, CI logs and images.',
    fix: 'Add the file to .gitignore. If it was ever committed, rotate every value in it.',
    run(ctx) {
      const out = [];
      for (const f of ctx.files.filter((f) => /^\.env(\.(local|development|production|staging|test)(\.local)?)?$/.test(basename(f)))) {
        if (ctx.isIgnoredByGit(f) === false) out.push({ file: f, detail: 'not matched by .gitignore' });
      }
      return out;
    },
  },
  {
    id: 'CW-DEP-003',
    platform: 'any',
    severity: 'high',
    evidence: 'seen',
    title: 'A .git folder or env file sits in served output',
    why: 'A served .git folder lets anyone download your full source and history; a served .env hands over its values. Both are standard first probes.',
    fix: 'Remove them from the deploy output, and block dotfiles at the web server or CDN (deny /\\.(git|env)).',
    run(ctx) {
      const out = [];
      for (const g of ctx.skippedGit) if (ctx.isShipped(`${g}/HEAD`)) out.push({ file: g, detail: '.git directory inside served output' });
      for (const f of ctx.files) {
        if (/^\.env(\..+)?$/.test(basename(f)) && !/\.(example|sample|template)$/.test(f) && ctx.isShipped(f) && !/(^|\/)node_modules\//.test(f)) out.push({ file: f, detail: 'env file inside served or shipped output' });
      }
      return out;
    },
  },
  {
    id: 'CW-DEP-004',
    platform: 'any',
    severity: 'low',
    evidence: 'seen',
    title: 'Web server lists directory contents',
    why: 'A directory listing shows every bundle, map and asset you deploy, including ones no page links to.',
    fix: 'nginx: autoindex off. Apache: Options -Indexes.',
    run(ctx) {
      const out = [];
      for (const f of ctx.textFiles.filter((f) => /nginx|\.conf$|(^|\/)\.htaccess$|httpd/.test(f) && !isTest(f))) {
        for (const m of ctx.grep(f, /^\s*autoindex\s+on\s*;|^\s*Options\s+[^\n]*(?<![-\w])\+?Indexes\b/m)) out.push({ file: f, line: m.line, detail: m.match.trim() });
      }
      return out;
    },
  },
  {
    id: 'CW-DEP-005',
    platform: 'web',
    severity: 'info',
    evidence: 'seen',
    title: 'robots.txt advertises internal paths',
    why: 'Disallow lines are a public list of the paths you would rather nobody looked at; agents read robots.txt first.',
    fix: 'Protect those paths with auth instead, and drop them from robots.txt.',
    run(ctx) {
      const out = [];
      for (const f of ctx.textFiles.filter((f) => basename(f) === 'robots.txt')) {
        const hits = ctx.grep(f, /^\s*Disallow:\s*\/[^\n]*(admin|internal|debug|staging|api-docs|swagger|graphql|private|backup|dashboard)/im);
        if (hits.length) out.push({ file: f, line: hits[0].line, detail: `${hits.length} Disallow line(s), e.g. ${hits[0].match.trim()}` });
      }
      return out;
    },
  },
];
