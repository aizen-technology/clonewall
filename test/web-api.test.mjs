import { test } from 'node:test';
import assert from 'node:assert/strict';
import { project, ids, FAKE_AWS, FAKE_STRIPE } from './helpers.mjs';
import { scan } from '../src/scan.mjs';

const find = (root, id) => scan(root).findings.filter((f) => f.id === id);
const map = (withSource) => JSON.stringify({ version: 3, sources: ['a.ts'], ...(withSource ? { sourcesContent: ['secret logic'] } : {}), mappings: 'AAAA' });

test('source maps are recognised by content and graded by embedded source, like REA', () => {
  const root = project({
    'dist/assets/app.js': 'x()',
    'dist/assets/app.js.map': map(true),
    'dist/legacy/main.map': map(false),
    'dist/inline/chunk.js': `x()\n//# sourceMappingURL=data:application/json;base64,${Buffer.from(map(true)).toString('base64')}`,
    'dist/assets/not-a-map.map': 'Archive member included to satisfy reference',
  });
  const hits = find(root, 'CW-WEB-001');
  assert.equal(hits.find((h) => h.file.startsWith('dist/assets/')).severity, 'high');
  assert.equal(hits.find((h) => h.file.startsWith('dist/legacy/')).severity, 'medium', 'a renamed map without sources is still found');
  assert.ok(hits.some((h) => h.file.startsWith('dist/inline/') && /inline/.test(h.detail)));
  assert.equal(hits.filter((h) => h.file.startsWith('dist/assets/')).length, 1, 'non-map .map files are ignored');
});

test('a real credential behind a public env prefix is critical, and the value never appears', () => {
  const root = project({ '.env.production': `NEXT_PUBLIC_STRIPE=${FAKE_STRIPE}\nNEXT_PUBLIC_SITE=https://example.com\n`, '.gitignore': '.env*' });
  const hit = find(root, 'CW-WEB-002').find((h) => h.severity === 'critical');
  assert.ok(hit && /Stripe/.test(hit.detail));
  assert.ok(!JSON.stringify(scan(root)).includes(FAKE_STRIPE));
});

test('credentials in shipped .env files and source maps are found; local ones are left to CW-DEP-002', () => {
  const root = project({ 'dist/.env': `KEY=${FAKE_AWS}`, '.env': `KEY=${FAKE_AWS}`, 'dist/app.js.map': JSON.stringify({ version: 3, mappings: '', sourcesContent: [`const k = "${FAKE_AWS}"`] }) });
  const hits = find(root, 'CW-SEC-001');
  assert.deepEqual(hits.map((h) => h.file).sort(), ['dist/.env', 'dist/app.js.map']);
  assert.ok(hits.every((h) => h.severity === 'critical' && /\[aws\.access_key_id\]/.test(h.detail)));
  assert.ok(ids(root).includes('CW-DEP-003'), 'an env file in served output is its own finding');
});

test('GitLab and npm tokens are among the credential markers', () => {
  const root = project({ 'scripts/publish.sh': `NPM=${'npm_' + 'a'.repeat(36)}\nGL=${'glpat-' + 'b'.repeat(20)}` });
  const details = find(root, 'CW-SEC-001').map((h) => h.detail).join(' ');
  assert.match(details, /npm\.token/);
  assert.match(details, /gitlab\.pat/);
});

test('Sentry configured to keep maps after upload is flagged; the default is not', () => {
  assert.ok(ids(project({ 'next.config.mjs': 'export default withSentryConfig(c, { sourcemaps: { deleteSourcemapsAfterUpload: false } })' })).includes('CW-WEB-006'));
  assert.ok(ids(project({ 'vite.config.ts': "plugins: [sentryVitePlugin({ org })], build: { sourcemap: 'hidden' }" })).includes('CW-WEB-006'));
  assert.ok(!ids(project({ 'vite.config.ts': "plugins: [sentryVitePlugin({ sourcemaps: { filesToDeleteAfterUpload: ['dist/**/*.map'] } })], build: { sourcemap: 'hidden' }" })).includes('CW-WEB-006'));
});

test('a Server Action that writes with no auth call is flagged; one that checks the session is not', () => {
  const open = project({ 'app/actions.ts': "'use server'\nexport async function del(id) { await db.post.delete({ where: { id } }) }" });
  assert.ok(ids(open).includes('CW-WEB-007'));
  const guarded = project({ 'app/actions.ts': "'use server'\nexport async function del(id) { const s = await auth(); await db.post.delete({ where: { id, ownerId: s.user.id } }) }" });
  assert.ok(!ids(guarded).includes('CW-WEB-007'));
});

test('calling an LLM provider from the browser, or shipping its system prompt, is flagged', () => {
  const root = project({
    'src/chat.tsx': `'use client'\nconst c = new OpenAI({ dangerouslyAllowBrowser: true });\nfetch('https://api.anthropic.com/v1/messages', { body: JSON.stringify({ messages: [{ role: 'system', content: '${'You are the pricing engine. '.repeat(10)}' }] }) })`,
    'server/chat.ts': "fetch('https://api.anthropic.com/v1/messages')",
  });
  const hits = find(root, 'CW-WEB-009');
  assert.ok(hits.some((h) => /dangerouslyAllowBrowser/.test(h.detail)));
  assert.ok(hits.some((h) => /calls api\.anthropic\.com/.test(h.detail)));
  assert.ok(hits.some((h) => /system prompt/.test(h.detail)));
  assert.ok(!hits.some((h) => h.file === 'server/chat.ts'), 'server calls are the fix, not a finding');
});

test('GraphQL introspection on, Yoga without the disable plugin, and missing limits are flagged', () => {
  const root = project({
    'package.json': { dependencies: { '@apollo/server': '4.0.0' } },
    'src/apollo.ts': "import { ApolloServer } from '@apollo/server';\nnew ApolloServer({ typeDefs, introspection: true })",
    'src/yoga.ts': "import { createYoga } from 'graphql-yoga';\ncreateYoga({ schema })",
  });
  const intro = find(root, 'CW-API-003');
  assert.ok(intro.some((h) => h.file === 'src/apollo.ts' && h.severity === 'high'));
  assert.ok(intro.some((h) => h.file === 'src/yoga.ts' && h.severity === 'medium'));
  assert.match(find(root, 'CW-API-004').find((h) => h.file === 'src/apollo.ts').detail, /suggestions.*no depth/);
  const safe = project({
    'package.json': { dependencies: { '@apollo/server': '4.0.0', '@escape.tech/graphql-armor': '3.0.0' } },
    'src/apollo.ts': "import { ApolloServer } from '@apollo/server';\nnew ApolloServer({ introspection: false, hideSchemaDetailsFromClientErrors: true })",
  });
  assert.ok(!ids(safe).some((i) => i === 'CW-API-003' || i === 'CW-API-004'));
});

test('Supabase tables without RLS are flagged; enabled and non-public tables are not', () => {
  const root = project({
    'supabase/migrations/001.sql': 'create table public.profiles (id uuid);\ncreate table posts (id int);\ncreate table private.audit (id int);\nalter table public.profiles enable row level security;',
    'supabase/migrations/002.sql': 'alter table profiles disable row level security;',
  });
  const details = find(root, 'CW-API-005').map((h) => h.detail);
  assert.ok(details.includes('public.posts is created without enabling row level security'));
  assert.ok(details.some((d) => /disabled on public\.profiles/.test(d)));
  assert.ok(!details.some((d) => /audit/.test(d)));
});

test('open Firestore, test-mode and RTDB rules are flagged; owner-scoped rules are not', () => {
  const root = project({
    'firestore.rules': "service cloud.firestore {\n match /x/{d} { allow read, write: if true; }\n match /y/{d} { allow read: if request.time < timestamp.date(2026, 1, 1); }\n match /z/{d} { allow read: if request.auth != null; }\n}",
    'database.rules.json': '{ "rules": { ".read": true } }',
  });
  const hits = find(root, 'CW-API-006');
  assert.equal(hits.filter((h) => h.file === 'firestore.rules').length, 3);
  assert.ok(hits.some((h) => h.file === 'database.rules.json' && h.severity === 'high'));
  const scoped = project({ 'firestore.rules': 'service cloud.firestore { match /u/{id} { allow read: if request.auth.uid == id; } }' });
  assert.ok(!ids(scoped).includes('CW-API-006'));
});

test('a challenge widget with no server-side verify is flagged, and always-pass test keys are noted', () => {
  const root = project({
    'package.json': { dependencies: { next: '15.0.0', '@marsidev/react-turnstile': '1.0.0' } },
    'app/login/page.tsx': "<Turnstile siteKey='1x00000000000000000000AA' />",
  });
  const hits = find(root, 'CW-API-007');
  assert.ok(hits.some((h) => /no server-side verification/.test(h.detail)));
  assert.ok(hits.some((h) => /test key/.test(h.detail)));
  const verified = project({
    'package.json': { dependencies: { next: '15.0.0', '@marsidev/react-turnstile': '1.0.0' } },
    'app/api/login/route.ts': "await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST' })",
  });
  assert.ok(!ids(verified).includes('CW-API-007'));
});

test('client-chosen page sizes, IP-only limiters and trust proxy true are flagged', () => {
  const root = project({
    'package.json': { dependencies: { express: '5.0.0', 'express-rate-limit': '7.0.0' } },
    'src/list.js': 'const items = await db.item.findMany({ take: Number(req.query.limit) })',
    'src/app.js': "app.set('trust proxy', true);\napp.use(rateLimit({ windowMs: 60000, limit: 100 }));",
  });
  assert.ok(ids(root).includes('CW-API-008'));
  const limiter = find(root, 'CW-API-010');
  assert.ok(limiter.some((h) => /keyGenerator/.test(h.detail)));
  assert.ok(limiter.some((h) => /trust proxy/.test(h.detail) && h.severity === 'medium'));
  const clamped = project({ 'src/list.js': 'const take = Math.min(Number(req.query.limit), 100);\nconst x = { take: Number(req.query.limit) }' });
  assert.ok(!ids(clamped).includes('CW-API-008'));
  const dto = project({ 'src/list.service.ts': 'const limit = query.limit ?? 20; // validated by @Max(100) on the DTO' });
  assert.ok(!ids(dto).includes('CW-API-008'), 'a validated DTO field is not raw request input');
});

test('served API contracts and unguarded Swagger UI are flagged', () => {
  const root = project({
    'public/openapi.json': '{}',
    'src/main.ts': "SwaggerModule.setup('docs', app, doc);",
    'src/guarded.ts': "if (process.env.NODE_ENV !== 'production') SwaggerModule.setup('docs', app, doc);",
  });
  const hits = find(root, 'CW-API-009');
  assert.ok(hits.some((h) => h.file === 'public/openapi.json'));
  assert.ok(hits.some((h) => h.file === 'src/main.ts'));
  assert.ok(!hits.some((h) => h.file === 'src/guarded.ts'));
});

test('directory listing, revealing robots.txt, captures and Dockerfile secrets are flagged', () => {
  const root = project({
    'deploy/nginx.conf': 'location / {\n  autoindex on;\n}',
    'public/robots.txt': 'User-agent: *\nDisallow: /admin\n',
    'fixtures-live/session.har': '{"log":{}}',
    'Dockerfile': 'FROM node:22\nARG NPM_TOKEN\nENV API_SECRET=hunter2hunter2\nENV PUBLIC_URL=https://x\n',
  });
  const found = ids(root);
  for (const id of ['CW-DEP-004', 'CW-DEP-005', 'CW-SEC-003', 'CW-SEC-004']) assert.ok(found.includes(id), id);
  const docker = find(root, 'CW-SEC-004');
  assert.ok(docker.some((h) => /ENV API_SECRET/.test(h.detail) && h.severity === 'high'));
  assert.ok(docker.some((h) => /ARG NPM_TOKEN/.test(h.detail) && h.severity === 'low'));
  assert.ok(!JSON.stringify(scan(root)).includes('hunter2'));
});

test('a Google service-account key file in app assets is critical; a doc that only mentions the field is not', () => {
  const key = JSON.stringify({ type: 'service_account', project_id: 'p', ['private' + '_key']: 'redacted-in-fixture', client_email: 'x@p.iam' });
  const root = project({ 'app/src/main/assets/sa.json': key, 'docs/setup.md': 'Look for "type": "service_account" in the JSON.' });
  const hits = find(root, 'CW-SEC-001');
  assert.deepEqual(hits.map((h) => [h.file, h.severity]), [['app/src/main/assets/sa.json', 'critical']]);
});
