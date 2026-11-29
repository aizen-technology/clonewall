import { test } from 'node:test';
import assert from 'node:assert/strict';
import { project, ids, FAKE_AWS, FAKE_STRIPE } from './helpers.mjs';
import { scan } from '../src/scan.mjs';

const MAP_WITH_SOURCE = JSON.stringify({ version: 3, sources: ['src/app.ts'], sourcesContent: ['export const price = 42;'], mappings: 'AAAA' });

const nextApp = { 'package.json': { dependencies: { next: '16.0.0', react: '19.0.0' } } };

test('a Next.js build that ships source maps is flagged, with the config line that turned them on', () => {
  const root = project({
    ...nextApp,
    'next.config.ts': 'export default {\n  productionBrowserSourceMaps: true,\n};\n',
    '.next/static/chunks/main.js': 'console.log(1)\n//# sourceMappingURL=main.js.map',
    '.next/static/chunks/main.js.map': MAP_WITH_SOURCE,
    '.next/server/app/page.js.map': MAP_WITH_SOURCE,
  });
  const hits = scan(root).findings.filter((f) => f.id === 'CW-WEB-001');
  assert.equal(hits.length, 2);
  assert.ok(hits.some((h) => h.file === 'next.config.ts' && h.line === 2));
  assert.ok(hits.some((h) => h.file.startsWith('.next/static/')), 'client map flagged');
  assert.ok(!hits.some((h) => h.file.startsWith('.next/server/')), 'server maps never reach the browser');
});

test('a Next.js app with source maps off and no maps in the output is not flagged', () => {
  const root = project({ ...nextApp, 'next.config.ts': 'export default { reactStrictMode: true };', '.next/static/chunks/main.js': 'x' });
  assert.ok(!ids(root).includes('CW-WEB-001'));
});

test('a Vite config with sourcemap true is flagged, hidden maps are not', () => {
  assert.ok(ids(project({ 'vite.config.ts': 'export default { build: { sourcemap: true } }' })).includes('CW-WEB-001'));
  assert.ok(!ids(project({ 'vite.config.ts': "export default { build: { sourcemap: 'hidden' } }" })).includes('CW-WEB-001'));
});

test('a catch-all proxy route that forwards everything is flagged; one with an allowlist is not', () => {
  const open = project({ ...nextApp, 'src/app/api/[...path]/route.ts': 'export async function GET(req, { params }) {\n  return fetch(`${BACKEND}/${params.path.join("/")}`);\n}' });
  assert.ok(ids(open).includes('CW-WEB-003'));
  const guarded = project({
    ...nextApp,
    'src/app/api/[...path]/route.ts': 'const BROWSER_ROUTE_GROUPS = ["content"];\nexport async function GET(req, { params }) {\n  if (!BROWSER_ROUTE_GROUPS.includes(params.path[0])) return new Response(null, { status: 404 });\n  return fetch(BACKEND);\n}',
  });
  assert.ok(!ids(guarded).includes('CW-WEB-003'));
});

test('a rewrite that sends /:path* to an external backend is flagged', () => {
  const root = project({ 'next.config.js': "module.exports = { rewrites: async () => [{ source: '/api/:path*', destination: 'https://api.example.com/:path*' }] }" });
  assert.ok(ids(root).includes('CW-WEB-003'));
});

test('an internal rewrite next to an external redirect is not mistaken for a proxy', () => {
  const root = project({
    'next.config.ts': `export default {
  async rewrites() { return [{ source: '/tts/:v/:path*', destination: '/tts/:path*' }] },
  async redirects() { return [{ source: '/:path*', has: [{ type: 'host', value: 'www.example.com' }], destination: 'https://example.com/:path*', permanent: true }] },
}`,
  });
  assert.ok(!ids(root).includes('CW-WEB-003'));
});

test('a secret behind a public env prefix is flagged; a harmless public variable is not', () => {
  const root = project({ ...nextApp, 'src/lib/pay.ts': 'const k = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;\nconst env = process.env.NEXT_PUBLIC_APP_ENV;' });
  const hits = scan(root).findings.filter((f) => f.id === 'CW-WEB-002');
  assert.equal(hits.length, 1);
  assert.match(hits[0].detail, /NEXT_PUBLIC_STRIPE_SECRET_KEY/);
});

test('a wildcard CORS origin in server code is flagged, the same line in a test is not', () => {
  const line = "res.setHeader('Access-Control-Allow-Origin', '*');";
  assert.ok(ids(project({ 'server/index.js': line })).includes('CW-WEB-004'));
  assert.ok(!ids(project({ 'server/index.test.js': line, 'tests/cors.js': line })).includes('CW-WEB-004'));
});

test('answer keys inside a shipped chunk are flagged, the same field in source is not', () => {
  const root = project({
    ...nextApp,
    '.next/static/chunks/quiz.js': 'var q=[{"text":"2+2","correctAnswer":"4"},{"correctAnswer":"5"}]',
    'src/features/quiz/types.ts': 'interface Q { correctAnswer: string }',
  });
  const hits = scan(root).findings.filter((f) => f.id === 'CW-WEB-005');
  assert.equal(hits.length, 1);
  assert.equal(hits[0].file, '.next/static/chunks/quiz.js');
  assert.match(hits[0].detail, /^2 /);
});

test('a live key in shipped output is critical and is never printed in full', () => {
  const root = project({ 'dist/assets/index.js': `const k="${FAKE_AWS}";`, 'src/billing.ts': `const s = "${FAKE_STRIPE}";` });
  const hits = scan(root).findings.filter((f) => f.id === 'CW-SEC-001');
  const shipped = hits.find((h) => h.file === 'dist/assets/index.js');
  const source = hits.find((h) => h.file === 'src/billing.ts');
  assert.equal(shipped.severity, 'critical');
  assert.equal(source.severity, 'high');
  const out = JSON.stringify(scan(root));
  assert.ok(!out.includes(FAKE_AWS) && !out.includes(FAKE_STRIPE), 'secrets are redacted in every report');
});

test('keys in example env files and test fixtures are not flagged', () => {
  const root = project({ '.env.example': `AWS_KEY=${FAKE_AWS}`, 'src/__fixtures__/keys.ts': `export const k = "${FAKE_AWS}";` });
  assert.ok(!ids(root).includes('CW-SEC-001'));
});

test('dependency folders are never scanned', () => {
  const root = project({ 'node_modules/some-lib/dist/index.js': `"${FAKE_AWS}"`, 'node_modules/x/dist/a.js.map': '{}' });
  assert.deepEqual(ids(root), []);
});
