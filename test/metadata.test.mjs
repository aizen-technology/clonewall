import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { listChecks } from '../src/scan.mjs';

const readJson = (name) => JSON.parse(readFileSync(new URL(`../${name}`, import.meta.url), 'utf8'));
const readText = (name) => readFileSync(new URL(`../${name}`, import.meta.url), 'utf8');

test('published metadata stays in sync with the package', () => {
  const pkg = readJson('package.json');
  const server = readJson('server.json');
  const mcp = readJson('mcp.json');
  assert.equal(server.version, pkg.version);
  assert.equal(server.packages[0].version, pkg.version);
  assert.deepEqual(mcp.mcpServers.clonewall.args, ['-y', 'clonewall', 'mcp']);
  assert.equal(pkg.scripts.test, 'node --test');
});

test('README documents every check and no stale npm status', () => {
  const readme = readText('README.md');
  assert.ok(readme.includes(`${listChecks().length} checks`), `README should say ${listChecks().length} checks`);
  assert.ok(!/not yet published to npm/i.test(readme));
  for (const { id } of listChecks()) assert.ok(readme.includes(`| ${id} |`), `${id} missing from README table`);
});
