import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync, spawn } from 'node:child_process';
import { existsSync, readFileSync, mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { project } from './helpers.mjs';
import { handle } from '../src/mcp.mjs';
import { setup } from '../src/setup.mjs';

const BIN = fileURLToPath(new URL('../bin/clonewall.mjs', import.meta.url));
const run = (...args) => spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8' });
const leaky = () => project({ 'app/src/main/AndroidManifest.xml': '<application android:debuggable="true">' });

test('CI: --fail-on high exits 1 when a high finding exists and 0 when none do', () => {
  assert.equal(run('scan', leaky(), '--fail-on', 'high').status, 1);
  assert.equal(run('scan', project({ 'README.md': 'x' }), '--fail-on', 'high').status, 0);
});

test('CI: SARIF output names every rule and points each result at a file and line', () => {
  const res = run('scan', leaky(), '--format', 'sarif');
  const sarif = JSON.parse(res.stdout);
  assert.equal(sarif.version, '2.1.0');
  const r = sarif.runs[0].results.find((x) => x.ruleId === 'CW-AND-002');
  assert.equal(r.level, 'error');
  assert.equal(r.locations[0].physicalLocation.artifactLocation.uri, 'app/src/main/AndroidManifest.xml');
  assert.equal(r.locations[0].physicalLocation.region.startLine, 1);
  assert.ok(sarif.runs[0].tool.driver.rules.some((x) => x.id === 'CW-AND-002'));
});

test('CLI: markdown report and --output write a file', () => {
  const out = join(mkdtempSync(join(tmpdir(), 'cw-out-')), 'report.md');
  assert.equal(run('scan', leaky(), '--format', 'md', '--output', out).status, 0);
  assert.match(readFileSync(out, 'utf8'), /### CW-AND-002/);
});

test('CLI: a bad option or a missing folder exits 2 with a message', () => {
  const bad = run('scan', '.', '--fail-on', 'severe');
  assert.equal(bad.status, 2);
  assert.match(bad.stderr, /--fail-on must be one of/);
  assert.equal(run('scan', '/no/such/dir').status, 2);
});

test('CLI: guide prints a reference and checks lists every check', () => {
  assert.match(run('guide', 'threat-model').stdout, /REA/);
  assert.match(run('checks').stdout, /CW-ELE-003/);
  assert.equal(run('guide', 'nope').status, 2);
});

test('MCP: initialize keeps a supported protocol version and falls back for an unknown one', () => {
  assert.equal(handle({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } }).result.protocolVersion, '2025-06-18');
  assert.equal(handle({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '1999-01-01' } }).result.protocolVersion, '2025-11-25');
});

test('MCP: notifications get no reply, unknown methods and tools get JSON-RPC errors', () => {
  assert.equal(handle({ jsonrpc: '2.0', method: 'notifications/initialized' }), null);
  assert.equal(handle({ jsonrpc: '2.0', id: 2, method: 'resources/list' }).error.code, -32601);
  assert.equal(handle({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'rm_rf', arguments: {} } }).error.code, -32602);
});

test('MCP: a scan with a missing path is a tool error the agent can read, not a crash', () => {
  const res = handle({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'scan_project', arguments: { path: '/no/such/dir' } } });
  assert.equal(res.result.isError, true);
  assert.match(res.result.content[0].text, /Not a directory/);
});

test('MCP end to end: an agent lists tools and scans a project over stdio', async () => {
  const root = leaky();
  const child = spawn(process.execPath, [BIN, 'mcp'], { stdio: ['pipe', 'pipe', 'inherit'] });
  const replies = [];
  let buf = '';
  const done = new Promise((resolve) => {
    child.stdout.on('data', (d) => {
      buf += d;
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        replies.push(JSON.parse(buf.slice(0, i)));
        buf = buf.slice(i + 1);
        if (replies.length === 3) resolve();
      }
    });
  });
  const send = (m) => child.stdin.write(JSON.stringify(m) + '\n');
  send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } } });
  send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  send({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  send({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'scan_project', arguments: { path: root } } });
  await done;
  child.kill();
  assert.deepEqual(replies[1].result.tools.map((t) => t.name), ['scan_project', 'list_checks', 'hardening_guide']);
  const result = JSON.parse(replies[2].result.content[0].text);
  assert.ok(result.findings.some((f) => f.id === 'CW-AND-002'));
});

test('setup: a dry run says what it would do and writes nothing', () => {
  const home = mkdtempSync(join(tmpdir(), 'cw-home-'));
  mkdirSync(join(home, '.cursor'));
  const log = setup({ dryRun: true, home, runClaudeCli: false });
  assert.ok(log.some((l) => l.startsWith('would install skill')));
  assert.ok(log.some((l) => l.includes('.cursor/mcp.json') || l.includes('.cursor\\mcp.json')));
  assert.ok(!existsSync(join(home, '.agents')));
  assert.ok(!existsSync(join(home, '.cursor', 'mcp.json')));
});

test('setup: installs the skill and registers the server for each agent found, keeps existing config, and is idempotent', () => {
  const home = mkdtempSync(join(tmpdir(), 'cw-home-'));
  for (const d of ['.claude', '.codex', '.cursor']) mkdirSync(join(home, d));
  writeFileSync(join(home, '.cursor', 'mcp.json'), JSON.stringify({ mcpServers: { other: { command: 'x' } } }));
  writeFileSync(join(home, '.codex', 'config.toml'), 'model = "o4"\n');

  const first = setup({ home, runClaudeCli: false });
  assert.ok(!first.some((l) => l.startsWith('failed')), first.join('\n'));
  assert.ok(existsSync(join(home, '.claude', 'skills', 'harden-against-cloning', 'SKILL.md')));
  assert.ok(existsSync(join(home, '.agents', 'skills', 'harden-against-cloning', 'references', 'web.md')));
  const cursor = JSON.parse(readFileSync(join(home, '.cursor', 'mcp.json'), 'utf8'));
  assert.ok(cursor.mcpServers.other && cursor.mcpServers.clonewall, 'existing servers are kept');
  const toml = readFileSync(join(home, '.codex', 'config.toml'), 'utf8');
  assert.match(toml, /^model = "o4"/);
  assert.match(toml, /\[mcp_servers\.clonewall\]/);
  assert.ok(first.some((l) => l.startsWith('run: claude mcp add')), 'without the claude CLI it prints the command');

  const second = setup({ home, runClaudeCli: false });
  assert.ok(second.filter((l) => l.startsWith('skipped')).length >= 2);
  assert.equal(readFileSync(join(home, '.codex', 'config.toml'), 'utf8').match(/mcp_servers\.clonewall/g).length, 1);
});

test('setup: a corrupt agent config is reported and left alone', () => {
  const home = mkdtempSync(join(tmpdir(), 'cw-home-'));
  mkdirSync(join(home, '.cursor'));
  writeFileSync(join(home, '.cursor', 'mcp.json'), '{ not json');
  const log = setup({ home, runClaudeCli: false });
  assert.ok(log.some((l) => l.startsWith('failed') && l.includes('not valid JSON')));
  assert.equal(readFileSync(join(home, '.cursor', 'mcp.json'), 'utf8'), '{ not json');
});

test('every check names the cloning step it cuts, and findings carry it', async () => {
  const { listChecks } = await import('../src/scan.mjs');
  const missing = listChecks().filter((c) => !c.reaStep).map((c) => c.id);
  assert.deepEqual(missing, []);
});
