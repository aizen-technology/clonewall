import { existsSync, mkdirSync, cpSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { homedir } from 'node:os';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { VERSION } from './report.mjs';

const SKILL = 'harden-against-cloning';
const SKILL_SRC = fileURLToPath(new URL(`../skills/${SKILL}`, import.meta.url));
const MCP_ARGS = ['-y', `clonewall@${VERSION}`, 'mcp'];

function onPath(cmd) {
  try {
    execFileSync(process.platform === 'win32' ? 'where' : 'which', [cmd], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

function mergeJsonMcp(file) {
  let json = {};
  if (existsSync(file)) {
    try {
      json = JSON.parse(readFileSync(file, 'utf8'));
    } catch {
      throw new Error(`${file} is not valid JSON; add clonewall to it by hand`);
    }
  }
  json.mcpServers ??= {};
  if (json.mcpServers.clonewall) return false;
  json.mcpServers.clonewall = { command: 'npx', args: MCP_ARGS };
  writeFileSync(file, JSON.stringify(json, null, 2) + '\n');
  return true;
}

function appendCodexToml(file) {
  const text = existsSync(file) ? readFileSync(file, 'utf8') : '';
  if (/^\[mcp_servers\.clonewall\]/m.test(text)) return false;
  const block = `\n[mcp_servers.clonewall]\ncommand = "npx"\nargs = [${MCP_ARGS.map((a) => JSON.stringify(a)).join(', ')}]\n`;
  writeFileSync(file, text + block);
  return true;
}

/**
 * Install the skill and register the MCP server for every agent found on this machine.
 * @param {{ dryRun?: boolean, home?: string, runClaudeCli?: boolean }} opts
 * @returns {string[]} what was (or would be) done
 */
export function setup({ dryRun = false, home = homedir(), runClaudeCli = true } = {}) {
  const log = [];
  const act = (msg, fn) => {
    if (dryRun) return log.push(`would ${msg}`);
    try {
      const changed = fn();
      log.push(changed === false ? `skipped ${msg} (already there)` : `${msg}`);
    } catch (err) {
      log.push(`failed to ${msg}: ${err.message}`);
    }
  };
  const copySkill = (dir) =>
    act(`install skill to ${join(dir, SKILL)}`, () => {
      mkdirSync(dir, { recursive: true });
      cpSync(SKILL_SRC, join(dir, SKILL), { recursive: true, force: true });
    });

  // Generic location read by agents that follow the open Agent Skills layout (Codex, OpenCode and others).
  copySkill(join(home, '.agents', 'skills'));

  if (existsSync(join(home, '.claude'))) {
    copySkill(join(home, '.claude', 'skills'));
    if (runClaudeCli && onPath('claude')) {
      act('register MCP server with Claude Code (user scope)', () => {
        try {
          execFileSync('claude', ['mcp', 'get', 'clonewall'], { stdio: 'ignore' });
          return false;
        } catch {
          execFileSync('claude', ['mcp', 'add', '--scope', 'user', 'clonewall', '--', 'npx', ...MCP_ARGS], { stdio: 'ignore' });
        }
      });
    } else {
      log.push(`run: claude mcp add --scope user clonewall -- npx ${MCP_ARGS.join(' ')}`);
    }
  }
  if (existsSync(join(home, '.codex'))) {
    act(`register MCP server in ${join(home, '.codex', 'config.toml')}`, () => appendCodexToml(join(home, '.codex', 'config.toml')));
  }
  if (existsSync(join(home, '.cursor'))) {
    act(`register MCP server in ${join(home, '.cursor', 'mcp.json')}`, () => mergeJsonMcp(join(home, '.cursor', 'mcp.json')));
  }
  if (existsSync(join(home, '.gemini'))) {
    act(`register MCP server in ${join(home, '.gemini', 'settings.json')}`, () => mergeJsonMcp(join(home, '.gemini', 'settings.json')));
  }
  return log;
}
