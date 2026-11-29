#!/usr/bin/env node
import { writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { scan, listChecks, rank, SEVERITIES } from '../src/scan.mjs';
import { toText, toMarkdown, toSarif, VERSION } from '../src/report.mjs';
import { serve, readGuide, GUIDE_TOPICS } from '../src/mcp.mjs';
import { setup } from '../src/setup.mjs';

const HELP = `clonewall ${VERSION} — find what an AI reverse-engineering agent can lift from your app

Usage
  clonewall scan [path]        Scan a project folder (default: current folder), a build output folder,
                               or a shipped artefact: .apk, .aab, .ipa, .xapk, .zip, .asar
      --format text|json|md|sarif   Output format (default: text)
      --output <file>               Write the report to a file
      --min-severity <level>        Hide findings below: ${SEVERITIES.join(', ')}
      --platform <name>             Only this platform (repeatable): web, android, ios, mobile, desktop, backend
      --fail-on <level>             Exit 1 if any finding is at or above this level (for CI)
  clonewall checks             List every check
  clonewall guide <topic>      Print a hardening guide: ${GUIDE_TOPICS.join(', ')}
  clonewall mcp                Run the MCP server on stdio
  clonewall setup [--dry-run]  Install the agent skill and register the MCP server
                               for Claude Code, Codex, Cursor and Gemini CLI
  clonewall --version
`;

function main(argv) {
  const [cmd, ...rest] = argv;
  if (!cmd || cmd === '-h' || cmd === '--help' || cmd === 'help') return void process.stdout.write(HELP);
  if (cmd === '-v' || cmd === '--version') return void process.stdout.write(VERSION + '\n');

  if (cmd === 'scan') {
    const { values, positionals } = parseArgs({
      args: rest,
      allowPositionals: true,
      options: {
        format: { type: 'string', default: 'text' },
        output: { type: 'string', short: 'o' },
        'min-severity': { type: 'string' },
        platform: { type: 'string', multiple: true },
        'fail-on': { type: 'string' },
      },
    });
    for (const k of ['min-severity', 'fail-on']) {
      if (values[k] && !SEVERITIES.includes(values[k])) throw new Error(`--${k} must be one of ${SEVERITIES.join(', ')}`);
    }
    const result = scan(positionals[0] ?? '.', { minSeverity: values['min-severity'], platforms: values.platform });
    const renderers = {
      text: () => toText(result, { color: !values.output && process.stdout.isTTY }),
      json: () => JSON.stringify(result, null, 2),
      md: () => toMarkdown(result),
      sarif: () => JSON.stringify(toSarif(result), null, 2),
    };
    if (!renderers[values.format]) throw new Error(`--format must be one of ${Object.keys(renderers).join(', ')}`);
    const out = renderers[values.format]() + '\n';
    if (values.output) writeFileSync(values.output, out);
    else process.stdout.write(out);
    if (values['fail-on'] && result.findings.some((f) => rank(f.severity) <= rank(values['fail-on']))) process.exitCode = 1;
    return;
  }
  if (cmd === 'checks') {
    for (const c of listChecks()) process.stdout.write(`${c.id.padEnd(11)} ${c.severity.padEnd(8)} ${c.platform.padEnd(8)} ${c.title}\n`);
    return;
  }
  if (cmd === 'guide') return void process.stdout.write(readGuide(rest[0]));
  if (cmd === 'mcp') return void serve();
  if (cmd === 'setup') {
    const dryRun = rest.includes('--dry-run');
    for (const line of setup({ dryRun })) process.stdout.write(`- ${line}\n`);
    if (!dryRun) process.stdout.write('\nRestart your agent, then ask it: "Use harden-against-cloning to audit this project."\n');
    return;
  }
  throw new Error(`Unknown command: ${cmd}\n\n${HELP}`);
}

try {
  main(process.argv.slice(2));
} catch (err) {
  process.stderr.write(`clonewall: ${err.message}\n`);
  process.exitCode = 2;
}
