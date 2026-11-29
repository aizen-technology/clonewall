import { createInterface } from 'node:readline';
import { readFileSync, existsSync } from 'node:fs';
import { scan, listChecks, SEVERITIES, PLATFORMS } from './scan.mjs';
import { VERSION } from './report.mjs';

const SUPPORTED = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const GUIDE_DIR = new URL('../skills/harden-against-cloning/references/', import.meta.url);
export const GUIDE_TOPICS = ['threat-model', 'audit-workflow', 'web', 'backend', 'android', 'ios', 'desktop', 'agents', 'legal', 'report-template'];

const TOOLS = [
  {
    name: 'scan_project',
    title: 'Scan a project for clone exposure',
    description:
      'Run clonewall\'s static checks on a local project folder (source and build output) or a shipped artefact (.apk, .aab, .ipa, .xapk, .zip, .asar; read in place, never extracted). Covers source maps and embedded source, client-exposed secrets and AI prompts, Server Actions without auth, GraphQL introspection, Supabase RLS and Firebase rules, bot challenges and attestation never verified on a server, page-size and IP-only rate limits, Android/iOS/React Native/Flutter/Capacitor/Unity release hardening, Electron fuses (config and the binary\'s fuse wire), Tauri, packaged runtimes, debug symbols, ML models and WASM. Returns findings tagged seen / inferred / unknown with the cloning step each one cuts, plus what a static scan cannot decide.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Absolute path of the project folder or artefact file to scan.' },
        platforms: { type: 'array', items: { type: 'string', enum: PLATFORMS }, description: 'Limit to these platforms. Omit for all.' },
        min_severity: { type: 'string', enum: SEVERITIES, description: 'Drop findings below this severity. Default: info.' },
      },
      required: ['path'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  {
    name: 'list_checks',
    title: 'List clonewall checks',
    description: 'List every static check with its ID, platform, default severity, evidence type, why it matters and how to fix it.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  {
    name: 'hardening_guide',
    title: 'Read a hardening guide',
    description:
      'Return clonewall\'s guidance for one topic: threat-model (how AI reverse-engineering agents such as REA work and which defences hold), audit-workflow (the step-by-step audit an agent should run), web, backend, android, ios, desktop, agents (tactics aimed at the AI agent: notices, canaries, silent degradation, what to reject), legal (contract, trademark and evidence levers in India, the US and the EU), or report-template.',
    inputSchema: {
      type: 'object',
      properties: { topic: { type: 'string', enum: GUIDE_TOPICS } },
      required: ['topic'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
];

export function readGuide(topic) {
  if (!GUIDE_TOPICS.includes(topic)) throw new Error(`Unknown topic: ${topic}. Use one of ${GUIDE_TOPICS.join(', ')}`);
  const url = new URL(`${topic}.md`, GUIDE_DIR);
  if (!existsSync(url)) throw new Error(`Guide not found: ${topic}`);
  return readFileSync(url, 'utf8');
}

function callTool(name, args = {}) {
  switch (name) {
    case 'scan_project': {
      if (typeof args.path !== 'string' || !args.path) throw new Error('path is required');
      const result = scan(args.path, { platforms: args.platforms, minSeverity: args.min_severity });
      return JSON.stringify(result, null, 2);
    }
    case 'list_checks':
      return JSON.stringify(listChecks(), null, 2);
    case 'hardening_guide':
      return readGuide(args.topic);
    default:
      throw Object.assign(new Error(`Unknown tool: ${name}`), { code: -32602 });
  }
}

/** Handle one JSON-RPC message; returns the response object, or null for notifications. */
export function handle(msg) {
  const { id, method, params } = msg ?? {};
  const isRequest = id !== undefined && id !== null;
  const ok = (result) => (isRequest ? { jsonrpc: '2.0', id, result } : null);
  const fail = (code, message) => (isRequest ? { jsonrpc: '2.0', id, error: { code, message } } : null);

  switch (method) {
    case 'initialize': {
      const asked = params?.protocolVersion;
      return ok({
        protocolVersion: SUPPORTED.includes(asked) ? asked : SUPPORTED[0],
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'clonewall', title: 'clonewall', version: VERSION },
        instructions:
          'clonewall finds what an AI reverse-engineering agent could lift from an app. For an audit, read hardening_guide("audit-workflow") first, run scan_project on the project root, then review what the scan cannot decide. Report findings with their evidence tag (seen / inferred / unknown) and never print secrets in full.',
      });
    }
    case 'ping':
      return ok({});
    case 'tools/list':
      return ok({ tools: TOOLS });
    case 'tools/call': {
      try {
        const text = callTool(params?.name, params?.arguments);
        return ok({ content: [{ type: 'text', text }] });
      } catch (err) {
        if (err.code === -32602) return fail(-32602, err.message);
        return ok({ content: [{ type: 'text', text: `Error: ${err.message}` }], isError: true });
      }
    }
    default:
      if (method?.startsWith('notifications/')) return null;
      return fail(-32601, `Method not found: ${method}`);
  }
}

export function serve(input = process.stdin, output = process.stdout) {
  const rl = createInterface({ input, crlfDelay: Infinity });
  rl.on('line', (line) => {
    if (!line.trim()) return;
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      output.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }) + '\n');
      return;
    }
    const batch = Array.isArray(msg) ? msg : [msg];
    for (const m of batch) {
      const res = handle(m);
      if (res) output.write(JSON.stringify(res) + '\n');
    }
  });
  return rl;
}
