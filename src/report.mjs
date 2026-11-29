import { readFileSync } from 'node:fs';
import { SEVERITIES, CHECKS } from './scan.mjs';
import { stepLabel, STEPS } from './steps.mjs';

const VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
const loc = (f) => (f.line ? `${f.file}:${f.line}` : f.file);

export function toText(result, { color = false } = {}) {
  const c = (code, s) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
  const sevColor = { critical: '1;31', high: '31', medium: '33', low: '36', info: '2' };
  const lines = [];
  lines.push(c('1', `clonewall ${VERSION}`) + ` · ${result.root}`);
  lines.push(`Scanned ${result.scannedFiles} files${result.artifact ? ` inside a ${result.artifact} artifact` : ''}${result.truncated ? ' (truncated)' : ''} · platforms: ${result.platforms.join(', ') || 'none detected'}`);
  lines.push('');
  if (!result.findings.length) {
    lines.push(c('32', 'No findings from the static checks.'));
  }
  for (const f of result.findings) {
    lines.push(`${c(sevColor[f.severity], f.severity.toUpperCase().padEnd(8))} ${c('1', f.id)} ${f.title}`);
    lines.push(`         ${loc(f)}${f.detail ? ' — ' + f.detail : ''}  [${f.evidence}${f.reaStep ? ' · cuts ' + stepLabel(f.id) : ''}]`);
    lines.push(`         fix: ${f.fix}`);
    lines.push('');
  }
  lines.push(SEVERITIES.map((s) => `${s} ${result.counts[s]}`).join(' · '));
  const steps = [...new Set(result.findings.map((f) => f.reaStep).filter(Boolean))].sort();
  if (steps.length) lines.push(`Cloning steps these findings make easy: ${steps.map((n) => `${n} ${STEPS[n]}`).join(', ')}`);
  for (const e of result.errors) lines.push(c('31', `check ${e.check} failed: ${e.message}`));
  lines.push('');
  lines.push(c('2', 'A static scan cannot decide these. Ask your agent to run the harden-against-cloning skill:'));
  for (const n of result.notCovered) lines.push(c('2', `  - ${n}`));
  return lines.join('\n');
}

export function toMarkdown(result) {
  const out = [`# Anti-clone scan`, '', `- Tool: clonewall ${VERSION}`, `- Root: \`${result.root}\``, `- Platforms: ${result.platforms.join(', ') || 'none detected'}`, `- Files scanned: ${result.scannedFiles}`, ''];
  out.push('| Severity | Count |', '| --- | --- |', ...SEVERITIES.map((s) => `| ${s} | ${result.counts[s]} |`), '');
  out.push('## Findings', '');
  if (!result.findings.length) out.push('None from the static checks.', '');
  out.push('| ID | Severity | Evidence | Cloning step it cuts | Where | What |', '| --- | --- | --- | --- | --- | --- |');
  for (const f of result.findings) out.push(`| ${f.id} | ${f.severity} | ${f.evidence} | ${f.reaStep ? `${f.reaStep}. ${STEPS[f.reaStep]}` : ''} | \`${loc(f)}\` | ${esc(f.title)}${f.detail ? ' — ' + esc(f.detail) : ''} |`);
  out.push('');
  const seen = new Set();
  for (const f of result.findings) {
    if (seen.has(f.id)) continue;
    seen.add(f.id);
    out.push(`### ${f.id} — ${f.title}`, '', `**Why it matters:** ${f.why}`, '', `**Fix:** ${f.fix}`, '');
  }
  out.push('## Not covered by the static scan', '', ...result.notCovered.map((n) => `- ${n}`), '');
  return out.join('\n');
}

const esc = (s) => String(s).replace(/\|/g, '\\|').replace(/\n/g, ' ');

export function toSarif(result) {
  const level = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'clonewall',
            version: VERSION,
            informationUri: 'https://github.com/aizen-technology/clonewall',
            rules: CHECKS.map((c) => ({
              id: c.id,
              name: c.id,
              shortDescription: { text: c.title },
              fullDescription: { text: c.why },
              help: { text: c.fix },
              defaultConfiguration: { level: level[c.severity] },
              properties: { platform: c.platform, evidence: c.evidence, reaStep: stepLabel(c.id) },
            })),
          },
        },
        results: result.findings.map((f) => ({
          ruleId: f.id,
          level: level[f.severity],
          message: { text: `${f.title}${f.detail ? ': ' + f.detail : ''}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                ...(f.line ? { region: { startLine: f.line } } : {}),
              },
            },
          ],
          properties: { severity: f.severity, evidence: f.evidence, reaStep: stepLabel(f.id) },
        })),
      },
    ],
  };
}

export { VERSION };
