import { basename } from 'node:path';

export const isTest = (f) => /\.(test|spec)\.[^/]+$|(^|\/)(test|tests|__tests__|e2e|cypress|fixtures|__fixtures__|__mocks__|androidTest|testDebug)\//.test(f);
export const isCode = (f) => /\.(m|c)?(j|t)sx?$/.test(f);
export const isExample = (f) => /(\.example|\.sample|\.template)(\.|$)/.test(f);

/** Source code the team writes: not shipped output, not tests, not Next build output. */
export const sourceFiles = (ctx, filter = () => true) =>
  ctx.textFiles.filter((f) => !ctx.isShipped(f) && !f.endsWith('.map') && !f.startsWith('.next/') && !isTest(f) && filter(f));

/** Server-side code: source that is not a mobile app, not a 'use client' module and not under a client folder. */
export function serverCode(ctx) {
  // An Android module (a manifest under src/main, or a Gradle file applying com.android.*) holds app code, not server code.
  const fromManifest = ctx.files.filter((f) => f.endsWith('src/main/AndroidManifest.xml')).map((f) => f.slice(0, -'src/main/AndroidManifest.xml'.length));
  const fromGradle = ctx.files.filter((f) => /(^|\/)build\.gradle(\.kts)?$/.test(f) && /com\.android\.(application|library)/.test(ctx.read(f) ?? '')).map((f) => f.replace(/build\.gradle(\.kts)?$/, ''));
  const androidRoots = [...fromManifest, ...fromGradle].map((r) => r || 'src/main/');
  return sourceFiles(ctx, (f) => /\.(m|c)?(j|t)sx?$|\.(py|go|rb|php|cs|java|kt)$/.test(f))
    .filter((f) => !/(^|\/)(android|ios)\//.test(f) && !androidRoots.some((r) => f.startsWith(r)))
    .filter((f) => !/^\s*['"]use client['"]/.test(ctx.read(f) ?? ''));
}

/** CI pipelines, scripts and build files: where release commands live. */
export const buildScripts = (ctx) =>
  ctx.textFiles.filter((f) =>
    /(^|\/)\.github\/workflows\/.+\.ya?ml$|(^|\/)\.gitlab-ci\.ya?ml$|(^|\/)(codemagic|bitbucket-pipelines|azure-pipelines|cloudbuild|appveyor|melos)\.ya?ml$|(^|\/)\.circleci\/.+\.ya?ml$|(^|\/)(Fastfile|Makefile|Justfile|Taskfile\.ya?ml)$|\.(sh|bash|ps1|bat|cmd|mk)$|(^|\/)package\.json$|(^|\/)\.goreleaser\.ya?ml$|(^|\/)Dockerfile$/.test(f) && !/(^|\/)node_modules\//.test(f),
  );

/** Join shell line continuations so one command is one line, keeping the first line number. */
export function commands(text) {
  const out = [];
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    let cmd = lines[i];
    const start = i + 1;
    while (/[\\`^]\s*$/.test(cmd) && i + 1 < lines.length) cmd = cmd.replace(/[\\`^]\s*$/, ' ') + lines[++i];
    out.push({ line: start, cmd });
  }
  return out;
}

/** Text of the brace-balanced block starting at the first `{` at or after `from`. */
export function blockAt(text, from) {
  const open = text.indexOf('{', from);
  if (open < 0) return null;
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === '{') depth++;
    else if (text[i] === '}' && --depth === 0) return text.slice(open, i + 1);
  }
  return text.slice(open);
}

export const lineOf = (text, index) => text.slice(0, index).split('\n').length;
export const named = (re) => (f) => re.test(basename(f));

/** Credential markers, shared by the secret scan and by checks that look at values. */
export const CREDENTIALS = [
  ['pem.private_key', 'private key', /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/],
  ['aws.access_key_id', 'AWS access key', /\bAKIA[0-9A-Z]{16}\b/],
  ['stripe.live_secret', 'Stripe live secret key', /\b[rs]k_live_[0-9a-zA-Z]{16,}\b/],
  ['github.token', 'GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/],
  ['gitlab.pat', 'GitLab token', /\bglpat-[A-Za-z0-9_-]{20,}/],
  ['npm.token', 'npm token', /\bnpm_[A-Za-z0-9]{36}\b/],
  ['slack.token', 'Slack token', /\bxox[baprs]-[A-Za-z0-9-]{10,}/],
  ['anthropic.api_key', 'Anthropic API key', /\bsk-ant-[A-Za-z0-9_-]{20,}/],
  ['openai.api_key', 'OpenAI API key', /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|\bsk-[A-Za-z0-9]{48}\b/],
  ['google.service_account', 'Google service account key', /"type"\s*:\s*"service_account"(?=[\s\S]{0,4000}"private_key"\s*:)/],
  ['google.oauth_client_secret', 'Google OAuth client secret', /\bGOCSPX-[A-Za-z0-9_-]{28}\b/],
  ['sendgrid.api_key', 'SendGrid API key', /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/],
  ['huggingface.token', 'Hugging Face token', /\bhf_[A-Za-z0-9]{34,}\b/],
];

export const SECRET_NAME = /[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|PASSWORD|PASSWD|SERVICE_ROLE|CLIENT_SECRET|MASTER_KEY|ADMIN_KEY|SIGNING_KEY)[A-Z0-9_]*/;
