import { readdirSync, readFileSync, statSync, existsSync, openSync, readSync, closeSync } from 'node:fs';
import { join, relative, sep, basename } from 'node:path';
import { execFileSync } from 'node:child_process';
import { openArchive, isArchivePath } from './archive.mjs';

const SKIP_DIRS = new Set([
  'node_modules', '.git', '.hg', '.svn', 'Pods', 'vendor', '.gradle', '.idea', '.vscode',
  'coverage', '.turbo', '.cache', '__pycache__', 'venv', '.venv', 'target', 'intermediates',
  'generated', 'DerivedData', '.expo', '.dart_tool', '.terraform',
]);
// Inside .next only static/ reaches the browser; the rest is server output or cache.
const SKIP_NEXT = new Set(['cache', 'server', 'standalone', 'types', 'trace']);

const TEXT_EXT = new Set([
  'js', 'mjs', 'cjs', 'jsx', 'ts', 'tsx', 'mts', 'cts', 'json', 'json5', 'html', 'htm', 'vue', 'svelte', 'astro',
  'kt', 'kts', 'java', 'gradle', 'swift', 'm', 'mm', 'h', 'plist', 'entitlements', 'xml', 'yml', 'yaml',
  'toml', 'properties', 'dart', 'py', 'rb', 'go', 'cs', 'php', 'txt', 'conf', 'ini', 'cfg', 'map', 'env',
  'pro', 'keep', 'rules', 'sql', 'xcconfig', 'pbxproj', 'spec', 'csproj', 'fsproj', 'vbproj', 'props', 'targets',
  'graphql', 'gql', 'har', 'sh', 'bash', 'zsh', 'ps1', 'bat', 'cmd', 'mk', 'asset', 'css',
]);
const BINARY_EXT = new Set([
  'png', 'jpg', 'jpeg', 'gif', 'webp', 'ico', 'icns', 'bmp', 'tiff', 'svgz', 'avif', 'heic', 'pdf',
  'mp3', 'mp4', 'mov', 'wav', 'ogg', 'webm', 'm4a', 'flac', 'ttf', 'otf', 'woff', 'woff2', 'eot',
  'zip', 'gz', 'tgz', 'bz2', 'xz', '7z', 'rar', 'jar', 'aar', 'apk', 'aab', 'ipa', 'asar', 'dmg', 'pkg', 'msi',
  'dex', 'so', 'dylib', 'dll', 'exe', 'o', 'a', 'lib', 'class', 'arsc', 'car', 'nib', 'wasm', 'pyc',
  'tflite', 'onnx', 'gguf', 'safetensors', 'pt', 'pth', 'h5', 'keras', 'mlmodel', 'bin', 'dat', 'db', 'sqlite',
  'pcap', 'pcapng', 'saz', 'lockb', 'pdb', 'keystore', 'jks', 'p12', 'mobileprovision',
]);
const LOCKFILES = new Set(['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb', 'Podfile.lock', 'Cargo.lock', 'pubspec.lock', 'Gemfile.lock', 'poetry.lock']);
const MAX_BYTES = 8 * 1024 * 1024;
const SNIFF_MAX = 1024 * 1024;
const MAX_FILES = 60000;

/** Directories whose files are served to, or shipped inside, the client. */
const CLIENT_SEGMENTS = new Set(['static', 'out', 'dist', 'build', 'public', 'www', 'release']);
/** Paths whose contents are packaged into a mobile or hybrid app as-is. */
const SHIPPED_PATHS = /(^|\/)src\/main\/(assets|res\/raw)\/|(^|\/)ios\/App\/App\/public\/|\.app\/|(^|\/)Payload\//;

export function isClientOutput(rel) {
  const parts = rel.split('/');
  if (parts[0] === '.next') return parts[1] === 'static';
  if (SHIPPED_PATHS.test(rel)) return true;
  return parts.slice(0, -1).some((p) => CLIENT_SEGMENTS.has(p));
}

const ext = (rel) => {
  const name = basename(rel);
  const dot = name.lastIndexOf('.');
  return dot > 0 ? name.slice(dot + 1).toLowerCase() : '';
};

/** Decide by name when we can; otherwise null, meaning "sniff the bytes". */
function textByName(rel) {
  const name = basename(rel);
  if (LOCKFILES.has(name)) return false;
  if (name.startsWith('.env') || name === 'Dockerfile' || name.startsWith('Dockerfile.') || name === 'Podfile') return true;
  if (['.dockerignore', '.gitignore', 'Makefile', 'Fastfile', 'robots.txt', 'Procfile'].includes(name)) return true;
  const e = ext(rel);
  if (TEXT_EXT.has(e)) return true;
  if (BINARY_EXT.has(e)) return false;
  return null;
}

/** A file with no NUL byte in its first 4 KB is text (the same rule REA uses). */
const looksLikeText = (buf) => buf.subarray(0, 4096).indexOf(0) === -1;

/** Kept for callers that only have a name. */
export const isTextFile = (rel) => textByName(rel) === true;

function walk(root) {
  const files = [];
  const skippedGit = [];
  let truncated = false;
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop();
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      const abs = join(dir, e.name);
      const rel = relative(root, abs).split(sep).join('/');
      if (e.isDirectory()) {
        if (e.name === '.git' && rel !== '.git') skippedGit.push(rel);
        if (SKIP_DIRS.has(e.name)) continue;
        if (rel.startsWith('.next/') && SKIP_NEXT.has(e.name) && rel.split('/').length === 2) continue;
        stack.push(abs);
      } else if (e.isFile()) {
        if (files.length >= MAX_FILES) {
          truncated = true;
          continue;
        }
        files.push(rel);
      }
    }
  }
  files.sort();
  return { files, truncated, skippedGit };
}

/** A source of files: a folder on disk, or the members of an archive. */
function diskSource(root) {
  const { files, truncated, skippedGit } = walk(root);
  return {
    files,
    truncated,
    skippedGit,
    size: (rel) => {
      try {
        return statSync(join(root, rel)).size;
      } catch {
        return -1;
      }
    },
    bytes: (rel) => {
      try {
        const abs = join(root, rel);
        return statSync(abs).size <= MAX_BYTES ? readFileSync(abs) : null;
      } catch {
        return null;
      }
    },
    head: (rel, n) => {
      let fd;
      try {
        fd = openSync(join(root, rel), 'r');
        const buf = Buffer.alloc(n);
        const got = readSync(fd, buf, 0, n, 0);
        return buf.subarray(0, got);
      } catch {
        return null;
      } finally {
        if (fd !== undefined) closeSync(fd);
      }
    },
    abs: (rel) => join(root, rel),
  };
}

/** Members of every .asar found in a folder scan become virtual files under "<asar path>/". */
function withAsars(source) {
  const asars = source.files.filter((f) => f.endsWith('.asar'));
  if (!asars.length) return source;
  const members = new Map();
  const opened = [];
  for (const a of asars) {
    try {
      const arch = openArchive(source.abs(a));
      opened.push(arch);
      for (const m of arch.list()) members.set(`${a}/${m}`, { arch, name: m });
    } catch {
      // Unreadable asar: the file itself is still listed.
    }
  }
  const files = [...source.files, ...members.keys()].sort();
  return {
    ...source,
    files,
    size: (rel) => (members.has(rel) ? members.get(rel).arch.size(members.get(rel).name) : source.size(rel)),
    bytes: (rel) => (members.has(rel) ? members.get(rel).arch.read(members.get(rel).name, MAX_BYTES) : source.bytes(rel)),
    head: (rel, n) => (members.has(rel) ? members.get(rel).arch.read(members.get(rel).name, MAX_BYTES)?.subarray(0, n) ?? null : source.head(rel, n)),
    asarMembers: new Set(members.keys()),
    close: () => opened.forEach((a) => a.close()),
  };
}

function archiveSource(file) {
  const arch = openArchive(file);
  const files = arch.list().sort();
  return {
    files: files.slice(0, MAX_FILES),
    truncated: files.length > MAX_FILES,
    skippedGit: [],
    size: (rel) => arch.size(rel),
    bytes: (rel) => arch.read(rel, MAX_BYTES),
    head: (rel, n) => arch.read(rel, MAX_BYTES)?.subarray(0, n) ?? null,
    abs: () => null,
    kind: arch.kind,
    close: () => arch.close(),
  };
}

/** Everything a check needs: the file list, cached reads, line-level grep, and what ships. */
export function createContext(root) {
  if (!existsSync(root)) throw new Error(`Not a directory: ${root} (not found)`);
  const isDir = statSync(root).isDirectory();
  if (!isDir && !isArchivePath(root)) {
    throw new Error(`Not a directory or a supported artifact (.apk, .aab, .ipa, .xapk, .zip, .asar): ${root}`);
  }
  const source = isDir ? withAsars(diskSource(root)) : archiveSource(root);
  const { files, truncated } = source;
  const artifact = isDir ? null : source.kind;
  const textCache = new Map();
  const byteCache = new Map();
  let isGit = null;

  const bytes = (rel) => {
    if (!byteCache.has(rel)) byteCache.set(rel, source.bytes(rel));
    return byteCache.get(rel);
  };

  const read = (rel) => {
    if (textCache.has(rel)) return textCache.get(rel);
    const buf = bytes(rel);
    const text = buf ? buf.toString('utf8') : null;
    textCache.set(rel, text);
    byteCache.delete(rel);
    return text;
  };

  const grep = (rel, regex) => {
    const text = read(rel);
    if (text == null) return [];
    const out = [];
    const re = new RegExp(regex.source, regex.flags.includes('g') ? regex.flags : regex.flags + 'g');
    let m;
    while ((m = re.exec(text))) {
      const line = text.slice(0, m.index).split('\n').length;
      out.push({ line, match: m[0].slice(0, 160) });
      if (m[0].length === 0) re.lastIndex++;
    }
    return out;
  };

  const packageJsons = () =>
    files.filter((f) => basename(f) === 'package.json' && !f.startsWith('.next/') && !f.includes('node_modules/'))
      .map((f) => {
        try {
          return { file: f, json: JSON.parse(read(f) ?? '') };
        } catch {
          return null;
        }
      })
      .filter(Boolean);

  const allDeps = () => {
    const deps = new Set();
    for (const { json } of packageJsons()) {
      for (const k of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
        for (const d of Object.keys(json[k] ?? {})) deps.add(d);
      }
    }
    return deps;
  };

  const isIgnoredByGit = (rel) => {
    if (!isDir || source.asarMembers?.has(rel)) return null;
    if (isGit === null) {
      try {
        execFileSync('git', ['-C', root, 'rev-parse', '--is-inside-work-tree'], { stdio: 'ignore' });
        isGit = true;
      } catch {
        isGit = false;
      }
    }
    if (!isGit) return null;
    try {
      execFileSync('git', ['-C', root, 'check-ignore', '-q', rel], { stdio: 'ignore' });
      return true;
    } catch {
      return false;
    }
  };

  const textFiles = files.filter((f) => {
    const byName = textByName(f);
    if (byName !== null) return byName;
    const size = source.size(f);
    // React Native bundles are large; sniff them anyway so plain JS is scanned and Hermes bytecode is not.
    if (size < 0 || (size > SNIFF_MAX && !/\.(js)?bundle$/.test(f))) return false;
    const head = source.head(f, 4096);
    return head ? looksLikeText(head) : false;
  });

  /** True when this file reaches users: client output, app assets, an artifact member or an asar member. */
  const isShipped = (rel) => artifact !== null || Boolean(source.asarMembers?.has(rel)) || isClientOutput(rel);

  return {
    root,
    files,
    textFiles,
    truncated,
    artifact,
    skippedGit: source.skippedGit,
    read,
    bytes,
    head: (rel, n) => source.head(rel, n),
    size: (rel) => source.size(rel),
    abs: (rel) => source.abs(rel),
    grep,
    packageJsons,
    allDeps,
    isIgnoredByGit,
    isShipped,
    close: () => source.close?.(),
  };
}
