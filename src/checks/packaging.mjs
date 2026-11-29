import { basename } from 'node:path';
import { isTest, buildScripts, commands } from './util.mjs';

const RELEASE_DIR = /(^|\/)(bin\/Release|publish|release|releases|dist|out|artifacts|installer|Payload)\//i;
const MODEL = /\.(onnx|tflite|lite|gguf|ggml|safetensors|pt|pth|ckpt|h5|keras|mlmodel|mlpackage|mlmodelc|pb|caffemodel|ptl)$|(^|\/)model\.json$/i;

/** Read custom-section names from a WebAssembly module (id 0 sections). */
function wasmCustomSections(buf) {
  if (!buf || buf.length < 8 || buf.readUInt32LE(0) !== 0x6d736100) return null;
  const names = [];
  let p = 8;
  const leb = () => {
    let result = 0;
    let shift = 0;
    for (;;) {
      const b = buf[p++];
      result += (b & 0x7f) * 2 ** shift;
      if (!(b & 0x80)) return result;
      shift += 7;
    }
  };
  while (p < buf.length) {
    const id = buf[p++];
    const size = leb();
    const end = p + size;
    if (id === 0) {
      const len = leb();
      names.push(buf.subarray(p, p + len).toString('utf8'));
    }
    p = end;
  }
  return names;
}

export default [
  {
    id: 'CW-PKG-001',
    platform: 'desktop',
    severity: 'medium',
    evidence: 'seen',
    title: 'PyInstaller bytecode "encryption" is relied on',
    why: 'PyInstaller\'s --key option was deprecated in 5.7 and removed in 6.0, and the key always shipped inside the executable. REA extracts PyInstaller archives and their bytecode directly.',
    fix: 'Drop --key / cipher= and treat the bundle as readable. Move valuable logic to a server, or compile hot paths to native code (Cython, Nuitka) knowing that only buys time.',
    run(ctx) {
      const out = [];
      for (const f of [...buildScripts(ctx), ...ctx.textFiles.filter((f) => f.endsWith('.spec'))]) {
        for (const m of ctx.grep(f, /pyinstaller[^\n]*\s--key[=\s]|pyi_crypto\.PyiBlockCipher|\bcipher\s*=\s*block_cipher\b/i)) out.push({ file: f, line: m.line, detail: m.match.slice(0, 100) });
      }
      return out;
    },
  },
  {
    id: 'CW-PKG-002',
    platform: 'desktop',
    severity: 'high',
    evidence: 'seen',
    title: 'deno compile bakes an env file into the binary',
    why: 'deno compile --env-file stores the file\'s names and values in plain text inside the executable\'s metadata; REA prints them back.',
    fix: 'Do not pass --env-file to deno compile. Read configuration at run time from the environment, and keep secrets on a server.',
    run(ctx) {
      const out = [];
      for (const f of buildScripts(ctx).concat(ctx.textFiles.filter((f) => /(^|\/)deno\.jsonc?$/.test(f)))) {
        for (const { line, cmd } of commands(ctx.read(f) ?? '')) {
          if (/\bdeno\s+compile\b/.test(cmd) && /--env(-file)?\b/.test(cmd)) out.push({ file: f, line, detail: 'deno compile with --env-file' });
        }
      }
      return out;
    },
  },
  {
    id: 'CW-PKG-003',
    platform: 'any',
    severity: 'medium',
    evidence: 'seen',
    title: 'Native debug symbols ship with the release or are committed',
    why: 'A .pdb, .dSYM, .debug file or linker map gives Ghidra or IDA your function names, types and source paths, which turns stripped machine code back into something an agent reads fluently. REA flags these as debug companions.',
    fix: 'Keep symbols out of release output and git; upload them to your crash reporter (Sentry, Crashlytics, App Store Connect) or a private symbol server.',
    run(ctx) {
      const out = [];
      const seen = new Set();
      for (const f of ctx.files) {
        if (/(^|\/)(symbols|SymbolCache)\//i.test(f) || /(^|\/)node_modules\//.test(f)) continue;
        const dsym = /^(.*?\.dSYM)\//.exec(f)?.[1];
        const kind = dsym ? 'dSYM bundle' : /\.pdb$/i.test(f) ? 'PDB' : /\.debug$/.test(f) ? 'split debug file' : null;
        let target = dsym ?? f;
        let what = kind;
        if (!what && /\.map$/.test(f) && RELEASE_DIR.test(f)) {
          const head = (ctx.head(f, 64) ?? Buffer.alloc(0)).toString('utf8').trimStart();
          if (head && !head.startsWith('{') && /Address|Preferred load address|Linker|Archive member|Timestamp/i.test((ctx.head(f, 2048) ?? '').toString('utf8'))) what = 'linker map';
          target = f;
        }
        if (!what || seen.has(target)) continue;
        const shipped = ctx.isShipped(f) || RELEASE_DIR.test(f);
        const committed = !shipped && ctx.isIgnoredByGit(f) === false;
        if (!shipped && !committed) continue;
        seen.add(target);
        out.push({ file: target, severity: shipped ? 'medium' : 'low', detail: `${what} ${shipped ? 'in release output' : 'is not ignored by git'}` });
      }
      return out;
    },
  },
  {
    id: 'CW-PKG-004',
    platform: 'desktop',
    severity: 'low',
    evidence: 'inferred',
    title: '.NET app ships as decompilable IL',
    why: 'A single-file .NET app is a bundle of ordinary assemblies; Microsoft notes it can be inspected with ILSpy, and REA unpacks .NET bundles. IL decompiles back to near-original C#.',
    fix: 'Consider NativeAOT (PublishAot) for the client, or an obfuscator for the modules that matter; better, move valuable logic behind your server.',
    run(ctx) {
      const out = [];
      const obfuscated = ctx.textFiles.some((f) => /\.(cs|fs|vb)proj$|Directory\.Build\.props$|packages\.config$/.test(f) && /Obfuscar|ConfuserEx|Dotfuscator|Babel\.Obfuscator|ArmDot|Eazfuscator|\.NET Reactor|SmartAssembly/i.test(ctx.read(f) ?? ''));
      if (obfuscated) return [];
      for (const f of ctx.textFiles.filter((f) => /\.(cs|fs|vb)proj$/.test(f))) {
        const text = ctx.read(f) ?? '';
        if (/<PublishSingleFile>\s*true\s*<\/PublishSingleFile>/i.test(text) && !/<PublishAot>\s*true\s*<\/PublishAot>/i.test(text)) out.push({ file: f, line: ctx.grep(f, /<PublishSingleFile>/i)[0].line, detail: 'PublishSingleFile without PublishAot or an obfuscator' });
      }
      return out;
    },
  },
  {
    id: 'CW-PKG-005',
    platform: 'any',
    severity: 'info',
    evidence: 'seen',
    title: 'Go release build keeps local file paths',
    why: 'Without -trimpath, a Go binary records the builder\'s absolute source paths, which REA reports as build-path exposure and which map your repository layout.',
    fix: 'Build releases with go build -trimpath (and -ldflags="-s -w" to drop the symbol table), or add -trimpath to the goreleaser build flags.',
    run(ctx) {
      const out = [];
      for (const f of buildScripts(ctx)) {
        if (/\.goreleaser\.ya?ml$/.test(f)) {
          if (/^\s*builds\s*:/m.test(ctx.read(f) ?? '') && !/-trimpath/.test(ctx.read(f) ?? '')) out.push({ file: f, detail: 'goreleaser builds without -trimpath' });
          continue;
        }
        for (const { line, cmd } of commands(ctx.read(f) ?? '')) {
          if (/\bgo\s+build\b/.test(cmd) && !/-trimpath/.test(cmd) && !/GOFLAGS=[^\n]*-trimpath/.test(cmd)) out.push({ file: f, line, detail: 'go build without -trimpath' });
        }
      }
      return out;
    },
  },
  {
    id: 'CW-PKG-006',
    platform: 'desktop',
    severity: 'info',
    evidence: 'seen',
    title: 'A single-executable bundle embeds readable JavaScript',
    why: 'Node SEA, bun build --compile, pkg and nexe put your script inside the executable as-is; Node\'s useCodeCache is only a start-up optimisation. REA extracts these payloads, and bun --compile --sourcemap also embeds the source map.',
    fix: 'Treat the bundle as public: minify it, drop source maps, and keep secrets and valuable logic on a server.',
    run(ctx) {
      const out = [];
      for (const f of ctx.files.filter((f) => basename(f) === 'sea-config.json')) out.push({ file: f, detail: 'Node SEA config: the bundled script is stored as-is' });
      for (const f of buildScripts(ctx)) {
        for (const { line, cmd } of commands(ctx.read(f) ?? '')) {
          if (/\bbun\s+build\b[^\n]*--compile/.test(cmd)) {
            if (/--sourcemap/.test(cmd)) out.push({ file: f, line, severity: 'medium', detail: 'bun build --compile --sourcemap embeds the source map in the executable' });
            else out.push({ file: f, line, detail: `bun build --compile${/--minify/.test(cmd) ? '' : ' without --minify'}: the script is embedded readable` });
          } else if (/--build-sea|--experimental-sea-config|\bnpx?\s+(pkg|nexe)\b|\bpkg\s+\.|\bnexe\s/.test(cmd)) out.push({ file: f, line, detail: 'single-executable packaging: the script is embedded readable' });
        }
      }
      return out;
    },
  },
  {
    id: 'CW-PKG-007',
    platform: 'desktop',
    severity: 'info',
    evidence: 'seen',
    title: 'A Rust release build embeds its full dependency graph',
    why: 'cargo auditable writes dependency metadata into the binary; REA reads it to list exact crate versions and build details without unpacking anything.',
    fix: 'If dependency disclosure is intentional, keep it. Otherwise build release binaries without cargo-auditable and keep the SBOM in your own release records.',
    run(ctx) {
      const out = [];
      for (const f of buildScripts(ctx).concat(ctx.textFiles.filter((f) => /(^|\/)Cargo\.toml$/.test(f)))) {
        const text = ctx.read(f) ?? '';
        for (const { line, cmd } of commands(text)) {
          if (/\bcargo\s+auditable\s+build\b/.test(cmd)) out.push({ file: f, line, detail: 'cargo auditable build embeds the dependency graph' });
        }
        if (/(^|\/)Cargo\.toml$/.test(f) && /\[(?:package\.metadata\.)?auditable\]/.test(text) && !out.some((h) => h.file === f)) out.push({ file: f, detail: 'cargo-auditable metadata is configured for release builds' });
      }
      return out;
    },
  },
  {
    id: 'CW-PKG-008',
    platform: 'desktop',
    severity: 'low',
    evidence: 'seen',
    title: 'A Windows binary embeds a PDB path in its CodeView record',
    why: 'The PE debug directory can carry the absolute path of the PDB used at build time. REA reports native.pdb_path, which exposes build-machine paths and the symbol file to look for.',
    fix: 'Build release PE files with /DEBUG:NONE or strip the debug directory, and store PDBs on a private symbol server rather than next to the app.',
    run(ctx) {
      const out = [];
      for (const f of ctx.files.filter((f) => /\.(exe|dll)$/i.test(f) && (ctx.isShipped(f) || RELEASE_DIR.test(f)) && !/(^|\/)node_modules\//.test(f))) {
        const buf = ctx.bytes(f);
        if (!buf || buf.length < 2 || buf.readUInt16LE(0) !== 0x5a4d || buf.indexOf(Buffer.from('PE\0\0')) < 0) continue;
        if (buf.indexOf(Buffer.from('.pdb\0')) >= 0 || buf.indexOf(Buffer.from('.pdb\0', 'utf16le')) >= 0) out.push({ file: f, detail: 'PE CodeView record contains a .pdb path' });
      }
      return out;
    },
  },
  {
    id: 'CW-ML-001',
    platform: 'any',
    severity: 'medium',
    evidence: 'seen',
    title: 'A machine-learning model ships to the client',
    why: 'A model file in the app or on a public path is the model: it can be copied, run offline and fine-tuned. REA reads GGUF and safetensors headers directly, and TF.js, ONNX and TFLite files load in a few lines.',
    fix: 'Serve inference from your server, or accept the model is public. If it must run on device, ship a smaller distilled model, sign and check it, and meter what it unlocks on the server.',
    run(ctx) {
      const out = [];
      const seen = new Set();
      const iosApp = ctx.files.some((f) => f.endsWith('.xcodeproj/project.pbxproj'));
      const flutterAssets = ctx.files.filter((f) => basename(f) === 'pubspec.yaml').map((f) => `${f.slice(0, -'pubspec.yaml'.length)}assets/`);
      for (const f of ctx.files) {
        if (!MODEL.test(f) || isTest(f) || /(^|\/)node_modules\//.test(f)) continue;
        const shipped = ctx.isShipped(f) || (iosApp && /\.(mlmodel|mlpackage|mlmodelc)(\/|$)/.test(f)) || flutterAssets.some((a) => f.startsWith(a));
        if (!shipped) continue;
        if (basename(f) === 'model.json' && !/"weightsManifest"|"modelTopology"/.test(ctx.read(f) ?? '')) continue;
        const key = /^(.*?\.(mlpackage|mlmodelc))\//.exec(f)?.[1] ?? f;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push({ file: key, detail: `model file in shipped output (${(Math.max(ctx.size(f), 0) / 1048576).toFixed(1)} MB)` });
      }
      return out;
    },
  },
  {
    id: 'CW-WASM-001',
    platform: 'web',
    severity: 'low',
    evidence: 'seen',
    title: 'A shipped WebAssembly module keeps names or debug info',
    why: 'The name section restores function names in a decompiler; DWARF sections and an embedded sourceMappingURL go further, mapping back to source lines. Stripped WASM is still decompilable, but slower to read.',
    fix: 'Strip release builds (wasm-opt --strip-debug --strip-producers, or wasm-tools strip) and do not deploy .wasm.map files.',
    run(ctx) {
      const out = [];
      for (const f of ctx.files.filter((f) => f.endsWith('.wasm') && ctx.isShipped(f) && !/(^|\/)node_modules\//.test(f))) {
        const names = wasmCustomSections(ctx.bytes(f));
        if (!names) continue;
        const debug = names.filter((n) => n.startsWith('.debug_') || n === 'sourceMappingURL' || n === 'external_debug_info');
        if (debug.length) out.push({ file: f, severity: 'medium', detail: `debug sections: ${[...new Set(debug)].slice(0, 5).join(', ')}` });
        else if (names.includes('name')) out.push({ file: f, detail: 'name section present (function names)' });
      }
      return out;
    },
  },
];
