import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { deflateRawSync } from 'node:zlib';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { scan } from '../src/scan.mjs';

/** Write a throwaway project from { 'path/file': 'contents' } and return its root. */
export function project(files) {
  const root = mkdtempSync(join(tmpdir(), 'clonewall-'));
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), typeof text === 'string' || Buffer.isBuffer(text) ? text : JSON.stringify(text, null, 2));
  }
  return root;
}

export const ids = (root, opts) => scan(root, opts).findings.map((f) => f.id);

// Built from parts so this repo never contains a string that looks like a live credential.
export const FAKE_AWS = 'AKIA' + 'IOSFODNN7' + 'EXAMPLE';
export const FAKE_STRIPE = 's' + 'k_live_' + '4eC39HqLyjWDarjtT1zdp7dc';

const CRC = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
const crc32 = (buf) => {
  let c = 0xffffffff;
  for (const b of buf) c = CRC[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
};

/** Build a ZIP (deflated members) from { name: string | Buffer }; enough for APK/IPA fixtures. */
export function zip(files) {
  const locals = [];
  const central = [];
  let offset = 0;
  for (const [name, content] of Object.entries(files)) {
    const data = Buffer.isBuffer(content) ? content : Buffer.from(content);
    const packed = deflateRawSync(data);
    const n = Buffer.from(name);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(8, 8);
    lh.writeUInt32LE(crc32(data), 14); lh.writeUInt32LE(packed.length, 18); lh.writeUInt32LE(data.length, 22); lh.writeUInt16LE(n.length, 26);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(8, 10);
    ch.writeUInt32LE(crc32(data), 16); ch.writeUInt32LE(packed.length, 20); ch.writeUInt32LE(data.length, 24); ch.writeUInt16LE(n.length, 28); ch.writeUInt32LE(offset, 42);
    locals.push(lh, n, packed);
    central.push(ch, n);
    offset += 30 + n.length + packed.length;
  }
  const cd = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(Object.keys(files).length, 8); end.writeUInt16LE(Object.keys(files).length, 10);
  end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, end]);
}

/** Build an Electron asar from { 'dir/file': string }. */
export function asar(files) {
  const tree = { files: {} };
  const blobs = [];
  let offset = 0;
  for (const [name, content] of Object.entries(files)) {
    const data = Buffer.from(content);
    const parts = name.split('/');
    let node = tree;
    for (const p of parts.slice(0, -1)) node = node.files[p] ??= { files: {} };
    node.files[parts.at(-1)] = { size: data.length, offset: String(offset) };
    blobs.push(data);
    offset += data.length;
  }
  const json = Buffer.from(JSON.stringify(tree));
  const header = Buffer.alloc(8 + json.length);
  header.writeUInt32LE(4 + json.length, 0); header.writeUInt32LE(json.length, 4); json.copy(header, 8);
  const size = Buffer.alloc(8);
  size.writeUInt32LE(4, 0); size.writeUInt32LE(header.length, 4);
  return Buffer.concat([size, header, ...blobs]);
}

/** Write a Buffer next to a project and return its absolute path. */
export function writeArtifact(name, buf) {
  const dir = mkdtempSync(join(tmpdir(), 'clonewall-art-'));
  const p = join(dir, name);
  writeFileSync(p, buf);
  return p;
}
