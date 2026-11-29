import { openSync, readSync, closeSync, fstatSync } from 'node:fs';
import { inflateRawSync } from 'node:zlib';

/**
 * Read-only readers for the artifacts a cloner starts from: ZIP-based packages
 * (APK, AAB, IPA, XAPK, ZIP) and Electron's asar. Nothing is extracted to disk.
 */

const ZIP_EXT = /\.(apk|aab|ipa|xapk|apks|zip)$/i;
const MAX_RAW = 16 * 1024 * 1024;
export const isArchivePath = (p) => ZIP_EXT.test(p) || /\.asar$/i.test(p);

function readAt(fd, pos, len) {
  if (!Number.isSafeInteger(len) || len < 0) throw new RangeError('Invalid read length');
  const buf = Buffer.alloc(len);
  const got = readSync(fd, buf, 0, len, pos);
  return buf.subarray(0, got);
}

/** A member name is safe when it is relative and never climbs out of the archive. */
const safeName = (n) => n && !n.startsWith('/') && !/^[A-Za-z]:/.test(n) && !n.split(/[\\/]/).includes('..');

function openZip(file) {
  const fd = openSync(file, 'r');
  const size = fstatSync(fd).size;
  const tailLen = Math.min(size, 65557);
  const tail = readAt(fd, size - tailLen, tailLen);
  let eocd = -1;
  for (let i = tail.length - 22; i >= 0; i--) {
    if (tail.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) {
    closeSync(fd);
    throw new Error(`Not a ZIP archive: ${file}`);
  }
  const count = tail.readUInt16LE(eocd + 10);
  const cdSize = tail.readUInt32LE(eocd + 12);
  const cdOffset = tail.readUInt32LE(eocd + 16);
  if (cdOffset === 0xffffffff || count === 0xffff) {
    closeSync(fd);
    throw new Error(`ZIP64 archives are not supported: ${file}`);
  }
  if (!Number.isSafeInteger(cdOffset) || !Number.isSafeInteger(cdSize) || cdOffset > size || cdSize > size - cdOffset) {
    closeSync(fd);
    throw new Error(`Corrupt ZIP central directory: ${file}`);
  }
  const cd = readAt(fd, cdOffset, cdSize);
  const entries = new Map();
  let p = 0;
  for (let i = 0; i < count && p + 46 <= cd.length; i++) {
    if (cd.readUInt32LE(p) !== 0x02014b50) break;
    const method = cd.readUInt16LE(p + 10);
    const csize = cd.readUInt32LE(p + 20);
    const usize = cd.readUInt32LE(p + 24);
    const nlen = cd.readUInt16LE(p + 28);
    const xlen = cd.readUInt16LE(p + 30);
    const clen = cd.readUInt16LE(p + 32);
    const local = cd.readUInt32LE(p + 42);
    const name = cd.subarray(p + 46, p + 46 + nlen).toString('utf8');
    p += 46 + nlen + xlen + clen;
    if (name.endsWith('/') || !safeName(name)) continue;
    entries.set(name, { method, csize, usize, local });
  }
  return {
    close: () => closeSync(fd),
    kind: /\.ipa$/i.test(file) ? 'ipa' : /\.(apk|aab|xapk|apks)$/i.test(file) ? 'android' : 'zip',
    list: () => [...entries.keys()],
    size: (name) => entries.get(name)?.usize ?? -1,
    read(name, max) {
      const e = entries.get(name);
      if (!e || e.usize > max || e.csize > MAX_RAW) return null;
      const lh = readAt(fd, e.local, 30);
      if (lh.length < 30 || lh.readUInt32LE(0) !== 0x04034b50) return null;
      const start = e.local + 30 + lh.readUInt16LE(26) + lh.readUInt16LE(28);
      if (start > size || e.csize > size - start) return null;
      const raw = readAt(fd, start, e.csize);
      if (e.method === 0) return raw;
      if (e.method === 8) {
        try {
          return inflateRawSync(raw, { maxOutputLength: Math.max(e.usize, 1) });
        } catch {
          return null;
        }
      }
      return null;
    },
  };
}

/**
 * asar layout: an 8-byte pickle holding the header size, then a pickle whose
 * string is the JSON directory tree. File offsets are relative to the end of the header.
 */
function openAsar(file) {
  const fd = openSync(file, 'r');
  const size = fstatSync(fd).size;
  const sizePickle = readAt(fd, 0, 8);
  if (sizePickle.length < 8) {
    closeSync(fd);
    throw new Error(`Not an asar archive: ${file}`);
  }
  const headerSize = sizePickle.readUInt32LE(4);
  if (!Number.isSafeInteger(headerSize) || headerSize < 8 || headerSize > size - 8) {
    closeSync(fd);
    throw new Error(`Corrupt asar header: ${file}`);
  }
  const headerPickle = readAt(fd, 8, headerSize);
  if (headerPickle.length < 8) {
    closeSync(fd);
    throw new Error(`Unreadable asar header: ${file}`);
  }
  const jsonLen = headerPickle.readUInt32LE(4);
  if (jsonLen > headerSize - 8 || jsonLen > MAX_RAW) {
    closeSync(fd);
    throw new Error(`Unreadable asar header: ${file}`);
  }
  let tree;
  try {
    tree = JSON.parse(headerPickle.subarray(8, 8 + jsonLen).toString('utf8'));
  } catch {
    closeSync(fd);
    throw new Error(`Unreadable asar header: ${file}`);
  }
  const base = 8 + headerSize;
  const entries = new Map();
  const visit = (node, prefix) => {
    for (const [name, child] of Object.entries(node.files ?? {})) {
      const rel = prefix ? `${prefix}/${name}` : name;
      if (!safeName(rel)) continue;
      if (child.files) visit(child, rel);
      else if (!child.link && !child.unpacked && child.offset !== undefined) {
        const offset = Number(child.offset);
        const entrySize = Number(child.size);
        if (Number.isSafeInteger(offset) && offset >= 0 && Number.isSafeInteger(entrySize) && entrySize >= 0) entries.set(rel, { offset, size: entrySize });
      }
    }
  };
  visit(tree, '');
  return {
    close: () => closeSync(fd),
    kind: 'asar',
    list: () => [...entries.keys()],
    size: (name) => entries.get(name)?.size ?? -1,
    read(name, max) {
      const e = entries.get(name);
      if (!e || e.size > max || e.size > MAX_RAW) return null;
      if (base > size || e.offset > size - base || e.size > size - base - e.offset) return null;
      return readAt(fd, base + e.offset, e.size);
    },
  };
}

export function openArchive(file) {
  return /\.asar$/i.test(file) ? openAsar(file) : openZip(file);
}

/** Find `needle` in a large file without loading it whole. Returns the byte offset or -1. */
export function findInFile(file, needle, chunk = 4 * 1024 * 1024) {
  let fd;
  try {
    fd = openSync(file, 'r');
    const size = fstatSync(fd).size;
    let pos = 0;
    while (pos < size) {
      const buf = readAt(fd, pos, chunk + needle.length);
      const i = buf.indexOf(needle);
      if (i >= 0) return pos + i;
      pos += chunk;
    }
    return -1;
  } catch {
    return -1;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

export function readFileRange(file, pos, len) {
  const fd = openSync(file, 'r');
  try {
    return readAt(fd, pos, len);
  } finally {
    closeSync(fd);
  }
}
