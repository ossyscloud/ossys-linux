// Writes <root>/etc/ld.so.cache for the libraries in <root>/usr/lib/x86_64-linux-gnu, as Debian's ldconfig would,
// without running anything of the root's (the build machine need not be x86-64 Linux, and the root's programs are not
// in it): each library is keyed by its DT_SONAME, read from its ELF dynamic section, and found under
// /usr/lib/x86_64-linux-gnu. glibc's loader then opens each library it needs at once, rather than trying each of its
// default directories (and their glibc-hwcaps subdirectories) in turn.
//
//   node components/ossys-linux/ports/linux-root/tools/ldcache.ts <root>
//
// The format is glibc's "new" cache (the only one glibc 2.32 and later read): a 48-byte header ("glibc-ld.so.cache"
// "1.1", the number of entries, the length of the strings, the byte order), then 24-byte entries (flags, the offsets
// of the key and the path, an unused word, hwcap 0), sorted as the loader's binary search expects (descending, digits
// compared as numbers), then the strings; offsets count from the start of the file. No extension section.
//
// Copyright (c) 2026, the OSSys authors. BSD-3-Clause.

import { lstatSync, readdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const DIR = "/usr/lib/x86_64-linux-gnu";
const FLAGS = 0x0303; // FLAG_ELF_LIBC6 | FLAG_X8664_LIB64

/** The DT_SONAME of a 64-bit little-endian x86-64 shared object, or null if the file is not one or names none. */
export function soname(b: Buffer): string | null {
  if (b.length < 64 || b.readUInt32BE(0) !== 0x7f454c46 || b[4] !== 2 || b[5] !== 1 || b.readUInt16LE(18) !== 62 || b.readUInt16LE(16) !== 3) return null;
  const phoff = Number(b.readBigUInt64LE(0x20)), phentsize = b.readUInt16LE(0x36), phnum = b.readUInt16LE(0x38);
  const loads: { vaddr: number; offset: number; filesz: number }[] = [];
  let dynamic = -1, dynsize = 0;
  for (let i = 0; i < phnum; i++) {
    const p = phoff + i * phentsize, type = b.readUInt32LE(p);
    const offset = Number(b.readBigUInt64LE(p + 8)), vaddr = Number(b.readBigUInt64LE(p + 16)), filesz = Number(b.readBigUInt64LE(p + 32));
    if (type === 1) loads.push({ vaddr, offset, filesz });
    else if (type === 2) { dynamic = offset; dynsize = filesz; }
  }
  if (dynamic < 0) return null;
  let strtab = -1, name = -1;
  for (let d = dynamic; d + 16 <= dynamic + dynsize; d += 16) {
    const tag = b.readBigInt64LE(d), val = Number(b.readBigUInt64LE(d + 8));
    if (tag === 0n) break;
    if (tag === 5n) strtab = val;
    else if (tag === 14n) name = val;
  }
  if (strtab < 0 || name < 0) return null;
  const load = loads.find((l) => strtab >= l.vaddr && strtab < l.vaddr + l.filesz);
  if (!load) return null;
  const at = strtab - load.vaddr + load.offset + name;
  return b.toString("latin1", at, b.indexOf(0, at));
}

/** glibc's _dl_cache_libcmp: runs of digits compare as numbers. */
export function libcmp(a: string, b: string): number {
  const digit = (c: string | undefined) => c !== undefined && c >= "0" && c <= "9";
  let i = 0, j = 0;
  while (i < a.length) {
    if (digit(a[i])) {
      if (!digit(b[j])) return 1;
      let x = 0, y = 0;
      while (digit(a[i])) x = x * 10 + a.charCodeAt(i++) - 48;
      while (digit(b[j])) y = y * 10 + b.charCodeAt(j++) - 48;
      if (x !== y) return x - y;
    } else if (digit(b[j])) return -1;
    else if (j >= b.length || a[i] !== b[j]) return j >= b.length ? 1 : a.charCodeAt(i) - b.charCodeAt(j);
    else { i++; j++; }
  }
  return j < b.length ? -1 : 0;
}

/** The cache's bytes for libraries keyed by soname, each found at DIR/<soname>. */
export function cacheFile(sonames: readonly string[]): Buffer {
  const names = [...sonames].sort((a, b) => libcmp(b, a));
  const head = 48, entries = names.length * 24;
  const strings: Buffer[] = [];
  let at = head + entries;
  const out = Buffer.alloc(head + entries);
  out.write("glibc-ld.so.cache1.1", 0, "latin1");
  out.writeUInt32LE(names.length, 20);
  out[28] = 2; // little-endian
  names.forEach((n, k) => {
    const path = Buffer.from(`${DIR}/${n}\0`, "latin1");
    const e = head + k * 24;
    out.writeInt32LE(FLAGS, e);
    out.writeUInt32LE(at + path.length - 1 - n.length, e + 4); // the key is the path's last component
    out.writeUInt32LE(at, e + 8);
    strings.push(path);
    at += path.length;
  });
  out.writeUInt32LE(at - head - entries, 24);
  return Buffer.concat([out, ...strings]);
}

if (import.meta.main) {
  const root = process.argv[2];
  if (!root) throw new Error("usage: ldcache.ts <root>");
  const dir = join(root, DIR);
  const names = new Set(readdirSync(dir));
  const found = new Set<string>();
  for (const name of names) {
    if (!/\.so(\.|$)/.test(name) || lstatSync(join(dir, name)).isDirectory()) continue;
    const so = soname(readFileSync(realpathSync(join(dir, name))));
    if (!so) continue;
    if (!names.has(so)) throw new Error(`ldcache: ${name} is ${so}, which is not in ${DIR}`);
    found.add(so);
  }
  writeFileSync(join(root, "etc/ld.so.cache"), cacheFile([...found]));
  console.log(`ldcache: ${found.size} libraries -> ${join(root, "etc/ld.so.cache")}`);
}
