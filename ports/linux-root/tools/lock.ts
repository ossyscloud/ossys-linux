// Writes packages.lock beside the recipe: for each Debian package the root is made from, the version, the path of its
// .deb in Debian's archive, its SHA-256, and its source package (name, version and the path of its .dsc), all read
// from Debian's own indices at one dated snapshot of snapshot.debian.org, so that the recipe fetches the same bytes
// for ever. Run by hand when the list of packages or the snapshot changes, from the base checkout:
//
//   node components/ossys-linux/ports/linux-root/tools/lock.ts [--snapshot=20261201T000000Z] [package ...]
//
// With no packages, those already in packages.lock. Needs xz on the path (the indices are xz-compressed).
//
// Copyright (c) 2026, the OSSys authors. BSD-3-Clause.

import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const here = new URL("..", import.meta.url).pathname;
const lockFile = join(here, "packages.lock");
const SUITE = "trixie";

interface Locked { name: string; version: string; deb: string; sha256: string; source: string; sourceVersion: string; dsc: string }

/** The lock's packages and snapshot, as the recipe reads them. */
export function readLock(text: string): { snapshot: string; packages: Locked[] } {
  let snapshot = "";
  const packages: Locked[] = [];
  for (const line of text.split("\n")) {
    const f = line.trim().split(/\s+/);
    if (!line.trim() || line.startsWith("#")) continue;
    if (f[0] === "snapshot") snapshot = f[1]!;
    else packages.push({ name: f[0]!, version: f[1]!, deb: f[2]!, sha256: f[3]!, source: f[4]!, sourceVersion: f[5]!, dsc: f[6]! });
  }
  return { snapshot, packages };
}

async function index(base: string, path: string): Promise<Map<string, Record<string, string>>> {
  const res = await fetch(`${base}/dists/${SUITE}/${path}`);
  if (!res.ok) throw new Error(`${path}: ${res.status}`);
  const xz = spawnSync("xz", ["-dc"], { input: Buffer.from(await res.arrayBuffer()), maxBuffer: 1 << 30 });
  if (xz.status !== 0) throw new Error(`${path}: xz: ${xz.stderr}`);
  const out = new Map<string, Record<string, string>>();
  for (const stanza of xz.stdout.toString("utf8").split("\n\n")) {
    const fields: Record<string, string> = {};
    let last = "";
    for (const line of stanza.split("\n")) {
      if (/^\s/.test(line)) { fields[last] += `\n${line.trim()}`; continue; }
      const m = /^([^:]+):\s*(.*)$/.exec(line);
      if (m) fields[(last = m[1]!)] = m[2]!;
    }
    if (fields.Package) out.set(fields.Package, fields);
  }
  return out;
}

const args = process.argv.slice(2);
const old = existsSync(lockFile) ? readLock(readFileSync(lockFile, "utf8")) : { snapshot: "", packages: [] };
const snapshot = args.find((a) => a.startsWith("--snapshot="))?.slice(11) ?? old.snapshot;
const names = args.filter((a) => !a.startsWith("--"));
const wanted = names.length ? names : old.packages.map((p) => p.name);
if (!/^\d{8}T\d{6}Z$/.test(snapshot) || !wanted.length) throw new Error("usage: lock.ts --snapshot=YYYYMMDDTHHMMSSZ package ...");
const base = `https://snapshot.debian.org/archive/debian/${snapshot}`;
const [binaries, sources] = await Promise.all([index(base, "main/binary-amd64/Packages.xz"), index(base, "main/source/Sources.xz")]);
const lines = [
  "# The Debian packages /usr/systems/linux is made from (tools/lock.ts wrote this): Debian 13 (trixie), amd64, at one",
  "# dated snapshot. Each line: package, version, its .deb in the snapshot's pool, the .deb's SHA-256, its source",
  "# package, the source's version and its .dsc in the same snapshot (the exact source the binaries were built from).",
  `snapshot ${snapshot}`,
];
for (const name of wanted) {
  const p = binaries.get(name);
  if (!p) throw new Error(`${name}: not in ${SUITE}/main amd64 at ${snapshot}`);
  const m = /^(\S+)(?:\s+\((\S+)\))?$/.exec(p.Source ?? name)!;
  const source = m[1]!, sourceVersion = m[2] ?? p.Version!;
  const s = sources.get(source);
  if (!s || s.Version !== sourceVersion) throw new Error(`${name}: its source ${source} ${sourceVersion} is not in ${SUITE}/main at ${snapshot}`);
  const dsc = s.Files!.split("\n").map((l) => l.trim().split(/\s+/)[2]).find((f) => f?.endsWith(".dsc"))!;
  lines.push([name, p.Version, p.Filename, p.SHA256, source, sourceVersion, `${s.Directory}/${dsc}`].join(" "));
}
writeFileSync(lockFile, `${lines.join("\n")}\n`);
console.log(`lock: ${wanted.length} packages at ${snapshot} -> ${lockFile}`);
