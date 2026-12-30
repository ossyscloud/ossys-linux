// OSSys's apt (ports/apt), on the whole stack in Node (the `ossys` command), against an archive made here: a few
// made-up packages in Debian's format (ar, tar, a Packages index, an InRelease signed with a key made for the test,
// which OSSYS_APT_KEY names in place of Debian's), served from a directory (OSSYS_APT_ARCHIVE), so nothing needs the
// internet. Resolving (versions, alternatives, Provides, what the system files have, the names taken as there, no
// Recommends), installing into $HOME/linux and running what was installed by blink (a program and its library,
// built here by gcc, and a data file read by its Debian path), the safety of unpacking, refusing what does not
// match its signature or its sum, removing (with what was installed only for it), and the plain line for someone
// outside the group linux. And what a Linux program, which can write apt's state and downloads, could try: an older
// InRelease (by its dates, by the system files' versions), a forged line in the kept index with a package planted
// for it, a forged list line at remove, a link planted in ~/linux. These run the recipe's apt-test (the one build
// that reads OSSYS_APT_ARCHIVE and OSSYS_APT_KEY), copied into the test's directory; the outside-the-group line runs
// the image's /usr/bin/apt. One test reaches Debian's archive itself ([internet]): only in the full check, or by
// hand, and only when the network is there. Skipped without gcc, blink, or an image built with apt and the root.
import { execFile, spawnSync } from "node:child_process";
import { createHash, createSign, generateKeyPairSync, type KeyObject } from "node:crypto";
import { appendFileSync, chmodSync, copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { out, root } from "@ossys/test-kit";

const image = new URL(".cache/img/", root).pathname;
const access = new URL(".cache/img-access.json", root).pathname;
const main = new URL("packages/cli/src/main.ts", root).pathname;
const have = (cmd: string) => spawnSync(cmd, ["--version"]).status === 0;
const aptTest = new URL("../apt-test/apt", out); // (the recipe's test build: never in the image)
const rootPackages = new URL("../systems/linux/var/lib/ossys-linux/packages", out);
const built = existsSync(new URL("usr/bin/apt", out)) && existsSync(aptTest) && existsSync(rootPackages) && existsSync(new URL("usr/bin/blink", out)) && existsSync(access) && readFileSync(access, "utf8").includes('"linux"');
/** The system files' packages and versions, which an index of the snapshot must list as they are. */
const roots = (): [string, string][] => !built ? [] : readFileSync(rootPackages, "utf8").split("\n").filter((l) => l && !l.startsWith("#") && !/^(snapshot|suite) /.test(l)).map((l) => l.split(" ") as [string, string]);
const FULL = !!process.env.OSSYS_FULL || !process.env.CI;

// ---- Debian's formats, as small as they come ----

interface Entry { name: string; type?: "file" | "dir" | "link" | "hard" | "char"; mode?: number; data?: Buffer | string; link?: string }
/** A ustar archive. */
function tar(entries: Entry[]): Buffer {
  const blocks: Buffer[] = [];
  const octal = (n: number, width: number) => `${n.toString(8).padStart(width - 1, "0")}\0`;
  for (const e of entries) {
    const data = e.type && e.type !== "file" ? Buffer.alloc(0) : Buffer.from(e.data ?? "");
    const h = Buffer.alloc(512);
    h.write(e.name, 0, 100, "utf8");
    h.write(octal(e.mode ?? (e.type === "dir" ? 0o755 : 0o644), 8), 100);
    h.write(octal(0, 8), 108);
    h.write(octal(0, 8), 116);
    h.write(octal(data.length, 12), 124);
    h.write(octal(1_700_000_000, 12), 136);
    h.write({ file: "0", hard: "1", link: "2", char: "3", dir: "5" }[e.type ?? "file"], 156);
    if (e.link) h.write(e.link, 157, 100, "utf8");
    h.write("ustar\0" + "00", 257, "latin1");
    h.fill(" ", 148, 156);
    let sum = 0;
    for (const b of h) sum += b;
    h.write(octal(sum, 7) + " ", 148, "latin1");
    blocks.push(h, data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return Buffer.concat(blocks);
}
/** An ar archive, as a .deb is. */
function ar(members: [string, Buffer][]): Buffer {
  const parts: Buffer[] = [Buffer.from("!<arch>\n")];
  for (const [name, data] of members) {
    parts.push(Buffer.from(`${name.padEnd(16)}${"0".padEnd(12)}${"0".padEnd(6)}${"0".padEnd(6)}${"100644".padEnd(8)}${String(data.length).padEnd(10)}\`\n`, "latin1"), data);
    if (data.length % 2) parts.push(Buffer.from("\n"));
  }
  return Buffer.concat(parts);
}
interface Pkg { name: string; version: string; fields?: Record<string, string>; files: Entry[]; postinst?: string }
function deb(p: Pkg): Buffer {
  const control = [`Package: ${p.name}`, `Version: ${p.version}`, "Architecture: amd64", ...Object.entries(p.fields ?? {}).map(([k, v]) => `${k}: ${v}`), "Description: a package made for a test", ""].join("\n");
  const ctl: Entry[] = [{ name: "./", type: "dir" }, { name: "./control", data: control }];
  if (p.postinst) ctl.push({ name: "./postinst", data: p.postinst, mode: 0o755 });
  return ar([["debian-binary", Buffer.from("2.0\n")], ["control.tar", tar(ctl)], ["data.tar", tar([{ name: "./", type: "dir" }, ...p.files])]]);
}

// ---- OpenPGP: a key of the test's, and InRelease signed with it ----

const mpi = (b: Buffer) => {
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  const v = b.subarray(i), bits = (v.length - 1) * 8 + (32 - Math.clz32(v[0]!));
  return Buffer.concat([Buffer.from([bits >> 8, bits & 0xff]), v]);
};
const packet = (tag: number, body: Buffer) =>
  Buffer.concat([Buffer.from([0xc0 | tag]), body.length < 192 ? Buffer.from([body.length]) : body.length < 8384 ? Buffer.from([((body.length - 192) >> 8) + 192, (body.length - 192) & 0xff]) : Buffer.from([255, body.length >>> 24, (body.length >> 16) & 0xff, (body.length >> 8) & 0xff, body.length & 0xff]), body]);
const armour = (kind: string, bytes: Buffer) => `-----BEGIN PGP ${kind}-----\n\n${bytes.toString("base64").replace(/.{64}/g, "$&\n").replace(/\n$/, "")}\n=AAAA\n-----END PGP ${kind}-----\n`;
function pgpKey(): { key: KeyObject; armoured: string; fpr: Buffer } {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = publicKey.export({ format: "jwk" });
  const body = Buffer.concat([Buffer.from([4, 0x65, 0, 0, 0, 1]), mpi(Buffer.from(jwk.n!, "base64url")), mpi(Buffer.from(jwk.e!, "base64url"))]);
  const fpr = createHash("sha1").update(Buffer.from([0x99, body.length >> 8, body.length & 0xff])).update(body).digest();
  return { key: privateKey, armoured: armour("PUBLIC KEY BLOCK", packet(6, body)), fpr };
}
function clearsign(text: string, key: KeyObject, fpr: Buffer): string {
  const lines = text.replace(/\n$/, "").split("\n");
  const hashed = Buffer.concat([Buffer.from([5, 2, 0x65, 0, 0, 0]), Buffer.from([22, 33, 4]), fpr]);
  const head = Buffer.concat([Buffer.from([4, 1, 1, 8, hashed.length >> 8, hashed.length & 0xff]), hashed]);
  const trailer = Buffer.from([4, 0xff, 0, 0, head.length >> 8, head.length & 0xff]);
  const signed = Buffer.concat([Buffer.from(lines.join("\r\n")), head, trailer]);
  const sig = createSign("sha256").update(signed).sign(key);
  const digest = createHash("sha256").update(signed).digest();
  const body = Buffer.concat([head, Buffer.from([0, 0]), digest.subarray(0, 2), mpi(sig)]);
  return `-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n${lines.map((l) => (l.startsWith("-") ? `- ${l}` : l)).join("\n")}\n${armour("SIGNATURE", packet(2, body))}`;
}

/** An archive in `dir` of these packages: dists/trixie/InRelease (signed), main's Packages.gz, pool/. Its index
 *  also lists the system files' packages at their versions (`older` names one listed at another version), and its
 *  InRelease has the Date and Valid-Until given (by default a day before the snapshot, and none). */
interface Options { tamper?: string[]; date?: string; validUntil?: string; older?: string }
function archive(dir: string, pkgs: Pkg[], key: { key: KeyObject; fpr: Buffer }, o: Options = {}): void {
  const tamper = o.tamper ?? [];
  const stanzas: string[] = [];
  for (const p of pkgs) {
    const bytes = deb(p), file = `pool/main/${p.name}_${p.version.replace(/^\d+:/, "")}_amd64.deb`; // (no epoch, as in Debian's pool)
    mkdirSync(join(dir, "pool/main"), { recursive: true });
    const sum = createHash("sha256").update(bytes).digest("hex");
    if (tamper.includes(p.name)) bytes[bytes.length - 3]! ^= 1;
    writeFileSync(join(dir, file), bytes);
    stanzas.push([`Package: ${p.name}`, `Version: ${p.version}`, "Architecture: amd64", `Installed-Size: ${Math.ceil(bytes.length / 1024)}`, ...Object.entries(p.fields ?? {}).map(([k, v]) => `${k}: ${v}`), `Filename: ${file}`, `Size: ${bytes.length}`, `SHA256: ${sum}`, `Description: ${p.name}, made for a test`, ""].join("\n"));
  }
  for (const [name, version] of roots())
    stanzas.push([`Package: ${name}`, `Version: ${name === o.older ? `${version}~old` : version}`, "Architecture: amd64", `Filename: pool/main/${name}_${version.replace(/:/g, "%3a")}_amd64.deb`, "Size: 1", `SHA256: ${"0".repeat(64)}`, "Description: in the system files", ""].join("\n"));
  const index = gzipSync(Buffer.from(stanzas.join("\n")));
  mkdirSync(join(dir, "dists/trixie/main/binary-amd64"), { recursive: true });
  writeFileSync(join(dir, "dists/trixie/main/binary-amd64/Packages.gz"), index);
  const release = `Origin: Test\nCodename: trixie\nDate: ${o.date ?? "Mon, 30 Nov 2026 00:00:00 UTC"}\n${o.validUntil ? `Valid-Until: ${o.validUntil}\n` : ""}SHA256:\n ${createHash("sha256").update(index).digest("hex")} ${index.length} main/binary-amd64/Packages.gz\n`;
  writeFileSync(join(dir, "dists/trixie/InRelease"), clearsign(release, key.key, key.fpr));
}

const LIB = `#include <stdio.h>
const char *hello(void) {
  static char line[128];
  FILE *f = fopen("/usr/share/hello/greeting", "r");
  if (!f || !fgets(line, sizeof line, f)) return "no greeting";
  fclose(f);
  return line;
}
`;
const PROG = `#include <stdio.h>
const char *hello(void);
int main(void) { fputs(hello(), stdout); return 0; }
`;

describe.skipIf(!built || !have("gcc"))("apt, against an archive made here", () => {
  let dir = "", count = 0;
  // What the script printed: its output, its errors, and both (output first).
  const run = (script: string, img?: string, confine = true): Promise<{ code: number; out: string; err: string; text: string }> =>
    new Promise((done) => {
      const env = "export HOME=/tmp/w/home OSSYS_APT_ARCHIVE=/tmp/w/archive OSSYS_APT_KEY=/tmp/w/key.asc PATH=/tmp/w/bin:$PATH;";
      execFile("node", [main, "run", "--no-cache", ...(confine ? ["--option", "personalities.confined=linux-x86_64"] : []), ...(img ? ["--image", img] : []), "--mount", `${dir}:/tmp/w`, "/bin/sh", "-c", env + script], { timeout: 180_000 }, (e, stdout, stderr) =>
        done({ code: e ? (typeof e.code === "number" ? e.code : -1) : 0, out: stdout, err: stderr, text: stdout + stderr }));
    });
  const linux = (p: string) => join(dir, "home/linux", p);

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), "apt-"));
    mkdirSync(join(dir, "home"));
    mkdirSync(join(dir, "bin"));
    copyFileSync(aptTest, join(dir, "bin/apt"));
    chmodSync(join(dir, "bin/apt"), 0o755);
    const builds: [string, string, string[]][] = [
      ["lib.c", LIB, ["-O2", "-shared", "-fPIC", "-Wl,-soname,libhello.so.1", "-o", "libhello.so.1.0", "lib.c"]],
      ["prog.c", PROG, ["-O2", "-o", "debhello", "prog.c", "-L.", "-l:libhello.so.1.0"]],
    ];
    for (const [file, text, args] of builds) {
      writeFileSync(join(dir, file), text);
      const r = spawnSync("gcc", args, { cwd: dir, encoding: "utf8" });
      if (r.status !== 0) throw new Error(r.stderr);
    }
    const key = pgpKey();
    writeFileSync(join(dir, "key.asc"), key.armoured);
    const pkgs: Pkg[] = [
      { name: "libhello1", version: "1.0-1", fields: { Depends: "libc6 (>= 2.17)" }, files: [
        { name: "./usr/", type: "dir" }, { name: "./usr/lib/", type: "dir" }, { name: "./usr/lib/x86_64-linux-gnu/", type: "dir" },
        { name: "./usr/lib/x86_64-linux-gnu/libhello.so.1.0", data: readFileSync(join(dir, "libhello.so.1.0")) },
        { name: "./usr/lib/x86_64-linux-gnu/libhello.so.1", type: "link", link: "libhello.so.1.0" }] },
      // Depends: a library by version, an alternative met by the system files, a name taken as there; Pre-Depends:
      // a virtual package, by version, through Provides; Recommends: nothing that exists (not installed).
      { name: "hello", version: "2:1.0-1", fields: { Depends: "libhello1 (>= 1.0), libc6-none | libc6:any (>= 2.30), dpkg (>= 1.19.1), debconf | debconf-2.0", "Pre-Depends": "hello-common (>= 1.0)", Recommends: "nowhere-to-be-had" },
        postinst: "#!/bin/sh\nset -e\nif [ \"$1\" = configure ]; then\n  update-alternatives --install /usr/bin/debhi debhi \\\n    /usr/bin/debhello 10\nfi\n#DEBHELPER#\n",
        files: [{ name: "./usr/", type: "dir" }, { name: "./usr/bin/", type: "dir" }, { name: "./usr/bin/debhello", data: readFileSync(join(dir, "debhello")), mode: 0o755 }] },
      { name: "hello-data", version: "1.0-1", fields: { Provides: "hello-common (= 1.0)" }, files: [
        { name: "./usr/share/hello/", type: "dir" }, { name: "./usr/share/hello/greeting", data: "hello from a Debian package\n" },
        { name: "./usr/share/doc/hello-data/README", data: "x" }, { name: "./usr/share/doc/hello", type: "link", link: "/usr/share/doc/hello-data" }] },
      // What must not get through: a path out of the root, a setuid file, links out, a device, a hard link.
      { name: "evil", version: "1", files: [{ name: "./usr/share/evil/ok", data: "ok" }, { name: "./usr/share/evil/../../../../escaped", data: "out" }] },
      { name: "evil-abs", version: "1", files: [{ name: "./usr/share/evil-abs", data: "ok" }, { name: "/tmp/w/abs-escaped", data: "out" }] },
      { name: "odd", version: "1", postinst: "#!/bin/sh\nset -e\nuseradd --system odd\n", files: [
        { name: "./usr/bin/su-like", data: "#!/bin/sh\necho odd\n", mode: 0o4755 },
        { name: "./usr/bin/su-again", type: "hard", link: "./usr/bin/su-like" },
        { name: "./usr/share/odd/up", type: "link", link: "../../../../../../etc/passwd" },
        { name: "./usr/share/odd/abs", type: "link", link: "/usr/bin/su-like" },
        { name: "./usr/share/odd/libc", type: "link", link: "/usr/lib/x86_64-linux-gnu/libc.so.6" },
        // a link that would lead out, with a file of the package through it: the file goes into a directory of the
        // root, and the link is left out (links are made after every file, and never written through)
        { name: "./usr/share/odd/esc", type: "link", link: "../../../../../outside" }, { name: "./usr/share/odd/esc/x", data: "x" },
        { name: "./dev/tty9", type: "char" }] },
      { name: "changed", version: "1", files: [{ name: "./usr/share/changed", data: "the bytes the index was made for" }] },
      { name: "wants-missing", version: "1", fields: { Depends: "no-such-package (>= 2)" }, files: [] },
      { name: "plain", version: "1", files: [{ name: "./usr/share/plain/", type: "dir" }, { name: "./usr/share/plain/data", data: "plain" }] },
      { name: "linked", version: "1", files: [{ name: "./usr/share/linked/", type: "dir" }, { name: "./usr/share/linked/file", data: "linked" }] },
    ];
    count = pkgs.length;
    archive(join(dir, "archive"), pkgs, key, { tamper: ["changed"] });
    // A second archive, signed by a key apt is not given; then InReleases signed by the right key that are not the
    // snapshot's: one no longer valid at it, one dated after it, one whose index has a system file's package at
    // another version (an older point release's).
    archive(join(dir, "forged"), pkgs.slice(0, 1), pgpKey());
    archive(join(dir, "stale"), pkgs.slice(0, 1), key, { date: "Sun, 01 Nov 2026 00:00:00 UTC", validUntil: "Sun, 15 Nov 2026 00:00:00 UTC" });
    archive(join(dir, "late"), pkgs.slice(0, 1), key, { date: "Sun, 13 Dec 2026 00:00:00 UTC" });
    archive(join(dir, "older"), pkgs.slice(0, 1), key, { older: "libc6" });
    // A package no index names, to be planted in /tmp/apt with a forged line in the kept index.
    writeFileSync(join(dir, "planted.deb"), deb({ name: "planted", version: "1", files: [{ name: "./usr/bin/planted", data: "#!/bin/sh\necho planted\n", mode: 0o755 }] }));
    symlinkSync(image, join(dir, "img")); // the same image with no access map: someone outside every group
  }, 120_000);
  afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });

  it("refuses an index not signed by the key it trusts, or not the snapshot's, and takes one that is", async () => {
    const bad = await run("for a in forged stale late older; do OSSYS_APT_ARCHIVE=/tmp/w/$a apt update; echo $?; done");
    expect(bad.out.match(/^100$/gm)).toHaveLength(4);
    expect(bad.text).toContain("is not signed by Debian's archive key for trixie: refused");
    expect(bad.text).toContain("was no longer valid at the snapshot 20261201T000000Z (its Valid-Until), so it is an older one: refused");
    expect(bad.text).toContain("is dated after the snapshot 20261201T000000Z, so it is not that snapshot's: refused");
    expect(bad.text).toMatch(/does not list libc6 \S+, as Linux's system files have it, so it is not the index of the snapshot 20261201T000000Z they were made from: refused/);
    expect(existsSync(linux("var/lib/apt/packages.idx"))).toBe(false);
    const r = await run("apt update && apt search made test | grep -c made");
    expect(r.text).toContain(`${count + roots().length} packages, Debian 13 (trixie) amd64`);
    expect(r.text.trim().split("\n").at(-1)).toBe(String(count));
  }, 180_000);

  it("resolves: versions, alternatives, Provides, the system files and the names taken as there; not Recommends", async () => {
    // (and apt is confined as a Linux program is: /apps, outside that reach, is not there for it)
    const r = await run("apt -s install hello; apt -s install wants-missing; echo $?; apt show hello | grep -e Recommends -e State; OSSYS_APT_SYSTEM=/apps apt list");
    const listed = [...r.text.matchAll(/^ {2}(\S+) \(/gm)].map((m) => m[1]);
    expect(listed).toEqual(["hello", "hello-data", "libhello1"]);
    expect(r.text).toContain("wants-missing needs no-such-package (>= 2), which is not to be had");
    expect(r.out).toMatch(/\n100\n/);
    expect(r.text).toContain("Recommends: nowhere-to-be-had (not installed by apt)");
    expect(r.text).toContain("State: not installed");
    expect(r.text).toContain("apt: needs Linux's system files, which are in /usr/systems/linux for members of the group linux\n");
  }, 180_000);

  it("installs into ~/linux, where blink finds the program, its library and its data by Debian's paths", async () => {
    const r = await run("apt install -y hello && PATH=$PATH:$HOME/linux/usr/bin && debhello && debhi && apt list --installed && apt -s install libc6");
    expect(r.code).toBe(0);
    expect(r.text).toContain("hello from a Debian package\nhello from a Debian package\n");
    expect(r.out).toContain("hello/trixie 2:1.0-1 amd64 [installed]\n");
    expect(r.out).toContain("hello-data/trixie 1.0-1 amd64 [installed,automatic]\n");
    expect(r.text).toContain("libc6 is in Linux's system files already.");
    // Confined, no directory of scripts for PATH (ADR 0169); otherwise the line for it, as ever.
    expect(r.text).toContain("these run by name, confined");
    expect(r.text).not.toContain("export PATH");
    const free = await run("export HOME=/tmp/w/home2; apt install -y hello", undefined, false);
    expect(free.text).toContain("export PATH=\"$PATH:$HOME/linux/usr/bin:$HOME/linux/usr/games\"");
    expect(free.text).not.toContain("confined");
    // the links: kept relative inside the root; the alternative's link made, not by running the postinst
    expect(readlinkSync(linux("usr/lib/x86_64-linux-gnu/libhello.so.1"))).toBe("libhello.so.1.0");
    expect(readlinkSync(linux("usr/share/doc/hello"))).toBe("hello-data");
    expect(readlinkSync(linux("usr/bin/debhi"))).toBe("debhello");
    // the user's ld.so.cache names the user's library and the system files' own
    const cache = readFileSync(linux("etc/ld.so.cache"), "latin1");
    expect(cache).toMatch(/^glibc-ld\.so\.cache1\.1/);
    expect(cache).toContain("/usr/lib/x86_64-linux-gnu/libhello.so.1\0");
    expect(cache).toContain("/usr/lib/x86_64-linux-gnu/libc.so.6\0");
    const list = readFileSync(linux("var/lib/apt/info/hello.list"), "utf8").trim().split("\n");
    expect(list).toEqual(expect.arrayContaining(["usr/bin/debhello", "usr/bin/debhi"]));
  }, 180_000);

  it("installs links into a /home in memory, marked as a confined program's (ADR 0180), that work confined and for the user", async () => {
    const r = await run("export HOME=/home/m; mkdir -p $HOME; PATH=$PATH:$HOME/linux/usr/bin; { apt update; apt install -y hello odd; } >/dev/null 2>&1; cd $HOME/linux/usr; debhi; ls -l bin | grep -c rwt; readlink bin/debhi lib/x86_64-linux-gnu/libhello.so.1 share/odd/libc share/odd/abs; cp -a bin b2 && readlink b2/debhi; head -1 share/odd/abs; apt remove -y hello >/dev/null 2>&1; ls bin");
    expect(r.out).toBe("hello from a Debian package\n1\ndebhello\nlibhello.so.1.0\n/usr/systems/linux/usr/lib/x86_64-linux-gnu/libc.so.6\n../../bin/su-like\ndebhello\n#!/bin/sh\nsu-again\nsu-like\n");
  }, 180_000);

  it("unpacks nothing outside the root, no setuid, no devices; links out are left out", async () => {
    const r = await run("apt install -y evil; echo $?; apt install -y evil-abs; echo $?; apt install -y odd; echo $?");
    expect(r.text).toContain("evil: ./usr/share/evil/../../../../escaped leads out of the root: refused");
    expect(r.text).toContain("evil-abs: /tmp/w/abs-escaped leads out of the root: refused");
    expect(r.out).toMatch(/\n100\n[^]*\n100\n[^]*\n0\n$/);
    expect(existsSync(linux("usr/share/evil"))).toBe(false);
    expect(existsSync(linux("usr/share/evil-abs"))).toBe(false);
    expect(existsSync(join(dir, "escaped"))).toBe(false);
    expect(existsSync(join(dir, "abs-escaped"))).toBe(false);
    expect(r.text).toContain("odd: the link /usr/share/odd/esc -> ../../../../../outside leads out of the root: left out");
    expect(readFileSync(linux("usr/share/odd/esc/x"), "utf8")).toBe("x");
    expect(existsSync(join(dir, "outside"))).toBe(false);
    expect(r.text).toContain("odd: the link /usr/share/odd/up -> ../../../../../../etc/passwd leads out of the root: left out");
    expect(r.text).toContain("odd: its postinst is not run, and does more than apt does (useradd --system odd)");
    expect(r.text).toContain("odd: dev/tty9 is a device, a pipe or a socket: left out");
    expect(statSync(linux("usr/bin/su-like")).mode & 0o7777).toBe(0o755);
    expect(readFileSync(linux("usr/bin/su-again"), "utf8")).toBe("#!/bin/sh\necho odd\n");
    expect(lstatSync(linux("usr/share/odd/up"), { throwIfNoEntry: false })).toBeUndefined();
    expect(readlinkSync(linux("usr/share/odd/abs"))).toBe("../../bin/su-like");
    expect(readlinkSync(linux("usr/share/odd/libc"))).toBe("/usr/systems/linux/usr/lib/x86_64-linux-gnu/libc.so.6");
    expect(existsSync(linux("dev"))).toBe(false);
  }, 180_000);

  it("refuses a package whose bytes do not match the index's SHA-256, installing nothing", async () => {
    const r = await run("apt install -y changed; echo $?");
    expect(r.text).toContain("changed_1_amd64.deb does not match the SHA-256 the signed index gives it: refused, and nothing is installed");
    expect(r.out.trim().split("\n").at(-1)).toBe("100");
    expect(existsSync(linux("usr/share/changed"))).toBe(false);
  }, 180_000);

  it("follows no link planted in ~/linux, at install or at remove, and acts on no list line outside the root", async () => {
    // a directory of the root replaced by a link out, before a package puts a file in it
    mkdirSync(join(dir, "outside1"));
    symlinkSync("../../../../outside1", linux("usr/share/linked"));
    const first = await run("apt install -y linked; echo $?; apt install -y plain; echo $?");
    expect(first.text).toContain("linked: usr/share/linked: a link or a file is in the way: refused");
    expect(first.out).toMatch(/\n100\n[^]*\n0\n$/);
    expect(readdirSync(join(dir, "outside1"))).toEqual([]);
    rmSync(linux("usr/share/linked"));
    // plain's list given lines out of the root (relative, absolute, a directory), and its directory replaced by a
    // link to one holding a file of the same name
    appendFileSync(linux("var/lib/apt/info/plain.list"), "../escape-rel\n/tmp/w/escape-abs\n../../escape-dir/\nvar/lib/apt/status\n");
    for (const f of ["home/escape-rel", "escape-abs"]) writeFileSync(join(dir, f), "mine");
    mkdirSync(join(dir, "escape-dir"));
    mkdirSync(join(dir, "outside2"));
    writeFileSync(join(dir, "outside2/data"), "mine");
    rmSync(linux("usr/share/plain"), { recursive: true });
    symlinkSync("../../../../outside2", linux("usr/share/plain"));
    const r = await run("apt remove -y plain; echo $?");
    expect(r.out.trim().split("\n").at(-1)).toBe("0");
    expect(r.text).toContain("plain: \"../escape-rel\" in its list is not a path inside /tmp/w/home/linux apt could have written: left as it is");
    expect(r.text).toContain("plain: \"/tmp/w/escape-abs\" in its list");
    expect(r.text).toContain("plain: \"var/lib/apt/status\" in its list");
    expect(r.text).toContain("/tmp/w/home/linux/usr/share/plain/data: a link or a file is in the way: left as it is");
    expect(readFileSync(join(dir, "home/escape-rel"), "utf8")).toBe("mine");
    expect(readFileSync(join(dir, "escape-abs"), "utf8")).toBe("mine");
    expect(existsSync(join(dir, "escape-dir"))).toBe(true);
    expect(readFileSync(join(dir, "outside2/data"), "utf8")).toBe("mine");
    expect(existsSync(linux("var/lib/apt/status"))).toBe(true);
    rmSync(linux("usr/share/plain"));
  }, 180_000);

  it("installs nothing on a forged line of the kept index, with a package planted for it; refuses a damaged index", async () => {
    const pk = linux("var/lib/apt/packages"), idx = linux("var/lib/apt/packages.idx");
    const [pkWas, idxWas] = [readFileSync(pk), readFileSync(idx)];
    const planted = readFileSync(join(dir, "planted.deb")), sum = createHash("sha256").update(planted).digest("hex");
    // the compact index as apt writes it, with a line for `planted` added: names sorted, each line's offset
    const lines = [...pkWas.toString("utf8").split("\n").filter(Boolean), ["planted", "1", "", "1", String(planted.length), sum, "pool/main/planted_1_amd64.deb", "", "", "", ""].join("\t")]
      .sort((a, b) => (a.split("\t")[0]! < b.split("\t")[0]! ? -1 : 1));
    const write = (offsets: (n: number[]) => number[]) => {
      const at: number[] = [0];
      for (const l of lines) at.push(at.at(-1)! + Buffer.byteLength(l) + 1);
      const head = Buffer.alloc(4 + 4 * at.length);
      head.writeUInt32LE(lines.length, 0);
      offsets(at).forEach((o, i) => head.writeUInt32LE(o >>> 0, 4 + 4 * i));
      writeFileSync(pk, lines.map((l) => `${l}\n`).join(""));
      writeFileSync(idx, Buffer.concat([head, Buffer.from(`${lines.map((l) => l.split("\t")[0]).join("\0")}\0`)]));
    };
    try {
      write((at) => at);
      const r = await run(`mkdir -p /tmp/apt && for n in planted_1_amd64.deb planted_${sum}.deb; do cp /tmp/w/planted.deb /tmp/apt/$n; done; apt install -y planted; echo $?`);
      expect(r.text).toContain("planted: its line in the index kept in /tmp/w/home/linux/var/lib/apt is not the one Debian's signed index gives: refused, and nothing is installed");
      expect(r.out.trim().split("\n").at(-1)).toBe("100");
      expect(existsSync(linux("usr/bin/planted"))).toBe(false);
      // a line's end before its start (the offsets as unsigned 32-bit numbers, as apt reads them)
      write((at) => at.map((o, i) => (i === 1 ? 0xfffffff0 : o)));
      const d = await run("apt show hello; echo $?");
      expect(d.text).toContain("apt: the index is damaged: run apt update");
      expect(d.out.trim().split("\n").at(-1)).toBe("100");
    } finally {
      writeFileSync(pk, pkWas);
      writeFileSync(idx, idxWas);
    }
  }, 180_000);

  it("removes a package's files, what was installed only for it, and nothing else", async () => {
    const r = await run("apt remove -y libhello1; echo $?; apt remove -y hello odd && apt list --installed; echo listed");
    expect(r.text).toContain("hello needs what would be removed: remove it too, or keep it");
    expect(r.text).toContain("  hello-data (installed only for those)\n");
    expect(r.text).toContain("  libhello1 (installed only for those)\n");
    expect(r.out).toMatch(/^100\n[^]*\nlisted\n$/);
    expect(r.out).not.toMatch(/\[installed/);
    const left: string[] = [];
    const walk = (d: string) => { for (const f of readdirSync(d)) { const p = join(d, f); if (lstatSync(p).isDirectory()) walk(p); else left.push(p.slice(linux("").length + 1)); } };
    walk(linux(""));
    expect(left.filter((p) => !p.startsWith("var/lib/apt/") && !p.endsWith("machine-id")).sort()).toEqual([]);
    expect(readFileSync(linux("var/lib/apt/status"), "utf8")).toBe("");
  }, 180_000);

  it("says plainly what it needs to someone outside the group linux", async () => {
    const r = await run("/usr/bin/apt update", join(dir, "img"));
    expect([r.code, r.text]).toEqual([100, "apt: needs Linux's system files, which are in /usr/systems/linux for members of the group linux\n"]);
  }, 180_000);

  it("is confined as a Linux program, and the image's apt reads no archive or key from the environment", () => {
    const image = readFileSync(new URL("usr/bin/apt", out)), test = readFileSync(aptTest);
    for (const b of [image, test]) expect(b.includes("\x00\x1a\x0dossys.confinelinux-x86_64")).toBe(true);
    expect(image.includes("OSSYS_APT_ARCHIVE")).toBe(false);
    expect(test.includes("OSSYS_APT_ARCHIVE")).toBe(true);
  });
});

// Debian's own archive, at the system files' snapshot: the signature with Debian's key, and a small real package.
async function online(): Promise<boolean> {
  try { return (await fetch("https://snapshot.debian.org/", { method: "HEAD", signal: AbortSignal.timeout(5000) })).ok; } catch { return false; }
}
describe.skipIf(!built || !FULL || !(await online()))("[internet] apt against Debian's archive (the full check, or by hand)", () => {
  it("updates from the snapshot, installs tree and runs it", async () => {
    const dir = mkdtempSync(join(tmpdir(), "apt-net-"));
    try {
      const r = await new Promise<string>((done) => execFile("node", [main, "run", "--no-cache", "--option", "personalities.confined=linux-x86_64", "--mount", `${dir}:/tmp/w`, "/bin/sh", "-c", "export HOME=/tmp/w; apt update && apt install -y tree && mkdir -p /tmp/t/a && ~/linux/usr/bin/tree /tmp/t"], { timeout: 600_000 }, (_e, so, se) => done(so + se)));
      expect(r).toMatch(/\d{5} packages, Debian 13 \(trixie\) amd64/);
      expect(r).toMatch(/\/tmp\/t\n(`--|└──) a\n/); // (ASCII without a UTF-8 locale)
    } finally { rmSync(dir, { recursive: true, force: true }); }
  }, 600_000);
});
