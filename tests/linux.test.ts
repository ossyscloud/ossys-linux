// Linux's system files (ports/linux-root): the root as staged (the loader by Debian's merged-/usr path, ld.so.cache,
// each package's copyright and the list of sources), and x86-64 programs dynamically linked with glibc, built here by
// the build machine's gcc and g++ (never kept), run by blink on the whole stack in Node (the `ossys` command): as a
// member of the group linux (the command makes its user a member of every group the image's access map names), a C
// program using libm, zlib and the C.UTF-8 locale, and a C++ one with iostream, an exception and threads; as someone
// outside the group (the same image with no access map beside it), the plain line saying what is missing, while a
// static program runs as before. Skipped without gcc and g++, blink, the staged root, or an image built with it
// (pnpm ports linux-root, then pnpm image).
import { execFile, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { out, root } from "@ossys/test-kit";

const staged = new URL(".cache/ports/systems/linux/", root).pathname;
const image = new URL(".cache/img/", root).pathname;
const access = new URL(".cache/img-access.json", root).pathname;
const main = new URL("packages/cli/src/main.ts", root).pathname;
const have = (cmd: string) => spawnSync(cmd, ["--version"]).status === 0;
const built = existsSync(join(staged, "usr/share/doc/PACKAGES")) && existsSync(new URL("usr/bin/blink", out));
const inImage = built && existsSync(access) && readFileSync(access, "utf8").includes('"linux"');

const C = `#include <locale.h>
#include <math.h>
#include <stdio.h>
#ifdef STATIC
const char *zlibVersion(void) { return "none"; }
#else
const char *zlibVersion(void);
#endif
int main(int argc, char **argv) {
  const char *l = setlocale(LC_ALL, "C.UTF-8");
  printf("C: sqrt %.4f, zlib %s, locale %s\\n", sqrt(argc + 1.0), zlibVersion(), l ? l : "none");
  return 0;
}
`;
const CXX = `#include <atomic>
#include <iostream>
#include <stdexcept>
#include <thread>
#include <vector>
int main() {
  std::atomic<int> sum{0};
  std::vector<std::thread> ts;
  for (int i = 1; i <= 4; i++) ts.emplace_back([&sum, i] { sum += i; });
  for (auto &t : ts) t.join();
  try { throw std::runtime_error("caught"); } catch (const std::exception &e) { std::cout << "C++: " << e.what() << ", threads " << sum << std::endl; }
}
`;

describe.skipIf(!built)("the staged root", () => {
  it("has the loader where glibc's programs name it, the cache, each package's licence and its source", () => {
    const lock = readFileSync(new URL("../ports/linux-root/packages.lock", import.meta.url), "utf8");
    const names = lock.split("\n").filter((l) => l && !l.startsWith("#") && !l.startsWith("snapshot")).map((l) => l.split(" ")[0]!);
    expect(readFileSync(join(staged, "lib64/ld-linux-x86-64.so.2")).subarray(0, 4)).toEqual(Buffer.from("\x7fELF", "latin1"));
    expect(readFileSync(join(staged, "etc/ld.so.cache")).toString("latin1")).toMatch(/^glibc-ld\.so\.cache1\.1[^]*\/usr\/lib\/x86_64-linux-gnu\/libc\.so\.6\0/);
    const list = readFileSync(join(staged, "usr/share/doc/PACKAGES"), "utf8");
    for (const n of names) {
      expect(existsSync(join(staged, "usr/share/doc", n, "copyright")), n).toBe(true);
      expect(list).toMatch(new RegExp(`^${n.replace(/[+.]/g, "\\$&")} \\S+  source: \\S+ \\S+  https://snapshot\\.debian\\.org/archive/debian/\\d{8}T\\d{6}Z/pool/\\S+\\.dsc$`, "m"));
    }
  });
});

describe.skipIf(!inImage || !have("gcc") || !have("g++"))("x86-64 programs linked with glibc, on the whole stack", () => {
  let dir = "";
  const run = (args: string[], img?: string): Promise<{ code: number; text: string }> =>
    new Promise((done) => {
      execFile("node", [main, "run", "--no-cache", ...(img ? ["--image", img] : []), "--mount", `${dir}:/x86`, ...args], { timeout: 120_000 }, (e, stdout, stderr) =>
        done({ code: e ? (typeof e.code === "number" ? e.code : -1) : 0, text: stdout + stderr }));
    });

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), "linux-root-"));
    writeFileSync(join(dir, "c.c"), C);
    writeFileSync(join(dir, "cxx.cc"), CXX);
    for (const [cc, args] of [["gcc", ["-O2", "-o", "c", "c.c", "-lm", "-l:libz.so.1"]], ["g++", ["-O2", "-pthread", "-o", "cxx", "cxx.cc"]], ["gcc", ["-O2", "-static", "-DSTATIC", "-o", "static", "c.c", "-lm"]]] as const) {
      const r = spawnSync(cc, [...args], { cwd: dir, encoding: "utf8" });
      if (r.status !== 0) throw new Error(r.stderr);
    }
    // Someone outside every group: the same image, with no access map beside it.
    symlinkSync(image, join(dir, "img"));
  }, 60_000);
  afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });

  it("runs a C program and a C++ one as a member of the group linux, by blink and by their own paths", async () => {
    expect(await run(["/usr/bin/blink", "/x86/c"])).toEqual({ code: 0, text: "C: sqrt 1.4142, zlib 1.3.1, locale C.UTF-8\n" });
    expect(await run(["/bin/sh", "-c", "cd /x86 && ./cxx"])).toEqual({ code: 0, text: "C++: caught, threads 10\n" });
  }, 120_000);

  it("is not there for someone outside the group: a program started by its path says whose it is, and blink says plainly what is missing", async () => {
    // (The personality is the group's members' alone: by its own path a program is refused, static or not.)
    expect(await run(["/x86/cxx"], join(dir, "img"))).toEqual({ code: 126, text: "/x86/cxx: Linux x86-64 programs are for members of the group linux\n" });
    expect(await run(["/x86/static"], join(dir, "img"))).toEqual({ code: 126, text: "/x86/static: Linux x86-64 programs are for members of the group linux\n" });
    expect(await run(["/usr/bin/blink", "/x86/cxx"], join(dir, "img"))).toEqual({ code: 127, text: "/x86/cxx: needs Linux's system files, which are in /usr/systems/linux for members of the group linux\n" });
    // (Blink itself is an ordinary program. Its setlocale finds no C.UTF-8 without the root: glibc reads locales from files.)
    expect(await run(["/usr/bin/blink", "/x86/static"], join(dir, "img"))).toEqual({ code: 0, text: "C: sqrt 1.4142, zlib none, locale none\n" });
  }, 120_000);
});
