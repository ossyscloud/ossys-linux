// Shared memory between Linux programs (ADR 0109), on the whole stack in Node: shm.c, built by the root's own gcc
// inside OSSys and run by Blink through the personality. Within one confinement tree (a program and those it starts):
// a million increments under a process-shared mutex from two processes, a sem_t ping-pong, a System V segment between
// parent and child and found afresh by key and by id by a program it starts, shm_open with two mappers and a program
// it starts, a futex wake across processes, a MAP_SHARED file written back. Between trees (each program started from
// OSSys's own bash is a tree of its own): another tree finds none of the first's by key, id or name and its ipcs lists
// none of them, and an OSSys program finds none either. And the memory: 2 MiB shared by a program and its child counted
// once, and all of it given back when both are killed. Skipped without an image built with the root.
import { execFile } from "node:child_process";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { root } from "@ossys/test-kit";

const access = new URL(".cache/img-access.json", root).pathname;
const main = new URL("packages/cli/src/main.ts", root).pathname;
const inImage = existsSync(access) && readFileSync(access, "utf8").includes('"linux"');

/** One stack, OSSys's bash running `script` in the test's directory (at /tmp/x86) with the root's programs on PATH. */
const inRoot = (dir: string, script: string): Promise<{ code: number; text: string }> =>
  new Promise((done) => {
    execFile("node", [main, "run", "--no-cache", "--option", "personalities.confined=linux-x86_64", "--mount", `${dir}:/tmp/x86`, "/bin/bash", "-c", `export PATH=/bin:/usr/bin:/usr/systems/linux/usr/bin; cd /tmp/x86 && ${script}`],
      { timeout: 600_000 }, (e, stdout, stderr) => done({ code: e ? (typeof e.code === "number" ? e.code : -1) : 0, text: stdout + stderr }));
  });

/** Waits (in bash) until the file holds a line beginning so. */
const until = (file: string, start: string) => `for i in $(seq 300); do grep -q '^${start}' ${file} 2>/dev/null && break; sleep 0.2; done`;
/** (Each test builds the program if none before it did.) */
const BUILD = "[ -x shm ] || gcc -O2 -pthread -o shm shm.c";
const AREA = `area() { python -c "import ossys; print(sum(a['bytes'] for a in ossys.lookup('ossys:kernel/modules@0.7').areas() if a['name'] == 'Shared regions'))"; }`;

describe.skipIf(!inImage)("shared memory between Linux programs", () => {
  let dir = "";
  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), "linux-shm-"));
    copyFileSync(new URL("shm.c", import.meta.url), join(dir, "shm.c"));
  });
  afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });

  it("works between the processes of one tree: a mutex, a semaphore, System V, shm_open, a futex, a file", async () => {
    const r = await inRoot(dir, `${BUILD} && ./shm all`);
    expect(r).toEqual({ code: 0, text: [
      "counter 1000000", "ping-pong 1000", "System V with a child: 42 7, 10000 bytes, 1 attached", "key: 42", "attach: 42", "removed: Invalid argument",
      "shm_open, two mappers: 1234 5678", "open: 1234", "unlinked: No such file or directory", "futex: woke 1, the child saw 9", "file after msync: aaaaXYZaaaaaaaaa", ""].join("\n") });
  }, 600_000);

  it("is not there for another tree, nor for an OSSys program", async () => {
    const r = await inRoot(dir, [BUILD,
      "./shm hold > held &", until("held", "ipcs"), "cat held", "./shm attach $(sed -n 's/^held //p' held)", "./shm key 0x5ee", "./shm open /ossys-held", "./shm ipcs",
      `python -c "import ossys; r = ossys.lookup('ossys:sync/regions@0.6'); print('OSSys:', r.shm_list(), end=' ')\ntry: r.shm_get(0x5ee, 0, 0)\nexcept Exception as e: print(e)"`,
      "kill $!"].join("\n"));
    const id = /^held (\d+)$/m.exec(r.text)?.[1];
    expect(r.text).toBe([`held ${id}`, `ipcs: 1 segment(s), key 0x5ee 4096 bytes`, "shmat: Invalid argument", "shmget: No such file or directory", "shm_open: No such file or directory",
      "ipcs: 0 segment(s)", "OSSys: [] shm_get: not-found", ""].join("\n"));
  }, 600_000);

  it("counts what two processes share once, and gives it all back when they are killed", async () => {
    const r = await inRoot(dir, [BUILD, AREA, "b=$(area)", "./shm leak > leak &", until("leak", "pids"), "d=$(area)", "kill -9 $(sed -n 's/^pids //p' leak)", "sleep 1", "a=$(area)",
      "echo $((d - b)) $((a - b))"].join("\n"));
    // (bash says the leak was killed too.)
    const [during, after] = (/^(\d+) (\d+)$/m.exec(r.text) ?? []).slice(1).map(Number);
    expect(during, r.text).toBeGreaterThanOrEqual(2 << 20);
    expect(during, r.text).toBeLessThan((2 << 20) + 4096);
    expect(after, r.text).toBeLessThan(4096);
  }, 600_000);
});
