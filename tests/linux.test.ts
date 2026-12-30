// Linux's system files (ports/linux-root): the root as staged (the loader by Debian's merged-/usr path, ld.so.cache,
// each package's copyright and the list of sources), and x86-64 programs dynamically linked with glibc, built here by
// the build machine's gcc and g++ (never kept), run by blink on the whole stack in Node (the `ossys` command): as a
// member of the group linux (the command makes its user a member of every group the image's access map names), a C
// program using libm, zlib and the C.UTF-8 locale, and a C++ one with iostream, an exception and threads; as someone
// outside the group (the same image with no access map beside it), the plain line saying what is missing, while a
// static program runs as before; and a Linux program held to the personality's reach (files, programs, processes and
// sockets outside it not there for it). Skipped without gcc and g++, blink, the staged root, or an image built with it
// (pnpm ports linux-root, then pnpm image). Then the programs the root carries, run from the image: man, htop in a
// pseudo-terminal, gcc compiling and linking a C program, strace of a Linux program and of a child it forks, gdb stepping through one; and an Xlib and Xft client built by the root's own gcc,
// run in a whole stack with the Wimp against Xossys (xstart), its window's pixels read back as the page would show them.
import { execFile, execFileSync, spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { bootStack, out, root, surfaceOf, type Stack } from "@ossys/test-kit";
import { filesOf, page, systemFiles, wait } from "@ossys/test-kit/checkpoint";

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
// What a Linux program tries, each argument an operation on a path or a pid: r read, w write, x start (its exit status, or
// 100 and errno), k signal 0, c connect to a Unix socket, s a shell command (system(): OSSys's /bin/sh, its status).
// Each prints its result, a negated errno where it failed.
const PROBE = `#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
int main(int argc, char **argv) {
  setvbuf(stdout, 0, _IONBF, 0);
  for (int i = 1; i < argc; i++) {
    const char *a = argv[i] + 2; int r = 0, fd;
    switch (argv[i][0]) {
    case 'r': case 'w': fd = open(a, argv[i][0] == 'r' ? O_RDONLY : O_WRONLY | O_CREAT | O_TRUNC, 0644); r = fd < 0 ? -errno : close(fd); break;
    case 'x': { pid_t p = fork(); if (!p) { execl(a, a, (char *)0); _exit(100 + errno); } int st; waitpid(p, &st, 0); r = WEXITSTATUS(st); break; }
    case 'k': r = kill(atoi(a), 0) < 0 ? -errno : 0; break;
    case 's': r = WEXITSTATUS(system(a)); break;
    case 'c': { struct sockaddr_un u = { .sun_family = AF_UNIX }; strcpy(u.sun_path, a); fd = socket(AF_UNIX, SOCK_STREAM, 0); r = connect(fd, (struct sockaddr *)&u, sizeof u) < 0 ? -errno : 0; close(fd); break; }
    }
    printf("%c %s %d\\n", argv[i][0], a, r);
  }
  return 0;
}
`;

describe.skipIf(!inImage || !have("gcc") || !have("g++"))("x86-64 programs linked with glibc, on the whole stack", () => {
  let dir = "";
  // (`confine`: as the user who chose to confine Linux programs, Configure ▸ System (ADR 0138); they are not, by default.)
  const run = (args: string[], img?: string, confine = true): Promise<{ code: number; text: string }> =>
    new Promise((done) => {
      execFile("node", [main, "run", "--no-cache", ...(img ? ["--image", img] : []), ...(confine ? ["--option", "personalities.confined=linux-x86_64"] : []), "--mount", `${dir}:/tmp/x86`, ...args], { timeout: 120_000 }, (e, stdout, stderr) =>
        done({ code: e ? (typeof e.code === "number" ? e.code : -1) : 0, text: stdout + stderr }));
    });

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), "linux-root-"));
    writeFileSync(join(dir, "c.c"), C);
    writeFileSync(join(dir, "cxx.cc"), CXX);
    writeFileSync(join(dir, "probe.c"), PROBE);
    for (const [cc, args] of [["gcc", ["-O1", "-static", "-o", "probe", "probe.c"]], ["gcc", ["-O2", "-o", "c", "c.c", "-lm", "-l:libz.so.1"]], ["g++", ["-O2", "-pthread", "-o", "cxx", "cxx.cc"]], ["gcc", ["-O2", "-static", "-DSTATIC", "-o", "static", "c.c", "-lm"]]] as const) {
      const r = spawnSync(cc, [...args], { cwd: dir, encoding: "utf8" });
      if (r.status !== 0) throw new Error(r.stderr);
    }
    // Someone outside every group: the same image, with no access map beside it.
    symlinkSync(image, join(dir, "img"));
  }, 60_000);
  afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });

  it("runs a C program and a C++ one as a member of the group linux, by blink and by their own paths", async () => {
    expect(await run(["/usr/bin/blink", "/tmp/x86/c"])).toEqual({ code: 0, text: "C: sqrt 1.4142, zlib 1.3.1, locale C.UTF-8\n" });
    expect(await run(["/bin/sh", "-c", "cd /tmp/x86 && ./cxx"])).toEqual({ code: 0, text: "C++: caught, threads 10\n" });
  }, 120_000);

  it("is not there for someone outside the group: a program started by its path says whose it is, and blink says plainly what is missing", async () => {
    // (The personality is the group's members' alone: by its own path a program is refused, static or not.)
    expect(await run(["/tmp/x86/cxx"], join(dir, "img"))).toEqual({ code: 126, text: "/tmp/x86/cxx: Linux x86-64 programs are for members of the group linux\n" });
    expect(await run(["/tmp/x86/static"], join(dir, "img"))).toEqual({ code: 126, text: "/tmp/x86/static: Linux x86-64 programs are for members of the group linux\n" });
    expect(await run(["/usr/bin/blink", "/tmp/x86/cxx"], join(dir, "img"))).toEqual({ code: 127, text: "/tmp/x86/cxx: needs Linux's system files, which are in /usr/systems/linux for members of the group linux\n" });
    // (Blink itself runs for anyone, held to the personality's reach (program-for-all). Its setlocale finds no C.UTF-8 without the root: glibc reads locales from files.)
    expect(await run(["/usr/bin/blink", "/tmp/x86/static"], join(dir, "img"))).toEqual({ code: 0, text: "C: sqrt 1.4142, zlib none, locale none\n" });
  }, 120_000);

  it("keeps the group's files from someone outside it with Linux programs not confined: by OSSys's own programs and a Linux one, by any route", async () => {
    // (The filing system keeps them, not confinement (ADR 0089, 0138): a member reads them; to anyone else they are not
    // there, read, listed, started, through a link or /proc, or copied. The probe: r read, x start, s a shell command.)
    const routes = ["cat /usr/systems/linux/etc/ld.so.cache", "ls /usr/systems/linux", "ln -s /usr/systems/linux/etc /tmp/l && cat /tmp/l/ld.so.cache",
      "cp -r /usr/systems/linux /tmp/c", "cat /proc/self/root/usr/systems/linux/etc/ld.so.cache", "/usr/systems/linux/usr/bin/true"].map((c, i) => `${c} >/dev/null 2>&1 && echo leak ${i}`).join("; ");
    const member = await run(["/bin/bash", "-c", "ls /usr/systems; head -c 0 /usr/systems/linux/etc/ld.so.cache && echo member reads"], undefined, false);
    expect(member).toEqual({ code: 0, text: expect.stringMatching(/linux[^]*\nmember reads\n$/) });
    const native = await run(["/bin/bash", "-c", `${routes}; ls /usr/systems 2>/dev/null; echo done`], join(dir, "img"), false);
    expect(native.text).not.toMatch(/leak|linux/);
    expect(native.text).toMatch(/done\n$/);
    const linux = await run(["/usr/bin/blink", "/tmp/x86/probe", "r:/usr/systems/linux/etc/ld.so.cache", "r:/proc/self/root/usr/systems/linux/etc/ld.so.cache", "x:/usr/systems/linux/usr/bin/true"], join(dir, "img"), false);
    expect(linux).toEqual({ code: 0, text: "r /usr/systems/linux/etc/ld.so.cache -2\nr /proc/self/root/usr/systems/linux/etc/ld.so.cache -2\nx /usr/systems/linux/usr/bin/true 102\n" });
  }, 180_000);

  it("is held to its personality's reach: files, programs, processes and sockets outside it are not there for it", async () => {
    // (Started by bash, which stays unconfined: OSSys's own files, a program of OSSys's copied where Linux's may see it, a
    // listener of OSSys's own Python outside the X display's directory.)
    const listen = `/bin/python -c 'import socket, time; s = socket.socket(socket.AF_UNIX); s.bind("/tmp/n.sock"); s.listen(); time.sleep(60)' &`;
    const r = await run(["/bin/bash", "-c", `cp /bin/true /tmp/x86/native; mkdir -p '/home/!Boot'; echo '{}' > '/home/!Boot/Boot.json'; ${listen} until [ -S /tmp/n.sock ]; do sleep 0.1; done
      /tmp/x86/probe r:/etc/motd r:/apps/Utilities w:'/home/!Boot/Boot.json' w:/home/mine r:/usr/systems/linux/etc/ld.so.cache x:/tmp/x86/native k:$$ c:/tmp/n.sock; kill %1; head -c 0 /etc/motd && echo bash reads`]);
    // (ENOENT, EROFS, EACCES as 100 + 13, ESRCH, ECONNREFUSED; bash's pid is anything above 1.)
    expect(r.code).toBe(0);
    expect(r.text).toMatch(/^r \/etc\/motd -2\nr \/apps\/Utilities -2\nw \/home\/!Boot\/Boot\.json -30\nw \/home\/mine 0\nr \/usr\/systems\/linux\/etc\/ld\.so\.cache 0\nx \/tmp\/x86\/native 113\nk [2-9]\d* -3\nc \/tmp\/n\.sock -111\nbash reads\n$/);
  }, 120_000);

  it("has a home of its own, ~/linux/home, where confined, and the user's as ever where not; bash runs a script in ~/linux by name only there (ADR 0169)", async () => {
    // (Not confined: HOME, the dot-names there and an unknown name are as they were before any of it, and nothing is made.)
    const script = `mkdir -p ~/linux/usr/bin; printf '#!/bin/sh\necho "script $1"; cat /etc/motd >/dev/null 2>&1 && echo reaches motd; exit 3\n' > ~/linux/usr/bin/debscript; chmod 755 ~/linux/usr/bin/debscript
      /tmp/x86/probe 's:echo $HOME; echo x > ~/.proberc && echo written' w:/home/.toprc; ls -d ~/linux/home ~/.proberc 2>/dev/null
      printf 'debscript one; echo status $?\nnosuchname; echo status $?\nexit\n' | bash -i 2>&1 | grep -Ev '^bash-|job control|process group|^exit'; echo done`;
    const s = "s echo $HOME; echo x > ~/.proberc && echo written 0";
    expect((await run(["/bin/bash", "-c", script])).text.split("\n").filter(Boolean)).toEqual(["/home/linux/home", "written", s, "w /home/.toprc -30", "/home/linux/home", "script one", "status 3", "bash: nosuchname: command not found", "status 127", "done"]);
    expect((await run(["/bin/bash", "-c", script], undefined, false)).text.split("\n").filter(Boolean)).toEqual(["/home", "written", s, "w /home/.toprc 0", "/home/.proberc", "bash: debscript: command not found", "status 127", "bash: nosuchname: command not found", "status 127", "done"]);
  }, 180_000);

  it("starts OSSys's own programs in /bin and /usr/bin, which are held to the same reach as the Linux program that started them", async () => {
    // (A Linux program's shell commands: OSSys's sh, sed, cat, ls, env and kill, each started confined as linux-x86_64. They
    // see what the Linux program sees and no more: not /etc/motd or /apps, not the bash outside, not a program elsewhere.
    // vim finds its runtime files (without them "syntax on" fails), and git makes a repository with OSSys's settings
    // (/etc/gitconfig: the branch main, no template directory, so no warning that the templates are missing).)
    const r = await run(["/bin/bash", "-c", `cp /bin/true /tmp/x86/native; /tmp/x86/probe 's:echo hi | sed s/hi/ho/' 's:/usr/bin/env -i /bin/ls /' 's:cat /etc/motd 2>/dev/null' \
      's:ls /apps 2>/dev/null' 's:head -c 0 /usr/systems/linux/etc/ld.so.cache' "s:kill -0 $$ 2>/dev/null" 's:/tmp/x86/native 2>/dev/null' \
      's:vim -es -c "syntax on" -c q' 's:git init -q /tmp/x86/g && git -C /tmp/x86/g symbolic-ref HEAD'; head -c 0 /etc/motd && echo bash reads`]);
    expect(r.code).toBe(0);
    expect(r.text).toMatch(new RegExp(`^${["ho", "s echo hi \\| sed s/hi/ho/ 0", "bin", "dev", "etc", "home", "proc", "tmp", "usr", "s /usr/bin/env -i /bin/ls / 0", "s cat /etc/motd 2>/dev/null 1",
      "s ls /apps 2>/dev/null 2", "s head -c 0 /usr/systems/linux/etc/ld\\.so\\.cache 0", "s kill -0 [2-9]\\d* 2>/dev/null 1", "s /tmp/x86/native 2>/dev/null 126",
      's vim -es -c "syntax on" -c q 0', "refs/heads/main", "s git init -q /tmp/x86/g && git -C /tmp/x86/g symbolic-ref HEAD 0", "bash reads\n"].join("\n")}$`));
  }, 120_000);
});

/** `ossys run` of the image as built, with `dir` at /tmp/x86 and the root's programs on PATH after OSSys's own. */
const inRoot = (dir: string, script: string, timeout = 300_000): Promise<{ code: number; text: string; ms: number }> =>
  new Promise((done) => {
    const t = Date.now();
    execFile("node", [main, "run", "--no-cache", "--mount", `${dir}:/tmp/x86`, "/bin/bash", "-c", `export PATH=/bin:/usr/bin:/usr/systems/linux/usr/bin; cd /tmp/x86 && ${script}`],
      { timeout }, (e, stdout, stderr) => done({ code: e ? (typeof e.code === "number" ? e.code : -1) : 0, text: stdout + stderr, ms: Date.now() - t }));
  });

// (A program in a pseudo-terminal, given q (or $KEY) once it has drawn what `until` names: what it wrote, and how it ended.)
const DRIVE = `import os, pty, select, sys, time
pid, fd = pty.fork()
if pid == 0:
    os.environ["TERM"] = "xterm"
    os.execv(sys.argv[2], sys.argv[2:])
out, t, sent = b"", time.time(), False
while time.time() - t < 60:
    if select.select([fd], [], [], 0.2)[0]:
        try: b = os.read(fd, 65536)
        except OSError: break
        if not b: break
        out += b
    if not sent and sys.argv[1].encode() in out:
        time.sleep(0.5); os.write(fd, os.environ.get("KEY", "q").encode()); sent = True
print("drew" if sent else "did not draw", "ended", os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
`;

// An X Toolkit program built against the root's headers: one function of each library taken, so that each must link.
const XAW = `#include <stdio.h>
#include <X11/Xlib.h>
#include <X11/Intrinsic.h>
#include <X11/StringDefs.h>
#include <X11/Xaw/Label.h>
#include <X11/Xaw/XawInit.h>
#include <X11/Xmu/Atoms.h>
#include <X11/extensions/shape.h>
void *used[] = { (void *)XawInitializeWidgetSet, (void *)XmuInternAtom, (void *)XShapeQueryExtension, (void *)XtToolkitInitialize, (void *)XOpenDisplay };
int main(void) {
  int n = 0;
  for (unsigned i = 0; i < sizeof used / sizeof *used; i++) n += used[i] != 0;
  printf("Xlib %d, Xt %d, %s linked, %s\\n", XlibSpecificationRelease, XtSpecificationRelease, n == 5 ? "all" : "not all", XOpenDisplay(NULL) ? "a display" : "no display");
  return labelWidgetClass == 0;
}
`;

// Is a child stopped by SIGTSTP? A child made by glibc's fork (which blocks every signal for a moment), a program that
// child starts, and a child that has the signal blocked, which stops once it unblocks it; a line each. With "tty", a
// child in the terminal's foreground group with its parent, which ignores the signal: 0 if the terminal's stops it.
const STOP = `#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
static int stopped(pid_t pid, int ms) {
  for (int st, i = 0; i < ms / 20; i++) {
    if (waitpid(pid, &st, WNOHANG | WUNTRACED) == pid) return WIFSTOPPED(st) ? WSTOPSIG(st) : -1;
    usleep(20000);
  }
  return 0;
}
static int one(const char *self, int mode) {
  int p[2], q[2], s = 0, st;
  char c, fd[12];
  sigset_t tstp;
  if (pipe(p) || pipe(q)) return 0;
  sigemptyset(&tstp), sigaddset(&tstp, SIGTSTP);
  pid_t pid = fork();
  if (!pid) {
    if (mode != 't') setpgid(0, 0);
    if (mode == 'b') sigprocmask(SIG_BLOCK, &tstp, 0);
    if (mode == 'e') snprintf(fd, sizeof fd, "%d", p[1]), execl(self, self, "idle", fd, (char *)0);
    if (write(p[1], "r", 1) && mode == 'b' && read(q[0], &c, 1)) sigprocmask(SIG_UNBLOCK, &tstp, 0);
    for (;;) pause();
  }
  if (read(p[0], &c, 1) && mode == 't') {
    signal(SIGTSTP, SIG_IGN);
    puts("ready");
    s = stopped(pid, 20000);
  } else {
    usleep(100000);
    kill(pid, SIGTSTP);
    if (mode == 'b') printf("blocked: %s, ", stopped(pid, 500) ? "stopped" : "not stopped"), s = write(q[1], "u", 1);
    s = stopped(pid, 5000);
    printf("%s: %s", mode == 'f' ? "a child" : mode == 'e' ? "a program it starts" : "unblocked", s == SIGTSTP ? "stopped by SIGTSTP" : "not stopped");
    kill(pid, SIGCONT);
    int cont = 0;
    for (int i = 0; s == SIGTSTP && !cont && i < 250; i++) {
      if (!(cont = waitpid(pid, &st, WNOHANG | WCONTINUED) == pid && WIFCONTINUED(st))) usleep(20000);
    }
    puts(cont ? ", continued" : "");
  }
  kill(pid, SIGKILL);
  waitpid(pid, &st, 0);
  close(p[0]), close(p[1]), close(q[0]), close(q[1]);
  return s == SIGTSTP;
}
int main(int argc, char **argv) {
  setvbuf(stdout, 0, _IOLBF, 0);
  if (argc > 2 && !strcmp(argv[1], "idle")) {
    if (write(atoi(argv[2]), "r", 1)) for (;;) pause();
  }
  if (argc > 1) return !one(argv[0], 't');
  for (const char *m = "feb"; *m; m++) one(argv[0], *m);
  return 0;
}
`;

// What strace is given: a program that writes, and a child it forks that writes and ends with 3.
const TRACED = `#include <sys/wait.h>
#include <unistd.h>
int main(int argc, char **argv) {
  int st;
  if (argc > 1) return sleep(3) != 0;
  if (write(1, "hello\\n", 6) != 6) return 1;
  pid_t pid = fork();
  if (!pid) _exit(write(1, "child\\n", 6) == 6 ? 3 : 1);
  waitpid(pid, &st, 0);
  return WEXITSTATUS(st) != 3;
}
`;

// What gdb is given: a function to stop in, step through and return from, and a variable to change.
const DEBUGGED = `#include <stdio.h>
int square(int n) {
  int r = n * n;
  return r;
}
int main(void) {
  int a = square(7);
  printf("square %d\\n", a);
  return a != 49;
}
`;

describe.skipIf(!inImage)("the programs in the root", () => {
  let dir = "";
  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), "linux-tools-"));
    writeFileSync(join(dir, "hello.c"), '#include <stdio.h>\nint main(void) { printf("hello from gcc %d\\n", __GNUC__); return 0; }\n');
    writeFileSync(join(dir, "drive.py"), DRIVE);
    writeFileSync(join(dir, "xaw.c"), XAW);
    writeFileSync(join(dir, "stop.c"), STOP);
    writeFileSync(join(dir, "traced.c"), TRACED);
    writeFileSync(join(dir, "debugged.c"), DEBUGGED);
  });
  afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });

  it("man shows a page (groff formats it), htop draws its screen in a pseudo-terminal and ends at q", async () => {
    const man = await inRoot(dir, "man ls | head -n 4");
    expect(man.text).toMatch(/^LS\(1\) +User Commands +LS\(1\)\n\nNAME\n +ls - list directory contents\n$/);
    expect(await inRoot(dir, "/bin/python drive.py 'Load average' /usr/systems/linux/usr/bin/htop")).toMatchObject({ code: 0, text: "drew ended 0\n" });
  }, 300_000);

  // (Blink kept SIGTSTP blocked on the host once a guest had blocked it, as glibc's fork does: no child was stopped.)
  it("stops a Linux program's child by SIGTSTP, by kill and by Ctrl-Z in a terminal; one that blocks it stops when it unblocks it", async () => {
    // (In the terminal: bash with job control, staying as the job's parent, or the job's group would be an orphan, which no SIGTSTP stops.)
    const r = await inRoot(dir, "gcc -O1 -o stop stop.c && ./stop && KEY=$'\\x1a' /bin/python drive.py ready /bin/bash -c 'set -m; ./stop tty; exit $?'");
    expect(r).toMatchObject({ code: 0, text: ["a child: stopped by SIGTSTP, continued", "a program it starts: stopped by SIGTSTP, continued",
      "blocked: not stopped, unblocked: stopped by SIGTSTP, continued", "drew ended 0", ""].join("\n") });
  }, 300_000);

  // (ptrace is Blink's own, between two Blink processes: the traced program stops itself and answers for itself, ADR 0140.)
  it("strace shows a Linux program's system calls with their strings, and with -f those of a child it forks; it attaches to nothing", async () => {
    const r = await inRoot(dir, "gcc -O1 -o traced traced.c && strace -f -e trace=write -o trace.txt ./traced > /dev/null; echo $?; cat trace.txt; strace -p $$ 2>&1");
    const parent = /^(\d+) +write\(1, "hello\\n", 6\) += 6$/m.exec(r.text)?.[1];
    const child = /^(\d+) +write\(1, "child\\n", 6\) += 6$/m.exec(r.text)?.[1];
    expect(r.text.split("\n")[0]).toBe("0");
    expect(parent && child && parent !== child, r.text).toBe(true);
    expect(r.text).toMatch(new RegExp(`^${child} +\\+\\+\\+ exited with 3 \\+\\+\\+$`, "m"));
    expect(r.text).toMatch(new RegExp(`^${parent} +\\+\\+\\+ exited with 0 \\+\\+\\+$`, "m"));
    expect(r.text).toMatch(/^\S*strace: attach: ptrace\(PTRACE_ATTACH, \d+\): Function not implemented$/m);
    // A stranger is refused (stranger.c, a program of OSSys's own, while a tracee waits in its system call): the table is
    // not found by a name it can say, so it finds no tracee and commands none, and the trace runs to its end.
    execFileSync(new URL("toolchains/musl/ossys-cc", root).pathname, ["-O2", "-I", new URL("packages/c/include", root).pathname, "-o", join(dir, "stranger"), new URL("stranger.c", import.meta.url).pathname]);
    const s = await inRoot(dir, "strace -e trace=none -o held.txt ./traced wait & sleep 1.5; ./stranger; wait; cat held.txt");
    expect(s.text).toBe("stranger: 0 tracees\n+++ exited with 0 +++\n");
  }, 300_000);

  // (A breakpoint is an int3 the traced program writes into its own code; a step is one instruction of the interpreter.)
  it("gdb stops a Linux program at a breakpoint, prints its variables, steps, returns from the function, calls one, changes a variable and runs on to the exit; it attaches to nothing", async () => {
    const cmds = ["break square", "run", "print n", "next", "next", "print r", "finish", "delete", "print square(3)", "next", "set var a = 50", "info registers rip", "continue"];
    const r = await inRoot(dir, `gcc -g -O0 -o debugged debugged.c && gdb -batch ${cmds.map((c) => `-ex '${c}'`).join(" ")} ./debugged 2>/dev/null; gdb -batch -p $$ 2>&1`);
    const lines = r.text.replace(/0x[0-9a-f]+/g, "0x").replace(/process \d+/, "process").replace(/main\+\d+/, "main+").split("\n").filter((l) => l);
    expect(lines).toEqual(["Breakpoint 1 at 0x: file debugged.c, line 3.", "Breakpoint 1, square (n=7) at debugged.c:3", "3\t  int r = n * n;", "$1 = 7", "4\t  return r;", "5\t}", "$2 = 49",
      "0x in main () at debugged.c:7", "7\t  int a = square(7);", "Value returned is $3 = 49", "$4 = 9",
      "8\t  printf(\"square %d\\n\", a);", "rip            0x          0x <main+>", "square 50", "[Inferior 1 (process) exited with code 01]", "ptrace: Function not implemented."]);
  }, 300_000);

  it("finds Linux's programs by name for a member of the group linux, after OSSys's own (cc is OSSys's compiler)", async () => {
    // (No PATH of the test's own: the Env module's, as a Terminal's shell has it. Outside the group, nothing more on it.)
    const plain = (img?: string) => new Promise<string>((done) => execFile("node", [main, "run", "--no-cache", ...(img ? ["--image", img] : []), "/bin/bash", "-c",
      "echo $PATH; command -v htop man gcc cc ls grep python; gcc --version | head -n 1; htop --version | head -n 1"], { timeout: 120_000 }, (_e, stdout, stderr) => done(stdout + stderr)));
    const cc = existsSync(new URL(".cache/ports/llvm/root/usr/bin/cc", root)) ? ["/usr/bin/cc"] : [];
    expect(await plain()).toBe(["/bin:/usr/bin:/home/.npm-global/bin:/usr/systems/linux/usr/bin", ...["htop", "man", "gcc"].map((p) => `/usr/systems/linux/usr/bin/${p}`), ...cc, "/bin/ls", "/bin/grep", "/bin/python",
      "gcc (Debian 14.2.0-19) 14.2.0", "htop 3.4.1", ""].join("\n"));
    symlinkSync(image, join(dir, "img"));
    expect((await plain(join(dir, "img"))).split("\n").slice(0, 4 + cc.length)).toEqual(["/bin:/usr/bin:/home/.npm-global/bin", ...cc, "/bin/ls", "/bin/grep", "/bin/python"]);
  }, 300_000);

  it("compiles and links an X Toolkit program with the root's X headers (Xlib, Xext, Xt, Xmu, Xaw)", async () => {
    const r = await inRoot(dir, "gcc -O1 -o xaw xaw.c -lXaw -lXmu -lXt -lXext -lX11 && env -u DISPLAY ./xaw");
    expect(r).toMatchObject({ code: 0, text: "Xlib 6, Xt 7, all linked, no display\n" });
  }, 300_000);

  it("gcc compiles and links a C program, which runs", async () => {
    const r = await inRoot(dir, "gcc -O2 -o hello hello.c && ./hello");
    expect(r).toMatchObject({ code: 0, text: "hello from gcc 14\n" });
    console.log(`  gcc -O2 hello.c and running it: ${(r.ms / 1000).toFixed(1)} s (the ossys command's own start included)`);
  }, 300_000);
});

// The X client's own declarations (the root has Xlib's and Xft's libraries, not their headers).
const XCLIENT = readFileSync(new URL("xclient.c", import.meta.url), "utf8");
const x11 = new URL(".cache/ports/x11/root/", root);
// The client's libraries (what each names, closed), by their sonames, as the root's ld.so.cache has them.
const XLIBS = ["libc.so.6", "libm.so.6", "libX11.so.6", "libxcb.so.1", "libXau.so.6", "libXdmcp.so.6", "libXft.so.2", "libXrender.so.1", "libfontconfig.so.1",
  "libfreetype.so.6", "libexpat.so.1", "libz.so.1", "libbz2.so.1.0", "libpng16.so.16", "libbrotlidec.so.1", "libbrotlicommon.so.1"];

describe.skipIf(!inImage || !existsSync(new URL("usr/bin/Xossys", x11)))("an X client built by the root's gcc, against Xossys", () => {
  let dir = "";
  const stacks: Stack[] = [];
  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "linux-x-"));
    writeFileSync(join(dir, "xclient.c"), XCLIENT);
    writeFileSync(join(dir, "xshm.c"), readFileSync(new URL("xshm.c", import.meta.url), "utf8"));
    const r = await inRoot(dir, "gcc -O1 -o xclient xclient.c -l:libX11.so.6 -l:libXft.so.2 -l:libfontconfig.so.1");
    if (r.code !== 0) throw new Error(r.text);
    console.log(`  gcc -O1 xclient.c, linked with Xlib and Xft: ${(r.ms / 1000).toFixed(1)} s`);
  }, 300_000);
  afterAll(() => {
    for (const s of stacks) for (const p of s.kernel.processes()) if (p.running) s.kernel.signal(p.pid, 9);
    if (dir) rmSync(dir, { recursive: true, force: true });
  });

  it("opens a window and draws in it, with Xlib and with Xft's text in one of OSSys's fonts; may not send another window a key, grab others' input or read their windows", async () => {
    const lib = (n: string) => new URL(`usr/lib/x86_64-linux-gnu/${n}`, `file://${staged}`);
    const files: Record<string, URL> = {
      ...systemFiles(), ...filesOf(new URL("usr/", x11), "usr"),
      "usr/bin/blink": new URL("usr/bin/blink", out), "usr/lib/personalities/linux-x86_64.json": new URL("usr/lib/personalities/linux-x86_64.json", out),
      "usr/systems/linux/lib64/ld-linux-x86-64.so.2": new URL("lib64/ld-linux-x86-64.so.2", `file://${staged}`),
      "usr/systems/linux/etc/ld.so.cache": new URL("etc/ld.so.cache", `file://${staged}`),
      ...Object.fromEntries(XLIBS.map((n) => [`usr/systems/linux/usr/lib/x86_64-linux-gnu/${n}`, lib(n)])),
      "etc/fonts/fonts.conf": new URL("etc/fonts/fonts.conf", out),
      "usr/share/fonts/dejavu/DejaVuSans.ttf": new URL("usr/share/fonts/dejavu/DejaVuSans.ttf", out),
      "tmp/xclient": new URL(`file://${dir}/xclient`),
    };
    const s = await bootStack(files, {}, { mounts: "/=memfs /dev=devfs /proc=procfs" });
    stacks.push(s);
    await s.root.createDirAtAsync("run", 0o755); // (xstart's, as every system has)
    // (Xossys's guard is for a confined client: the user chose to confine Linux programs, ADR 0138.)
    s.host.display.options = [...(s.host.display.options ?? []), ["personalities.confined", "linux-x86_64"]];
    const loaded = await s.kernel.load("wimp");
    if (!loaded.ok) throw new Error(`could not load the Wimp: ${loaded.error}`);
    const stop = page(s);
    try {
      s.host.type("/usr/bin/xstart /usr/bin/blink /tmp/xclient\r");
      await wait(() => s.host.output().includes("drawn, font "), "the client did not draw", s, 120_000);
      expect(s.host.output()).toContain("drawn, font DejaVu Sans; a key to another window refused\n");
      // Nor take others' input or read their windows (the root's): grabs refused, the focus kept, key events left out.
      await wait(() => s.host.output().includes("others' input: "), "the client did not try others' input", s, 30_000);
      expect(s.host.output()).toContain("others' input: keyboard grab refused, pointer grab refused, key grab refused, button grab refused, focus kept, root's key events left out, its property changes selected, root's image refused, keys all up\n");
      const open = s.host.displayed.findLast((c) => c.type === "window-open" && (c as { title?: string }).title === "linux-x") as { id: number } | undefined;
      expect(open, "a desktop window for the X window").toBeDefined();
      // (What the server has presented of the window: the red rectangle, and Xft's dark glyphs on white beside it.)
      let pixel: (x: number, y: number) => number = () => -1;
      await wait(() => {
        const at = s.host.displayed.findLast((c) => c.type === "surface-attach" && (c as { id?: number }).id === open!.id) as { buffer?: SharedArrayBuffer | null } | undefined;
        const surface = at?.buffer ? surfaceOf(at.buffer) : null;
        if (!surface) return false;
        pixel = (x, y) => { const i = (y * surface.width + x) * 4, p = surface.pixels; return (p[i]! << 16) | (p[i + 1]! << 8) | p[i + 2]!; };
        return pixel(40, 30) === 0xff0000;
      }, "the red rectangle is not shown", s, 30_000);
      let dark = 0;
      for (let y = 10; y < 60; y++) for (let x = 85; x < 235; x++) if ((pixel(x, y) & 0xff) < 0x60 && pixel(x, y) >> 16 < 0x60) dark++;
      expect(dark, "Xft's text").toBeGreaterThan(100);
      expect(pixel(200, 90)).toBe(0xffffff);
      // Its own window, given the keyboard by the desktop: a menu's grabs are taken there.
      s.host.user({ type: "input", id: open!.id, kind: "focus-in", x: 0, y: 0, button: 0, buttons: 0, clicks: 0, location: 0, mods: 0, repeat: false, dx: 0, dy: 0, time: 0, text: "", code: "", key: "" });
      await wait(() => s.host.output().includes("its own window: "), "the client did not grab in its own window", s, 30_000);
      expect(s.host.output()).toContain("its own window: keyboard grab taken, pointer grab taken\n");
      // The desktop's clipboard, a right the personality declares ("clipboard": true): what it copies is the desktop's,
      // and what the desktop copies it pastes.
      await wait(() => s.host.output().includes("clipboard taken\n"), "the client did not take CLIPBOARD", s, 30_000);
      await wait(() => s.host.displayed.some((c) => c.type === "clipboard" && (c as { text?: string }).text === "copied in Linux"), "the client's text is not on the desktop's clipboard", s, 30_000);
      s.host.user({ type: "clipboard", text: "copied on the desktop" });
      await wait(() => s.host.output().includes("clipboard read: "), "the client did not read the clipboard", s, 30_000);
      expect(s.host.output()).toContain("clipboard read: copied on the desktop\n");
    } finally { stop(); }
  }, 240_000);

  // Another program's window (ADR 0116, the note of 30 Dec 2026): xothers.c, once a program of OSSys's own and once a
  // confined Linux one, which tries what an X client can do to another's window, then gives it what it copied.
  it("may not read, write, draw on, move, hide, end or listen to another program's window when confined, nor set the X resources; what it copies is pasted there", async () => {
    copyFileSync(new URL("xothers.c", import.meta.url), join(dir, "xothers.c"));
    const r = await inRoot(dir, "gcc -O1 -o xothers xothers.c -l:libX11.so.6");
    if (r.code !== 0) throw new Error(r.text);
    writeFileSync(join(dir, "both"), "#!/bin/sh\n/tmp/victim victim &\nread go\nexec /usr/bin/blink /tmp/xothers\n", { mode: 0o755 });
    const dev = new URL(".cache/ports/dev/", root).pathname;
    execFileSync(new URL("toolchains/musl/ossys-cc", root).pathname, ["-O1", "-I", `${dev}include`, "-o", join(dir, "victim"), join(dir, "xothers.c"), "-L", `${dev}lib`, "-lX11", "-lxcb", "-lXau"]);
    const lib = (n: string) => new URL(`usr/lib/x86_64-linux-gnu/${n}`, `file://${staged}`);
    const s = await bootStack({
      ...systemFiles(), ...filesOf(new URL("usr/", x11), "usr"),
      "usr/bin/blink": new URL("usr/bin/blink", out), "usr/lib/personalities/linux-x86_64.json": new URL("usr/lib/personalities/linux-x86_64.json", out),
      "usr/systems/linux/lib64/ld-linux-x86-64.so.2": new URL("lib64/ld-linux-x86-64.so.2", `file://${staged}`),
      "usr/systems/linux/etc/ld.so.cache": new URL("etc/ld.so.cache", `file://${staged}`),
      ...Object.fromEntries(XLIBS.map((n) => [`usr/systems/linux/usr/lib/x86_64-linux-gnu/${n}`, lib(n)])),
      "tmp/xothers": new URL(`file://${dir}/xothers`), "tmp/victim": new URL(`file://${dir}/victim`), "tmp/both": new URL(`file://${dir}/both`),
    }, {}, { mounts: "/=memfs /dev=devfs /proc=procfs" });
    stacks.push(s);
    await s.root.createDirAtAsync("run", 0o755); // (xstart's, as every system has)
    s.host.display.options = [...(s.host.display.options ?? []), ["personalities.confined", "linux-x86_64"]];
    const loaded = await s.kernel.load("wimp");
    if (!loaded.ok) throw new Error(`could not load the Wimp: ${loaded.error}`);
    const stop = page(s);
    try {
      s.host.type("/usr/bin/xstart /tmp/both\r");
      await wait(() => s.host.output().includes("victim: here"), "the victim did not start", s, 60_000);
      // (The user holds Shift in the victim's window.)
      const its = s.host.displayed.findLast((c) => c.type === "window-open" && (c as { title?: string }).title === "secret title") as { id: number };
      const input = { type: "input" as const, id: its.id, x: 0, y: 0, button: 0, buttons: 0, clicks: 0, location: 0, repeat: false, dx: 0, dy: 0, time: 0, text: "" };
      s.host.user({ ...input, kind: "focus-in", mods: 0, code: "", key: "" });
      s.host.user({ ...input, kind: "key-down", mods: 1, location: 1, code: "ShiftLeft", key: "Shift" });
      s.host.type("go\r");
      await wait(() => /victim: pasted .*\n/.test(s.host.output()), "the victim did not paste", s, 60_000);
      const said = s.host.output();
      const came = Object.fromEntries([...said.matchAll(/^(.+): (yes|no)$/gm)].map((m) => [m[1], m[2]]));
      expect(came).toEqual({ "its place": "yes", "its title read": "no", "its title set": "no", "drawn on": "no", "its picture used": "no", "resized": "no", "every window hidden": "no",
        "the X resources set": "no", "the settings' manager": "no", "its drawing heard": "no", "Shift seen": "no", "ended": "no", "the clipboard taken": "yes" });
      expect(said).not.toMatch(/victim: sent|the answer refused/);
      expect(said).toContain('victim: pasted "from Linux"; title "secret title", shown, 200x100, painted 0000ff, resources "as it was"\n');
    } finally { stop(); }
  }, 240_000);

  // MIT-SHM (ADR 0137): xshm.c, a Linux program (not confined, as by default), against Xossys started by xstart. The
  // X service's manifest grants the server what makes the kernel record its program; here there is no Services module.
  it("draws by MIT-SHM from a System V segment and reads back by it; refuses shared pixmaps; gives up on a client that keeps the lock and carries on", async () => {
    const r = await inRoot(dir, "gcc -O1 -o xshm xshm.c -l:libX11.so.6 -l:libXext.so.6");
    if (r.code !== 0) throw new Error(r.text);
    // (The holder of the lock that never gives it up: a program of OSSys's own.)
    execFileSync(new URL("toolchains/musl/ossys-cc", root).pathname, ["-O2", "-I", new URL("packages/c/include", root).pathname, "-o", join(dir, "xshmhold"),
      new URL("xshmhold.c", import.meta.url).pathname]);
    const lib = (n: string) => new URL(`usr/lib/x86_64-linux-gnu/${n}`, `file://${staged}`);
    const files: Record<string, URL> = {
      ...systemFiles(), ...filesOf(new URL("usr/", x11), "usr"),
      "usr/bin/blink": new URL("usr/bin/blink", out), "usr/lib/personalities/linux-x86_64.json": new URL("usr/lib/personalities/linux-x86_64.json", out),
      "usr/systems/linux/lib64/ld-linux-x86-64.so.2": new URL("lib64/ld-linux-x86-64.so.2", `file://${staged}`),
      "usr/systems/linux/etc/ld.so.cache": new URL("etc/ld.so.cache", `file://${staged}`),
      ...Object.fromEntries([...XLIBS, "libXext.so.6"].map((n) => [`usr/systems/linux/usr/lib/x86_64-linux-gnu/${n}`, lib(n)])),
      "tmp/xshm": new URL(`file://${dir}/xshm`), "tmp/xshmhold": new URL(`file://${dir}/xshmhold`),
    };
    const s = await bootStack(files, {}, { mounts: "/=memfs /dev=devfs /proc=procfs" });
    stacks.push(s);
    await s.root.createDirAtAsync("run", 0o755); // (xstart's, as every system has)
    s.kernel.grant("/usr/bin/Xossys", "ossys:sync/regions");
    const loaded = await s.kernel.load("wimp");
    if (!loaded.ok) throw new Error(`could not load the Wimp: ${loaded.error}`);
    const stop = page(s);
    try {
s.host.type("/usr/bin/xstart /usr/bin/blink /tmp/xshm\r");
      await wait(() => s.host.output().includes("shown\n") || s.host.output().includes("no MIT-SHM"), "the client did not finish", s, 180_000);
      const said = s.host.output();
      for (const line of ["MIT-SHM 1.1, shared pixmaps no", "put, completion for segment a", `got back: ${256 * 192} of ${256 * 192} pixels`, "part: ok",
        "shared pixmap: BadImplementation", "a holder that keeps the lock (held): BadShmSeg after half a second, again BadShmSeg at once", "once it is gone: served",
        `a forked child, the segment it inherited: attached, ${256 * 192} of ${256 * 192} pixels`]) expect(said, said).toContain(`${line}\n`);
      expect(said).toMatch(/^a holder stopped by SIGSTOP(, once continued)?: served\r?$/m); // (Which of the two: xshm.c.)
      const open = s.host.displayed.findLast((c) => c.type === "window-open" && (c as { title?: string }).title === "linux-xshm") as { id: number } | undefined;
      expect(open, "a desktop window for the X window").toBeDefined();
      let pixel: (x: number, y: number) => number = () => -1;
      await wait(() => {
        const at = s.host.displayed.findLast((c) => c.type === "surface-attach" && (c as { id?: number }).id === open!.id) as { buffer?: SharedArrayBuffer | null } | undefined;
        const surface = at?.buffer ? surfaceOf(at.buffer) : null;
        if (!surface) return false;
        pixel = (x, y) => { const i = (y * surface.width + x) * 4, p = surface.pixels; return (p[i]! << 16) | (p[i + 1]! << 8) | p[i + 2]!; };
        return pixel(10, 10) === 0xff0000;
      }, "the image is not shown", s, 30_000);
      expect([pixel(10, 10), pixel(200, 10), pixel(10, 150)]).toEqual([0xff0000, 0x0000ff, 0x00ff00]);
    } finally { stop(); }
  }, 360_000);
});
