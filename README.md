# ossys-linux

Linux's system files for x86-64 programs: a component of OSSys. OSSys runs
Linux x86-64 programs through Blink, an x86-64 emulator in the base
(`/usr/bin/blink`, and the personality `linux-x86_64`, which starts an x86-64
ELF file by its own path). A statically linked program needs nothing more. A
dynamically linked one, as most downloaded Linux programs are, needs glibc's
loader and the shared libraries it names: this component puts them in the
image, as a trimmed Debian 13 (trixie) amd64 root at `/usr/systems/linux`.

Licence: BSD-3-Clause, OSSys's own work, as the base is. Debian's packages are
not kept here: the recipe fetches them. NOTICE says under which licences they
are, and where the source of each is.

Optional: an image built without it has no `/usr/systems/linux`, and a
dynamically linked x86-64 program then says, in one line, that it needs
Linux's system files, which are in `/usr/systems/linux` for members of the
group `linux`. It builds on the base.

## What is in it

Debian's own binaries, unchanged, as Debian lays them out (merged `/usr`:
`lib` and `lib64` are links to `usr/lib` and `usr/lib64`, and the loader is
`/lib64/ld-linux-x86-64.so.2`), some 151 MiB in all (served compressed, at about
half that, each file fetched only when read):

- glibc's loader and libraries (`libc`, `libm`, `libmvec`, `libresolv`, the
  stubs `libpthread`, `libdl`, `librt`, `libutil`, `libanl`, and
  `libnss_files` and `libnss_dns`), and the C.UTF-8 locale;
- `libgcc_s`, `libstdc++`, `libatomic`, `libgomp` (GCC 14);
- OpenSSL 3's `libssl` and `libcrypto`; zlib, bzip2's, xz's, Zstandard's and
  LZ4's libraries (with xxhash); `libffi`, `libuuid`, `libcrypt`, `libexpat`,
  `libgmp`; ncurses' `libtinfo`, `libncursesw`, `libformw`, `libmenuw`,
  `libpanelw`; readline; PCRE2, `libselinux`, `libacl`, `libattr`, `libcap`
  (what coreutils, tar and grep link); SQLite;
- libcurl (Debian's, on OpenSSL) and every library it links: nghttp2 and
  nghttp3, libidn2 and libunistring, libpsl, libssh2, brotli, OpenLDAP and
  SASL, Kerberos, and, through librtmp, GnuTLS with nettle, libtasn1 and
  p11-kit;
- Xlib and what it links (libxcb, libXau, libXdmcp), the usual extensions
  (Xext, Xrender, Xi, Xfixes, Xrandr, Xcursor), and Xft with FreeType,
  fontconfig and libpng: an Xlib or Xft program runs against OSSys's X server
  (Xossys) as it is. Xlib's locale tables and Compose files, and fontconfig's
  configuration and fonts, are OSSys's own (`/usr/share/X11`,
  `/etc/fonts/fonts.conf`, `/usr/share/fonts`), which Blink finds first;
- programs, kept whole but for their documentation and translations: man-db
  (`man`, `apropos`, `whatis`) with groff, htop, and gcc 14 (C; no C++) with
  binutils 2.44, glibc's headers and static libraries and Linux's kernel
  headers, so that a C program can be compiled, linked and run (`cc` is
  `gcc`). Left out of them: link-time optimisation (`lto1`, `lto-dump`), the
  sanitizers' run-time, gprofng, and groff's X previewer;
- strace 6.13 (with `libunwind`), which traces Linux programs: "strace"
  below;
- gdb 13.1, Debian 12's `gdb-minimal` (no Python), from the bookworm suite of
  the same snapshot and run against this root's libraries, with `libipt2`,
  `libdebuginfod1t64` and what that needs (`libdw`, `libelf`, `libjson-c`,
  `libcurl-gnutls`, `libngtcp2`), glibc's UTF-16 and UTF-32 converters, and
  `/etc/gdb/gdbinit`, written at build: "gdb" below. apt is not told of it
  (its index is trixie's, where `gdb-minimal` is another version);
- X's development headers (Xlib, xcb, Xext, ICE, SM, Xt, Xmu, Xpm, Xaw) with
  the links the linker finds each library by, and the X Toolkit's libraries,
  so that an X program builds with the root's gcc
  (`gcc prog.c -lXaw -lXmu -lXt -lXext -lX11`); not their static libraries,
  manual pages or pkg-config files, nor Xft's or FreeType's headers;
- fontconfig's cache of the image's fonts in Debian's fontconfig's format
  (`usr/lib/fontconfig/cache`), made at build by the build machine's
  `fc-cache`, which must be fontconfig 2.15 as the root's is (the base's
  `scripts/setup-dev.sh` installs it; the recipe stops when the fonts are
  there and it is not, unless `OSSYS_LINUX_NO_FONT_CACHE=1`), so that an X
  program's first start in a session does not scan the fonts;
- manual pages: those of the programs above, the Linux manual pages
  (`manpages`, `manpages-dev`: the system calls and the C library), and those
  of the programs OSSys has of its own (coreutils, grep, sed, find, tar,
  bash, less, nano, vim, make, git, curl, ssh, tmux and more), from Debian's
  packages of the same programs (their versions may differ a little from
  OSSys's);
- tzdata's zone files, `/usr/share/zoneinfo` (OSSys gives programs `TZ` as
  a POSIX rule, which needs none; a zone named in `TZ` is read there);
- `/etc/ld.so.cache`, made at build, so the loader opens each library at
  once;
- `/usr/lib/ssl/cert.pem` and `/usr/lib/ssl/certs`, links to OSSys's own
  certificate bundle in `/etc/ssl/certs`;
- each package's copyright file in `usr/share/doc/<package>`, and
  `usr/share/doc/PACKAGES`, which names each package, its version and the
  exact Debian source it was built from;
- `var/lib/ossys-linux/packages`: the snapshot and each package with its
  version, for apt (below), which installs from the same snapshot and takes
  these as installed.

Left out: programs other than those above (no shell, no coreutils: OSSys has
its own), documentation but the copyright files and manual pages, the
character-set converters (`gconv`), the locales but C.UTF-8, the shared
objects only glibc's tools and debuggers load (`libthread_db` among them: gdb
debugs no threads here), GTK and OpenGL.

The programs are in `/usr/systems/linux/usr/bin`. For a member of the group
`linux` it is on `PATH` already, after every directory of OSSys's own, so
OSSys's programs win a clash (the Env module puts it there, since 22 Dec 2026;
Env 1.1.8 again, after Env 1.1.7 left it off for a day). That matters for `cc`:
OSSys has its own, `/usr/bin/cc` and `c++`, which are its compiler (the clang the
llvm port installs), so CMake, make and `cc file.c` find that one, never
Debian's gcc, which is here as `gcc` and `g++` alone. man needs the directory on
`PATH`, as it runs groff's `nroff` by name. Those apt installs are run by name
as "apt" below says.

Linux programs may start OSSys's own programs in `/bin` and `/usr/bin` (a
script's `sed`), which run held to the same reach as the Linux program.

## How Blink finds it

With no `BLINK_OVERLAYS` set, blink looks for each absolute path first in
OSSys's own tree, then in the user's `~/linux` (where apt installs), and then
in `/usr/systems/linux`: the program's own files,
`/home`, `/tmp`, `/proc`, `/dev` and `/etc` (`passwd`, `group`, `hosts`,
`resolv.conf`, `nsswitch.conf`) are OSSys's, and only what OSSys has not got
(the loader, the libraries, `ld.so.cache`, the locale, the time zones) comes from Debian's
root. A user's own `BLINK_OVERLAYS` replaces the default. The patch is the
base's (`toolchains/ports/blink/patches/system-files.patch`).

## What a Linux program may reach

Since 26 Dec 2026 (the base's ADR 0138) Linux programs reach what OSSys's own
programs do, the whole filing system as you see it, the network and the
clipboard, and Xossys treats their X clients as native ones, unless you choose
to confine them: Configure ▸ System, "Linux x86-64 programs: confine its
programs" (the stored option `personalities.confined`). The rest of this
section is what confinement does then. Whose Linux's system files are is
another matter, kept by the filing system whether or not they are confined:
`/usr/systems/linux` is not there at all for anyone outside the group `linux`.

Confined, Blink and every Linux program under it are held
by OSSys's kernel and FileSwitch to what the personality's manifest
(`/usr/lib/personalities/linux-x86_64.json`, the base's) names, whatever the
program, or Blink, does. They see `/home` and `/tmp` (read and write; but
read-only `/home/!Boot`, any application's `!Boot`, and every name in `/home` that
begins with a dot, and the suspended sessions and Recovery in `/home/!Boot` not
at all: FileSwitch's rules for every confined personality, by any spelling, ADR
0108 and 0169),
`/usr/systems/linux`, `/proc`, the devices and pseudo-terminals, and of
OSSys's own files only the users, the name service's configuration, fonts,
X's locale tables and terminfo: nothing else of OSSys's tree, so in the order
above blink finds the rest in `~/linux` and `/usr/systems/linux`. Folders
mounted elsewhere than under `/home` or `/tmp` are not there for them. They
start Linux programs and OSSys's own in `/bin` and `/usr/bin`, which run
confined alike. They reach the network, one another's sockets and the X display
(`/tmp/.X11-unix`, Xossys's listener alone), not other programs' sockets or
loopback services, TCP or UDP, and see and signal only their own tree (each
start of a Linux program is one): in `/proc` only its processes and not the
kernel's log, in `/dev/pts` only the terminals it made or its session took. In a
terminal they share with your shell they are given the keyboard by it, and
cannot take it or signal its jobs.

Their `HOME` is `/home/linux/home`, not `/home`: Blink makes it the first time a
confined program starts and sets it, so that they may keep settings in
dot-files. Settings such programs made in `/home` before are not moved, as
nothing tells whose a dot-file there is: copy what you want to keep. A program
that takes its home from `/etc/passwd` rather than `HOME` still finds `/home`,
and cannot write its dot-files there. Not confined, `HOME` is `/home` as ever. Xossys knows their connections as
confined and refuses them XTEST and synthetic key, button and motion events to
windows not their own; they can still read other clients' windows. They read
and set the desktop's clipboard, as any OSSys program does, through X's
CLIPBOARD and PRIMARY: a right the personality's manifest declares
(`"clipboard": true` in its reach), which Xossys honours for a confined
client only where the manifest declares it. A static program still runs for anyone,
held to the same reach. The confinement runs Linux programs apart from the
rest of the system; it does not keep them from your files: `/home`, but for
the names above, is theirs to read and write, as the owner decided on 24 Dec
2026, they read those names too, and they have the network and `/tmp`.
`docs/emulation.md` in the documentation, ADR 0098 and ADR 0169.

## strace: a Linux program's system calls

    strace ./prog                   # every system call, with its arguments and result
    strace -f -e trace=write,openat -o trace.txt ./prog
    strace -c ./prog                # a count of each call at the end

Blink has `ptrace` of its own for this (the base's `toolchains/ports/blink`,
`src/ptrace.c`; ADR 0140): OSSys has none, but a Linux program's registers
and memory are its Blink's data, so the traced program stops itself where
Linux would stop it and answers its tracer through a table the two share.
What works is what strace asks: a program strace starts, its system calls
with their strings and structures, signals, exec, exit, and with `-f` the
children it forks and theirs; `-e`, `-c`, `-o`, `-p` aside.

Its limits:

- Only Linux programs can be traced. When a traced program starts one of
  OSSys's own programs, the trace of that child ends: its exec is shown, and
  then nothing but its end. So `strace ls` shows one line, because OSSys's
  `ls` is first on `PATH`, and a traced shell script shows little, `sh` being
  OSSys's. Trace the Linux program itself, by its path. (Such a child, when
  it is not strace's own child, is reported as exited with 0 whatever its
  status was; its parent's `wait4` shows the true one.)
- No attaching: `strace -p <pid>` says `attach: ptrace(PTRACE_ATTACH, <pid>):
  Function not implemented`. A program is traced from its start.
- Only a process's first thread is traced; other threads run untraced.

## gdb: a Linux program under a debugger

    gcc -g -o prog prog.c
    gdb ./prog
    (gdb) break square
    (gdb) run
    Breakpoint 1, square (n=7) at prog.c:3
    (gdb) print n
    $1 = 7
    (gdb) next
    (gdb) finish
    (gdb) continue

gdb 13.1 (Debian 12's `gdb-minimal`: no Python, so no pretty-printers or
Python scripts) stands on the same `ptrace` of Blink's (stage 2 of ADR 0140).
It debugs a Linux program that it starts itself and that has one thread:
breakpoints (`break`, `tbreak`, conditions), `run`, `next`, `step`, `stepi`,
`finish`, `continue`, `bt`, `print` and `set var`, `info registers` (the
general registers, x87 and SSE), `x`, calling one of the program's functions
(`print square(3)`), `watch` (gdb steps the program and compares, which is
slow), `catch syscall <number>`, signals (`handle`, and a signal passed on to
the program), the place of a fault, Ctrl-C at a running program, `kill` and
`detach`. A program that forks goes on being debugged; its child runs on its
own.

At each start gdb warns that it could not turn address randomisation off, that
it could not open `/proc/<pid>/mem` (it reads and writes memory by `ptrace`),
and that thread debugging is not available. Those are expected.

Its limits:

- Linux programs only, as strace: a program of OSSys's own cannot be debugged
  by it, and gdb starts the program directly, not through a shell (the root's
  `/etc/gdb/gdbinit` says `set startup-with-shell off`), so no shell expands
  the arguments of `run`. `gdb -nx` skips that file, and then cannot start
  the program.
- No attaching: `gdb -p <pid>` says `ptrace: Function not implemented`.
- One thread. A second thread runs untraced, and a breakpoint it meets ends
  the program with SIGTRAP.
- No hardware breakpoints or watchpoints. The gdbinit says
  `set can-use-hw-watchpoints 0`, so `watch` works by stepping (about 4.5 ms
  an instruction) and gdb refuses `rwatch` and `awatch`. Do not use `hbreak`,
  and do not turn the setting back on: gdb then waits for ever at the next
  `continue`.
- SSE registers but not the upper halves of AVX's (`$ymm0`).
- A program stopped at many breakpoints runs slowly between them: each
  breakpoint put in or taken out makes Blink translate the program's code
  again.
- `catch syscall` takes a call's number, not its name.

## apt: Debian's packages in your home

`apt` (and `apt-get`, the same program; `/usr/bin/apt`, for everyone, saying
in one line that it needs Linux's system files to anyone outside the group
`linux`) installs Debian 13 packages for programs run through blink, from the
same snapshot the system files come from, into `~/linux`:

    apt update                    the index of packages, signed by Debian and checked
    apt install [-y] <pkg>...     a package and what it needs (Depends, Pre-Depends; not Recommends)
    apt remove [-y] <pkg>...      a package, and what was installed only for it
    apt list [--installed] [<pattern>]    apt search <word>...    apt show <pkg>...    apt clean

`-s` says what would be done and does nothing. blink looks for each path in
OSSys's own tree, then in `~/linux`, then in `/usr/systems/linux`, so an
installed program finds its libraries and data at the paths it was built for.
To run installed programs by name, add to `~/.bashrc`:

    export PATH="$PATH:$HOME/linux/usr/bin:$HOME/linux/usr/games"

(OSSys's own programs of the same name come first; apt says which.)

Where you confine Linux programs, do not: a script found on `PATH` is started by
OSSys's own `sh`, `perl` or `python`, so it is not confined. There an interactive
bash runs a name it finds nowhere on `PATH` from `~/linux/usr/bin`, `usr/games`
or `usr/sbin` through Blink, scripts too, and confined
(`command_not_found_handle` in `/etc/bash.bashrc`), and apt says so in place of
the line above. Elsewhere than at a bash prompt, name it to Blink:
`blink ~/linux/usr/bin/prog`.

- **Trust.** `InRelease` is checked against Debian's archive key for trixie,
  compiled in (`ports/apt/debian-archive-key-13.asc`); its `Date` must not be
  after the snapshot's time, nor its `Valid-Until` (if it has one) before it.
  The index is checked against the SHA-256 the signed `InRelease` gives it,
  and must list each of the system files' packages at the version they have,
  so an older `InRelease` signed by the same key (an older point release's) is
  refused. Each package is checked against the SHA-256 the index gives it. A
  package that does not match is refused and deleted, and nothing is
  installed. Each is checked in memory and used from those same bytes. The
  image's apt takes no archive or key from the environment: only the recipe's
  test build (`apt-test`, never in the image) reads `OSSYS_APT_ARCHIVE` and
  `OSSYS_APT_KEY`.
- **Confined where Linux programs are.** apt is marked as the personality
  `linux-x86_64`'s program, as blink is, so where you have chosen to confine
  Linux programs the kernel holds it, and whatever it starts, to a Linux
  program's reach: it can do nothing a Linux program could not. (Unconfined,
  it reaches what your other programs do, and the checks below still hold.) Its state and
  its downloads are inside that reach, so it does not trust them. Before an
  install, the kept `InRelease` is verified again, and the kept `Packages`
  against it. Each chosen package's line in the compact index must be the line
  the verified `Packages` gives. A download kept in `/tmp/apt` is used only if
  its bytes have the verified SHA-256. Every path from a package, from the
  index or from a list at `remove` must lie inside `~/linux`; a list line that
  does not is left alone and reported. The root is walked a name at a time
  with `O_NOFOLLOW` for every file, so a link in the way is refused (one put
  there between two steps of the walk is not seen: OSSys's directory
  descriptors stand for paths; being confined, apt could then reach no more
  than the program that put it there).
- **Nothing of a package is run.** Maintainer scripts are not run; apt says
  so, in one line, of a `postinst` that does more than `ldconfig` (apt makes
  `~/linux/etc/ld.so.cache` itself, for the system files' libraries and
  yours) or `update-alternatives --install` (whose links apt makes, read from
  the script). Paths are kept inside `~/linux` (`/bin`, `/sbin` and `/lib`
  merged into `/usr`); links leading out are left out; setuid and setgid bits
  are dropped; devices are left out.
- **Names taken as there.** Essential packages and maintainer-script helpers
  the system files leave out on purpose (`dpkg`, `debconf`, `bash`,
  `coreutils` and the like: the list, with the reason for each, is at
  `SATISFIED` in `ports/apt/apt.c`) satisfy dependencies without being
  installed: OSSys's own come first on every path anyway.
- **Where things are.** `~/linux/var/lib/apt`: the index (`packages`,
  `packages.idx`, `provides`, `descriptions`, `release`; about 34 MB), the
  signed `InRelease` and the `Packages` it names, as fetched (about 10 MB more),
  `status` and `info/<package>.list`. Downloads in `/tmp/apt`, by package
  name and SHA-256.
- **Fetching.** Debian's archive sends no CORS headers, so a page's fetch
  cannot read it: in a browser apt needs OSSys's network relay (the site's,
  or the `ossys-netd` helper), and says so. The `ossys` command in Node
  reaches it directly.

## How it is built

`pnpm ports`, in the base, runs its recipes (`component.json`'s `ports`)
after the base's own: `ports/linux-root/build.sh`, then `ports/apt/build.sh`,
which compiles `apt.c` with the ports' libarchive, liblzma, libbz2, zlib and
OpenSSL's libcrypto into the image's `/usr/bin/apt` (and `apt-test`, the
tests' build, into `.cache/ports/apt-test`, outside the image). The root's
recipe fetches each package named in `ports/linux-root/packages.lock` from
one dated snapshot of Debian's archive on snapshot.debian.org (so the bytes
never change), checks it by
SHA-256, unpacks it with `ar` and `tar` (no root, no maintainer scripts,
nothing of the root's run), keeps what is wanted, and stages the tree in the
base's `.cache/ports/systems/linux`, outside what goes into the image whole.
`component.json`'s `image-groups` declares it:

    "usr/systems/linux": { "group": "linux", "from": "systems/linux", "mode": "0750", "public": ["usr/share/doc/"] }

so `pnpm image` makes it a directory of the group `linux`: only that group's
members see it, and a gate gives its files only to them. An image with it may
be released only with the access map given to the gate.

To change the packages or move to a newer snapshot (Debian's point releases
and security fixes), from the base checkout:

    node components/ossys-linux/ports/linux-root/tools/lock.ts --snapshot=YYYYMMDDTHHMMSSZ [package ...]

which reads Debian's indices at that snapshot and writes `packages.lock`
(with no packages named, those already in it).

## Tests

`tests/apt.test.ts`: apt (the recipe's `apt-test`) against an archive made
at test time (made-up packages, a key of the test's own): resolving,
installing and running through blink, the safety of unpacking (`..`, absolute
paths, links out), refusing what is not signed, is not the snapshot's (dates,
the system files' versions) or does not match, what a Linux program could
plant (a forged line in the kept index with a package for it, a forged list
line at `remove`, a link in `~/linux`), removing, and the line for someone
outside the group (the image's apt); one more test,
`[internet]`, uses Debian's own archive, only in the full check or by hand.
`tests/linux.test.ts`: the staged root, and x86-64 programs dynamically linked
with glibc, built at test time by the build machine's gcc and g++ and run by
blink on the whole stack in Node (its files mounted under `/tmp`, where a
Linux program may see them), as a member of the group `linux` (a C
program, and a C++ one with iostream, an exception and threads) and as someone
outside it (the plain line; a static program runs as before); a Linux program
held to the reach (no file, program, process or socket outside it); the root's
programs (`man ls`, htop in a pseudo-terminal, gcc compiling and running a C
program); strace of a program built there (a `write` with its string, a forked
child's with `-f`, both ends, and `strace -p` refused); gdb in batch mode on a
program built with `-g` (a breakpoint, an argument printed, `next`, `finish`, a
call of the program's function, a variable changed and the exit status that
follows, and `gdb -p` refused); a Linux program's child stopped by SIGTSTP, sent by `kill` and by
Ctrl-Z in a terminal, and one that blocks it stopped when it unblocks it; an
Xlib and Xft client (`tests/xclient.c`) built by the root's gcc and run
against Xossys in a stack with the Wimp, its window's pixels read back, then
its text copied to the desktop's clipboard and the desktop's text pasted
back; and MIT-SHM (`tests/xshm.c`), a forked child with a connection of its
own reading the window into the segment it inherited among its steps. From a
base checkout, after `pnpm ports linux-root` and `pnpm image`:

    pnpm components check ossys-linux

## Corresponding source

Debian's binaries here are under their own licences, many of them the GNU GPL or LGPL.
Their source is Debian's: the image's `/usr/systems/linux/usr/share/doc/PACKAGES` names,
for each package, the exact Debian source package it was built from, as the address of
its `.dsc` in the same dated snapshot of Debian's archive (the snapshot `packages.lock`
names), beside which are the upstream sources and Debian's changes; the binaries are
Debian's, unchanged. snapshot.debian.org is Debian's server, not the distributor's: whoever
serves an image with this directory should keep a copy of those source packages and offer
it from the same place, as GPL-3.0 section 6(d) asks of a distributor that relies on
another's server to stay available, and as GPL-2.0 section 3 is met by equivalent access
from the same place. The list is fixed by the snapshot, so the copy is made once for each
`packages.lock`. What apt installs is fetched by the user from Debian's archive, and
distributed by Debian, not by the site.

## Where it lives

Its repository is named in the base's `components.json`
(https://github.com/ossyscloud/ossys-linux). In a checkout of the base it sits
at `components/ossys-linux`.
