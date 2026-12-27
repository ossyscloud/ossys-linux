#!/usr/bin/env bash
# Linux's system files for x86-64 programs run by Blink: a trimmed Debian 13 (trixie) amd64 root, staged in
# .cache/ports/systems/linux (outside out/, which goes into the image whole) for the image's /usr/systems/linux, a
# directory of the group linux (component.json's image-groups): only that group's members see it, and a gate gives
# its files only to them. blink (the base's toolchains/ports/blink) searches it after OSSys's own tree when no
# BLINK_OVERLAYS is set, so a dynamically linked glibc program finds its loader and libraries there.
#
# The packages and their SHA-256 are in packages.lock beside this file (tools/lock.ts writes it from Debian's indices
# at one dated snapshot of snapshot.debian.org): fetched from that snapshot, so the bytes never change, and checked.
# They are unpacked without root, by ar and tar: no maintainer scripts, nothing of the root's run (the build machine
# need not be x86-64). Kept of them: the shared libraries (less those only tools and debuggers load), the loader and
# merged-/usr's links to it, the C.UTF-8 locale, the terminfo entries (ncurses-base's), the time zones (tzdata's /usr/share/zoneinfo: its zone files only,
# for a TZ naming a zone; a POSIX rule in TZ, as OSSys sets it, needs none), and each package's copyright file. Made here: /etc/ld.so.cache
# (tools/ldcache.ts, as ldconfig would make it), OpenSSL's certificate paths as links to OSSys's own bundle, and
# usr/share/doc/PACKAGES, which names every package, its version and the exact Debian source it was built from, and
# var/lib/ossys-linux/packages, the snapshot and each package with its version, for apt (ports/apt).
# Links are made relative, so that each stays inside the root (an absolute one would lead into OSSys's own tree),
# but for the certificates', which are meant to.
#
# Beside the libraries, a few programs are kept whole (the packages in $programs below: man-db with groff, htop,
# gcc with binutils and glibc's headers, and strace and gdb, which trace Linux programs by Blink's ptrace), because a user in a browser without the network relay cannot apt install
# them; and the manual pages alone of the packages in $manuals (the GNU and other programs OSSys has natively, and
# the Linux manual pages of the system calls and the C library), so that `man ls` has a page; and X's headers
# (the packages in $headers), so that an X program can be built there. Of a program's package
# everything is kept but its documentation (the copyright file stays), translations, Info manuals, and the parts
# named in drop() below (link-time optimisation, the sanitizers' and gprofng's run-time, groff's X previewer), which
# cannot run here or need what is not here. /bin, /sbin and /lib are merged into /usr, as apt does.
#
# gdb is Debian 12's gdb-minimal (13.1, without Python), from the bookworm suite of the same snapshot (its line in
# packages.lock ends with the suite; tools/lock.ts says why), run against this root's libraries. apt is not told of
# it: its index is trixie's, where gdb-minimal is another version. /etc/gdb/gdbinit is written here: gdb starts a
# program itself, not through a shell (the shell it would find is OSSys's own, which is not a Linux program), and
# uses no hardware watchpoints.
source "${OSSYS_ROOT:?the base checkout: pnpm ports sets it}/toolchains/ports/lib.sh"
here="$(port linux-root)"
stage="$ports/systems/linux"
# The image's fonts as OSSys's fontconfig configuration names them (components/ossys-lgpl's gtk3 runtime), for the
# cache below: they are part of what the root is built from.
# (No fonts.conf, when the component that installs it, ossys-lgpl, is absent or not yet built: no fonts, no cache.)
fontdirs=$(sed -n 's|^ *<dir>\(/usr/share/fonts/[^<]*\)</dir>.*|\1|p' "$out/etc/fonts/fonts.conf" 2>/dev/null || true)
fontfiles=$(for d in $fontdirs; do [ -d "$out$d" ] && find "$out$d" -type f; done | sort)
up_to_date linux-root "$here/packages.lock" "$here"/tools/*.ts $( [ -n "$fontdirs" ] && echo "$out/etc/fonts/fonts.conf") $fontfiles \
  && [ -f "$stage/usr/share/doc/PACKAGES" ] && exit 0
# The cache's format is its fontconfig version's, so the build machine's fc-cache must be the root's (packages.lock's
# libfontconfig1: 2.15), which scripts/setup-dev.sh installs. With the fonts there and no such fc-cache the recipe
# stops, before fetching anything (an up-to-date root is left as it is), unless OSSYS_LINUX_NO_FONT_CACHE=1 says to
# build the root without the cache.
fc_want=$(awk '$1 == "libfontconfig1" { split($2, v, "."); print v[1] "." v[2] }' "$here/packages.lock")
fc_cache=""
if [ -n "$fontfiles" ] && [ "${OSSYS_LINUX_NO_FONT_CACHE:-}" != 1 ]; then
  fc_have=$(fc-cache --version 2>&1 | sed -n 's/^fontconfig version \([0-9]*\.[0-9]*\)\..*/\1/p')
  if [ "$fc_have" != "$fc_want" ]; then
    echo "linux-root: the font cache needs the build machine's fc-cache of fontconfig $fc_want (the root's), and it has ${fc_have:-none}:" \
      "install it (scripts/setup-dev.sh does), or set OSSYS_LINUX_NO_FONT_CACHE=1 to build the root without the cache" >&2
    exit 1
  fi
  fc_cache=1
fi

snapshot=$(awk '$1 == "snapshot" { print $2 }' "$here/packages.lock")
archive="https://snapshot.debian.org/archive/debian/$snapshot"
work="$ports/linux-root-work"
debs="$ports/debian"   # the packages as fetched, kept between builds (checked each time)
rm -rf "$work" "$stage"
mkdir -p "$work" "$debs" "$stage/etc" "$stage/usr/lib/x86_64-linux-gnu" "$stage/usr/share/doc"
lib=usr/lib/x86_64-linux-gnu
# Shared objects that only glibc's tools, debuggers and profilers load, or that nothing current links: left out.
unwanted='^(libBrokenLocale|libc_malloc_debug|libmemusage|libpcprofile|libthread_db|libnsl|libnss_compat|libnss_hesiod|libtic)\.so'
# Packages kept whole, as programs (above); their libraries come in with the rest. (Not libx11-data, Xlib's locale
# tables and Compose files: OSSys's own X has them, from the same libX11 1.8, in /usr/share/X11, which Blink finds
# first, and its locale.dir names only its own; of the package only the copyright file is kept, as of a library.)
programs=" man-db groff-base groff bsdextrautils htop gcc gcc-14 gcc-14-x86-64-linux-gnu gcc-x86-64-linux-gnu cpp cpp-14
  cpp-14-x86-64-linux-gnu cpp-x86-64-linux-gnu binutils binutils-x86-64-linux-gnu binutils-common libgcc-14-dev libc6-dev
  libc-dev-bin linux-libc-dev libcrypt-dev rpcsvc-proto strace gdb-minimal "
programs=" $(echo $programs) "
# Packages of which only the headers are kept, and the links the linker finds a library by (libX11.so): X's
# development files, so that an X program can be built with the root's gcc (gcc -lX11 -lXaw ...); not their static
# libraries, manual pages or pkg-config files (the root has no pkg-config).
headers=" x11proto-dev libxau-dev libxdmcp-dev libxcb1-dev libx11-dev libxext-dev libice-dev libsm-dev libxt-dev
  libxmu-headers libxmu-dev libxpm-dev libxaw7-dev "
headers=" $(echo $headers) "
# Packages of which only the manual pages are kept: not apt's "installed" (OSSys has its own of their programs).
manuals=" coreutils grep sed findutils diffutils tar gzip bzip2 xz-utils bash dash less nano vim-common make patch file
  tree procps psmisc wget curl git-man rsync screen tmux jq openssh-client unzip zip sqlite3 xxd debianutils manpages
  manpages-dev "
manuals=" $(echo $manuals) "
# What of a program's package is left out (paths in the unpacked package).
drop() {
  local d="$1" name="$2"
  rm -rf "$d/usr/share/doc" "$d/usr/share/locale" "$d/usr/share/info" "$d/usr/share/lintian" "$d/usr/share/bug" "$d/usr/lib/systemd"
  # (And what only a Linux machine's services read: cron jobs, AppArmor profiles, tmpfiles, desktop menu entries.)
  rm -rf "$d"/etc/cron.* "$d/etc/apparmor.d" "$d/usr/lib/tmpfiles.d" "$d/usr/share/applications" "$d/usr/share/doc-base"
  # (Only the English manual pages: man/man1 ..., not man/de/man1 ...)
  [ -d "$d/usr/share/man" ] && find "$d/usr/share/man" -mindepth 1 -maxdepth 1 ! -name 'man*' -exec rm -rf {} +
  case "$name" in
    # Link-time optimisation (lto1 and lto-dump, 61 MiB: gcc runs it only for -flto) and the plug-ins gdb's compile uses.
    gcc-14-x86-64-linux-gnu) rm -rf "$d/usr/libexec/gcc/x86_64-linux-gnu/14/lto1" "$d"/usr/bin/x86_64-linux-gnu-lto-dump-14 \
      "$d"/usr/share/man/man1/*lto-dump* "$d/usr/lib/gcc/x86_64-linux-gnu/14/plugin" ;;
    # The sanitizers' run-time (their shared libraries are not here: -fsanitize needs shadow memory Blink does not give).
    libgcc-14-dev) rm -f "$d"/usr/lib/gcc/x86_64-linux-gnu/14/lib{asan,hwasan,lsan,tsan,ubsan}{.a,.so,_preinit.o} ;;
    # gprofng, a profiler that samples with the processor's counters, which Blink has not.
    binutils|binutils-x86-64-linux-gnu) rm -rf "$d/etc/gprofng.rc" "$d"/usr/bin/*gprofng* "$d"/usr/bin/*gp-* \
      "$d/usr/lib/x86_64-linux-gnu/gprofng" "$d"/usr/share/man/man1/*gprofng* "$d"/usr/share/man/man1/*gp-* \
      "$d/usr/lib/x86_64-linux-gnu/ldscripts/stamp" ;;  # (an empty file ld never reads)
    # groff's X previewer (gxditview, xtotroff, its fonts and resources): an X Toolkit program, whose libraries are not here.
    groff) rm -rf "$d"/usr/bin/{gxditview,xtotroff} "$d"/usr/share/man/man1/{gxditview,xtotroff}.1.gz "$d/etc/X11" \
      "$d"/usr/share/groff/*/font/devX* "$d"/usr/share/groff/*/font/FontMap-X11 ;;
  esac
  return 0
}

{
  echo "The Debian packages this root is made from: Debian 13 (trixie), amd64, as they were in Debian's archive at"
  echo "$archive"
  echo "(snapshot.debian.org keeps every file Debian ever published, at a fixed address). Each line: the package, its"
  echo "version, and its source package with the address of the exact source it was built from (the .dsc, beside the"
  echo "source archives it names). Each package's licence is in usr/share/doc/<package>/copyright. Only part of most"
  echo "packages is here, unchanged: of a library, its shared libraries; of libc-bin, the C.UTF-8 locale; of tzdata,"
  echo "the zone files; of the programs (man-db, groff, htop, gcc, binutils, glibc's headers, strace, gdb), everything but their"
  echo "documentation, translations and the parts that cannot run here; of X's development packages, their headers and"
  echo "the links to their libraries; of the packages listed at the end, only their manual pages."
  echo
} > "$work/PACKAGES"
# What OSSys's apt (ports/apt) reads: the snapshot the root comes from, so that the packages it installs are from the
# same one, and each package and its version, which it takes as installed.
{
  echo "# The Debian packages Linux's system files are made from, for OSSys's apt: the snapshot of Debian's archive,"
  echo "# the suite, then each package and its version (only part of each package is here: see usr/share/doc/PACKAGES)."
  echo "snapshot $snapshot"
  echo "suite trixie"
} > "$work/packages"

manual_only="" other_suite=""
while read -r name version deb sha source sversion dsc suite; do
  case "$name" in ''|'#'*|snapshot) continue ;; esac
  file="$debs/$(basename "$deb")"
  [ -f "$file" ] || { curl -fsSL -o "$file.part" "$archive/$deb" && mv "$file.part" "$file"; } || { echo "linux-root: could not fetch $archive/$deb" >&2; exit 1; }
  echo "$sha  $file" | sha256sum -c - >/dev/null || { echo "linux-root: $deb does not match packages.lock" >&2; rm -f "$file"; exit 1; }
  d="$work/$name"; mkdir -p "$d"
  member=$(ar t "$file" | grep '^data\.tar')
  (cd "$d" && ar x "$file" "$member" && tar -xf "$member" --no-same-owner --no-same-permissions && rm "$member")
  doc="$d/usr/share/doc/$name"
  if [ -L "$doc" ]; then cp -a "$doc" "$stage/usr/share/doc/"
  elif [ -f "$doc/copyright" ]; then install -D -m 644 "$doc/copyright" "$stage/usr/share/doc/$name/copyright"
  else echo "linux-root: $name has no copyright file" >&2; exit 1; fi
  echo "$name $version  source: $source $sversion  $archive/$dsc" >> "$work/PACKAGES"
  # (Only the manual pages: the package is not installed, as far as apt is concerned.)
  if [[ "$manuals" == *" $name "* ]]; then
    for m in "$d"/usr/share/man/man*; do [ -d "$m" ] && mkdir -p "$stage/usr/share/man" && cp -a "$m" "$stage/usr/share/man/"; done
    manual_only+=" $name"
    continue
  fi
  # (A package of another suite is not apt's to know: its index, the root's suite's, has it at another version.)
  if [ -n "$suite" ]; then other_suite+=" $name ($suite)"; else echo "$name $version" >> "$work/packages"; fi
  if [[ "$programs" == *" $name "* ]]; then
    for top in bin sbin lib lib64; do
      [ -d "$d/$top" ] && [ ! -L "$d/$top" ] && { mkdir -p "$d/usr/$top"; cp -a "$d/$top/." "$d/usr/$top/"; rm -rf "${d:?}/$top"; }
    done
    drop "$d" "$name"
    cp -a "$d/." "$stage/"
    continue
  fi
  if [[ "$headers" == *" $name "* ]]; then
    [ -d "$d/usr/include" ] && mkdir -p "$stage/usr/include" && cp -a "$d/usr/include/." "$stage/usr/include/"
    for f in "$d/$lib"/*.so; do [ -L "$f" ] && cp -a "$f" "$stage/$lib/"; done
    continue
  fi
  # (Packages not yet moved to /usr put their libraries in /lib: merged, as /lib is a link to usr/lib here.)
  [ -d "$d/lib/x86_64-linux-gnu" ] && { mkdir -p "$d/$lib"; cp -a "$d/lib/x86_64-linux-gnu/." "$d/$lib/"; }
  if [ -d "$d/$lib" ]; then
    # (A library whose name ends in .so is one too when it is a file, not a link for the linker: libbfd-2.44-system.so.)
    for f in "$d/$lib"/*.so.* "$d/$lib"/ld-linux-x86-64.so.2 "$d/$lib"/*.so; do
      [ -e "$f" ] || [ -L "$f" ] || continue
      [[ "$f" == *.so && -L "$f" ]] && continue
      base=$(basename "$f"); [[ "$base" =~ $unwanted ]] && continue
      cp -a "$f" "$stage/$lib/"
    done
  fi
  [ -d "$d/usr/lib64" ] && cp -a "$d/usr/lib64" "$stage/usr/"
  # (Of glibc's character-set converters, UTF-16 and UTF-32 alone, with the list that names them: gdb converts each
  # symbol it looks up to UTF-32, and warns at every one without the converter.)
  if [ "$name" = libc6 ]; then
    mkdir -p "$stage/$lib/gconv"
    cp -a "$d/$lib/gconv/gconv-modules" "$d/$lib/gconv/UTF-16.so" "$d/$lib/gconv/UTF-32.so" "$stage/$lib/gconv/"
  fi
  [ "$name" = libc-bin ] && mkdir -p "$stage/usr/lib/locale" && cp -a "$d/usr/lib/locale/C.utf8" "$stage/usr/lib/locale/"
  # (The zones alone: not the tables, the compiled source or the leap-second lists, which glibc does not read, nor
  # localtime, a link to /etc/localtime, which is OSSys's to have or not.)
  if [ "$name" = tzdata ]; then
    cp -a "$d/usr/share/zoneinfo" "$stage/usr/share/"
    rm -f "$stage/usr/share/zoneinfo"/{*.tab,tzdata.zi,leapseconds,leap-seconds.list,localtime}
  fi
  # (ncurses-base's terminfo entries: curses programs (htop, tmux, vim) find none in OSSys's tree and stop at
  # "Error opening terminal"; the package is Essential, so nothing Depends on it for apt to install.)
  [ "$name" = ncurses-base ] && cp -a "$d/usr/share/terminfo" "$d/usr/share/tabset" "$stage/usr/share/"
  # (alsa-plugins' OSS module alone: the other plugins link PulseAudio, JACK, FFmpeg and more, none of which is here; it
  # plays through /dev/dsp, which OSSys has, and /etc/asound.conf below makes it ALSA's default.)
  if [ "$name" = libasound2-plugins ]; then
    install -D -m 755 "$d/$lib/alsa-lib/libasound_module_pcm_oss.so" "$stage/$lib/alsa-lib/libasound_module_pcm_oss.so"
  fi
done < "$here/packages.lock"
{ echo; echo "Of these, only the manual pages are here (OSSys has programs of its own for most of them):"; echo "$manual_only" | fold -s -w 116 | sed 's/^ *//'; } >> "$work/PACKAGES"
[ -z "$other_suite" ] || { echo; echo "From another suite of the same snapshot, and run against this root's libraries:$other_suite"; } >> "$work/PACKAGES"
# gdb starts the program it debugs directly: through a shell it would start OSSys's own, which Blink's ptrace cannot
# follow (ADR 0140); and it is told there are no hardware watchpoints (Blink's ptrace keeps the debug registers as
# words and refuses to enable one), so that `watch` steps the program instead.
if [ -x "$stage/usr/bin/gdb" ]; then
  mkdir -p "$stage/etc/gdb"
  cat > "$stage/etc/gdb/gdbinit" <<'CONF'
# gdb on OSSys: the program is started directly, not through a shell (the shell would be OSSys's own, which is not
# a Linux program and cannot be traced).
set startup-with-shell off
# No hardware watchpoints or breakpoints: watch works by stepping the program.
set can-use-hw-watchpoints 0
CONF
fi
# cc, as gcc's maintainer script would make it (update-alternatives).
ln -s gcc "$stage/usr/bin/cc"

# Merged /usr, as Debian has it: the loader is /lib64/ld-linux-x86-64.so.2, the libraries /lib/x86_64-linux-gnu/...
ln -s usr/lib "$stage/lib"
ln -s usr/lib64 "$stage/lib64"
[ -e "$stage/lib64/ld-linux-x86-64.so.2" ] || { echo "linux-root: no loader" >&2; exit 1; }
# Links that lead outside the root would lead into OSSys's tree: each made relative, within the root.
while IFS= read -r l; do
  t=$(readlink "$l"); rel=$(realpath -m --relative-to="$(dirname "$l")" "$stage$t")
  ln -sfn "$rel" "$l"
done < <(find "$stage" -type l -lname '/*')
# Links left without their target by what is left out (libthread_db's, the sanitizers', lto-dump): taken away, so that a missing
# file is said plainly.
find "$stage/usr/lib" "$stage/usr/bin" "$stage/usr/share/man" -xtype l -delete
# OpenSSL (OPENSSLDIR /usr/lib/ssl) finds its certificates in OSSys's own bundle, the one OSSys's programs use.
mkdir -p "$stage/usr/lib/ssl"
ln -s /etc/ssl/certs/ca-certificates.crt "$stage/usr/lib/ssl/cert.pem"
ln -s /etc/ssl/certs "$stage/usr/lib/ssl/certs"
# ALSA's default device is OSSys's /dev/dsp, through the OSS plugin (Blink passes the OSS ioctls to it): programs that
# play through libasound (aplay, SDL, most games) then make sound; with no configuration they find no device.
cat > "$stage/etc/asound.conf" <<'CONF'
# ALSA on OSSys: sound goes to /dev/dsp (the Audio module), through the OSS plugin.
pcm.!default {
  type oss
  device /dev/dsp
}
CONF
# fontconfig's cache of the image's fonts, in Debian's fontconfig's format (2.15, "le64"), so that an X program's first
# start in a session does not scan them (0.6 s under Blink). OSSys's fonts.conf names /usr/lib/fontconfig/cache first;
# OSSys's own there (for wasm32, "le32d8") is not in the linux-x86_64 personality's reach, so Blink finds this one in the
# root at the same path. Made by the build machine's fc-cache, which must be fontconfig 2.15 too (the format is the
# version's), over a copy of the fonts at their image paths (--sysroot: the cache names them without it), each
# directory given the time 0 and SOURCE_DATE_EPOCH=0, as the image gives every directory 0 (HTTPFS) and fontconfig
# takes a cache whose recorded time differs as stale. Left out, with a line, without the fonts (no fonts.conf in out/:
# the ossys-lgpl component absent) or when OSSYS_LINUX_NO_FONT_CACHE=1; with the fonts and the wrong fc-cache the
# recipe has stopped above.
if [ -n "$fc_cache" ]; then
  fc="$work/fontconfig"; mkdir -p "$fc/etc/fonts"
  { echo '<?xml version="1.0"?>'; echo '<fontconfig>'
    for d in $fontdirs; do [ -d "$out$d" ] && mkdir -p "$fc$(dirname "$d")" && cp -a "$out$d" "$fc$d" && echo "  <dir>$d</dir>"; done
    echo '  <cachedir>/usr/lib/fontconfig/cache</cachedir>'; echo '</fontconfig>'; } > "$fc/etc/fonts/fonts.conf"
  find "$fc/usr/share/fonts" -type d -exec touch -h -d @0 {} +
  FONTCONFIG_FILE=/etc/fonts/fonts.conf SOURCE_DATE_EPOCH=0 fc-cache --sysroot="$fc" -f >/dev/null
  mkdir -p "$stage/usr/lib/fontconfig/cache"
  cp "$fc"/usr/lib/fontconfig/cache/*-le64.cache-9 "$fc/usr/lib/fontconfig/cache/CACHEDIR.TAG" "$stage/usr/lib/fontconfig/cache/"
else
  if [ -n "$fontfiles" ]; then echo "linux-root: no font cache (OSSYS_LINUX_NO_FONT_CACHE=1)" >&2
  else echo "linux-root: no font cache (no fonts named by OSSys's fonts.conf in out/)" >&2; fi
fi
node "$here/tools/ldcache.ts" "$stage" >/dev/null
install -m 644 "$work/PACKAGES" "$stage/usr/share/doc/PACKAGES"
install -D -m 644 "$work/packages" "$stage/var/lib/ossys-linux/packages"
# Every file must be the group's alone: none may be empty (an empty file's blob is anyone's).
empty=$(find "$stage" -type f -empty | head -n 1)
[ -z "$empty" ] || { echo "linux-root: $empty is empty" >&2; exit 1; }
rm -rf "$work"
mark_built linux-root
echo "port: linux-root: $(find "$stage" -type f | wc -l) files, $(( $(du -sb --apparent-size "$stage" | cut -f1) / 1024 )) KiB -> $stage (the image's /usr/systems/linux, the group linux's)"
