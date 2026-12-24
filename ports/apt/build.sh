#!/usr/bin/env bash
# apt (and apt-get, the same program): OSSys's own installer of Debian's packages for Linux programs run through
# blink, /usr/bin/apt, for everyone (it is ours, BSD-3-Clause); without Linux's system files (someone outside the group
# linux) it says, in one line, that it needs them. apt.c says what it does. It installs packages from the same dated
# snapshot of Debian's archive as Linux's system files (the snapshot is read from the root's
# var/lib/ossys-linux/packages, which ports/linux-root writes) into the user's $HOME/linux, where blink looks after
# OSSys's own tree and before the system files.
#
# Linked with the ports' libarchive (a .deb's ar, its tars and their xz and gzip), liblzma, libbz2 and zlib, and
# OpenSSL's libcrypto (SHA-256 and the RSA arithmetic of the signature check). Fetches with the Net interface's
# http-request, or by running /bin/curl. Nothing forks or jumps: no Asyncify.
#
# Marked as the confined personality linux-x86_64's, as blink is (a custom section "ossys.confine" holding the name):
# the kernel holds apt, and whatever it starts, to that personality's reach, so apt can never touch more than a Linux
# program could (its state, its downloads and the root it installs into are all within that reach anyway).
#
# Two builds of the one source: apt, for the image, which takes Debian's archive and key whatever its environment
# says; and apt-test (-DOSSYS_APT_TESTING), kept beside the ports' output in $ports/apt-test and never in the image,
# which the component's tests run with an archive and a key of their own (OSSYS_APT_ARCHIVE, OSSYS_APT_KEY).
#
# debian-archive-key-13.asc is Debian's public archive signing key for trixie ("Debian Archive Automatic Signing Key
# (13/trixie)", primary 04B5 4C3C DCA7 9751 B16B C6B5 2256 29DF 75B1 88BD, signing subkey B8E5 F131 76D2 A7A7 5220
# 0280 78DB A3BC 47EF 2265), as published at https://ftp-master.debian.org/keys/archive-key-13.asc (fetched 13 Dec
# 2026); it is compiled into the program, and is what InRelease is checked against.
source "${OSSYS_ROOT:?the base checkout: pnpm ports sets it}/toolchains/ports/lib.sh"
here="$(port apt)"
dev="$ports/dev"
up_to_date apt "$here/apt.c" "$here/debian-archive-key-13.asc" "$repo/packages/c/ossys.c" "$repo/packages/c/include/ossys.h" "$repo/packages/c/include/ossys/abi.h" \
  && [ -x "$out/usr/bin/apt" ] && [ -x "$ports/apt-test/apt" ] && exit 0
for need in libarchive.a liblzma.a libbz2.a libz.a libcrypto.a; do
  [ -f "$dev/lib/$need" ] || { echo "port: apt needs $dev/lib/$need (pnpm ports libarchive openssl)" >&2; exit 1; }
done

work="$ports/apt-work"
rm -rf "$work" && mkdir -p "$work"
# The key as a C string, line by line (armour is letters, digits, + / = and its two dashed lines: nothing to escape).
{ echo '#define DEBIAN_ARCHIVE_KEY \'; sed 's/.*/  "&\\n" \\/' "$here/debian-archive-key-13.asc"; echo '  ""'; } > "$work/key.h"
export OSSYS_CC_NOASYNCIFY=1
for build in apt apt-test; do
  "$CC" -O2 -Wall $([ "$build" = apt-test ] && echo -DOSSYS_APT_TESTING) -I"$work" -I"$repo/packages/c/include" -I"$dev/include" \
    -o "$work/$build" "$here/apt.c" "$repo/packages/c/ossys.c" -L"$dev/lib" -larchive -llzma -lbz2 -lz -lcrypto
  # The custom section, appended (26 bytes: id 0, its size, the name's length, 13, the name, then "linux-x86_64").
  printf '\000\032\015ossys.confinelinux-x86_64' >> "$work/$build"
done
install -D -m 755 "$work/apt" "$out/usr/bin/apt"
ln -sf apt "$out/usr/bin/apt-get"
install -D -m 755 "$work/apt-test" "$ports/apt-test/apt"
rm -rf "$work"
mark_built apt
echo "port: apt: $(( $(stat -c %s "$out/usr/bin/apt") / 1024 )) KiB"
