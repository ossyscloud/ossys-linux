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
source "${OSSYS_ROOT:?the base checkout: pnpm ports sets it}/toolchains/ports/lib.sh"
here="$(port linux-root)"
stage="$ports/systems/linux"
up_to_date linux-root "$here/packages.lock" "$here"/tools/*.ts && [ -f "$stage/usr/share/doc/PACKAGES" ] && exit 0

snapshot=$(awk '$1 == "snapshot" { print $2 }' "$here/packages.lock")
archive="https://snapshot.debian.org/archive/debian/$snapshot"
work="$ports/linux-root-work"
debs="$ports/debian"   # the packages as fetched, kept between builds (checked each time)
rm -rf "$work" "$stage"
mkdir -p "$work" "$debs" "$stage/etc" "$stage/usr/lib/x86_64-linux-gnu" "$stage/usr/share/doc"
lib=usr/lib/x86_64-linux-gnu
# Shared objects that only glibc's tools, debuggers and profilers load, or that nothing current links: left out.
unwanted='^(libBrokenLocale|libc_malloc_debug|libmemusage|libpcprofile|libthread_db|libnsl|libnss_compat|libnss_hesiod|libtic)\.so'

{
  echo "The Debian packages this root is made from: Debian 13 (trixie), amd64, as they were in Debian's archive at"
  echo "$archive"
  echo "(snapshot.debian.org keeps every file Debian ever published, at a fixed address). Each line: the package, its"
  echo "version, and its source package with the address of the exact source it was built from (the .dsc, beside the"
  echo "source archives it names). Each package's licence is in usr/share/doc/<package>/copyright. Only part of each"
  echo "package is here (its shared libraries, the C.UTF-8 locale of libc-bin, tzdata's zone files), unchanged."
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

while read -r name version deb sha source sversion dsc; do
  case "$name" in ''|'#'*|snapshot) continue ;; esac
  file="$debs/$(basename "$deb")"
  [ -f "$file" ] || { curl -fsSL -o "$file.part" "$archive/$deb" && mv "$file.part" "$file"; } || { echo "linux-root: could not fetch $archive/$deb" >&2; exit 1; }
  echo "$sha  $file" | sha256sum -c - >/dev/null || { echo "linux-root: $deb does not match packages.lock" >&2; rm -f "$file"; exit 1; }
  d="$work/$name"; mkdir -p "$d"
  member=$(ar t "$file" | grep '^data\.tar')
  (cd "$d" && ar x "$file" "$member" && tar -xf "$member" --no-same-owner --no-same-permissions && rm "$member")
  # (Packages not yet moved to /usr put their libraries in /lib: merged, as /lib is a link to usr/lib here.)
  [ -d "$d/lib/x86_64-linux-gnu" ] && { mkdir -p "$d/$lib"; cp -a "$d/lib/x86_64-linux-gnu/." "$d/$lib/"; }
  if [ -d "$d/$lib" ]; then
    for f in "$d/$lib"/*.so.* "$d/$lib"/ld-linux-x86-64.so.2; do
      [ -e "$f" ] || [ -L "$f" ] || continue
      base=$(basename "$f"); [[ "$base" =~ $unwanted ]] && continue
      cp -a "$f" "$stage/$lib/"
    done
  fi
  [ -d "$d/usr/lib64" ] && cp -a "$d/usr/lib64" "$stage/usr/"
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
  doc="$d/usr/share/doc/$name"
  if [ -L "$doc" ]; then cp -a "$doc" "$stage/usr/share/doc/"
  elif [ -f "$doc/copyright" ]; then install -D -m 644 "$doc/copyright" "$stage/usr/share/doc/$name/copyright"
  else echo "linux-root: $name has no copyright file" >&2; exit 1; fi
  echo "$name $version  source: $source $sversion  $archive/$dsc" >> "$work/PACKAGES"
  echo "$name $version" >> "$work/packages"
done < "$here/packages.lock"

# Merged /usr, as Debian has it: the loader is /lib64/ld-linux-x86-64.so.2, the libraries /lib/x86_64-linux-gnu/...
ln -s usr/lib "$stage/lib"
ln -s usr/lib64 "$stage/lib64"
[ -e "$stage/lib64/ld-linux-x86-64.so.2" ] || { echo "linux-root: no loader" >&2; exit 1; }
# Links that lead outside the root would lead into OSSys's tree: each made relative, within the root.
while IFS= read -r l; do
  t=$(readlink "$l"); rel=$(realpath -m --relative-to="$(dirname "$l")" "$stage$t")
  ln -sfn "$rel" "$l"
done < <(find "$stage" -type l -lname '/*')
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
node "$here/tools/ldcache.ts" "$stage" >/dev/null
install -m 644 "$work/PACKAGES" "$stage/usr/share/doc/PACKAGES"
install -D -m 644 "$work/packages" "$stage/var/lib/ossys-linux/packages"
# Every file must be the group's alone: none may be empty (an empty file's blob is anyone's).
empty=$(find "$stage" -type f -empty | head -n 1)
[ -z "$empty" ] || { echo "linux-root: $empty is empty" >&2; exit 1; }
rm -rf "$work"
mark_built linux-root
echo "port: linux-root: $(find "$stage" -type f | wc -l) files, $(( $(du -sb --apparent-size "$stage" | cut -f1) / 1024 )) KiB -> $stage (the image's /usr/systems/linux, the group linux's)"
