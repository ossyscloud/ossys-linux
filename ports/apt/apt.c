/* apt: Debian's packages for OSSys's Linux personality, installed into the user's own root.

       apt update
       apt install [-y] [-s] <package>...
       apt remove [-y] [-s] <package>...
       apt list [--installed] [<pattern>]
       apt search <word>...
       apt show <package>...
       apt clean

   (apt-get is the same program.) Packages come from the same dated snapshot of Debian's archive as Linux's system
   files (/usr/systems/linux, the group linux's), which names it in var/lib/ossys-linux/packages, so the two cannot
   drift apart. They go into $HOME/linux, laid out as Debian lays out its root; blink looks there after OSSys's own
   tree and before the system files, so an installed program finds its libraries and its data at the paths it was
   built for. Nothing of a package is run: maintainer scripts are not, and what they would have done is not done (but
   for the links update-alternatives would make, which are read from the script, never run).

   Trust. The archive's InRelease is checked against Debian's archive signing key for trixie, compiled in (an
   OpenPGP signature, RSA with SHA-256, verified here with OpenSSL's big numbers and digests); its Date must not be
   after the snapshot's time, nor its Valid-Until (if it has one) before it; the index of packages against the
   SHA-256 the signed InRelease gives it, and it must list each of the system files' packages at the version the
   system files have (so an older InRelease signed by the same key, of an older point release, is refused); each
   package against the SHA-256 the index gives it. Each is checked in memory and used from the same bytes: nothing
   is read again from a file after it was checked. Nothing unverified is installed.

   State, under the user's root: var/lib/apt/ holds the index (packages: one line a package, sorted; packages.idx:
   the names and where each line starts, which is all a run reads of it; provides and descriptions, read when
   wanted), InRelease and Packages (as fetched: the signed text and the index it names), release (the snapshot the
   index is of), status (what is installed, how, and what it needs) and info/<package>.list (each file it
   installed). etc/ld.so.cache is made as ldconfig would, for the system files' libraries and the user's together.
   Downloaded packages are kept in /tmp/apt (not the home, which may be slow).

   Not trusted: all of that is in the user's home and /tmp, where every Linux program can write too. So the compact
   index decides only what is listed, shown and chosen: before anything is fetched for an install, the kept InRelease
   is verified again (signature, dates) and the kept Packages against it, and each chosen package's line must be
   the one the verified Packages gives. A kept download is used only if its bytes have the SHA-256 the verified
   index gives. Every path taken from a package, from the index or from apt's own state (a list's lines at remove)
   must lie inside the root, and the root is walked a name at a time (openat with O_NOFOLLOW and O_DIRECTORY on
   each), never through a link, for every file. (OSSys's directory descriptors stand for paths, not for the
   directories, so the walk refuses a link that is there when it looks, not one put there between two steps; apt
   is itself confined, as Linux programs are, so such a race gains nothing a Linux program has not already got.)

   Copyright (c) 2026, the OSSys authors. BSD-3-Clause. */
#define _GNU_SOURCE
#include <archive.h>
#include <archive_entry.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <limits.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __wasm__
#include <ossys/abi.h>
#endif
#include "key.h" /* DEBIAN_ARCHIVE_KEY: the armoured key, made by the recipe from debian-archive-key-13.asc */

extern char **environ;

#define SUITE "trixie"
#define ARCH "amd64"
#define SYSTEM_ROOT "/usr/systems/linux"
#define CACHE "/tmp/apt"
#define LIBDIR "usr/lib/x86_64-linux-gnu"

/* The settings the tests give in the environment (an archive in a directory, a key of their own, another system
   root or user's root) are read only by the test build (the recipe's apt-test, never in the image): the apt users
   run takes Debian's archive and key whatever its environment says. */
#ifdef OSSYS_APT_TESTING
#define TEST_ENV(name) getenv(name)
#else
#define TEST_ENV(name) ((char *)NULL)
#endif

static const char *me = "apt";
static const char *sysroot, *root;  /* the system files; the user's root */
static int rootfd = -1, statefd = -1, cachefd = -1; /* the user's root, its var/lib/apt and /tmp/apt, each walked to without a link */
static int yes, simulate, with_recommends;

/* ---- Small things ----------------------------------------------------------------------------------------- */

static void say(const char *format, ...) __attribute__((format(printf, 1, 2)));
static void say(const char *format, ...) {
  va_list a;
  va_start(a, format);
  fprintf(stderr, "%s: ", me);
  vfprintf(stderr, format, a);
  fputc('\n', stderr);
  va_end(a);
}

static void die(const char *format, ...) __attribute__((format(printf, 1, 2), noreturn));
static void die(const char *format, ...) {
  va_list a;
  va_start(a, format);
  fprintf(stderr, "%s: ", me);
  vfprintf(stderr, format, a);
  fputc('\n', stderr);
  va_end(a);
  exit(100);
}

static void *must(void *p) {
  if (!p) die("out of memory");
  return p;
}
#define xmalloc(n) must(malloc(n))
#define xrealloc(p, n) must(realloc(p, n))
#define xstrdup(s) ((char *)must(strdup(s)))

static char *fmt(const char *format, ...) __attribute__((format(printf, 1, 2)));
static char *fmt(const char *format, ...) {
  va_list a;
  char *s;
  va_start(a, format);
  if (vasprintf(&s, format, a) < 0) die("out of memory");
  va_end(a);
  return s;
}

/* A growing buffer. */
typedef struct { char *p; size_t n, cap; } buf;
static void put(buf *b, const void *d, size_t n) {
  if (b->n + n + 1 > b->cap) {
    b->cap = (b->n + n + 1) * 2;
    b->p = xrealloc(b->p, b->cap);
  }
  memcpy(b->p + b->n, d, n);
  b->n += n;
  b->p[b->n] = 0;
}
static void puts_(buf *b, const char *s) { put(b, s, strlen(s)); }

/* A list of pointers. */
typedef struct { void **v; size_t n, cap; } list;
static void push(list *l, void *p) {
  if (l->n == l->cap) l->v = xrealloc(l->v, (l->cap = l->cap ? l->cap * 2 : 16) * sizeof *l->v);
  l->v[l->n++] = p;
}

/* The whole of an open file from where it is (with a zero after it), or NULL. */
static char *slurp_fd(int fd, size_t *len) {
  struct stat st;
  buf b = { 0 };
  if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size > 0 && (uint64_t)st.st_size < SIZE_MAX / 2) {
    b.cap = (size_t)st.st_size + 1;
    b.p = xmalloc(b.cap);
  }
  char chunk[65536];
  ssize_t r;
  while ((r = read(fd, chunk, sizeof chunk)) > 0 || (r < 0 && errno == EINTR))
    if (r > 0) put(&b, chunk, (size_t)r);
  if (r < 0) { free(b.p); return NULL; }
  if (!b.p) b.p = xstrdup("");
  b.p[b.n] = 0;
  if (len) *len = b.n;
  return b.p;
}

/* The whole of a file named by a trusted path (the system files', a test's archive), or NULL. */
static char *slurp(const char *path, size_t *len) {
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return NULL;
  char *d = slurp_fd(fd, len);
  close(fd);
  return d;
}

/* The whole of the regular file `name` in the directory `dir`, never through a link: NULL (errno) if it is not
   one, or is not there. */
static char *slurp_at(int dir, const char *name, size_t *len) {
  int fd = dir < 0 ? -1 : openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) return NULL;
  struct stat st;
  char *d = NULL;
  if (fstat(fd, &st)) {}
  else if (!S_ISREG(st.st_mode)) errno = EINVAL;
  else d = slurp_fd(fd, len);
  int e = errno;
  close(fd);
  errno = e;
  return d;
}

/* Whether a path apt keeps or acts on lies inside the root: relative, with no empty, "." or ".." name, no control
   character (a line end or a tab would break apt's lists), and not too long. */
static int inside(const char *p) {
  if (!*p || *p == '/' || strlen(p) >= PATH_MAX) return 0;
  for (const char *c = p; *c;) {
    size_t n = strcspn(c, "/");
    if (!n || (n == 1 && c[0] == '.') || (n == 2 && c[0] == '.' && c[1] == '.')) return 0;
    for (size_t i = 0; i < n; i++)
      if ((unsigned char)c[i] < 32 || c[i] == 127) return 0;
    c += n;
    if (*c == '/' && !*++c) return 0;
  }
  return 1;
}

/* The directory `rel` below the directory `base`, walked one name at a time from it, each opened with O_NOFOLLOW
   and O_DIRECTORY, so that a link anywhere on the way is refused (ELOOP), and a file (ENOTDIR); with `make`, each
   that is not there is made, and noted in `noted` ("path/", relative to base) when that is given. A descriptor, or
   -1 (errno). Every file apt writes, removes or reads in the root is reached so, each time, from the root. */
static int walk_dir(int base, const char *rel, int make, list *noted) {
  int fd = base < 0 ? -1 : fcntl(base, F_DUPFD_CLOEXEC, 0);
  for (const char *c = rel; fd >= 0 && *c;) {
    size_t n = strcspn(c, "/");
    if (!n) { c++; continue; }
    char *name = strndup(c, n);
    int next = openat(fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (next < 0 && errno == ENOENT && make) {
      if (!mkdirat(fd, name, 0755) && noted) push(noted, fmt("%.*s/", (int)(c + n - rel), rel));
      next = openat(fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    }
    int e = errno;
    free(name);
    close(fd);
    errno = e;
    fd = next;
    c += n;
  }
  return fd;
}

/* The directory holding `path` (inside the root, as `inside` has it) walked to from the root as walk_dir does, and
   the last name of the path in *leaf: a descriptor, or -1 (errno). */
static int parent_of(const char *path, const char **leaf, int make, list *noted) {
  const char *s = strrchr(path, '/');
  *leaf = s ? s + 1 : path;
  if (!s) return walk_dir(rootfd, "", 0, NULL);
  char *dir = strndup(path, (size_t)(s - path));
  int fd = walk_dir(rootfd, dir, make, noted);
  int e = errno;
  free(dir);
  errno = e;
  return fd;
}

/* Writes a file whole into the directory `dir`, by a new name then renamed over the old (a link there is replaced,
   never followed). `shown` names it in an error. */
static void spill_at(int dir, const char *name, const void *data, size_t len, const char *shown) {
  char *tmp = fmt("%s.new", name);
  unlinkat(dir, tmp, 0);
  int fd = openat(dir, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
  const char *p = data;
  while (fd >= 0 && len) {
    ssize_t w = write(fd, p, len);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) { close(fd); fd = -1; break; }
    p += w;
    len -= (size_t)w;
  }
  if (fd < 0 || close(fd) || renameat(dir, tmp, dir, name)) die("cannot write %s: %s", shown, strerror(errno));
  free(tmp);
}
/* ...in apt's own state, var/lib/apt. */
static void spill(const char *name, const void *data, size_t len) {
  char *shown = fmt("%s/var/lib/apt/%s", root, name);
  spill_at(statefd, name, data, len, shown);
  free(shown);
}

/* Opens the user's root and its var/lib/apt (making them, if `make`), walking from / without a link. 0, or -1. */
static int open_root(int make) {
  if (statefd >= 0) return 0;
  if (rootfd < 0) {
    int top = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    rootfd = walk_dir(top, root, make, NULL);
    if (top >= 0) close(top);
    if (rootfd < 0) {
      if (errno == ELOOP || errno == ENOTDIR) die("%s: a link or a file is in the way of the root apt installs into: nothing is done", root);
      return -1;
    }
  }
  statefd = walk_dir(rootfd, "var/lib/apt", make, NULL);
  if (statefd < 0 && (errno == ELOOP || errno == ENOTDIR)) die("%s/var/lib/apt: a link or a file is in the way: nothing is done", root);
  return statefd < 0 ? -1 : 0;
}
static void open_cache(void) {
  if (cachefd >= 0) return;
  int top = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  cachefd = walk_dir(top, CACHE, 1, NULL);
  if (top >= 0) close(top);
  if (cachefd < 0) die("cannot make " CACHE ": %s", strerror(errno));
}

static const char *mib(double bytes) {
  static char s[4][32];
  static int k;
  char *o = s[k++ & 3];
  if (bytes < 1e6) snprintf(o, 32, "%.0f kB", bytes > 0 && bytes < 1000 ? 1 : bytes / 1000);
  else snprintf(o, 32, "%.1f MB", bytes / 1e6);
  return o;
}

static int ask(const char *question) {
  if (yes) return 1;
  fprintf(stdout, "%s [Y/n] ", question);
  fflush(stdout);
  char line[64];
  if (!fgets(line, sizeof line, stdin)) { puts(""); return 0; }
  return line[0] == '\n' || line[0] == 'y' || line[0] == 'Y';
}

/* ---- Digests and Debian's versions -------------------------------------------------------------------------- */

static void hex(const unsigned char *d, size_t n, char *out) {
  for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", d[i]);
}

/* The SHA-256 of bytes in memory, in hex. (Each thing apt checks is checked in memory, and used from those bytes.) */
static void sha256_mem(const void *data, size_t len, char out[65]) {
  unsigned char d[32];
  EVP_MD_CTX *c = must(EVP_MD_CTX_new());
  EVP_DigestInit_ex(c, EVP_sha256(), NULL);
  EVP_DigestUpdate(c, data, len);
  EVP_DigestFinal_ex(c, d, NULL);
  EVP_MD_CTX_free(c);
  hex(d, 32, out);
}

/* Debian's grammar for a package's name (lower-case letters, digits, + - and ., at least two, beginning with a
   letter or digit): a name is checked before it becomes part of a file's name or of apt's state. */
static int name_ok(const char *s) {
  size_t n = strlen(s);
  if (n < 2 || n > 200 || !(islower((unsigned char)s[0]) || isdigit((unsigned char)s[0]))) return 0;
  for (size_t i = 0; i < n; i++)
    if (!islower((unsigned char)s[i]) && !isdigit((unsigned char)s[i]) && !strchr("+-.", s[i])) return 0;
  return 1;
}
/* A version as Debian writes them (epoch, upstream version, revision: letters, digits and . + ~ : -). */
static int version_ok(const char *s) {
  size_t n = strlen(s);
  if (!n || n > 200) return 0;
  for (size_t i = 0; i < n; i++)
    if (!isalnum((unsigned char)s[i]) && !strchr(".+~:-", s[i])) return 0;
  return 1;
}
/* A SHA-256 in lower-case hex. */
static int sha_ok(const char *s) {
  size_t n = strspn(s, "0123456789abcdef");
  return n == 64 && !s[n];
}
/* A .deb's path in the archive (its Filename): inside it, of the characters Debian's pool uses. */
static int filename_ok(const char *s) {
  size_t n = strlen(s);
  return inside(s) && n > 4 && !strcmp(s + n - 4, ".deb") && strspn(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+._~%/-") == n;
}

/* dpkg's comparison of version parts: letters before anything else but '~', which sorts before everything, even the end. */
static int order(int c) {
  if (isdigit(c)) return 0;
  if (isalpha(c)) return c;
  if (c == '~') return -1;
  if (c) return c + 256;
  return 0;
}
static int verrevcmp(const char *a, const char *ae, const char *b, const char *be) {
  while (a < ae || b < be) {
    int first = 0;
    while ((a < ae && !isdigit((unsigned char)*a)) || (b < be && !isdigit((unsigned char)*b))) {
      int ac = a < ae ? order((unsigned char)*a) : 0, bc = b < be ? order((unsigned char)*b) : 0;
      if (ac != bc) return ac - bc;
      a++;
      b++;
    }
    while (a < ae && *a == '0') a++;
    while (b < be && *b == '0') b++;
    while (a < ae && b < be && isdigit((unsigned char)*a) && isdigit((unsigned char)*b)) {
      if (!first) first = *a - *b;
      a++;
      b++;
    }
    if (a < ae && isdigit((unsigned char)*a)) return 1;
    if (b < be && isdigit((unsigned char)*b)) return -1;
    if (first) return first;
  }
  return 0;
}
/* Debian's version order: the epoch as a number, then the upstream version, then the revision. */
static int vercmp(const char *a, const char *b) {
  const char *ca = strchr(a, ':'), *cb = strchr(b, ':');
  long ea = ca ? strtol(a, NULL, 10) : 0, eb = cb ? strtol(b, NULL, 10) : 0;
  if (ea != eb) return ea < eb ? -1 : 1;
  a = ca ? ca + 1 : a;
  b = cb ? cb + 1 : b;
  const char *ra = strrchr(a, '-'), *rb = strrchr(b, '-');
  const char *ua = ra ? ra : a + strlen(a), *ub = rb ? rb : b + strlen(b);
  int r = verrevcmp(a, ua, b, ub);
  if (r) return r;
  const char *xa = ra ? ra + 1 : "", *xb = rb ? rb + 1 : "";
  return verrevcmp(xa, xa + strlen(xa), xb, xb + strlen(xb));
}
/* Whether `have` meets "op want" (op one of << <= = >= >>, and < > as Debian once wrote <= >=). */
static int meets(const char *have, const char *op, const char *want) {
  if (!op || !*op) return 1;
  if (!have) return 0;
  int c = vercmp(have, want);
  if (!strcmp(op, "=")) return c == 0;
  if (!strcmp(op, ">=") || !strcmp(op, ">")) return c >= 0;
  if (!strcmp(op, "<=") || !strcmp(op, "<")) return c <= 0;
  if (!strcmp(op, ">>")) return c > 0;
  if (!strcmp(op, "<<")) return c < 0;
  return 0;
}

/* ---- OpenPGP: Debian's signature on InRelease ---------------------------------------------------------------- */

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* The bytes of the first armoured block after `from` (its header lines and checksum line skipped). */
static unsigned char *dearmour(const char *from, size_t *len) {
  const char *p = strstr(from, "-----BEGIN PGP ");
  if (!p || !(p = strstr(p, "\n\n"))) return NULL;
  for (p += 2; *p == '\r' || *p == '\n'; p++) {}
  buf b = { 0 };
  unsigned v = 0;
  int bits = 0;
  for (; *p && *p != '=' && *p != '-'; p++) {
    const char *c = strchr(B64, *p);
    if (!c || !*p) continue;
    v = v << 6 | (unsigned)(c - B64);
    if ((bits += 6) >= 8) {
      bits -= 8;
      unsigned char o = (unsigned char)(v >> bits);
      put(&b, &o, 1);
    }
  }
  *len = b.n;
  return (unsigned char *)b.p;
}

/* The next packet in [*p, end): its tag, its body and its length; 0 at the end or when malformed. */
static int packet(const unsigned char **p, const unsigned char *end, const unsigned char **body, size_t *len) {
  const unsigned char *q = *p;
  if (q >= end || !(*q & 0x80)) return 0;
  int tag;
  size_t n;
  if (*q & 0x40) {
    tag = *q++ & 0x3f;
    if (q >= end) return 0;
    if (*q < 192) n = *q++;
    else if (*q < 224) { if (q + 2 > end) return 0; n = ((size_t)(q[0] - 192) << 8) + q[1] + 192; q += 2; }
    else if (*q == 255) { if (q + 5 > end) return 0; n = (size_t)q[1] << 24 | (size_t)q[2] << 16 | (size_t)q[3] << 8 | q[4]; q += 5; }
    else return 0; /* partial lengths: not in keys or signatures */
  } else {
    tag = (*q >> 2) & 0xf;
    int lt = *q++ & 3;
    if (lt == 0) { if (q + 1 > end) return 0; n = *q++; }
    else if (lt == 1) { if (q + 2 > end) return 0; n = (size_t)q[0] << 8 | q[1]; q += 2; }
    else if (lt == 2) { if (q + 4 > end) return 0; n = (size_t)q[0] << 24 | (size_t)q[1] << 16 | (size_t)q[2] << 8 | q[3]; q += 4; }
    else return 0;
  }
  if (n > (size_t)(end - q)) return 0;
  *body = q;
  *len = n;
  *p = q + n;
  return tag;
}

/* An MPI at *p: its bytes and length, *p moved past it; 0, or -1. */
static int mpi(const unsigned char **p, const unsigned char *end, const unsigned char **v, size_t *len) {
  if (*p + 2 > end) return -1;
  size_t n = (((size_t)(*p)[0] << 8 | (*p)[1]) + 7) >> 3;
  if (*p + 2 + n > end) return -1;
  *v = *p + 2;
  *len = n;
  *p += 2 + n;
  return 0;
}

typedef struct { unsigned char fpr[20]; BIGNUM *n, *e; } rsakey;

/* The RSA keys (primary and subkeys, version 4) of an armoured public key block. */
static size_t keys(const char *armoured, rsakey *out, size_t most) {
  size_t len, got = 0;
  unsigned char *b = dearmour(armoured, &len);
  if (!b) return 0;
  const unsigned char *p = b, *end = b + len, *body;
  size_t n;
  int tag;
  while ((tag = packet(&p, end, &body, &n)) && got < most) {
    if ((tag != 6 && tag != 14) || n < 6 || body[0] != 4 || body[5] != 1) continue;
    const unsigned char *q = body + 6, *m, *e;
    size_t ml, el;
    if (mpi(&q, body + n, &m, &ml) || mpi(&q, body + n, &e, &el)) continue;
    unsigned char head[3] = { 0x99, (unsigned char)(n >> 8), (unsigned char)n };
    EVP_MD_CTX *c = must(EVP_MD_CTX_new());
    EVP_DigestInit_ex(c, EVP_sha1(), NULL);
    EVP_DigestUpdate(c, head, 3);
    EVP_DigestUpdate(c, body, n);
    EVP_DigestFinal_ex(c, out[got].fpr, NULL);
    EVP_MD_CTX_free(c);
    out[got].n = BN_bin2bn(m, (int)ml, NULL);
    out[got].e = BN_bin2bn(e, (int)el, NULL);
    got++;
  }
  free(b);
  return got;
}

/* The text a cleartext signature covers, as signed (dash-escapes taken away, each line's trailing spaces and tabs
   dropped, lines joined by CR LF, no line end after the last), and the hash the armour names. NULL if malformed. */
static char *signed_text(const char *msg, size_t *len, const char **sig) {
  const char *p = strstr(msg, "-----BEGIN PGP SIGNED MESSAGE-----");
  if (p != msg || !(p = strstr(p, "\n\n"))) return NULL;
  p += 2;
  const char *end = strstr(p, "\n-----BEGIN PGP SIGNATURE-----");
  if (!end) return NULL;
  *sig = end + 1;
  buf b = { 0 };
  put(&b, "", 0);
  while (p <= end) {
    const char *nl = memchr(p, '\n', (size_t)(end - p + 1));
    const char *e = nl ? nl : end;
    if (p[0] == '-' && p[1] == ' ') p += 2;
    const char *t = e;
    while (t > p && (t[-1] == ' ' || t[-1] == '\t' || t[-1] == '\r')) t--;
    if (b.n) put(&b, "\r\n", 2);
    put(&b, p, (size_t)(t - p));
    if (e >= end) break;
    p = e + 1;
  }
  *len = b.n;
  return b.p;
}

/* Whether one of the signatures on a cleartext-signed message (InRelease) is a good one by one of `k`. The
   signed text (with LF line ends, as it reads) in *text. */
static int verify(const char *msg, const rsakey *k, size_t nk, char **text) {
  size_t tlen, slen;
  const char *armour;
  char *t = signed_text(msg, &tlen, &armour);
  if (!t) return 0;
  unsigned char *s = dearmour(armour, &slen);
  if (!s) { free(t); return 0; }
  const unsigned char *p = s, *end = s + slen, *body;
  size_t n;
  int tag, good = 0;
  while (!good && (tag = packet(&p, end, &body, &n))) {
    /* version 4, a signature of a canonical text (0x01), RSA, SHA-256 or SHA-512 */
    if (tag != 2 || n < 6 || body[0] != 4 || body[1] != 1 || body[2] != 1 || (body[3] != 8 && body[3] != 10)) continue;
    size_t hashed = (size_t)body[4] << 8 | body[5];
    if (6 + hashed + 2 > n) continue;
    const unsigned char *u = body + 6 + hashed;
    size_t unhashed = (size_t)u[0] << 8 | u[1];
    if (6 + hashed + 2 + unhashed + 2 > n) continue;
    /* who signed: the issuer's fingerprint (subpacket 33) or key id (16), hashed or not */
    unsigned char fpr[20], id[8];
    int hasfpr = 0, hasid = 0;
    for (int part = 0; part < 2; part++) {
      const unsigned char *sp = part ? u + 2 : body + 6, *se = sp + (part ? unhashed : hashed);
      while (sp < se) {
        size_t l = *sp++;
        if (l >= 192 && l < 255) { if (sp >= se) break; l = ((l - 192) << 8) + *sp++ + 192; }
        else if (l == 255) { if (sp + 4 > se) break; l = (size_t)sp[0] << 24 | (size_t)sp[1] << 16 | (size_t)sp[2] << 8 | sp[3]; sp += 4; }
        if (!l || l > (size_t)(se - sp)) break;
        int type = sp[0] & 0x7f;
        if (type == 33 && l == 22 && sp[1] == 4) { memcpy(fpr, sp + 2, 20); hasfpr = 1; }
        if (type == 16 && l == 9) { memcpy(id, sp + 1, 8); hasid = 1; }
        sp += l;
      }
    }
    const rsakey *key = NULL;
    for (size_t i = 0; i < nk && !key; i++)
      if ((hasfpr && !memcmp(k[i].fpr, fpr, 20)) || (!hasfpr && hasid && !memcmp(k[i].fpr + 12, id, 8))) key = &k[i];
    if (!key) continue;
    const unsigned char *q = u + 2 + unhashed + 2, *sv;
    size_t svl;
    if (mpi(&q, body + n, &sv, &svl)) continue;
    /* the digest: the text, the signature's hashed part, then 0x04 0xff and that part's length */
    const EVP_MD *md = body[3] == 8 ? EVP_sha256() : EVP_sha512();
    unsigned char d[64], trailer[6] = { 4, 0xff, (unsigned char)((6 + hashed) >> 24), (unsigned char)((6 + hashed) >> 16), (unsigned char)((6 + hashed) >> 8), (unsigned char)(6 + hashed) };
    unsigned dl;
    EVP_MD_CTX *c = must(EVP_MD_CTX_new());
    EVP_DigestInit_ex(c, md, NULL);
    EVP_DigestUpdate(c, t, tlen);
    EVP_DigestUpdate(c, body, 6 + hashed);
    EVP_DigestUpdate(c, trailer, 6);
    EVP_DigestFinal_ex(c, d, &dl);
    EVP_MD_CTX_free(c);
    /* RSA: s^e mod n must be PKCS #1 v1.5's encoding of the digest */
    static const unsigned char P256[] = { 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20 };
    static const unsigned char P512[] = { 0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40 };
    const unsigned char *prefix = body[3] == 8 ? P256 : P512;
    size_t klen = (size_t)BN_num_bytes(key->n);
    if (svl > klen || klen < 64 || klen > 1024) continue;
    BIGNUM *sb = BN_bin2bn(sv, (int)svl, NULL), *m = BN_new();
    BN_CTX *bc = BN_CTX_new();
    unsigned char em[1024];
    if (sb && m && bc && BN_cmp(sb, key->n) < 0 && BN_mod_exp(m, sb, key->e, key->n, bc) && BN_bn2binpad(m, em, (int)klen) == (int)klen) {
      size_t tl = 19 + dl, ps = klen - 3 - tl;
      int ok = klen >= tl + 11 && em[0] == 0 && em[1] == 1 && em[2 + ps] == 0;
      for (size_t i = 0; ok && i < ps; i++) ok = em[2 + i] == 0xff;
      good = ok && !memcmp(em + 3 + ps, prefix, 19) && !memcmp(em + 3 + ps + 19, d, dl);
    }
    BN_free(sb);
    BN_free(m);
    BN_CTX_free(bc);
  }
  free(s);
  if (good) {
    /* the text as it reads: CR LF back to LF */
    char *o = t;
    for (char *i = t; *i; i++)
      if (!(i[0] == '\r' && i[1] == '\n')) *o++ = *i;
    *o++ = '\n';
    *o = 0;
    *text = t;
  } else free(t);
  return good;
}

/* ---- Fetching ------------------------------------------------------------------------------------------------ */

static const char *archive_base; /* the snapshot's address, or a directory standing for one (tests) */
static int helper_said;

/* Fetches a URL by the Net interface's http-request (the browser's fetch: only servers that send CORS headers, which
   Debian's archive does not; in the `ossys` command, Node's, which needs none). 0; 1 for an answer that is not 200
   (said); -1 when no answer came. */
static int via_fetch(const char *url, int fd) {
#ifdef __wasm__
  static ossys_handle net;
  static int looked;
  if (!looked) looked = ossys_lookup(OSSYS_NET_NETWORK, &net) == 0 ? 1 : -1;
  if (looked < 0) return -1;
  ossys_net_http_header_t ua = { "user-agent", "apt (OSSys)" };
  ossys_net_http_request_t req = { "GET", url, { &ua, 1 }, { NULL, 0 }, 120000 };
  ossys_net_http_response_t res;
  ossys_net_error_t error;
  if (ossys_net_network_http_request(net, req, &res, &error) != 0) { ossys_release(); return -1; }
  ossys_handle body = res.body;
  if (res.status != 200) {
    say("%s: %u %s", url, res.status, res.status_text);
    ossys_drop(body);
    ossys_release();
    return 1;
  }
  ossys_release();
  int r = 0;
  while (r == 0) {
    ossys_bytes piece;
    if (ossys_net_http_body_read(body, 1 << 20, &piece, &error) != 0) { r = -1; break; }
    if (!piece.len) break;
    for (size_t at = 0; at < piece.len;) {
      ssize_t w = write(fd, piece.data + at, piece.len - at);
      if (w <= 0) { r = -1; break; }
      at += (size_t)w;
    }
    ossys_release();
  }
  ossys_release();
  ossys_drop(body);
  return r;
#else
  (void)url;
  (void)fd;
  return -1;
#endif
}

/* By curl, whose TLS is its own, over OSSys's sockets: through the relay (the site's, or the ossys-netd helper). It
   writes to its standard output, which is the file apt opened (curl is given no path to follow). */
static int via_curl(const char *url, int fd) {
  char *argv[] = { "curl", "-fsL", "-A", "apt (OSSys)", (char *)url, NULL };
  pid_t pid;
  int status;
  posix_spawn_file_actions_t fa;
  posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_adddup2(&fa, fd, 1);
  posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
  int r = posix_spawn(&pid, "/bin/curl", &fa, NULL, argv, environ);
  posix_spawn_file_actions_destroy(&fa);
  if (r) return -1;
  while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  if (WIFEXITED(status) && WEXITSTATUS(status) == 22) return 1;
  return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

/* Fetches a path of the archive into /tmp/apt, as `keep` there (or nothing kept, if NULL), and gives its bytes,
   read back from the descriptor written (*len), to be checked and used from memory. NULL (said) if it could not be
   had. The file is made afresh (O_EXCL, O_NOFOLLOW: nothing planted there is written through). */
static char *get(const char *path, const char *keep, size_t *len) {
  open_cache();
  char *part = fmt("%s.part", keep ? keep : "fetch");
  unlinkat(cachefd, part, 0);
  int fd = openat(cachefd, part, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
  if (fd < 0) { say(CACHE "/%s: %s", part, strerror(errno)); free(part); return NULL; }
  int r;
  if (archive_base[0] == '/') {
    char *from = fmt("%s/%s", archive_base, path);
    size_t n;
    char *d = slurp(from, &n);
    if (!d) say("%s: %s", from, strerror(errno));
    r = d ? 0 : 1;
    for (size_t at = 0; d && at < n && !r;) {
      ssize_t w = write(fd, d + at, n - at);
      if (w <= 0) r = -1;
      else at += (size_t)w;
    }
    free(d);
    free(from);
  } else {
    char *url = fmt("%s/%s", archive_base, path);
    r = via_fetch(url, fd);
    for (int tries = 0; r < 0 && tries < 3 && !ftruncate(fd, 0) && lseek(fd, 0, SEEK_SET) == 0; tries++) r = via_curl(url, fd);
    if (r < 0 && !helper_said++)
      say("cannot fetch %s: Debian's archive does not let a page in a browser read it (it sends no CORS headers), so "
          "OSSys reaches it through its network relay: turn on the relay in Configure > Network (the site's own, or "
          "the ossys-netd helper on your computer) and try again", url);
    else if (r > 0) say("cannot fetch %s", url);
    free(url);
  }
  char *bytes = NULL;
  if (r == 0 && lseek(fd, 0, SEEK_SET) == 0) bytes = slurp_fd(fd, len);
  close(fd);
  if (bytes && keep && !renameat(cachefd, part, cachefd, keep)) {}
  else unlinkat(cachefd, part, 0);
  free(part);
  return bytes;
}

/* ---- The system files, and the index ------------------------------------------------------------------------- */

typedef struct { char *name, *version, *provides; } nv;
static list rootpkgs; /* nv: the packages Linux's system files are made from */
static char *snapshot;
static time_t snapshot_time;
static int nv_cmp(const void *a, const void *b) { return strcmp((*(nv *const *)a)->name, (*(nv *const *)b)->name); }

static void read_system(void) {
  char *path = fmt("%s/var/lib/ossys-linux/packages", sysroot);
  char *t = slurp(path, NULL);
  if (!t) {
    struct stat st;
    if (stat(sysroot, &st)) die("needs Linux's system files, which are in " SYSTEM_ROOT " for members of the group linux");
    die("%s: %s (Linux's system files are older than this apt)", path, strerror(errno));
  }
  for (char *line = strtok(t, "\n"); line; line = strtok(NULL, "\n")) {
    if (line[0] == '#') continue;
    char *sp = strchr(line, ' ');
    if (!sp) continue;
    *sp = 0;
    if (!strcmp(line, "snapshot")) snapshot = sp + 1;
    else if (strcmp(line, "suite")) {
      nv *p = must(calloc(1, sizeof *p));
      p->name = line;
      p->version = sp + 1;
      push(&rootpkgs, p);
    }
  }
  if (!snapshot) die("%s names no snapshot", path);
  qsort(rootpkgs.v, rootpkgs.n, sizeof *rootpkgs.v, nv_cmp); /* (looked for by name in an index: root_seen) */
  int y, mo, d, h, mi, s;
  char z;
  if (strlen(snapshot) != 16 || sscanf(snapshot, "%4d%2d%2dT%2d%2d%2d%c", &y, &mo, &d, &h, &mi, &s, &z) != 7 || z != 'Z')
    die("%s names a snapshot apt cannot read (%s)", path, snapshot);
  struct tm tm = { .tm_year = y - 1900, .tm_mon = mo - 1, .tm_mday = d, .tm_hour = h, .tm_min = mi, .tm_sec = s };
  snapshot_time = timegm(&tm);
  free(path);
}

/* A package as the index has it: the fields of its line, and the line as the index keeps it. */
enum { F_NAME, F_VERSION, F_SECTION, F_ISIZE, F_SIZE, F_SHA256, F_FILENAME, F_DEPENDS, F_PREDEPENDS, F_PROVIDES, F_RECOMMENDS, NF };
static const char *const FIELDS[NF] = { "Package", "Version", "Section", "Installed-Size", "Size", "SHA256", "Filename", "Depends", "Pre-Depends", "Provides", "Recommends" };
typedef struct { char *f[NF]; char *line; int verified; } pkg;

static char *names;          /* the index's names, each ended by a zero, in order */
static char **name_at;       /* each name */
static uint32_t *offsets;    /* where each package's line starts in `packages`, and its end */
static uint32_t count;
static int packages_fd = -1;
static uint64_t packages_size;

/* Whether the index is there, whole (with the signed text and the index it was made from, which an install checks
   again), and of the system files' snapshot. */
static int index_ready(void) {
  if (open_root(0)) return 0;
  char *rel = slurp_at(statefd, "release", NULL);
  struct stat st;
  int ok = rel && !strncmp(rel, snapshot, strlen(snapshot)) && rel[strlen(snapshot)] == '\n';
  for (const char *const *f = (const char *const[]){ "packages.idx", "InRelease", "Packages", NULL }; ok && *f; f++)
    ok = !fstatat(statefd, *f, &st, AT_SYMLINK_NOFOLLOW) && S_ISREG(st.st_mode);
  free(rel);
  return ok;
}

static void damaged(void) __attribute__((noreturn));
static void damaged(void) { die("the index is damaged: run %s update", me); }

static void load_index(void) {
  if (name_at) return;
  size_t len;
  char *idx = slurp_at(statefd, "packages.idx", &len);
  if (!idx || len < 4) die("no index: run %s update", me);
  memcpy(&count, idx, 4);
  /* (counted in 64 bits: a count near 2^32 must not wrap round to a small allocation) */
  if ((uint64_t)count + 1 > (uint64_t)(len - 4) / 4) damaged();
  offsets = (uint32_t *)xmalloc(4 * ((size_t)count + 1));
  memcpy(offsets, idx + 4, 4 * ((size_t)count + 1));
  names = idx + 4 + 4 * ((size_t)count + 1);
  name_at = xmalloc(sizeof *name_at * ((size_t)count + 1));
  char *p = names, *end = idx + len;
  for (uint32_t i = 0; i < count; i++) {
    if (p >= end) damaged();
    name_at[i] = p;
    p += strlen(p) + 1;
  }
  packages_fd = statefd < 0 ? -1 : openat(statefd, "packages", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  struct stat st;
  if (packages_fd < 0 || fstat(packages_fd, &st) || !S_ISREG(st.st_mode)) die("no index: run %s update", me);
  packages_size = (uint64_t)st.st_size;
  /* each line where the one before it ends, within the file */
  for (uint32_t i = 0; i < count; i++)
    if (offsets[i + 1] < offsets[i]) damaged();
  if (offsets[count] > packages_size) damaged();
}

static pkg *record(uint32_t i) {
  if (offsets[i + 1] < offsets[i] || offsets[i + 1] > packages_size) damaged();
  size_t n = offsets[i + 1] - offsets[i];
  char *line = xmalloc(n + 1);
  if (pread(packages_fd, line, n, offsets[i]) != (ssize_t)n) die("cannot read the index: run %s update", me);
  line[n] = 0;
  if (n && line[n - 1] == '\n') line[n - 1] = 0;
  pkg *p = must(calloc(1, sizeof *p));
  p->line = xstrdup(line);
  char *s = line;
  for (int f = 0; f < NF; f++) {
    p->f[f] = s;
    char *tab = s ? strchr(s, '\t') : NULL;
    if (tab) *tab = 0;
    s = tab ? tab + 1 : NULL;
    if (!p->f[f]) p->f[f] = "";
  }
  if (!name_ok(p->f[F_NAME])) damaged();
  return p;
}

/* The package of that name in the index, or NULL. Each is read once. */
static pkg *find(const char *name) {
  static pkg **seen;
  if (!name_at && !index_ready()) return NULL; /* (remove works without one) */
  load_index();
  if (!seen) seen = must(calloc(count + 1, sizeof *seen));
  uint32_t lo = 0, hi = count;
  while (lo < hi) {
    uint32_t mid = lo + (hi - lo) / 2;
    int c = strcmp(name_at[mid], name);
    if (!c) return seen[mid] ? seen[mid] : (seen[mid] = record(mid));
    if (c < 0) lo = mid + 1;
    else hi = mid;
  }
  return NULL;
}

/* Who provides a name: lines "name\tprovider\tversion" of the provides file, sorted by name, read when first wanted. */
static char **prov;
static size_t nprov;
static list *providers(const char *name) {
  if (!prov) {
    char *t = slurp_at(statefd, "provides", NULL);
    if (!t) die("no index: run %s update", me);
    list l = { 0 };
    for (char *line = strtok(t, "\n"); line; line = strtok(NULL, "\n")) push(&l, line);
    prov = (char **)l.v;
    nprov = l.n;
    if (!prov) prov = xmalloc(1);
  }
  list *out = must(calloc(1, sizeof *out));
  size_t lo = 0, hi = nprov, len = strlen(name);
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    int c = strncmp(prov[mid], name, len);
    if (!c) c = prov[mid][len] == '\t' ? 0 : 1;
    if (c < 0) lo = mid + 1;
    else hi = mid;
  }
  for (; lo < nprov && !strncmp(prov[lo], name, len) && prov[lo][len] == '\t'; lo++) push(out, prov[lo] + len + 1);
  return out;
}

/* The short description of a package: from the descriptions file, read when first wanted. */
static char *descs;
static const char *description(const char *name) {
  static char out[512];
  if (!descs && !(descs = slurp_at(statefd, "descriptions", NULL))) descs = "";
  char *key = fmt("\n%s\t", name), *at;
  at = !strncmp(descs, key + 1, strlen(key + 1)) ? descs + strlen(key + 1) : (at = strstr(descs, key)) ? at + strlen(key) : NULL;
  out[0] = 0;
  if (at) {
    size_t n = strcspn(at, "\n");
    snprintf(out, sizeof out, "%.*s", (int)n, at);
  }
  free(key);
  return out;
}

/* ---- apt update: the signed release, the index ---------------------------------------------------------------- */

/* A date as Debian's Release files write it ("Sun, 13 Dec 2026 00:00:00 UTC") in the field of that name, or -1. */
static time_t release_date(const char *text, const char *field) {
  char *key = fmt("\n%s: ", field);
  const char *at = strstr(text, key);
  size_t kl = strlen(key);
  free(key);
  if (!at) return -1;
  static const char months[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
  char mon[4] = "", zone[8] = "";
  int d, y, h, mi, s;
  if (sscanf(at + kl, "%*[A-Za-z], %d %3s %d %d:%d:%d %7s", &d, mon, &y, &h, &mi, &s, zone) != 7) return -1;
  if (strcmp(zone, "UTC") && strcmp(zone, "GMT") && strcmp(zone, "+0000")) return -1;
  const char *m = strlen(mon) == 3 ? strstr(months, mon) : NULL;
  if (!m || (m - months) % 3) return -1;
  struct tm tm = { .tm_year = y - 1900, .tm_mon = (int)((m - months) / 3), .tm_mday = d, .tm_hour = h, .tm_min = mi, .tm_sec = s };
  return timegm(&tm);
}

/* The text of a cleartext-signed InRelease, if it is Debian's for the snapshot: signed by the key apt trusts,
   dated no later than the snapshot, and still valid at it (by its Valid-Until, when it has one). An older InRelease
   signed by the same key, which a mirror or someone in between could send instead, is refused here by its dates,
   and by the system files' versions when its index is read (root_check). Dies (said) if not. */
static char *trusted_release(const char *msg) {
  static rsakey k[8];
  static size_t nk;
  if (!nk) {
    const char *key = DEBIAN_ARCHIVE_KEY, *own = TEST_ENV("OSSYS_APT_KEY");
    char *mine = own && TEST_ENV("OSSYS_APT_ARCHIVE") ? slurp(own, NULL) : NULL;
    if (mine) key = mine;
    if (!(nk = keys(key, k, 8))) die("no signing key");
  }
  char *text;
  if (!msg || !verify(msg, k, nk, &text)) die("the archive's InRelease is not signed by Debian's archive key for " SUITE ": refused");
  time_t date = release_date(text, "Date"), until = release_date(text, "Valid-Until");
  if (date < 0) die("the archive's InRelease has no Date apt can read: refused");
  if (date > snapshot_time) die("the archive's InRelease is dated after the snapshot %s, so it is not that snapshot's: refused", snapshot);
  if (strstr(text, "\nValid-Until: ") && until < snapshot_time)
    die("the archive's InRelease was no longer valid at the snapshot %s (its Valid-Until), so it is an older one: refused", snapshot);
  return text;
}

/* The index of main amd64 as the signed text names it (xz, else gzip, else plain): WANT[w]'s SHA-256 and size. */
static const char *const WANT[] = { "main/binary-" ARCH "/Packages.xz", "main/binary-" ARCH "/Packages.gz", "main/binary-" ARCH "/Packages" };
static int signed_sum(const char *text, int w, char sha[65], unsigned long long *size) {
  const char *sec = strstr(text, "\nSHA256:\n");
  for (const char *l = sec ? strchr(sec + 1, '\n') : NULL; l && l[1] == ' '; l = strchr(l + 1, '\n')) {
    char h[65], p[128];
    unsigned long long s;
    if (sscanf(l + 1, " %64s %llu %127s", h, &s, p) == 3 && !strcmp(p, WANT[w]) && sha_ok(h)) {
      strcpy(sha, h);
      if (size) *size = s;
      return 1;
    }
  }
  return 0;
}

/* Reads an index of packages (xz, gzip or plain, as fetched) from memory, and calls `each` with each stanza's
   fields that apt keeps, and its short description in f[NF]. */
typedef void (*stanza_fn)(char **f, void *ctx);
static void stanzas(const void *bytes, size_t len, stanza_fn each, void *ctx) {
  struct archive *a = archive_read_new();
  archive_read_support_filter_all(a);
  archive_read_support_format_raw(a);
  struct archive_entry *e;
  if (archive_read_open_memory(a, (void *)bytes, len) != ARCHIVE_OK || archive_read_next_header(a, &e) != ARCHIVE_OK)
    die("the index of packages: %s", archive_error_string(a));
  buf line = { 0 };
  char *f[NF + 1] = { 0 }; /* and the description */
  char chunk[65536];
  ssize_t n;
  int more = 1;
  while (more) {
    n = archive_read_data(a, chunk, sizeof chunk);
    if (n < 0) die("the index of packages: %s", archive_error_string(a));
    if (n == 0) {
      /* the end: a last line with no line end, and a last stanza with no blank line after it */
      more = 0;
      memcpy(chunk, "\n\n", 2);
      n = line.n ? 2 : 1;
    }
    for (ssize_t i = 0; i < n; i++) {
      if (chunk[i] != '\n') { put(&line, chunk + i, 1); continue; }
      if (line.n == 0) { /* a blank line: the end of a stanza */
        if (f[F_NAME]) each(f, ctx);
        for (int k = 0; k <= NF; k++) { free(f[k]); f[k] = NULL; }
        continue;
      }
      line.p[line.n] = 0;
      if (line.p[0] != ' ' && line.p[0] != '\t') {
        char *colon = strchr(line.p, ':');
        if (colon) {
          *colon = 0;
          char *v = colon + 1;
          while (*v == ' ') v++;
          for (char *t = v; *t; t++)
            if (*t == '\t' || *t == '\r') *t = ' ';
          for (int k = 0; k < NF; k++)
            if (!strcmp(line.p, FIELDS[k])) { free(f[k]); f[k] = xstrdup(v); }
          if (!strcmp(line.p, "Description")) { free(f[NF]); f[NF] = xstrdup(v); }
        }
      }
      line.n = 0;
    }
  }
  archive_read_free(a);
  free(line.p);
}

/* A stanza as the compact index keeps it: its fields in order, joined by tabs; NULL for one apt cannot use (no
   name, version, path or sum, or one it would not trust to a file's name or a URL). */
static char *stanza_line(char **f) {
  if (!f[F_NAME] || !f[F_VERSION] || !f[F_FILENAME] || !f[F_SHA256]) return NULL;
  if (!name_ok(f[F_NAME]) || !version_ok(f[F_VERSION]) || !filename_ok(f[F_FILENAME]) || !sha_ok(f[F_SHA256])) return NULL;
  buf r = { 0 };
  for (int k = 0; k < NF; k++) {
    if (k) put(&r, "\t", 1);
    puts_(&r, f[k] ? f[k] : "");
  }
  return r.p;
}

/* The system files' packages, each looked for in an index: a package of the index with its name and version marks
   it seen. Every one must be, or the index is not the snapshot's the system files were made from (they were taken
   from this very index, at that snapshot, by the root's lock): the cheap pin that refuses an older index signed by
   the same key, whose versions differ. */
static void root_seen(char **f, unsigned char *seen) {
  nv key = { .name = f[F_NAME] }, *kp = &key;
  nv **hit = bsearch(&kp, rootpkgs.v, rootpkgs.n, sizeof *rootpkgs.v, nv_cmp);
  if (hit && !strcmp((*hit)->version, f[F_VERSION])) seen[hit - (nv **)rootpkgs.v] = 1;
}
static void root_check(const unsigned char *seen) {
  for (size_t i = 0; i < rootpkgs.n; i++)
    if (!seen[i]) {
      nv *r = rootpkgs.v[i];
      die("the archive's index does not list %s %s, as Linux's system files have it, so it is not the index of the snapshot %s "
          "they were made from: refused", r->name, r->version, snapshot);
    }
}

typedef struct { char *line; char *name; char *version; } rec;
static int by_name(const void *a, const void *b) {
  const rec *x = *(rec *const *)a, *y = *(rec *const *)b;
  int c = strcmp(x->name, y->name);
  return c ? c : -vercmp(x->version, y->version);
}
static int by_text(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

typedef struct { list recs, provs, desc; unsigned char *seen; } gathered;
static void gather(char **f, void *ctx) {
  gathered *g = ctx;
  char *line = stanza_line(f);
  if (!line) return;
  root_seen(f, g->seen);
  rec *x = xmalloc(sizeof *x);
  x->line = fmt("%s\n", line);
  free(line);
  x->name = xstrdup(f[F_NAME]);
  x->version = xstrdup(f[F_VERSION]);
  push(&g->recs, x);
  if (f[F_PROVIDES]) {
    for (char *s = f[F_PROVIDES], *t; s; s = t) {
      t = strchr(s, ',');
      if (t) *t++ = 0;
      while (*s == ' ') s++;
      char pname[256], pver[256] = "";
      if (sscanf(s, "%255[^ (:,] (= %255[^)])", pname, pver) < 1) continue;
      push(&g->provs, fmt("%s\t%s\t%s", pname, f[F_NAME], pver));
    }
  }
  push(&g->desc, fmt("%s\t%s", f[F_NAME], f[NF] ? f[NF] : ""));
}

/* Reads the index (checked: its bytes, in memory) and writes packages, provides, descriptions, then the signed text
   and the index as fetched (`release`, `index`: what an install checks again), and packages.idx last. */
static uint32_t build_index(const char *index, size_t ilen, const char *release, size_t rlen) {
  gathered g = { .seen = must(calloc(rootpkgs.n + 1, 1)) };
  stanzas(index, ilen, gather, &g);
  if (!g.recs.n) die("the index holds no packages");
  root_check(g.seen);
  list recs = g.recs, provs = g.provs, desc = g.desc;
  qsort(recs.v, recs.n, sizeof *recs.v, by_name);
  qsort(provs.v, provs.n, sizeof *provs.v, by_text);
  qsort(desc.v, desc.n, sizeof *desc.v, by_text);
  buf pk = { 0 }, ix = { 0 }, nm = { 0 }, pv = { 0 }, ds = { 0 };
  uint32_t kept = 0;
  list offs = { 0 };
  for (size_t i = 0; i < recs.n; i++) {
    rec *x = recs.v[i];
    if (i && !strcmp(x->name, ((rec *)recs.v[i - 1])->name)) continue; /* the newest version of each */
    push(&offs, (void *)(uintptr_t)pk.n);
    puts_(&pk, x->line);
    put(&nm, x->name, strlen(x->name) + 1);
    kept++;
  }
  put(&ix, &kept, 4);
  for (size_t i = 0; i < offs.n; i++) { uint32_t o = (uint32_t)(uintptr_t)offs.v[i]; put(&ix, &o, 4); }
  uint32_t total = (uint32_t)pk.n;
  put(&ix, &total, 4);
  put(&ix, nm.p, nm.n);
  for (size_t i = 0; i < provs.n; i++) { puts_(&pv, provs.v[i]); put(&pv, "\n", 1); }
  for (size_t i = 0; i < desc.n; i++)
    if (!i || strcmp(desc.v[i], desc.v[i - 1])) { puts_(&ds, desc.v[i]); put(&ds, "\n", 1); }
  unlinkat(statefd, "packages.idx", 0); /* (while the rest is written, no index) */
  spill("packages", pk.p, pk.n);
  spill("provides", pv.p ? pv.p : "", pv.n);
  spill("descriptions", ds.p, ds.n);
  spill("InRelease", release, rlen);
  spill("Packages", index, ilen);
  spill("packages.idx", ix.p, ix.n); /* last: what says the index is whole */
  return kept;
}

static void update(void) {
  if (open_root(1)) die("cannot make %s/var/lib/apt: %s", root, strerror(errno));
  printf("Get: %s " SUITE " InRelease\n", archive_base);
  fflush(stdout);
  size_t mlen, plen;
  char *msg = get("dists/" SUITE "/InRelease", NULL, &mlen);
  if (!msg) exit(100);
  char *text = trusted_release(msg);
  char sha[65];
  unsigned long long size = 0;
  int w = 0;
  while (w < 3 && !signed_sum(text, w, sha, &size)) w++;
  if (w == 3) die("InRelease lists no index for main " ARCH);
  char *date = strstr(text, "\nDate: ");
  printf("Get: %s " SUITE "/%s [%s]\n", archive_base, WANT[w], mib((double)size));
  fflush(stdout);
  char *packages = get(fmt("dists/" SUITE "/%s", WANT[w]), NULL, &plen), got[65];
  if (!packages) exit(100);
  sha256_mem(packages, plen, got);
  if (strcmp(got, sha)) die("%s does not match the SHA-256 the signed InRelease gives it: refused", WANT[w]);
  printf("Reading the index...\n");
  fflush(stdout);
  uint32_t n = build_index(packages, plen, msg, mlen);
  char *rel = fmt("%s\n%s\n%s\n", snapshot, archive_base, date ? strndup(date + 7, strcspn(date + 7, "\n")) : "");
  spill("release", rel, strlen(rel));
  printf("%u packages, Debian 13 (" SUITE ") " ARCH ", as at %s.\n", n, snapshot);
}

static void need_index(void) {
  if (index_ready()) return;
  struct stat st;
  printf("The index of packages is %s: fetching it.\n", statefd < 0 || fstatat(statefd, "packages.idx", &st, AT_SYMLINK_NOFOLLOW) ? "not here yet" : "for another snapshot");
  update();
}

/* ---- What is installed --------------------------------------------------------------------------------------- */

/* A package of the user's: as status keeps it, one line each: name, version, auto or manual, Provides, and
   Depends with Pre-Depends (tab-separated). */
typedef struct { char *name, *version, *provides, *depends; int manual, gone; } inst;
static list installed;

static void read_status(void) {
  char *t = open_root(0) ? NULL : slurp_at(statefd, "status", NULL);
  if (!t) return;
  for (char *line = strtok(t, "\n"); line; line = strtok(NULL, "\n")) {
    char *f[5] = { 0 };
    char *s = line;
    for (int k = 0; k < 5 && s; k++) {
      f[k] = s;
      char *tab = strchr(s, '\t');
      if (tab) *tab = 0;
      s = tab ? tab + 1 : NULL;
    }
    /* (a name that is not Debian's is not apt's: it never names a file) */
    if (!f[1] || !name_ok(f[0]) || !version_ok(f[1])) continue;
    inst *p = must(calloc(1, sizeof *p));
    p->name = f[0];
    p->version = f[1];
    p->manual = f[2] && !strcmp(f[2], "manual");
    p->provides = f[3] ? f[3] : "";
    p->depends = f[4] ? f[4] : "";
    push(&installed, p);
  }
}

static void write_status(void) {
  buf b = { 0 };
  put(&b, "", 0);
  for (size_t i = 0; i < installed.n; i++) {
    inst *p = installed.v[i];
    if (p->gone) continue;
    char *l = fmt("%s\t%s\t%s\t%s\t%s\n", p->name, p->version, p->manual ? "manual" : "auto", p->provides, p->depends);
    puts_(&b, l);
    free(l);
  }
  spill("status", b.p, b.n);
}

static inst *installed_as(const char *name) {
  for (size_t i = 0; i < installed.n; i++) {
    inst *p = installed.v[i];
    if (!p->gone && !strcmp(p->name, name)) return p;
  }
  return NULL;
}

/* ---- Dependencies -------------------------------------------------------------------------------------------- */

/* Names taken as there though nothing provides them: Essential packages and helpers of maintainer scripts that
   Linux's system files leave out on purpose. Installing them would bring in a whole Debian and do nothing useful:
   OSSys's own tree comes first for every path, so /bin/sh, the coreutils and the rest are OSSys's own whatever is
   installed, and maintainer scripts are not run. A program of a package that runs one of these by name gets OSSys's
   (or none: perl, for instance, is not satisfied here and is installed when asked for). */
static const char *const SATISFIED[] = {
  "dpkg",                /* the package manager: Pre-Depends on it ask for features of its own (apt does the work) */
  "debconf", "debconf-2.0", "cdebconf", /* answers maintainer scripts' questions: they are not run */
  "init-system-helpers", "sysvinit-utils", "lsb-base", "systemd-sysv", /* services' start and stop: OSSys has its own Services */
  "adduser", "passwd", "login", /* make system users in maintainer scripts; OSSys's /etc/passwd is its own */
  "ucf", "install-info", "dpkg-dev", /* configuration files and the Info index: script work (man-db is installed: it is the `man` command) */
  "usr-is-merged", "usrmerge", "base-files", "base-passwd", /* the root's layout and /etc: apt merges /usr itself, /etc is OSSys's */
  "bash", "dash", "sh", "coreutils", "sed", "grep", "findutils", "diffutils", "tar", "gzip", "bzip2", "xz-utils", "util-linux", "bsdutils",
  "debianutils", "mawk", "awk", "gawk", "hostname", "procps", "ncurses-bin", /* OSSys's own, first on every path */
  "libc-bin", /* in the system files (its locale), its programs not: ldconfig is apt's */
  NULL,
};
static int satisfied_by_name(const char *name) {
  for (int i = 0; SATISFIED[i]; i++)
    if (!strcmp(SATISFIED[i], name)) return 1;
  return 0;
}

/* One alternative of a dependency: name [:arch] [(op version)]. */
typedef struct { char name[256], op[4], version[256]; } alt;

static int parse_alt(const char *s, alt *a) {
  while (*s == ' ') s++;
  memset(a, 0, sizeof *a);
  size_t n = strcspn(s, " (:[<");
  if (!n || n >= sizeof a->name) return -1;
  memcpy(a->name, s, n);
  const char *p = strchr(s, '(');
  if (p) {
    p++;
    while (*p == ' ') p++;
    size_t o = strspn(p, "<>=");
    if (!o || o > 2) return -1;
    memcpy(a->op, p, o);
    p += o;
    while (*p == ' ') p++;
    size_t v = strcspn(p, " )");
    if (!v || v >= sizeof a->version) return -1;
    memcpy(a->version, p, v);
  }
  return 0;
}
/* A dependency field split into groups (by ',') of at most MOST_ALT alternatives (by '|'), each group's list ended
   by an empty name: *n groups, to be freed. */
#define MOST_ALT 8
typedef alt group[MOST_ALT + 1];
static group *groups(const char *field, size_t *n) {
  size_t g = 0, cap = 1;
  for (const char *c = field; *c; c++) cap += *c == ',';
  group *out = must(calloc(cap, sizeof *out));
  char *copy = xstrdup(field), *save1;
  for (char *grp = strtok_r(copy, ",", &save1); grp && g < cap; grp = strtok_r(NULL, ",", &save1)) {
    size_t k = 0;
    char *save2;
    for (char *one = strtok_r(grp, "|", &save2); one && k < MOST_ALT; one = strtok_r(NULL, "|", &save2))
      if (!parse_alt(one, &out[g][k])) k++;
    if (k) g++;
  }
  free(copy);
  *n = g;
  return out;
}

/* Whether a "name (= version), ..." Provides field meets the alternative. */
static int provides_meets(const char *field, const alt *a) {
  if (!strstr(field, a->name)) return 0;
  size_t n;
  group *p = groups(field, &n);
  int yes_ = 0;
  for (size_t i = 0; i < n && !yes_; i++)
    yes_ = !strcmp(p[i][0].name, a->name) && (!a->op[0] || (p[i][0].version[0] && meets(p[i][0].version, a->op, a->version)));
  free(p);
  return yes_;
}

typedef struct { pkg *p; int manual; } want;
static list chosen; /* want: what this run will install */

/* Where an alternative is met without installing anything: 's' the satisfied names, 'r' the system files, 'i'
   installed, 'c' chosen already; 0 for nowhere. */
static int met(const alt *a) {
  if (satisfied_by_name(a->name)) return 's';
  for (size_t i = 0; i < rootpkgs.n; i++) {
    nv *r = rootpkgs.v[i];
    if (!strcmp(r->name, a->name) && meets(r->version, a->op, a->version)) return 'r';
    if (!r->provides) {
      pkg *x = find(r->name);
      r->provides = x ? x->f[F_PROVIDES] : "";
    }
    if (*r->provides && provides_meets(r->provides, a)) return 'r';
  }
  for (size_t i = 0; i < installed.n; i++) {
    inst *p = installed.v[i];
    if (p->gone) continue;
    if (!strcmp(p->name, a->name) && meets(p->version, a->op, a->version)) return 'i';
    if (*p->provides && provides_meets(p->provides, a)) return 'i';
  }
  for (size_t i = 0; i < chosen.n; i++) {
    pkg *p = ((want *)chosen.v[i])->p;
    if (!strcmp(p->f[F_NAME], a->name) && meets(p->f[F_VERSION], a->op, a->version)) return 'c';
    if (*p->f[F_PROVIDES] && provides_meets(p->f[F_PROVIDES], a)) return 'c';
  }
  return 0;
}

/* A package of the index that meets the alternative: itself, else the first that provides it. */
static pkg *candidate(const alt *a) {
  pkg *p = find(a->name);
  if (p && meets(p->f[F_VERSION], a->op, a->version)) return p;
  list *pv = providers(a->name);
  pkg *best = NULL;
  for (size_t i = 0; i < pv->n && !best; i++) {
    char *line = xstrdup(pv->v[i]), *tab = strchr(line, '\t');
    if (tab) *tab = 0;
    const char *pver = tab ? tab + 1 : "";
    if (!a->op[0] || (*pver && meets(pver, a->op, a->version))) best = find(line);
    free(line);
  }
  free(pv->v);
  free(pv);
  return best;
}

static const char *alt_text(const alt *a) {
  static char s[600];
  snprintf(s, sizeof s, "%s%s%s%s%s", a->name, a->op[0] ? " (" : "", a->op, a->op[0] ? " " : "", a->op[0] ? a->version : "");
  if (a->op[0]) strcat(s, ")");
  return s;
}

/* Chooses p and, depth first, what it needs. -1 (said) when something it needs is not to be had. */
static int soft; /* inside a Recommends: a failure is not said */
/* What apt adds to a package whatever the index says, because the package does not work here without it: man-db
   prints "can't resolve man7/groff_man.7" for every page without groff, which Debian's man-db only suggests
   (it depends on groff-base alone). One small table, nothing else special-cased. */
static const char *const ALSO[][2] = { { "man-db", "groff" } };
static int choose(pkg *p, int manual) {
  want *w = xmalloc(sizeof *w);
  w->p = p;
  w->manual = manual;
  push(&chosen, w);
  for (int f = F_PREDEPENDS; f >= F_DEPENDS; f--) {
    if (!*p->f[f]) continue;
    size_t n;
    group *g = groups(p->f[f], &n);
    for (size_t i = 0; i < n; i++) {
      int done = 0;
      for (int k = 0; g[i][k].name[0] && !done; k++) done = met(&g[i][k]) != 0;
      for (int k = 0; g[i][k].name[0] && !done; k++) {
        pkg *c = candidate(&g[i][k]);
        if (c) {
          if (choose(c, 0)) { free(g); return -1; }
          done = 1;
        }
      }
      if (!done) {
        buf b = { 0 };
        for (int k = 0; g[i][k].name[0]; k++) { if (k) puts_(&b, " | "); puts_(&b, alt_text(&g[i][k])); }
        if (!soft) say("%s needs %s, which is not to be had", p->f[F_NAME], b.p);
        free(g);
        return -1;
      }
    }
    free(g);
  }
  for (size_t i = 0; i < sizeof ALSO / sizeof *ALSO; i++) {
    if (strcmp(p->f[F_NAME], ALSO[i][0])) continue;
    alt a = { 0 };
    snprintf(a.name, sizeof a.name, "%s", ALSO[i][1]);
    pkg *c = met(&a) ? NULL : candidate(&a);
    if (!c) continue;
    size_t mark = chosen.n;
    soft++;
    if (choose(c, 0)) chosen.n = mark;
    soft--;
  }
  if (with_recommends && *p->f[F_RECOMMENDS]) {
    /* what Debian installs by default: each group's first alternative to be had, left out when it cannot be chosen */
    size_t n;
    group *g = groups(p->f[F_RECOMMENDS], &n);
    for (size_t i = 0; i < n; i++) {
      int done = 0;
      for (int k = 0; g[i][k].name[0] && !done; k++) done = met(&g[i][k]) != 0;
      for (int k = 0; g[i][k].name[0] && !done; k++) {
        pkg *c = candidate(&g[i][k]);
        if (!c) continue;
        size_t mark = chosen.n;
        soft++;
        if (choose(c, 0)) chosen.n = mark;
        soft--;
        done = 1;
      }
    }
    free(g);
  }
  return 0;
}

/* The names of what the chosen packages recommend and nothing meets (each group's first alternative to be had),
   at most `max`, with how many more there were. */
static char *unmet_recommends(size_t max, size_t *more) {
  list names = { 0 };
  *more = 0;
  for (size_t i = 0; i < chosen.n; i++) {
    pkg *p = ((want *)chosen.v[i])->p;
    if (!*p->f[F_RECOMMENDS]) continue;
    size_t n;
    group *g = groups(p->f[F_RECOMMENDS], &n);
    for (size_t k = 0; k < n; k++) {
      int done = 0;
      for (int j = 0; g[k][j].name[0] && !done; j++) done = met(&g[k][j]) != 0;
      for (int j = 0; g[k][j].name[0] && !done; j++) {
        pkg *c = candidate(&g[k][j]);
        if (!c) continue;
        done = 1;
        int dup = 0;
        for (size_t x = 0; x < names.n && !dup; x++) dup = !strcmp(names.v[x], c->f[F_NAME]);
        if (!dup) push(&names, c->f[F_NAME]);
      }
    }
    free(g);
  }
  buf b = { 0 };
  for (size_t i = 0; i < names.n; i++) {
    if (i >= max) { *more = names.n - i; break; }
    if (i) puts_(&b, " ");
    puts_(&b, names.v[i]);
  }
  free(names.v);
  return b.p;
}

/* ---- Unpacking a package ------------------------------------------------------------------------------------- */

static list owned_paths;   /* "path\tpackage": every file installed packages own, read when first wanted */
static list made;          /* char*: what this package has put in the root, as its list will say */
static list links;         /* "package\tpath\ttarget": links to make once every package's files are in */
static int warned_devices;

static int owner_cmp(const void *a, const void *b) {
  const char *x = *(char *const *)a, *y = *(char *const *)b;
  size_t lx = strcspn(x, "\t"), ly = strcspn(y, "\t");
  int c = memcmp(x, y, lx < ly ? lx : ly);
  return c ? c : (int)lx - (int)ly;
}
static int listed_ok(const char *p);
/* The directory of the packages' lists, var/lib/apt/info: a descriptor, or -1. */
static int info_dir(int make) {
  return open_root(make) ? -1 : walk_dir(statefd, "info", make, NULL);
}
static void read_owned(void) {
  static int done;
  if (done++) return;
  int fd = info_dir(0);
  DIR *d = fd < 0 ? NULL : fdopendir(fd);
  if (!d && fd >= 0) close(fd);
  struct dirent *de;
  while (d && (de = readdir(d))) {
    size_t l = strlen(de->d_name);
    if (l < 6 || strcmp(de->d_name + l - 5, ".list")) continue;
    char *pkgname = strndup(de->d_name, l - 5);
    if (!name_ok(pkgname)) { free(pkgname); continue; }
    char *t = slurp_at(dirfd(d), de->d_name, NULL);
    for (char *line = t ? strtok(t, "\n") : NULL; line; line = strtok(NULL, "\n"))
      if (line[strlen(line) - 1] != '/' && listed_ok(line)) push(&owned_paths, fmt("%s\t%s", line, pkgname));
  }
  if (d) closedir(d);
  qsort(owned_paths.v, owned_paths.n, sizeof *owned_paths.v, owner_cmp);
}
static const char *owner(const char *path) {
  read_owned();
  char *key = fmt("%s\t", path);
  char **hit = bsearch(&key, owned_paths.v, owned_paths.n, sizeof *owned_paths.v, owner_cmp);
  free(key);
  return hit ? strchr(*hit, '\t') + 1 : NULL;
}

/* A path of the archive made safe, relative to the root: "./" and "." taken away, "/usr" merged (bin, sbin and the
   lib directories are under usr, as in Debian's own root). NULL for one that would leave the root (absolute, or
   with ".."), or that apt cannot keep in a list (a control character); "" for the root itself. */
static char *clean(const char *in) {
  if (in[0] == '/') return NULL;
  for (const char *c = in; *c; c++)
    if ((unsigned char)*c < 32 || *c == 127) return NULL;
  buf b = { 0 };
  put(&b, "", 0);
  const char *p = in;
  while (*p) {
    size_t n = strcspn(p, "/");
    if (n == 2 && p[0] == '.' && p[1] == '.') { free(b.p); return NULL; }
    if (n && !(n == 1 && p[0] == '.')) {
      if (b.n) put(&b, "/", 1);
      put(&b, p, n);
    }
    p += n;
    while (*p == '/') p++;
  }
  static const char *const merged[] = { "bin", "sbin", "lib", "lib64", "lib32", "libx32", NULL };
  for (int i = 0; merged[i]; i++) {
    size_t l = strlen(merged[i]);
    if (!strncmp(b.p, merged[i], l) && (b.p[l] == '/' || !b.p[l])) {
      char *m = fmt("usr/%s", b.p);
      free(b.p);
      b.p = m;
      break;
    }
  }
  if (*b.p && !inside(b.p)) { free(b.p); return NULL; }
  return b.p;
}

/* Whether a line of a package's list (info/<package>.list; its trailing '/' for a directory taken away) is one apt
   could have written: a path inside the root, in the form clean() gives (so no "..", no absolute path, no /bin not
   merged), and not in apt's own state. Anything else is not acted on: the lists are in the user's home, where Linux
   programs can write. */
static int listed_ok(const char *p) {
  if (!inside(p) || !strncmp(p, "var/lib/apt/", 12) || !strcmp(p, "var/lib/apt")) return 0;
  char *c = clean(p);
  int ok = c && !strcmp(c, p);
  free(c);
  return ok;
}

/* Lexically, `target` (a link's) as seen from the directory `dir` (relative to the root): a path relative to the
   root, or NULL if it would climb out of it. An absolute target is taken from the root. */
static char *resolve(const char *dir, const char *target) {
  char *whole = target[0] == '/' ? xstrdup(target + 1) : fmt("%s/%s", dir, target);
  buf b = { 0 };
  put(&b, "", 0);
  for (char *save, *c = strtok_r(whole, "/", &save); c; c = strtok_r(NULL, "/", &save)) {
    if (!strcmp(c, ".")) continue;
    if (!strcmp(c, "..")) {
      if (!b.n) { free(whole); free(b.p); return NULL; }
      char *s = strrchr(b.p, '/');
      b.n = s ? (size_t)(s - b.p) : 0;
      b.p[b.n] = 0;
      continue;
    }
    if (b.n) put(&b, "/", 1);
    puts_(&b, c);
  }
  free(whole);
  char *m = clean(b.p);
  free(b.p);
  return m;
}

/* The path from directory `from` to `to`, both relative to the root. */
static char *relative(const char *from, const char *to) {
  size_t common = 0, i = 0;
  for (; from[i] && to[i] && from[i] == to[i]; i++)
    if (from[i] == '/') common = i + 1;
  const char *up = from + common; /* what of `from` is not shared, to climb out of */
  if (!from[i] && (to[i] == '/' || !to[i])) { up = from + i; common = i + (to[i] == '/'); }
  else if (!from[0]) common = 0;
  buf b = { 0 };
  put(&b, "", 0);
  for (const char *p = up; *p;) {
    puts_(&b, "../");
    p += strcspn(p, "/");
    while (*p == '/') p++;
  }
  puts_(&b, to + common);
  if (!b.n) puts_(&b, ".");
  return b.p;
}

typedef struct { struct archive *outer; char chunk[65536]; } member;
static la_ssize_t member_read(struct archive *a, void *ctx, const void **out) {
  (void)a;
  member *m = ctx;
  *out = m->chunk;
  return archive_read_data(m->outer, m->chunk, sizeof m->chunk);
}

/* What a postinst does that apt has not done: the first such line, or NULL. Comments, blank lines, the shell's
   set -e and exit, the if/case scaffolding debhelper writes around its snippets, ldconfig (made by apt as
   ld.so.cache) and update-alternatives --install (whose links apt makes) are not counted. */
static char *postinst_more(char *script, const char *pkgname) {
  char *joined = xstrdup(script), *o = joined;
  for (char *i = script; *i; i++) {
    if (i[0] == '\\' && i[1] == '\n') { i++; *o++ = ' '; continue; }
    *o++ = *i;
  }
  *o = 0;
  char *first = NULL;
  for (char *save, *line = strtok_r(joined, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
    while (*line == ' ' || *line == '\t') line++;
    if (!*line || *line == '#') continue;
    static const char *const plain[] = { "set -e", "set -eu", "exit 0", "fi", "esac", ";;", "then", "else", "done", "}", "*)", "configure)", NULL };
    int skip = 0;
    for (int k = 0; plain[k] && !skip; k++) skip = !strcmp(line, plain[k]);
    if (skip || strstr(line, "ldconfig")) continue;
    if (!strncmp(line, "if [ \"$1\" = ", 12) || !strncmp(line, "if [ \"$1\" = \"configure\"", 23) || !strncmp(line, "case \"$1\" in", 12)) continue;
    if (line[strlen(line) - 1] == ')' && !strchr(line, ' ')) continue; /* a case's pattern: abort-upgrade|abort-remove) */
    if (!strncmp(line, "update-alternatives --install ", 30)) {
      /* --install link name path priority [--slave link name path]... : the links, if every part is literal */
      char *copy = xstrdup(line + 30), *w[64];
      int n = 0;
      for (char *s2, *t = strtok_r(copy, " \t", &s2); t && n < 64; t = strtok_r(NULL, " \t", &s2)) w[n++] = t;
      int literal = n >= 4;
      for (int k = 0; k < n && literal; k++) literal = !strpbrk(w[k], "$`\"'");
      if (literal) {
        push(&links, fmt("%s\t%s\t%s", pkgname, w[0], w[2]));
        for (int k = 4; k + 3 < n + 0 && !strcmp(w[k], "--slave"); k += 4) push(&links, fmt("%s\t%s\t%s", pkgname, w[k + 1], w[k + 3]));
        free(copy);
        continue;
      }
      free(copy);
    }
    if (!first) first = xstrdup(line);
  }
  free(joined);
  return first;
}

/* Takes out what a package that failed had put in, last first (each reached from the root, never through a link). */
static void take_out(list *what) {
  for (size_t i = what->n; i-- > 0;) {
    char *p = xstrdup(what->v[i]);
    size_t l = strlen(p);
    int dir = l && p[l - 1] == '/';
    if (dir) p[l - 1] = 0;
    const char *leaf;
    int d = *p ? parent_of(p, &leaf, 0, NULL) : -1;
    if (d >= 0) {
      unlinkat(d, leaf, dir ? AT_REMOVEDIR : 0);
      close(d);
    }
    free(p);
  }
  what->n = 0;
}

/* Whether `path` is a file this package has put in already (what a hard link of it may repeat). */
static int made_file(const char *path) {
  for (size_t i = 0; i < made.n; i++)
    if (!strcmp(made.v[i], path)) return 1;
  return 0;
}

/* A new file `leaf` in the directory `d` (O_EXCL, O_NOFOLLOW: nothing there is written through) holding `n` bytes:
   0, or -1 (errno). */
static int write_new(int d, const char *leaf, mode_t mode, const void *bytes, size_t n) {
  int fd = openat(d, leaf, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
  if (fd < 0) return -1;
  int r = 0;
  for (size_t at = 0; at < n && !r;) {
    ssize_t w = write(fd, (const char *)bytes + at, n - at);
    if (w <= 0) r = -1;
    else at += (size_t)w;
  }
  if (close(fd)) r = -1;
  return r;
}

/* Unpacks a package's files into the root, from its bytes (checked, in memory: nothing is read again from the file).
   Its links wait in `links`. 0, or -1 (said; what was put in taken out). Each file's directory is walked to from the
   root, a name at a time, without following a link; a file is made afresh (what was in its way removed first). */
static int unpack(const void *bytes, size_t len, const char *shown, const char *pkgname) {
  struct archive *a = archive_read_new();
  archive_read_support_format_ar(a);
  struct archive_entry *e;
  if (archive_read_open_memory(a, (void *)bytes, len) != ARCHIVE_OK) { say("%s: %s", shown, archive_error_string(a)); archive_read_free(a); return -1; }
  int r = 0, data = 0;
  made.n = 0;
  while (!r && archive_read_next_header(a, &e) == ARCHIVE_OK) {
    const char *mname = archive_entry_pathname(e);
    if (!strncmp(mname, "control.tar", 11)) {
      member m = { a };
      struct archive *c = archive_read_new();
      archive_read_support_filter_all(c);
      archive_read_support_format_tar(c);
      struct archive_entry *ce;
      if (archive_read_open(c, &m, NULL, member_read, NULL) == ARCHIVE_OK)
        while (archive_read_next_header(c, &ce) == ARCHIVE_OK) {
          const char *cn = archive_entry_pathname(ce);
          if (strcmp(cn, "./postinst") && strcmp(cn, "postinst")) continue;
          buf s = { 0 };
          char chunk[8192];
          ssize_t n;
          while ((n = archive_read_data(c, chunk, sizeof chunk)) > 0) put(&s, chunk, (size_t)n);
          char *more = s.p ? postinst_more(s.p, pkgname) : NULL;
          if (more) say("%s: its postinst is not run, and does more than apt does (%.60s%s)", pkgname, more, strlen(more) > 60 ? "..." : "");
          free(more);
          free(s.p);
        }
      archive_read_free(c);
      continue;
    }
    if (strncmp(mname, "data.tar", 8)) continue;
    data = 1;
    member m = { a };
    struct archive *d = archive_read_new();
    archive_read_support_filter_all(d);
    archive_read_support_format_tar(d);
    struct archive_entry *de;
    if (archive_read_open(d, &m, NULL, member_read, NULL) != ARCHIVE_OK) { say("%s: %s", shown, archive_error_string(d)); r = -1; }
    while (!r && archive_read_next_header(d, &de) == ARCHIVE_OK) {
      const char *raw = archive_entry_pathname(de);
      char *path = clean(raw);
      if (!path) { say("%s: %s leads out of the root: refused", pkgname, raw); r = -1; break; }
      if (!*path) { free(path); continue; }
      mode_t type = archive_entry_filetype(de);
      const char *hard = archive_entry_hardlink(de), *leaf;
      int dir = -1, ours = !strncmp(path, "var/lib/apt/", 12);
      struct stat st;
      if (type == AE_IFDIR) {
        int sub = -1;
        if ((dir = parent_of(path, &leaf, 1, &made)) >= 0) {
          mkdirat(dir, leaf, 0755);
          sub = openat(dir, leaf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
        if (sub < 0) { say("%s: %s: a link or a file is in the way: refused", pkgname, path); r = -1; }
        else {
          close(sub);
          push(&made, fmt("%s/", path)); /* (each of its directories, as dpkg lists them: removed when empty) */
        }
      } else if (ours && (type == AE_IFLNK || type == AE_IFREG || hard)) {
        say("%s: %s is in apt's own state: refused", pkgname, path);
        r = -1;
      } else if (type == AE_IFLNK) {
        const char *target = archive_entry_symlink(de);
        if (target && *target) push(&links, fmt("%s\t/%s\t%s", pkgname, path, target));
      } else if (type == AE_IFREG || hard) {
        const char *who = owner(path);
        if (who && strcmp(who, pkgname)) { say("%s: %s is %s's already: refused", pkgname, path, who); r = -1; }
        else if ((dir = parent_of(path, &leaf, 1, &made)) < 0) { say("%s: %s: a link or a file is in the way: refused", pkgname, path); r = -1; }
        else if (!fstatat(dir, leaf, &st, AT_SYMLINK_NOFOLLOW) && S_ISDIR(st.st_mode)) { say("%s: %s: a directory is in the way", pkgname, path); r = -1; }
        else if (unlinkat(dir, leaf, 0) && errno != ENOENT) { say("%s/%s: %s", root, path, strerror(errno)); r = -1; }
        if (!r && hard) {
          /* the file it repeats is this package's, already out: a link to it, or a copy */
          char *to = clean(hard);
          const char *tleaf;
          int td = -1;
          if (!to || !*to) { say("%s: %s leads out of the root: refused", pkgname, hard); r = -1; }
          else if (!made_file(to)) { say("%s: %s: a hard link to %s, which is not a file of this package before it: refused", pkgname, path, hard); r = -1; }
          else if ((td = parent_of(to, &tleaf, 0, NULL)) < 0) { say("%s: %s: %s", pkgname, to, strerror(errno)); r = -1; }
          else if (linkat(td, tleaf, dir, leaf, 0)) {
            size_t n;
            char *b = slurp_at(td, tleaf, &n);
            if (!b || fstatat(td, tleaf, &st, AT_SYMLINK_NOFOLLOW) || write_new(dir, leaf, st.st_mode & 0777, b, n)) { say("%s: %s: %s", pkgname, path, strerror(errno)); r = -1; }
            free(b);
          }
          if (!r) push(&made, xstrdup(path));
          if (td >= 0) close(td);
          free(to);
        } else if (!r) {
          /* permissions as given, less setuid, setgid and sticky: nothing here runs as anyone but its user */
          int fd = openat(dir, leaf, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, archive_entry_perm(de) & 0777);
          if (fd < 0) { say("%s/%s: %s", root, path, strerror(errno)); r = -1; }
          else {
            push(&made, xstrdup(path));
            const void *blk;
            size_t n;
            la_int64_t off, at = 0;
            int x;
            while (!r && (x = archive_read_data_block(d, &blk, &n, &off)) == ARCHIVE_OK) {
              if (off > at && lseek(fd, off, SEEK_SET) < 0) r = -1;
              for (size_t done = 0; !r && done < n;) {
                ssize_t w = write(fd, (const char *)blk + done, n - done);
                if (w <= 0) r = -1;
                else done += (size_t)w;
              }
              at = off + (la_int64_t)n;
            }
            if (!r && x != ARCHIVE_EOF) { say("%s: %s", shown, archive_error_string(d)); r = -1; }
            if (ftruncate(fd, archive_entry_size(de)) && !r) r = -1;
            if (close(fd) && !r) r = -1;
            if (r) say("%s/%s: cannot write it", root, path);
          }
        }
      } else if (!warned_devices++) {
        say("%s: %s is a device, a pipe or a socket: left out", pkgname, path);
      }
      if (dir >= 0) close(dir);
      free(path);
    }
    archive_read_free(d);
  }
  archive_read_free(a);
  if (!r && !data) { say("%s: %s has no data.tar", pkgname, shown); r = -1; }
  if (r) take_out(&made);
  return r;
}

/* Makes the links that waited: inside the root, relative, each to where its target is in the root's layout. A link
   to a path only the system files have leads there (/usr/systems/linux/...); one that would climb out of the root
   is left out. Each goes into its package's list (with any directory made for it). */
static void make_links(list *lists, list *pkgnames) {
  for (size_t i = 0; i < links.n; i++) {
    char *l = xstrdup(links.v[i]), *pkgname = l, *path = strchr(l, '\t') + 1, *target = strchr(path, '\t') + 1;
    path[-1] = target[-1] = 0;
    char *where = clean(path + 1);
    char *dir = where ? xstrdup(where) : NULL, *slash = dir ? strrchr(dir, '/') : NULL;
    if (slash) *slash = 0;
    else if (dir) dir[0] = 0;
    char *to = where ? resolve(dir, target) : NULL;
    if (!where || !*where || !to || !*to) { say("%s: the link %s -> %s leads out of the root: left out", pkgname, path, target); goto next; }
    {
      list *mine = NULL;
      for (size_t k = 0; k < pkgnames->n && !mine; k++)
        if (!strcmp(pkgnames->v[k], pkgname)) mine = lists->v[k];
      const char *leaf, *tleaf;
      struct stat st;
      int td = parent_of(to, &tleaf, 0, NULL), d = -1;
      int in_user = td >= 0 && !fstatat(td, tleaf, &st, AT_SYMLINK_NOFOLLOW);
      char *in_system = fmt("%s/%s", sysroot, to);
      char *text = !in_user && !lstat(in_system, &st) ? xstrdup(in_system) : relative(dir, to);
      const char *who = owner(where);
      if (who && strcmp(who, pkgname)) say("%s: %s is %s's already: left as it is", pkgname, where, who);
      else if (!strncmp(where, "var/lib/apt/", 12)) say("%s: %s is in apt's own state: the link is left out", pkgname, where);
      else if ((d = parent_of(where, &leaf, 1, mine)) < 0) say("%s: %s: a link or a file is in the way: left out", pkgname, where);
      else if (!fstatat(d, leaf, &st, AT_SYMLINK_NOFOLLOW) && (S_ISDIR(st.st_mode) || (unlinkat(d, leaf, 0) && errno != ENOENT)))
        say("%s: %s: in the way: the link is left out", pkgname, where);
      else {
        int ok = !symlinkat(text, d, leaf);
        if (!ok) {
          /* (a filing system without links: a copy of the file it leads to, if it is one) */
          size_t n = 0;
          char *bytes = in_user ? slurp_at(td, tleaf, &n) : NULL;
          ok = bytes && !fstatat(td, tleaf, &st, AT_SYMLINK_NOFOLLOW) && !write_new(d, leaf, st.st_mode & 0777, bytes, n);
          if (!ok) say("%s: the link %s: %s: left out", pkgname, where, strerror(errno));
          free(bytes);
        }
        if (ok && mine) push(mine, xstrdup(where));
      }
      if (d >= 0) close(d);
      if (td >= 0) close(td);
      free(in_system);
      free(text);
    }
  next:
    free(where);
    free(dir);
    free(to);
    free(l);
  }
  links.n = 0;
}

/* ---- ld.so.cache: the system files' libraries and the user's ------------------------------------------------- */

/* The DT_SONAME of a 64-bit little-endian x86-64 shared object, or NULL. */
static char *soname(const unsigned char *b, size_t len) {
#define U16(o) ((uint32_t)b[o] | (uint32_t)b[(o) + 1] << 8)
#define U32(o) (U16(o) | U16((o) + 2) << 16)
#define U64(o) ((uint64_t)U32(o) | (uint64_t)U32((o) + 4) << 32)
  if (len < 64 || memcmp(b, "\x7f" "ELF", 4) || b[4] != 2 || b[5] != 1 || U16(18) != 62 || U16(16) != 3) return NULL;
  uint64_t phoff = U64(0x20), phent = U16(0x36), phnum = U16(0x38), dyn = 0, dynsz = 0, strtab = 0, name = 0;
  int have_dyn = 0, have_str = 0, have_name = 0;
  /* (each sum checked so that it cannot wrap: the file is the user's, and may be anything) */
  if (phent < 56 || phoff > len || phent * phnum > len - phoff) return NULL;
  for (uint64_t i = 0; i < phnum; i++) {
    uint64_t p = phoff + i * phent;
    if (U32(p) == 2) { dyn = U64(p + 8); dynsz = U64(p + 32); have_dyn = 1; }
  }
  if (!have_dyn || dyn > len || dynsz > len - dyn) return NULL;
  for (uint64_t d = dyn; d + 16 <= dyn + dynsz; d += 16) {
    uint64_t tag = U64(d), val = U64(d + 8);
    if (!tag) break;
    if (tag == 5) { strtab = val; have_str = 1; }
    if (tag == 14) { name = val; have_name = 1; }
  }
  if (!have_str || !have_name) return NULL;
  for (uint64_t i = 0; i < phnum; i++) {
    uint64_t p = phoff + i * phent, vaddr = U64(p + 16), off = U64(p + 8), filesz = U64(p + 32);
    if (U32(p) == 1 && strtab >= vaddr && strtab - vaddr < filesz) {
      if (off > len || name > len || strtab - vaddr > len) return NULL;
      uint64_t at = strtab - vaddr + off + name;
      if (at >= len) return NULL;
      size_t n = strnlen((const char *)b + at, len - at);
      return at + n < len ? strndup((const char *)b + at, n) : NULL;
    }
  }
  return NULL;
#undef U16
#undef U32
#undef U64
}

/* glibc's _dl_cache_libcmp: runs of digits compare as numbers. */
static int libcmp(const char *a, const char *b) {
  while (*a) {
    if (isdigit((unsigned char)*a)) {
      if (!isdigit((unsigned char)*b)) return 1;
      unsigned long x = 0, y = 0;
      while (isdigit((unsigned char)*a)) x = x * 10 + (unsigned long)(*a++ - '0');
      while (isdigit((unsigned char)*b)) y = y * 10 + (unsigned long)(*b++ - '0');
      if (x != y) return x < y ? -1 : 1;
    } else if (isdigit((unsigned char)*b)) return -1;
    else if (!*b || *a != *b) return !*b ? 1 : (unsigned char)*a - (unsigned char)*b;
    else { a++; b++; }
  }
  return *b ? -1 : 0;
}
static int libcmp_desc(const void *a, const void *b) { return libcmp(*(char *const *)b, *(char *const *)a); }

/* Writes root/etc/ld.so.cache as ldconfig would for the system files' libraries (as their cache names them) and the
   user's in usr/lib/x86_64-linux-gnu, each at /usr/lib/x86_64-linux-gnu/<soname>: blink finds that path in the
   user's root or the system files, whichever has it. With no libraries of the user's, none (the system files' own
   is then the one read). */
static void ldcache(void) {
  list sonames = { 0 };
  int mine = 0;
  int dfd = walk_dir(rootfd, LIBDIR, 0, NULL);
  DIR *d = dfd < 0 ? NULL : fdopendir(dfd);
  if (!d && dfd >= 0) close(dfd);
  struct dirent *de;
  while (d && (de = readdir(d))) {
    const char *s = strstr(de->d_name, ".so");
    if (!s || (s[3] && s[3] != '.')) continue;
    size_t n;
    /* (the files themselves, not links: each library's link leads to a file of the same soname here) */
    char *bytes = slurp_at(dirfd(d), de->d_name, &n);
    char *so = bytes ? soname((unsigned char *)bytes, n) : NULL;
    free(bytes);
    if (!so) continue;
    int dup = 0;
    for (size_t i = 0; i < sonames.n && !dup; i++) dup = !strcmp(sonames.v[i], so);
    if (dup) free(so);
    else { push(&sonames, so); mine++; }
  }
  if (d) closedir(d);
  if (!mine) {
    int etc = walk_dir(rootfd, "etc", 0, NULL);
    if (etc >= 0) { unlinkat(etc, "ld.so.cache", 0); close(etc); }
    return;
  }
  size_t len;
  unsigned char *sys = (unsigned char *)slurp(fmt("%s/etc/ld.so.cache", sysroot), &len);
  if (sys && len >= 48 && !memcmp(sys, "glibc-ld.so.cache1.1", 20)) {
    uint32_t n;
    memcpy(&n, sys + 20, 4);
    for (uint32_t i = 0; i < n && 48 + (size_t)(i + 1) * 24 <= len; i++) {
      uint32_t key;
      memcpy(&key, sys + 48 + (size_t)i * 24 + 4, 4);
      if (key >= len) continue;
      char *so = strndup((char *)sys + key, strnlen((char *)sys + key, len - key));
      int dup = 0;
      for (size_t k = 0; k < sonames.n && !dup; k++) dup = !strcmp(sonames.v[k], so);
      if (dup) free(so);
      else push(&sonames, so);
    }
  }
  free(sys);
  qsort(sonames.v, sonames.n, sizeof *sonames.v, libcmp_desc);
  size_t head = 48, entries = sonames.n * 24, at = head + entries;
  buf strs = { 0 };
  unsigned char *out = must(calloc(1, head + entries));
  memcpy(out, "glibc-ld.so.cache1.1", 20);
  uint32_t n32 = (uint32_t)sonames.n;
  memcpy(out + 20, &n32, 4);
  out[28] = 2; /* little-endian */
  for (size_t k = 0; k < sonames.n; k++) {
    char *path = fmt("/" LIBDIR "/%s", (char *)sonames.v[k]);
    uint32_t e[2] = { (uint32_t)(at + strlen(path) - strlen(sonames.v[k])), (uint32_t)at };
    int32_t flags = 0x0303; /* FLAG_ELF_LIBC6 | FLAG_X8664_LIB64 */
    memcpy(out + head + k * 24, &flags, 4);
    memcpy(out + head + k * 24 + 4, e, 8);
    put(&strs, path, strlen(path) + 1);
    at += strlen(path) + 1;
    free(path);
  }
  uint32_t slen = (uint32_t)strs.n;
  memcpy(out + 24, &slen, 4);
  buf all = { 0 };
  put(&all, out, head + entries);
  put(&all, strs.p, strs.n);
  int etc = walk_dir(rootfd, "etc", 1, NULL);
  if (etc < 0) die("%s/etc: %s", root, strerror(errno));
  char *shown = fmt("%s/etc/ld.so.cache", root);
  spill_at(etc, "ld.so.cache", all.p, all.n, shown);
  free(shown);
  close(etc);
}

/* ---- The commands -------------------------------------------------------------------------------------------- */

static int shadowed_said;
/* Whether the user confines Linux programs (Configure > System), as blink finds it ("blink -c"). */
static int confined(void) {
  char *args[] = { "blink", "-c", NULL };
  int status;
  pid_t pid;
  fflush(stdout);
  if (posix_spawn(&pid, "/usr/bin/blink", NULL, NULL, args, environ)) return 0;
  while (waitpid(pid, &status, 0) == -1) if (errno != EINTR) return 0;
  return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/* After an install: which of the new programs OSSys has its own of (first on PATH), and how the rest are run by name: by
   a line for PATH, but not where the user confines Linux programs. There a script of Debian's found on PATH would run
   under OSSys's own sh or perl, not through blink, and so not confined; bash runs a name it finds nowhere on PATH from
   ~/linux through blink instead (command_not_found_handle in /etc/bash.bashrc; ADR 0169). */
static void about_programs(list *paths) {
  const char *path = getenv("PATH");
  char *mine = fmt("%s/usr/bin", root);
  int any = 0;
  for (size_t i = 0; i < paths->n; i++) {
    const char *p = paths->v[i];
    if (strncmp(p, "usr/bin/", 8) && strncmp(p, "usr/games/", 10)) continue;
    const char *name = p + (p[4] == 'b' ? 8 : 10);
    if (!*name || strchr(name, '/')) continue;
    any = 1;
    for (const char *const *d = (const char *const[]){ "/bin", "/usr/bin", NULL }; *d; d++) {
      char *own = fmt("%s/%s", *d, name);
      struct stat st;
      if (!stat(own, &st) && !shadowed_said++)
        say("%s is OSSys's own too (%s), found first by name: Debian's is %s/%s", name, own, root, p);
      free(own);
    }
  }
  int on = path && strstr(path, mine);
  if (any && confined()) {
    if (on) say("%s is on your PATH: take it out of ~/.bashrc, as the scripts found there are not confined", mine);
    printf("At a bash prompt these run by name, confined (a program of OSSys's own of the same name comes first).\n");
  } else if (any && !on)
    printf("To run these by name, add this line to ~/.bashrc (and start a new shell):\n"
           "  export PATH=\"$PATH:$HOME/linux/usr/bin:$HOME/linux/usr/games\"\n");
  free(mine);
}

/* The common triggers, which Debian runs after the maintainer scripts and apt has no scripts to run: the machine id
   (GTK and D-Bus want one; made once, in the user's root, where blink finds it after OSSys's own /etc), the icon
   theme cache and gdk-pixbuf's loaders cache. The last two are made by Debian's own programs under blink, when they
   are installed (gtk-update-icon-cache, gdk-pixbuf-query-loaders), for the themes and loaders this run brought. */
static int run_guest(const char *prog, char *const *args, int out) {
  char *argv[16] = { "blink", (char *)prog };
  int n = 2;
  for (; *args && n < 14; args++) argv[n++] = *args;
  argv[n] = NULL;
  pid_t pid;
  int status;
  posix_spawn_file_actions_t fa;
  posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
  if (out >= 0) posix_spawn_file_actions_adddup2(&fa, out, 1);
  else posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
  int r = posix_spawn(&pid, "/usr/bin/blink", &fa, NULL, argv, environ);
  posix_spawn_file_actions_destroy(&fa);
  if (r) return -1;
  while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

static void machine_id(void) {
  int a = walk_dir(rootfd, "etc", 1, NULL), b = walk_dir(rootfd, "var/lib/dbus", 1, NULL);
  char *have = slurp_at(a, "machine-id", NULL);
  if (!have) have = slurp_at(b, "machine-id", NULL);
  char id[34];
  if (have && strlen(have) >= 32) { memcpy(id, have, 32); }
  else {
    unsigned char r[16];
    FILE *f = fopen("/dev/urandom", "r");
    if (!f || fread(r, 1, 16, f) != 16) {
      if (f) fclose(f);
      if (a >= 0) close(a);
      if (b >= 0) close(b);
      return;
    }
    fclose(f);
    for (int i = 0; i < 16; i++) snprintf(id + 2 * i, 3, "%02x", r[i]);
  }
  id[32] = '\n';
  id[33] = 0;
  struct stat st;
  if (a >= 0 && fstatat(a, "machine-id", &st, AT_SYMLINK_NOFOLLOW)) spill_at(a, "machine-id", id, 33, "etc/machine-id");
  if (b >= 0 && fstatat(b, "machine-id", &st, AT_SYMLINK_NOFOLLOW)) spill_at(b, "machine-id", id, 33, "var/lib/dbus/machine-id");
  if (a >= 0) close(a);
  if (b >= 0) close(b);
}

static void triggers(list *paths) {
  machine_id();
  const char *ic = "usr/bin/gtk-update-icon-cache";
  const char *qp = "usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0/gdk-pixbuf-query-loaders";
  list themes = { 0 };
  int loaders = 0;
  for (size_t i = 0; i < paths->n; i++) {
    const char *p = paths->v[i];
    if (!strncmp(p, "usr/share/icons/", 16)) {
      size_t k = strcspn(p + 16, "/");
      if (!strcmp(p + 16 + k, "/index.theme")) push(&themes, strndup(p, 16 + k));
    } else if (!strncmp(p, "usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0/2.10.0/loaders/", 55)) loaders = 1;
  }
  char *tool = fmt("%s/%s", root, ic);
  if (themes.n && !access(tool, X_OK) && !simulate)
    for (size_t i = 0; i < themes.n; i++) {
      printf("Updating the icon cache of %s ...\n", (char *)themes.v[i] + 16);
      fflush(stdout);
      char *dir = fmt("%s/%s", root, (char *)themes.v[i]);
      if (run_guest(tool, (char *[]){ "-q", "-f", "-t", dir, NULL }, -1)) say("%s: the icon cache was not made", dir);
    }
  char *query = fmt("%s/%s", root, qp);
  if (loaders && !access(query, X_OK) && !simulate) {
    printf("Updating gdk-pixbuf's loaders cache ...\n");
    fflush(stdout);
    /* (its output made afresh, by a walk from the root: nothing planted there is written through) */
    const char *leaf;
    int d = parent_of("usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0/2.10.0/loaders.cache", &leaf, 0, NULL), fd = -1;
    if (d >= 0 && (!unlinkat(d, leaf, 0) || errno == ENOENT)) fd = openat(d, leaf, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0 || run_guest(query, (char *[]){ NULL }, fd)) say("gdk-pixbuf's loaders cache was not made");
    if (fd >= 0) close(fd);
    if (d >= 0) close(d);
  }
}

/* Before anything is fetched for an install. The index apt keeps is in the user's home, where Linux programs may
   write, so it is not taken on its word: the kept InRelease is verified again (key, dates), the kept Packages
   against the SHA-256 it gives, the system files' versions against that, and each chosen package's line in the
   compact index must be the very line the verified Packages gives. */
typedef struct { unsigned char *seen; } checking;
static void check_one(char **f, void *ctx) {
  checking *c = ctx;
  char *line = stanza_line(f);
  if (!line) return;
  root_seen(f, c->seen);
  for (size_t i = 0; i < chosen.n; i++) {
    pkg *p = ((want *)chosen.v[i])->p;
    if (!p->verified && !strcmp(p->f[F_NAME], f[F_NAME]) && !strcmp(p->line, line)) p->verified = 1;
  }
  free(line);
}
static void verify_chosen(void) {
  size_t ilen, plen;
  char *msg = slurp_at(statefd, "InRelease", &ilen), *packages = slurp_at(statefd, "Packages", &plen);
  if (!msg || !packages) die("the index in %s/var/lib/apt is not whole: run %s update", root, me);
  char *text = trusted_release(msg), got[65], sha[65];
  sha256_mem(packages, plen, got);
  int ok = 0;
  for (int w = 0; w < 3 && !ok; w++) ok = signed_sum(text, w, sha, NULL) && !strcmp(sha, got);
  if (!ok) die("the index kept in %s/var/lib/apt does not match the SHA-256 its signed InRelease gives it: refused (run %s update)", root, me);
  checking c = { must(calloc(rootpkgs.n + 1, 1)) };
  stanzas(packages, plen, check_one, &c);
  root_check(c.seen);
  for (size_t i = 0; i < chosen.n; i++) {
    pkg *p = ((want *)chosen.v[i])->p;
    if (!p->verified)
      die("%s: its line in the index kept in %s/var/lib/apt is not the one Debian's signed index gives: refused, and nothing is installed (run %s update)",
          p->f[F_NAME], root, me);
  }
  free(c.seen);
  free(packages);
  free(msg);
  free(text);
}

/* The name a package is kept by in /tmp/apt: its name and its SHA-256 (both checked: nothing of the Filename). */
static char *deb_cache(pkg *p) { return fmt("%s_%s.deb", p->f[F_NAME], p->f[F_SHA256]); }

/* The bytes of a package kept in /tmp/apt, if they are the package (the SHA-256 the verified index gives), else NULL. */
static char *kept_deb(pkg *p, size_t *len) {
  char *keep = deb_cache(p), got[65];
  char *bytes = slurp_at(cachefd, keep, len);
  if (bytes) {
    sha256_mem(bytes, *len, got);
    if (strcmp(got, p->f[F_SHA256])) { free(bytes); bytes = NULL; }
  }
  free(keep);
  return bytes;
}

/* Removes `path` (inside the root), a directory if it is empty, reached from the root without a link. */
static void rmdir_in_root(const char *path) {
  const char *leaf;
  int d = parent_of(path, &leaf, 0, NULL);
  if (d < 0) return;
  unlinkat(d, leaf, AT_REMOVEDIR);
  close(d);
}

static void install(char **args, int n) {
  need_index();
  read_status();
  for (int i = 0; i < n; i++) {
    char *name = xstrdup(args[i]), *colon = strchr(name, ':');
    if (colon) *colon = 0; /* jq:amd64 */
    alt a = { 0 };
    snprintf(a.name, sizeof a.name, "%s", name);
    inst *already = installed_as(name);
    pkg *p = find(name);
    if (already) {
      printf("%s is already the newest version (%s).\n", name, already->version);
      if (!already->manual) { already->manual = 1; printf("%s set to manually installed.\n", name); if (!simulate) write_status(); }
      continue;
    }
    int where = met(&a);
    if (where == 'r') { printf("%s is in Linux's system files already.\n", name); continue; }
    if (where == 's') { printf("%s is not installed: OSSys has its own, or does without (it is one of those apt takes as there).\n", name); continue; }
    if (where == 'c') continue;
    if (!p) {
      p = candidate(&a);
      if (p) printf("Note, selecting '%s' instead of '%s'\n", p->f[F_NAME], name);
      else die("unable to locate package %s", name);
    }
    if (choose(p, 1)) die("nothing is installed");
  }
  if (!chosen.n) return;
  double down = 0, space = 0;
  printf("The following NEW packages will be installed:\n");
  for (size_t i = 0; i < chosen.n; i++) {
    pkg *p = ((want *)chosen.v[i])->p;
    printf("  %s (%s, %s)\n", p->f[F_NAME], p->f[F_VERSION], mib(strtod(p->f[F_SIZE], NULL)));
    down += strtod(p->f[F_SIZE], NULL);
    space += strtod(p->f[F_ISIZE], NULL) * 1024;
  }
  if (!with_recommends) {
    size_t more;
    char *rec = unmet_recommends(12, &more);
    if (rec && *rec) {
      printf("Recommended packages that are not installed (Debian installs them; add --install-recommends, or name them):\n  %s", rec);
      if (more) printf(" and %zu more", more);
      putchar('\n');
    }
  }
  printf("%zu newly installed. Need to get %s of archives. After this operation, %s of additional disk space will be used.\n", chosen.n, mib(down), mib(space));
  if (simulate) return;
  if (!ask("Do you want to continue?")) { puts("Abort."); exit(1); }
  open_cache();
  int info = info_dir(1);
  if (info < 0) die("cannot make %s/var/lib/apt/info: %s", root, strerror(errno));
  /* the chosen packages' lines checked against Debian's signed index, then every package fetched (or taken from
     /tmp/apt only if its bytes are the package) and checked before anything is put in */
  verify_chosen();
  for (size_t i = 0; i < chosen.n; i++) {
    pkg *p = ((want *)chosen.v[i])->p;
    size_t len;
    char *bytes = kept_deb(p, &len), *keep = deb_cache(p), got[65];
    if (!bytes) {
      printf("Get:%zu %s/%s %s [%s]\n", i + 1, archive_base, p->f[F_FILENAME], p->f[F_VERSION], mib(strtod(p->f[F_SIZE], NULL)));
      fflush(stdout);
      if (!(bytes = get(p->f[F_FILENAME], keep, &len))) die("nothing is installed");
      sha256_mem(bytes, len, got);
      if (strcmp(got, p->f[F_SHA256])) {
        unlinkat(cachefd, keep, 0);
        die("%s does not match the SHA-256 the signed index gives it: refused, and nothing is installed", p->f[F_FILENAME]);
      }
    }
    free(bytes);
    free(keep);
  }
  list lists = { 0 }, pkgnames = { 0 }, all = { 0 };
  for (size_t i = chosen.n; i-- > 0;) { /* what is needed first */
    want *w = chosen.v[i];
    pkg *p = w->p;
    printf("Unpacking %s (%s) ...\n", p->f[F_NAME], p->f[F_VERSION]);
    fflush(stdout);
    /* (checked again as it is read, and unpacked from those very bytes) */
    size_t len;
    char *bytes = kept_deb(p, &len);
    if (!bytes) die("%s changed in " CACHE " after it was checked: refused, and it is not installed (nor what came after it)", p->f[F_FILENAME]);
    if (unpack(bytes, len, p->f[F_FILENAME], p->f[F_NAME])) die("%s is not installed (nor what came after it)", p->f[F_NAME]);
    free(bytes);
    list *mine = must(calloc(1, sizeof *mine));
    for (size_t k = 0; k < made.n; k++) push(mine, made.v[k]);
    made.n = 0;
    push(&lists, mine);
    push(&pkgnames, p->f[F_NAME]);
    inst *s = must(calloc(1, sizeof *s));
    s->name = p->f[F_NAME];
    s->version = p->f[F_VERSION];
    s->manual = w->manual;
    s->provides = p->f[F_PROVIDES];
    s->depends = *p->f[F_PREDEPENDS] && *p->f[F_DEPENDS] ? fmt("%s, %s", p->f[F_PREDEPENDS], p->f[F_DEPENDS]) : *p->f[F_PREDEPENDS] ? p->f[F_PREDEPENDS] : p->f[F_DEPENDS];
    push(&installed, s);
  }
  make_links(&lists, &pkgnames);
  for (size_t i = 0; i < lists.n; i++) {
    list *l = lists.v[i];
    buf b = { 0 };
    put(&b, "", 0);
    for (size_t k = 0; k < l->n; k++) { puts_(&b, l->v[k]); put(&b, "\n", 1); }
    char *name = fmt("%s.list", (char *)pkgnames.v[i]), *shown = fmt("%s/var/lib/apt/info/%s", root, name);
    spill_at(info, name, b.p, b.n, shown);
    free(name);
    free(shown);
    for (size_t k = 0; k < l->n; k++) push(&all, l->v[k]);
  }
  write_status();
  ldcache();
  triggers(&all);
  about_programs(&all);
}

/* The installed packages (not gone) that something gone leaves wanting: a dependency of theirs naming one of the gone
   (or what it provides) that nothing left meets. Their names in `who`; whether there are any. */
static int wanting(buf *who) {
  int any = 0;
  for (size_t i = 0; i < installed.n; i++) {
    inst *q = installed.v[i];
    if (q->gone || !*q->depends) continue;
    size_t n;
    group *g = groups(q->depends, &n);
    for (size_t k = 0; k < n; k++) {
      int ok = 0, mentions = 0;
      for (int j = 0; g[k][j].name[0]; j++) {
        for (size_t x = 0; x < installed.n && !mentions; x++) {
          inst *p = installed.v[x];
          mentions = p->gone && (!strcmp(g[k][j].name, p->name) || (*p->provides && provides_meets(p->provides, &g[k][j])));
        }
        if (!ok) ok = met(&g[k][j]) != 0;
      }
      if (mentions && !ok) {
        if (who) { if (any) puts_(who, ", "); puts_(who, q->name); }
        any = 1;
        break;
      }
    }
    free(g);
  }
  return any;
}

static void remove_(char **args, int n) {
  if (index_ready()) load_index();
  read_status();
  list go = { 0 };
  for (int i = 0; i < n; i++) {
    inst *p = installed_as(args[i]);
    if (!p) { printf("Package '%s' is not installed, so not removed\n", args[i]); continue; }
    p->gone = 1;
    push(&go, p);
  }
  if (!go.n) return;
  buf who = { 0 };
  if (wanting(&who)) die("%s need%s what would be removed: remove %s too, or keep it", who.p, strchr(who.p, ',') ? "" : "s", strchr(who.p, ',') ? "them" : "it");
  size_t asked = go.n;
  /* and what was installed only for them, which nothing left needs */
  for (int again = 1; again;) {
    again = 0;
    for (size_t i = 0; i < installed.n; i++) {
      inst *p = installed.v[i];
      if (p->gone || p->manual) continue;
      p->gone = 1;
      if (wanting(NULL)) p->gone = 0;
      else { push(&go, p); again = 1; }
    }
  }
  printf("The following packages will be REMOVED:\n");
  for (size_t i = 0; i < go.n; i++) printf("  %s%s\n", ((inst *)go.v[i])->name, i >= asked ? " (installed only for those)" : "");
  if (simulate) return;
  if (!ask("Do you want to continue?")) { puts("Abort."); exit(1); }
  list dirs = { 0 };
  int info = info_dir(0);
  for (size_t i = 0; i < go.n; i++) {
    inst *p = go.v[i];
    printf("Removing %s (%s) ...\n", p->name, p->version);
    char *lname = fmt("%s.list", p->name), *t = slurp_at(info, lname, NULL);
    /* files first (directories after, deepest first, each only if empty). A line apt could not have written (out of
       the root, absolute, with "..", in apt's own state) is not acted on, and each file is reached from the root
       without following a link: the list is in the user's home, where Linux programs can write. */
    for (char *line = t ? strtok(t, "\n") : NULL; line; line = strtok(NULL, "\n")) {
      size_t l = strlen(line);
      int isdir = line[l - 1] == '/';
      if (isdir) line[l - 1] = 0;
      if (!listed_ok(line)) { say("%s: \"%s\" in its list is not a path inside %s apt could have written: left as it is", p->name, line, root); continue; }
      if (isdir) { push(&dirs, line); continue; }
      const char *leaf;
      int d = parent_of(line, &leaf, 0, NULL);
      if (d < 0) {
        if (errno != ENOENT) say("%s/%s: a link or a file is in the way: left as it is", root, line);
        continue;
      }
      if (unlinkat(d, leaf, 0) && errno != ENOENT) say("%s/%s: %s", root, line, strerror(errno));
      close(d);
    }
    if (info >= 0) unlinkat(info, lname, 0);
    free(lname);
  }
  if (info >= 0) close(info);
  /* then the directories, deepest first, each only if nothing is left in it (another package's files may be) */
  qsort(dirs.v, dirs.n, sizeof *dirs.v, by_text);
  for (size_t k = dirs.n; k-- > 0;) rmdir_in_root(dirs.v[k]);
  write_status();
  ldcache();
  /* the root's own directories, if nothing is left in them */
  const char *const own[] = { "var/lib/apt/info", "etc", NULL };
  for (int k = 0; own[k]; k++) rmdir_in_root(own[k]);
}

static void list_(char **args, int n, int only_installed) {
  read_status();
  const char *pattern = n ? args[0] : NULL;
  if (only_installed) {
    for (size_t i = 0; i < installed.n; i++) {
      inst *p = installed.v[i];
      if (pattern && fnmatch(pattern, p->name, 0)) continue;
      printf("%s/" SUITE " %s " ARCH " [installed%s]\n", p->name, p->version, p->manual ? "" : ",automatic");
    }
    return;
  }
  need_index();
  char *all = slurp_at(statefd, "packages", NULL);
  if (!all) die("no index: run %s update", me);
  for (char *line = all, *nl; *line; line = nl + 1) {
    if (!(nl = strchr(line, '\n'))) break;
    *nl = 0;
    char *tab = strchr(line, '\t'), *ver = tab ? tab + 1 : "", *vend = strchr(ver, '\t');
    if (!tab) continue;
    *tab = 0;
    if (vend) *vend = 0;
    if (pattern && fnmatch(pattern, line, 0)) continue;
    inst *s = installed_as(line);
    int sys = 0;
    for (size_t k = 0; k < rootpkgs.n && !sys; k++) sys = !strcmp(((nv *)rootpkgs.v[k])->name, line);
    printf("%s/" SUITE " %s " ARCH "%s\n", line, ver, s ? (s->manual ? " [installed]" : " [installed,automatic]") : sys ? " [in the system files]" : "");
  }
}

static void search(char **args, int n) {
  need_index();
  if (!descs && !(descs = slurp_at(statefd, "descriptions", NULL))) die("no index: run %s update", me);
  load_index();
  for (char *line = descs; *line;) {
    char *nl = strchr(line, '\n');
    if (!nl) break;
    *nl = 0;
    int all = 1;
    for (int k = 0; k < n && all; k++) all = strcasestr(line, args[k]) != NULL;
    if (all) {
      char *tab = strchr(line, '\t');
      if (tab) {
        *tab = 0;
        pkg *p = find(line);
        printf("%s/" SUITE " %s " ARCH "\n  %s\n\n", line, p ? p->f[F_VERSION] : "", tab + 1);
        *tab = '\t';
      }
    }
    *nl = '\n';
    line = nl + 1;
  }
}

static void show(char **args, int n) {
  need_index();
  read_status();
  int missing = 0;
  for (int i = 0; i < n; i++) {
    pkg *p = find(args[i]);
    if (!p) { say("no package %s", args[i]); missing = 1; continue; }
    inst *s = installed_as(args[i]);
    int sys = 0;
    for (size_t k = 0; k < rootpkgs.n && !sys; k++) sys = !strcmp(((nv *)rootpkgs.v[k])->name, args[i]);
    printf("Package: %s\nVersion: %s\n", p->f[F_NAME], p->f[F_VERSION]);
    if (*p->f[F_SECTION]) printf("Section: %s\n", p->f[F_SECTION]);
    printf("Installed-Size: %s\n", mib(strtod(p->f[F_ISIZE], NULL) * 1024));
    if (*p->f[F_PROVIDES]) printf("Provides: %s\n", p->f[F_PROVIDES]);
    if (*p->f[F_PREDEPENDS]) printf("Pre-Depends: %s\n", p->f[F_PREDEPENDS]);
    if (*p->f[F_DEPENDS]) printf("Depends: %s\n", p->f[F_DEPENDS]);
    if (*p->f[F_RECOMMENDS]) printf("Recommends: %s (not installed by apt)\n", p->f[F_RECOMMENDS]);
    printf("Download-Size: %s\nAPT-Sources: %s " SUITE "/main " ARCH "\n", mib(strtod(p->f[F_SIZE], NULL)), archive_base);
    printf("State: %s\n", s ? (s->manual ? "installed" : "installed (automatically)") : sys ? "in Linux's system files" : "not installed");
    printf("Description: %s\n\n", description(p->f[F_NAME]));
  }
  if (missing) exit(100);
}

static void usage(int code) {
  printf("Usage: %s [-y] [-s] command [package ...]\n"
         "Debian 13 (" SUITE ") " ARCH " packages for Linux programs run through blink, installed in your home.\n\n"
         "  update             fetch the index of packages (signed by Debian, checked)\n"
         "  install <pkg>...   install packages and what they need (what they recommend is listed, not installed)\n"
         "  remove <pkg>...    remove packages, and what was installed only for them\n"
         "  list [--installed] [<pattern>]\n"
         "  search <word>...   packages whose name or description has every word\n"
         "  show <pkg>...      a package's details\n"
         "  clean              forget the packages fetched (kept in " CACHE ")\n\n"
         "  -y                 answer yes to questions\n"
         "  -s                 say what would be done, and do nothing\n"
         "  --install-recommends  install what packages recommend too, as Debian's apt does by default\n\n"
         "Packages go in ~/linux (maintainer scripts are not run; the machine id, the icon theme cache and gdk-pixbuf's loaders cache are made).\n", me);
  exit(code);
}

int main(int argc, char **argv) {
  const char *base = strrchr(argv[0], '/');
  me = base ? base + 1 : argv[0];
  if (strcmp(me, "apt-get")) me = "apt";
  char *cmd = NULL, **args = xmalloc(sizeof *args * (size_t)argc);
  int n = 0, only_installed = 0;
  for (int i = 1; i < argc; i++) {
    const char *a = argv[i];
    if (!strcmp(a, "-y") || !strcmp(a, "--yes") || !strcmp(a, "--assume-yes")) yes = 1;
    else if (!strcmp(a, "-s") || !strcmp(a, "--simulate") || !strcmp(a, "--dry-run")) simulate = 1;
    else if (!strcmp(a, "--installed")) only_installed = 1;
    else if (!strcmp(a, "--install-recommends")) with_recommends = 1;
    else if (!strcmp(a, "--no-install-recommends")) with_recommends = 0;
    else if (!strcmp(a, "-h") || !strcmp(a, "--help")) usage(0);
    else if (!strcmp(a, "-q") || !strcmp(a, "--quiet")) {}
    else if (a[0] == '-' && a[1]) { say("unknown option %s", a); usage(100); }
    else if (!cmd) cmd = argv[i];
    else args[n++] = argv[i];
  }
  if (!cmd) usage(100);
  sysroot = TEST_ENV("OSSYS_APT_SYSTEM") ? TEST_ENV("OSSYS_APT_SYSTEM") : SYSTEM_ROOT;
  const char *home = getenv("HOME");
  root = TEST_ENV("OSSYS_APT_ROOT") ? TEST_ENV("OSSYS_APT_ROOT") : fmt("%s/linux", home && *home == '/' ? home : "/home");
  read_system();
  archive_base = TEST_ENV("OSSYS_APT_ARCHIVE") ? TEST_ENV("OSSYS_APT_ARCHIVE") : fmt("https://snapshot.debian.org/archive/debian/%s", snapshot);
  if (!strcmp(cmd, "update")) update();
  else if (!strcmp(cmd, "install")) { if (!n) die("install: which packages?"); install(args, n); }
  else if (!strcmp(cmd, "remove") || !strcmp(cmd, "purge")) { if (!n) die("remove: which packages?"); remove_(args, n); }
  else if (!strcmp(cmd, "list")) list_(args, n, only_installed);
  else if (!strcmp(cmd, "search")) { if (!n) die("search: which words?"); search(args, n); }
  else if (!strcmp(cmd, "show")) { if (!n) die("show: which packages?"); show(args, n); }
  else if (!strcmp(cmd, "clean")) {
    open_cache();
    int fd = fcntl(cachefd, F_DUPFD_CLOEXEC, 0);
    DIR *d = fd < 0 ? NULL : fdopendir(fd);
    struct dirent *de;
    while (d && (de = readdir(d)))
      if (de->d_name[0] != '.') unlinkat(cachefd, de->d_name, 0);
    if (d) closedir(d);
  } else { say("unknown command %s", cmd); usage(100); }
  return 0;
}
