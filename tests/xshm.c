/* MIT-SHM against Xossys (ADR 0137), built by the root's own gcc: the version (no shared pixmaps), a window filled by
   XShmPutImage from a System V segment (the completion event awaited), read back by XShmGetImage into another and
   compared pixel by pixel, a part of the image put by its offset; XShmCreatePixmap refused (BadImplementation). Then
   a holder of the segment's lock that never gives it up (xshmhold, an OSSys program): the server gives up on the
   request with BadShmSeg and carries on (a second request given up on at once), and puts again once it is gone; and
   a child spinning on the segment stopped by SIGSTOP: it gives the lock up, so the request is served. (A stop by
   SIGTSTP is toolchains/ports/blink/test/shmrun.c's; that a child is stopped by SIGTSTP at all is linux.test.ts's.) A forked child with a connection of its own reads the window into the segment it
   inherited. Last the whole image
   again, which the test reads from the window's surface; prints a line a step and waits.
   With the argument "time", the frames a second of XPutImage and XShmPutImage of a 1024x768 image, alternately. */
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/extensions/XShm.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define W 256
#define H 192

static int last_error, last_minor;
static int on_error(Display *d, XErrorEvent *e) {
  last_error = e->error_code;
  last_minor = e->minor_code;
  return 0;
}

static unsigned long pattern(int x, int y) {
  return x < W / 2 ? (y < H / 2 ? 0xff0000 : 0x00ff00) : (y < H / 2 ? 0x0000ff : 0xffff00 ^ (unsigned long)((x ^ y) & 0x3f));
}

static XImage *shm_image(Display *d, Visual *v, int depth, XShmSegmentInfo *info, int w, int h) {
  XImage *im = XShmCreateImage(d, v, depth, ZPixmap, 0, info, w, h);
  info->shmid = shmget(IPC_PRIVATE, im->bytes_per_line * im->height, IPC_CREAT | 0600);
  info->shmaddr = im->data = shmat(info->shmid, 0, 0);
  info->readOnly = False;
  if (info->shmid < 0 || info->shmaddr == (void *)-1) { perror("shm"); exit(1); }
  return im;
}

static double now_ms(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}

/* A child spinning on the segment's memory (so in a run that holds the lock) once it has said so. */
static pid_t spinner(volatile unsigned *flag) {
  pid_t pid;
  *flag = 0;
  if (!(pid = fork())) {
    setpgid(0, 0);
    *flag = 1;
    for (unsigned i = 0;; ++i) flag[1 + (i & 255)] = i;
  }
  while (*flag != 1) {}
  return pid;
}

static void timing(Display *d, Window win, GC gc, Visual *v, int depth) {
  XShmSegmentInfo info;
  XImage *shm = shm_image(d, v, depth, &info, 1024, 768);
  XImage *plain = XCreateImage(d, v, depth, ZPixmap, 0, malloc(1024 * 768 * 4), 1024, 768, 32, 0);
  XShmAttach(d, &info);
  for (int round = 0; round < 6; ++round) {
    for (int k = 0; k < 2; ++k) {
      int frames = 0;
      double start = now_ms();
      while (now_ms() - start < 2000) {
        unsigned char *p = (unsigned char *)(k ? shm->data : plain->data);
        memset(p, frames & 0xff, 1024 * 768 * 4);  /* (the client draws each frame) */
        if (k) XShmPutImage(d, win, gc, shm, 0, 0, 0, 0, 1024, 768, False);
        else XPutImage(d, win, gc, plain, 0, 0, 0, 0, 1024, 768);
        XSync(d, False);
        ++frames;
      }
      printf("%s %.1f frames/s\n", k ? "XShmPutImage" : "XPutImage", frames * 1000 / (now_ms() - start));
    }
  }
  fflush(stdout);
}

int main(int argc, char **argv) {
  int timed = argc > 1 && !strcmp(argv[1], "time");
  Display *d = XOpenDisplay(0);
  int major, minor, op, ev, err, s, matched = 0, status;
  Bool pixmaps;
  XEvent e;
  if (!d) { puts("no display"); return 1; }
  setvbuf(stdout, 0, _IOLBF, 0);
  XSetErrorHandler(on_error);
  s = DefaultScreen(d);
  Visual *v = DefaultVisual(d, s);
  int depth = DefaultDepth(d, s);
  if (!XShmQueryExtension(d) || !XShmQueryVersion(d, &major, &minor, &pixmaps) || !XQueryExtension(d, "MIT-SHM", &op, &ev, &err)) {
    puts("no MIT-SHM");
    return 1;
  }
  printf("MIT-SHM %d.%d, shared pixmaps %s\n", major, minor, pixmaps ? "yes" : "no");
  Window win = XCreateSimpleWindow(d, DefaultRootWindow(d), 0, 0, timed ? 1024 : W, timed ? 768 : H, 0, 0, 0xffffff);
  XStoreName(d, win, "linux-xshm");
  XSelectInput(d, win, ExposureMask);
  XMapWindow(d, win);
  do XNextEvent(d, &e); while (e.type != Expose);
  GC gc = XCreateGC(d, win, 0, 0);
  if (timed) {
    timing(d, win, gc, v, depth);
    pause();
  }

  XShmSegmentInfo a, b;
  XImage *im = shm_image(d, v, depth, &a, W, H), *back = shm_image(d, v, depth, &b, W, H);
  for (int y = 0; y < H; ++y)
    for (int x = 0; x < W; ++x) XPutPixel(im, x, y, pattern(x, y));
  XShmAttach(d, &a);
  XShmAttach(d, &b);
  XShmPutImage(d, win, gc, im, 0, 0, 0, 0, W, H, True);
  do XNextEvent(d, &e); while (e.type != ev + ShmCompletion);
  printf("put, completion for segment %s\n", ((XShmCompletionEvent *)&e)->shmseg == a.shmseg ? "a" : "?");
  XShmGetImage(d, win, back, 0, 0, AllPlanes);
  for (int y = 0; y < H; ++y)
    for (int x = 0; x < W; ++x) matched += (XGetPixel(back, x, y) & 0xffffff) == pattern(x, y);
  printf("got back: %d of %d pixels\n", matched, W * H);
  /* A part, from an offset into the image (srcX not 0: through a scratch pixmap). */
  XShmPutImage(d, win, gc, im, 150, 20, 0, 0, 40, 30, False);
  XShmGetImage(d, win, back, 0, 0, AllPlanes);
  printf("part: %s\n", (XGetPixel(back, 0, 0) & 0xffffff) == pattern(150, 20) && (XGetPixel(back, 39, 29) & 0xffffff) == pattern(189, 49) &&
                       (XGetPixel(back, 40, 30) & 0xffffff) == pattern(40, 30) ? "ok" : "wrong");
  /* Shared pixmaps: refused. */
  last_error = 0;
  XShmCreatePixmap(d, win, a.shmaddr, &a, W, H, depth);
  XSync(d, False);
  printf("shared pixmap: %s\n", last_error == BadImplementation ? "BadImplementation" : "not refused");

  volatile unsigned *flag = (volatile unsigned *)a.shmaddr;
  double t1;  /* (the time of the first request given up on) */
  /* A holder that never gives the lock up (an OSSys program, xshmhold.c, which takes it and waits): the server gives
     up on the request with BadShmSeg after about half a second and carries on, gives up on the next at once, and
     serves again once the holder is gone. (This program touches no shared memory meanwhile: it would wait too.) */
  {
    int out[2];
    char said[8] = "";
    double t2 = 0;
    pipe(out);
    pid_t pid = fork();
    if (!pid) {
      dup2(out[1], 1);
      execl("/tmp/xshmhold", "xshmhold", (char *)0);
      _exit(127);
    }
    close(out[1]);
    read(out[0], said, 4);
    last_error = 0;
    double t = now_ms();
    XShmPutImage(d, win, gc, im, 0, 0, 0, 0, W, H, False);
    XSync(d, False);
    t1 = now_ms() - t;
    int first = last_error;
    last_error = 0;
    t = now_ms();
    XShmPutImage(d, win, gc, im, 0, 0, 0, 0, W, H, False);
    XSync(d, False);
    t2 = now_ms() - t;
    int second = last_error;
    kill(pid, SIGKILL);
    waitpid(pid, &status, 0);
    printf("a holder that keeps the lock (%s): %s%s, again %s%s\n", strncmp(said, "held", 4) ? "not held" : "held",
           first == err + BadShmSeg ? "BadShmSeg" : "served", t1 >= 400 && t1 < 5000 ? " after half a second" : "",
           second == err + BadShmSeg ? "BadShmSeg" : "served", t2 < 300 ? " at once" : " slowly");
    fprintf(stderr, "(held: %.0f ms, then %.0f ms)\n", t1, t2);
  }
  last_error = 0;
  XShmPutImage(d, win, gc, im, 0, 0, 0, 0, W, H, False);
  XSync(d, False);
  printf("once it is gone: %s\n", last_error ? "refused" : "served");
  /* A forked child with a connection of its own, which makes no System V call itself: the server finds the segment
     it inherited attached, by the child's pid, and reads the window into it. */
  {
    pid_t pid = fork();
    if (!pid) {
      Display *d2 = XOpenDisplay(0);
      XShmSegmentInfo c = b;
      XImage *im2 = d2 ? XShmCreateImage(d2, DefaultVisual(d2, s), depth, ZPixmap, b.shmaddr, &c, W, H) : 0;
      if (!im2) _exit(1);
      last_error = matched = 0;
      memset(b.shmaddr, 0, im2->bytes_per_line * H);
      XShmAttach(d2, &c);
      XSync(d2, False);
      int refused = last_error;
      if (!refused) XShmGetImage(d2, win, im2, 0, 0, AllPlanes);
      for (int y = 0; y < H; ++y)
        for (int x = 0; x < W; ++x) matched += (XGetPixel(im2, x, y) & 0xffffff) == pattern(x, y);
      printf("a forked child, the segment it inherited: %s, %d of %d pixels\n", refused ? "refused" : "attached", matched, W * H);
      _exit(0);
    }
    waitpid(pid, &status, 0);
  }
  /* A child spinning on the segment (its run keeps the lock) stopped by SIGSTOP. Mostly Blink ends the run before the
     system call at which the kernel holds the process. But the server's request to give the lock up is a real-time
     signal, taken by a system call: if that comes first (4 times in 40, 30 Dec 2026), the lock is kept until the
     process is continued (blink/src/shm.c, "Stopping"). The server then refuses after its half second and carries on. */
  {
    pid_t pid = spinner(flag);
    kill(pid, SIGSTOP);
    waitpid(pid, &status, WUNTRACED);
    last_error = 0;
    XShmPutImage(d, win, gc, im, 0, 0, 0, 0, W, H, False);
    XSync(d, False);
    int kept = last_error == err + BadShmSeg;
    if (kept) {
      kill(pid, SIGCONT);
      usleep(300000);
      last_error = 0;
      XShmPutImage(d, win, gc, im, 0, 0, 0, 0, W, H, False);
      XSync(d, False);
    }
    kill(pid, SIGKILL);
    kill(pid, SIGCONT);
    waitpid(pid, &status, 0);
    printf("a holder stopped by SIGSTOP%s: %s\n", kept ? ", once continued" : "", last_error ? "refused" : "served");
  }
  /* The whole image again (the spinners wrote over its first words): what the test reads. */
  for (int y = 0; y < 2; ++y)
    for (int x = 0; x < W; ++x) XPutPixel(im, x, y, pattern(x, y));
  XShmPutImage(d, win, gc, im, 0, 0, 0, 0, W, H, False);
  XSync(d, False);
  puts("shown");
  shmctl(a.shmid, IPC_RMID, 0);
  shmctl(b.shmid, IPC_RMID, 0);
  for (;;) pause();
}
