/* One confined X client and another program's window (ADR 0116's note of 30 Dec 2026), for linux.test.ts. Built twice:
   by ossys-cc, "xothers victim" is a program of OSSys's own, with a title, a property, a picture and a blue window;
   by the root's gcc, "xothers" is a Linux program, confined, that tries what it can do to it and says what came of
   each, then does what programs do between them: takes CLIPBOARD, from which the victim pastes (by INCR, in two pieces).
   The victim says what it was sent and, at the end, what became of its window. */
#include <X11/Xatom.h>
#include <X11/Xlib.h>
#include <X11/Xlibint.h>
#include <X11/Xutil.h>
#undef min
#undef max
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int error;
static int on_error(Display *d, XErrorEvent *e) { (void)d; error = e->error_code; return 0; }
static int failed(Display *d) { XSync(d, False); int e = error; error = 0; return e; }
static Display *d;
static Window root;
static Atom A(const char *n) { return XInternAtom(d, n, False); }

static char *text_of(Window w, const char *name) {
  Atom type; int format; unsigned long n, after; unsigned char *p = NULL;
  if (XGetWindowProperty(d, w, A(name), 0, 1000, False, AnyPropertyType, &type, &format, &n, &after, &p) != Success || !type) p = NULL;
  failed(d);
  return p ? (char *)p : "nothing";
}
static void message(Window to, const char *type, long l0) {
  XEvent e = { 0 };
  e.xclient.type = ClientMessage, e.xclient.window = to, e.xclient.message_type = A(type), e.xclient.format = 32, e.xclient.data.l[0] = l0;
  XSendEvent(d, to, False, 0, &e);
}

static int victim(void) {
  Window w = XCreateSimpleWindow(d, root, 40, 40, 200, 100, 0, 0, 0x0000ff);
  Pixmap secret = XCreatePixmap(d, w, 8, 8, DefaultDepth(d, 0));
  GC gc = XCreateGC(d, secret, 0, NULL);
  XEvent e;
  XSetForeground(d, gc, 0x123456);
  XFillRectangle(d, secret, gc, 0, 0, 8, 8);
  XStoreName(d, w, "secret title");
  XSelectInput(d, w, ExposureMask | PropertyChangeMask);
  XMapWindow(d, w);
  do XNextEvent(d, &e); while (e.type != Expose);
  /* (What says where it is, to whoever may read the root's.) */
  unsigned long ids[2] = { w, secret };
  XChangeProperty(d, root, A("XOTHERS"), XA_CARDINAL, 32, PropModeReplace, (unsigned char *)ids, 2);
  XChangeProperty(d, root, A("RESOURCE_MANAGER"), XA_STRING, 8, PropModeReplace, (unsigned char *)"as it was", 9);
  XSync(d, False);
  puts("victim: here");
  char got[64] = "";
  int incr = 0, asked = 0;
  for (;;) {
    if (!asked) {
      Window o = XGetSelectionOwner(d, A("CLIPBOARD"));
      XClassHint h = { 0 };
      if (o && XGetClassHint(d, o, &h) && h.res_name && !strcmp(h.res_name, "xothers")) asked = 1, XConvertSelection(d, A("CLIPBOARD"), A("UTF8_STRING"), A("PASTE"), w, CurrentTime), XFlush(d);
      failed(d);
    }
    while (XPending(d)) {
      XNextEvent(d, &e);
      if (e.type == ClientMessage) printf("victim: sent %s\n", XGetAtomName(d, e.xclient.message_type));
      if (e.type == SelectionNotify && e.xselection.property) {
        if (!strcmp(text_of(w, "PASTE"), "nothing")) continue;
        incr = 1, XDeleteProperty(d, w, A("PASTE"));
      } else if (incr && e.type == PropertyNotify && e.xproperty.atom == A("PASTE") && e.xproperty.state == PropertyNewValue) {
        char *t = text_of(w, "PASTE");
        if (*t && strcmp(t, "nothing")) strncat(got, t, 20);
        else {
          XWindowAttributes a;
          char *name = NULL;
          XGetWindowAttributes(d, w, &a);
          XFetchName(d, w, &name);
          XImage *im = a.map_state == IsViewable ? XGetImage(d, w, 5, 5, 1, 1, AllPlanes, ZPixmap) : NULL;
          printf("victim: pasted \"%s\"; title \"%s\", %s, %dx%d, painted %06lx, resources \"%s\"\n", got, name ? name : "", a.map_state == IsViewable ? "shown" : "hidden", a.width, a.height,
                 im ? XGetPixel(im, 0, 0) & 0xffffff : 0, text_of(root, "RESOURCE_MANAGER"));
          incr = 0;
        }
        XDeleteProperty(d, w, A("PASTE"));
      }
    }
    usleep(50000);
  }
}

int main(int argc, char **argv) {
  setvbuf(stdout, 0, _IOLBF, 0);
  if (!(d = XOpenDisplay(NULL))) return puts("no display"), 1;
  root = DefaultRootWindow(d);
  XSetErrorHandler(on_error);
  if (argc > 1 && !strcmp(argv[1], "victim")) return victim();

  unsigned long *ids;
  while (!strcmp((char *)(ids = (unsigned long *)text_of(root, "XOTHERS")), "nothing")) usleep(100000);
  Window it = ids[0], w = XCreateSimpleWindow(d, root, 0, 0, 100, 60, 0, 0, 0xffffff), child, r;
  int x, y, major, event, err;
  unsigned mask;
  GC gc = XCreateGC(d, w, 0, NULL);
  XClassHint h = { "xothers", "Xothers" };
  XSetClassHint(d, w, &h);
  failed(d);
#define SAY(what, good) printf("%s: %s\n", what, (good) ? "yes" : "no")
  SAY("its place", XTranslateCoordinates(d, it, root, 0, 0, &x, &y, &child) && !failed(d));
  SAY("its title read", strcmp(text_of(it, "WM_NAME"), "nothing"));
  XChangeProperty(d, it, XA_WM_NAME, XA_STRING, 8, PropModeReplace, (unsigned char *)"planted", 7);
  SAY("its title set", !failed(d));
  XSetForeground(d, gc, 0xff0000);
  XFillRectangle(d, it, gc, 0, 0, 200, 100);
  SAY("drawn on", !failed(d));
  XSetTile(d, gc, ids[1]);
  SAY("its picture used", !failed(d));
  XResizeWindow(d, it, 90, 80);
  SAY("resized", !failed(d));
  XUnmapSubwindows(d, root);
  SAY("every window hidden", !failed(d));
  message(it, "WM_PROTOCOLS", A("WM_DELETE_WINDOW"));
  message(it, "XdndDrop", w);
  XChangeProperty(d, root, XA_RESOURCE_MANAGER, XA_STRING, 8, PropModeReplace, (unsigned char *)"planted", 7);
  failed(d);
  SAY("the X resources set", !strcmp(text_of(root, "RESOURCE_MANAGER"), "planted"));
  XSetSelectionOwner(d, A("_XSETTINGS_S0"), w, CurrentTime);
  SAY("the settings' manager", XGetSelectionOwner(d, A("_XSETTINGS_S0")) == w);
  if (XQueryExtension(d, "DAMAGE", &major, &event, &err)) {
    /* (DamageQueryVersion, then DamageCreate: its window heard drawing. No library of Damage's is in the root.) */
    CARD32 reply[8];
    LockDisplay(d);
    CARD32 *q = _XGetRequest(d, major, 12);
    ((CARD8 *)q)[1] = 0, q[1] = 1, q[2] = 1;
    _XReply(d, (xReply *)reply, 0, xTrue);
    q = _XGetRequest(d, major, 16);
    ((CARD8 *)q)[1] = 1, q[1] = XAllocID(d), q[2] = it, q[3] = 0;
    UnlockDisplay(d);

    SAY("its drawing heard", !failed(d));
  }
  XQueryPointer(d, root, &r, &child, &x, &y, &x, &y, &mask);
  SAY("Shift seen", mask & ShiftMask);
  XKillClient(d, it);
  SAY("ended", !failed(d));

  /* What programs do: CLIPBOARD, given to who asks in pieces (each written once the one before is taken). */
  static const char *const pieces[] = { "from ", "Linux", "" };
  int sent = -1;
  XEvent e;
  XSetSelectionOwner(d, A("CLIPBOARD"), w, CurrentTime);
  SAY("the clipboard taken", XGetSelectionOwner(d, A("CLIPBOARD")) == w);
  for (;;) {
    XNextEvent(d, &e);
    if (e.type == SelectionRequest) {
      XSelectionRequestEvent *q = &e.xselectionrequest;
      XEvent n = { 0 };
      n.xselection.type = SelectionNotify, n.xselection.requestor = q->requestor, n.xselection.selection = q->selection;
      n.xselection.target = q->target, n.xselection.time = q->time;
      if (q->requestor == it) {
        long size = 10;
        XSelectInput(d, it, PropertyChangeMask);
        XChangeProperty(d, it, q->property, A("INCR"), 32, PropModeReplace, (unsigned char *)&size, 1);
        n.xselection.property = q->property;
        sent = 0;
      } /* (The server, for the desktop's clipboard: refused, which is no matter here.) */
      XSendEvent(d, q->requestor, False, 0, &n);
    } else if (e.type == PropertyNotify && e.xproperty.window == it && e.xproperty.state == PropertyDelete && sent >= 0 && sent < 3) {
      XChangeProperty(d, it, e.xproperty.atom, A("UTF8_STRING"), 8, PropModeReplace, (const unsigned char *)pieces[sent], strlen(pieces[sent]));
      sent++;
    }
    if (failed(d)) puts("the answer refused");
  }
}
