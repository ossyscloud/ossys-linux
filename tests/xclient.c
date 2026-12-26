/* An Xlib and Xft client with its own declarations (the root has the libraries, not their headers): a window,
   a red rectangle, a line of text by Xft; then a key press sent to the root window, another client's, which Xossys
   refuses a confined program (BadAccess, from SendEvent); prints what it drew and whether the key was refused. Then
   what Xossys refuses it of others' input and windows (the root's here): the keyboard and the pointer grabbed
   (AlreadyGrabbed), a key and a button grabbed (BadAccess), the focus moved (left as it was), key events selected
   (left out), the root's image read (BadAccess), and the keys' state (all up); prints those. Then, once the desktop
   gives its window the keyboard, grabs the keyboard and the pointer on its own window as a menu does; prints whether
   they were taken. Then the desktop's clipboard, which the personality declares: takes CLIPBOARD with a text and
   gives it to whoever asks (the server, which puts it on the desktop's clipboard); once it loses CLIPBOARD (the
   desktop's clipboard set by someone else), asks for it and prints what came; and waits. */
#include <stdio.h>
#include <unistd.h>
typedef struct _XDisplay Display;
typedef unsigned long Window, Drawable, Colormap;
typedef struct _XGC *GC;
typedef struct _Visual Visual;
typedef union { int type; long pad[24]; } XEvent;
Display *XOpenDisplay(const char *);
int XDefaultScreen(Display *);
Window XDefaultRootWindow(Display *);
Window XCreateSimpleWindow(Display *, Window, int, int, unsigned, unsigned, unsigned, unsigned long, unsigned long);
int XStoreName(Display *, Window, const char *);
int XSelectInput(Display *, Window, long);
int XMapWindow(Display *, Window);
GC XCreateGC(Display *, Drawable, unsigned long, void *);
int XSetForeground(Display *, GC, unsigned long);
int XFillRectangle(Display *, Drawable, GC, int, int, unsigned, unsigned);
int XNextEvent(Display *, XEvent *);
int XSync(Display *, int);
Visual *XDefaultVisual(Display *, int);
Colormap XDefaultColormap(Display *, int);
typedef struct { unsigned short red, green, blue, alpha; } XRenderColor;
typedef struct { unsigned long pixel; XRenderColor color; } XftColor;
typedef struct { int ascent, descent, height, max_advance_width; void *charset, *pattern; } XftFont;
typedef struct _XftDraw XftDraw;
XftFont *XftFontOpenName(Display *, int, const char *);
XftDraw *XftDrawCreate(Display *, Drawable, Visual *, Colormap);
int XftColorAllocValue(Display *, Visual *, Colormap, const XRenderColor *, XftColor *);
void XftDrawStringUtf8(XftDraw *, const XftColor *, XftFont *, int, int, const unsigned char *, int);
int FcPatternGetString(void *, const char *, int, unsigned char **);
typedef struct { int type; Display *display; unsigned long resourceid, serial; unsigned char error_code, request_code, minor_code; } XErrorEvent;
typedef int (*XErrorHandler)(Display *, XErrorEvent *);
XErrorHandler XSetErrorHandler(XErrorHandler);
int XSendEvent(Display *, Window, int, long, XEvent *);
int XGrabKeyboard(Display *, Window, int, int, int, unsigned long);
int XGrabPointer(Display *, Window, int, unsigned, int, int, Window, unsigned long, unsigned long);
int XGrabKey(Display *, int, unsigned, Window, int, int, int);
int XGrabButton(Display *, unsigned, unsigned, Window, int, unsigned, int, int, Window, unsigned long);
int XSetInputFocus(Display *, Window, int, unsigned long);
int XGetInputFocus(Display *, Window *, int *);
void *XGetImage(Display *, Drawable, int, int, unsigned, unsigned, unsigned long, int);
int XQueryKeymap(Display *, char[32]);
typedef struct {
  int x, y, width, height, border_width, depth;
  Visual *visual;
  Window root;
  int class_, bit_gravity, win_gravity, backing_store;
  unsigned long backing_planes, backing_pixel;
  int save_under;
  Colormap colormap;
  int map_installed, map_state;
  long all_event_masks, your_event_mask, do_not_propagate_mask;
  int override_redirect;
  void *screen;
} XWindowAttributes;
int XGetWindowAttributes(Display *, Window, XWindowAttributes *);
typedef unsigned long Atom;
Atom XInternAtom(Display *, const char *, int);
int XSetSelectionOwner(Display *, Atom, Window, unsigned long);
Window XGetSelectionOwner(Display *, Atom);
int XConvertSelection(Display *, Atom, Atom, Atom, Window, unsigned long);
int XChangeProperty(Display *, Window, Atom, Atom, int, int, const unsigned char *, int);
int XGetWindowProperty(Display *, Window, Atom, long, long, int, Atom, Atom *, int *, unsigned long *, unsigned long *, unsigned char **);
int XFree(void *);
int XFlush(Display *);
/* (XSelectionRequestEvent and XSelectionEvent, as Xlib lays them out.) */
typedef struct { int type; unsigned long serial; int send_event; Display *display; Window owner, requestor; Atom selection, target, property; unsigned long time; } SelectionRequest;
typedef struct { int type; unsigned long serial; int send_event; Display *display; Window requestor; Atom selection, target, property; unsigned long time; } SelectionNotify;
static int refused, errors[128];
static int on_error(Display *d, XErrorEvent *e) {
  (void)d;
  if (e->error_code == 10 && e->request_code == 25) refused++;
  if (e->error_code == 10 && e->request_code < 128) errors[e->request_code]++;
  return 0;
}

int main(void) {
  Display *d = XOpenDisplay(NULL);
  if (!d) { puts("no display"); return 1; }
  int s = XDefaultScreen(d);
  Window w = XCreateSimpleWindow(d, XDefaultRootWindow(d), 0, 0, 240, 100, 0, 0, 0xffffff);
  XStoreName(d, w, "linux-x");
  XSelectInput(d, w, (1L << 15) | (1L << 21)); /* ExposureMask, FocusChangeMask */
  XMapWindow(d, w);
  XEvent e;
  do XNextEvent(d, &e); while (e.type != 12); /* Expose */
  GC gc = XCreateGC(d, w, 0, NULL);
  XSetForeground(d, gc, 0xff0000);
  XFillRectangle(d, w, gc, 10, 10, 60, 40);
  XftFont *f = XftFontOpenName(d, s, "DejaVu Sans:pixelsize=28");
  unsigned char *family = (unsigned char *)"none";
  if (f) {
    FcPatternGetString(f->pattern, "family", 0, &family);
    XftDraw *draw = XftDrawCreate(d, w, XDefaultVisual(d, s), XDefaultColormap(d, s));
    XRenderColor black = { 0, 0, 0, 0xffff };
    XftColor c;
    XftColorAllocValue(d, XDefaultVisual(d, s), XDefaultColormap(d, s), &black, &c);
    XftDrawStringUtf8(draw, &c, f, 90, 45, (const unsigned char *)"Hello", 5);
  }
  XSync(d, 0);
  XSetErrorHandler(on_error);
  XEvent key = { 0 };
  key.type = 2; /* KeyPress */
  XSendEvent(d, XDefaultRootWindow(d), 0, 0, &key);
  XSync(d, 0);
  printf("drawn, font %s; a key to another window %s\n", family, refused ? "refused" : "sent");
  /* Others' input: the root is the server's, no window of this client's. */
  Window root = XDefaultRootWindow(d), was, now;
  int revert;
  int kbd = XGrabKeyboard(d, root, 0, 1, 1, 0), ptr = XGrabPointer(d, root, 0, 4, 1, 1, 0, 0, 0);
  XGrabKey(d, 38, 0, root, 0, 1, 1);
  XGrabButton(d, 1, 0, root, 0, 4, 1, 1, 0, 0);
  XGetInputFocus(d, &was, &revert);
  XSetInputFocus(d, root, 1, 0);
  XSelectInput(d, root, 1 | 2 | 4 | 8 | (1L << 22)); /* key and button presses and releases; property changes */
  XSync(d, 0);
  XGetInputFocus(d, &now, &revert);
  XWindowAttributes a;
  XGetWindowAttributes(d, root, &a);
  void *image = XGetImage(d, root, 0, 0, 4, 4, ~0UL, 2);
  XSync(d, 0);
  char keys[32];
  int down = 0;
  XQueryKeymap(d, keys);
  for (int i = 0; i < 32; i++) down |= keys[i];
  /* (GrabKey is request 33, GrabButton 28. Xlib hands no BadAccess to a request with a reply to the handler: GetImage
     gives NULL.) */
  printf("others' input: keyboard grab %s, pointer grab %s, key grab %s, button grab %s, focus %s, root's key events %s, its "
         "property changes %s, root's image %s, keys %s\n", kbd == 1 ? "refused" : "taken", ptr == 1 ? "refused" : "taken",
         errors[33] ? "refused" : "taken", errors[28] ? "refused" : "taken", now == was ? "kept" : "moved",
         a.your_event_mask & 15 ? "selected" : "left out", a.your_event_mask & (1L << 22) ? "selected" : "left out",
         image ? "read" : "refused", down ? "seen" : "all up");
  /* Its own window, once the desktop gives it the keyboard: a menu's grabs, taken. */
  do XNextEvent(d, &e); while (e.type != 9); /* FocusIn */
  int mine_k = XGrabKeyboard(d, w, 0, 1, 1, 0), mine_p = XGrabPointer(d, w, 0, 4, 1, 1, 0, 0, 0);
  XSync(d, 0);
  printf("its own window: keyboard grab %s, pointer grab %s\n", mine_k == 0 ? "taken" : "refused", mine_p == 0 ? "taken" : "refused");
  fflush(stdout);
  /* The desktop's clipboard, through X's CLIPBOARD. */
  Atom clip = XInternAtom(d, "CLIPBOARD", 0), utf8 = XInternAtom(d, "UTF8_STRING", 0), paste = XInternAtom(d, "XCLIENT_PASTE", 0);
  const char *copied = "copied in Linux";
  XSetSelectionOwner(d, clip, w, 0);
  printf("clipboard %s\n", XGetSelectionOwner(d, clip) == w ? "taken" : "refused");
  fflush(stdout);
  for (;;) {
    XNextEvent(d, &e);
    if (e.type == 29) break; /* SelectionClear: someone else set the desktop's clipboard */
    if (e.type != 30) continue; /* SelectionRequest */
    SelectionRequest *r = (SelectionRequest *)&e;
    XEvent reply = { 0 };
    SelectionNotify *n = (SelectionNotify *)&reply;
    n->type = 31;
    n->requestor = r->requestor, n->selection = r->selection, n->target = r->target, n->time = r->time;
    n->property = 0;
    if (r->target == utf8 || r->target == 31 /* XA_STRING */) {
      XChangeProperty(d, r->requestor, r->property, r->target, 8, 0, (const unsigned char *)copied, 15);
      n->property = r->property;
    }
    XSendEvent(d, r->requestor, 0, 0, &reply);
    XFlush(d);
  }
  XConvertSelection(d, clip, utf8, paste, w, 0);
  do XNextEvent(d, &e); while (e.type != 31);
  Atom type;
  int format;
  unsigned long items, after;
  unsigned char *got = NULL;
  if (((SelectionNotify *)&e)->property && XGetWindowProperty(d, w, paste, 0, 1024, 1, 0, &type, &format, &items, &after, &got) == 0 && got)
    printf("clipboard read: %.*s\n", (int)items, got);
  else puts("clipboard read: nothing");
  fflush(stdout);
  for (;;) pause();
}
