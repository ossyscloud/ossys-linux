/* An Xlib and Xft client with its own declarations (the root has the libraries, not their headers): a window,
   a red rectangle, a line of text by Xft; then a key press sent to the root window, another client's, which Xossys
   refuses a confined program (BadAccess, from SendEvent); prints what it drew and whether the key was refused, and waits. */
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
static int refused;
static int on_error(Display *d, XErrorEvent *e) { (void)d; if (e->error_code == 10 && e->request_code == 25) refused++; return 0; }

int main(void) {
  Display *d = XOpenDisplay(NULL);
  if (!d) { puts("no display"); return 1; }
  int s = XDefaultScreen(d);
  Window w = XCreateSimpleWindow(d, XDefaultRootWindow(d), 0, 0, 240, 100, 0, 0, 0xffffff);
  XStoreName(d, w, "linux-x");
  XSelectInput(d, w, 1L << 15); /* ExposureMask */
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
  fflush(stdout);
  for (;;) pause();
}
