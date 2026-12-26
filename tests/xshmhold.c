/* For xshm.c's test (MIT-SHM, ADR 0137): a program of OSSys's own (built by ossys-cc) that takes the unconfined scope's
   lock of Linux programs' shared memory (the region keyed ".blink-lock", toolchains/ports/blink/src/shm.c) and never
   gives it up, without the bit that would ask it to (bit 31): says "held" and waits until killed. */
#include <ossys/shared.h>
#include <stdio.h>
#include <unistd.h>

__attribute__((import_module("ossys"), import_name("shared_lock"))) int __ossys_shared_lock(int, uint32_t, int, int);

int main(void) {
  int h = (int)syscall(OSSYS_SYS_SHARED, 7, ".blink-lock", 64, 1);
  if (h < 0) {
    perror("xshmhold");
    return 2;
  }
  while (__ossys_shared_lock(h, 0, getpid(), 1)) {
  }
  fputs("held", stdout);
  fflush(stdout);
  for (;;) pause();
}
