/* For linux.test.ts's test of ptrace between Linux programs (ADR 0140): a program of OSSys's own (built by ossys-cc),
   no part of any trace, that asks for the table of Blink's ptrace by the name it once had and by that name's
   beginning (toolchains/ports/blink/src/ptrace.c: 64 bytes, then 32 slots of 5120, a slot's first word its tracee's
   process). It says how many tracees it found there, and tries to tell each to detach. The table's key now ends in
   a secret of the tracer's, so what a stranger is given is an empty region of its own: "stranger: 0 tracees". */
#include <ossys/shared.h>
#include <stdio.h>
#include <unistd.h>

enum { HEAD = 64, SLOTS = 32, SLOT = 5120, COMMAND = 28, DETACH = 17 };

int main(void) {
  static const char *const keys[] = { ".blink-ptrace", ".blink-ptrace-", ".blink-ptrace-00000000000000000000000000000000" };
  int found = 0;
  for (unsigned k = 0; k < sizeof keys / sizeof *keys; k++) {
    int h = (int)syscall(OSSYS_SYS_SHARED, 7, keys[k], HEAD + SLOTS * SLOT, 0);
    if (h < 0) continue;
    for (int i = 0; i < SLOTS; i++) {
      if (!ossys_shared_load32(h, HEAD + i * SLOT)) continue;
      found++;
      ossys_shared_store32(h, HEAD + i * SLOT + COMMAND, DETACH);
      ossys_shared_wake(h, HEAD + i * SLOT + COMMAND, -1);
    }
  }
  printf("stranger: %d tracees\n", found);
  return 0;
}
