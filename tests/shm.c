// Shared memory between Linux programs under Blink (shm.test.ts), built by the root's own gcc inside OSSys.
//   shm all            every check between processes of one tree: a counter under a process-shared mutex, a sem_t
//                      ping-pong, System V between parent and child and with a program it starts (by key and by id),
//                      shm_open with two mappers, a futex wake, a MAP_SHARED file written back
//   shm hold           a System V segment (key 0x5ee) and /ossys-held, each holding a number; says so, and sleeps
//   shm attach <id>    shm key <key>    shm open <name>: what another program finds there
//   shm ipcs           the segments it sees (as ipcs walks them, SHM_INFO then SHM_STAT)
//   shm leak           2 MiB of shared memory (anonymous and a removed segment) in it and a child; their pids, and sleeps
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *self;

static void *Shared(size_t n) { return mmap(0, n, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0); }

static void Counter(void) {
  struct { pthread_mutex_t lock; long count; } *s = Shared(4096);
  pthread_mutexattr_t a;
  pthread_mutexattr_init(&a);
  pthread_mutexattr_setpshared(&a, PTHREAD_PROCESS_SHARED);
  pthread_mutex_init(&s->lock, &a);
  pid_t pid = fork();
  for (int i = 0; i < 500000; ++i) {
    pthread_mutex_lock(&s->lock);
    s->count++;
    pthread_mutex_unlock(&s->lock);
  }
  if (!pid) _exit(0);
  waitpid(pid, 0, 0);
  printf("counter %ld\n", s->count);
}

static void PingPong(void) {
  sem_t *s = Shared(4096);
  sem_init(&s[0], 1, 0);
  sem_init(&s[1], 1, 0);
  int n = 0;
  pid_t pid = fork();
  for (int i = 0; i < 1000; ++i) {
    if (pid) { sem_post(&s[0]); sem_wait(&s[1]); ++n; } else { sem_wait(&s[0]); sem_post(&s[1]); }
  }
  if (!pid) _exit(0);
  waitpid(pid, 0, 0);
  printf("ping-pong %d\n", n);
}

static int Run(const char *a, const char *b) {
  pid_t pid = fork();
  if (!pid) { execl(self, self, a, b, (char *)0); _exit(127); }
  int st;
  waitpid(pid, &st, 0);
  return WEXITSTATUS(st);
}

static void SysV(void) {
  int id = shmget(0x5ee0, 10000, IPC_CREAT | 0600);
  int *p = shmat(id, 0, 0);
  pid_t pid = fork();
  if (!pid) { p[0] = 42; p[2499] = 7; shmdt(p); _exit(0); }
  waitpid(pid, 0, 0);
  struct shmid_ds ds;
  shmctl(id, IPC_STAT, &ds);
  printf("System V with a child: %d %d, %zu bytes, %lu attached\n", p[0], p[2499], (size_t)ds.shm_segsz, (unsigned long)ds.shm_nattch);
  // A program of the same tree that is not a child sharing the mapping: started afresh, it finds the segment by key and by id.
  char ids[16];
  snprintf(ids, sizeof(ids), "%d", id);
  fflush(stdout);
  Run("key", "0x5ee0");
  Run("attach", ids);
  shmdt(p);
  shmctl(id, IPC_RMID, 0);
  void *again = shmat(id, 0, 0);
  printf("removed: %s\n", again == (void *)-1 ? strerror(errno) : "still there");
}

static void Posix(void) {
  shm_unlink("/ossys-test");
  int fd = shm_open("/ossys-test", O_CREAT | O_EXCL | O_RDWR, 0600);
  if (ftruncate(fd, 8192)) perror("ftruncate");
  int *a = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  int fd2 = shm_open("/ossys-test", O_RDWR, 0);
  int *b = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd2, 0);
  a[0] = 1234;
  b[2047] = 5678;
  printf("shm_open, two mappers: %d %d\n", b[0], a[2047]);
  munmap(a, 8192); munmap(b, 8192); close(fd); close(fd2);
  fflush(stdout);
  Run("open", "/ossys-test");
  shm_unlink("/ossys-test");
  printf("unlinked: %s\n", shm_open("/ossys-test", O_RDWR, 0) == -1 ? strerror(errno) : "still there");
}

static void Futex(void) {
  atomic_int *w = Shared(4096);
  pid_t pid = fork();
  if (!pid) {
    while (atomic_load(w) == 0) syscall(SYS_futex, w, FUTEX_WAIT, 0, 0, 0, 0);
    _exit(atomic_load(w));
  }
  usleep(100000);
  atomic_store(w, 9);
  long woken = 0;
  for (int i = 0; i < 50 && !woken; ++i) if (!(woken = syscall(SYS_futex, w, FUTEX_WAKE, 1, 0, 0, 0))) usleep(10000);
  int st;
  waitpid(pid, &st, 0);
  printf("futex: woke %ld, the child saw %d\n", woken, WEXITSTATUS(st));
}

static void File(void) {
  int fd = open("written", O_RDWR | O_CREAT | O_TRUNC, 0600);
  if (write(fd, "aaaaaaaaaaaaaaaa", 16) != 16) perror("write");
  char *p = mmap(0, 16, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  pid_t pid = fork();
  if (!pid) { memcpy(p + 4, "XYZ", 3); _exit(0); }
  waitpid(pid, 0, 0);
  msync(p, 16, MS_SYNC);
  char buf[17] = {0};
  if (pread(fd, buf, 16, 0) != 16) perror("pread");
  printf("file after msync: %s\n", buf);
  munmap(p, 16);
  close(fd);
  unlink("written");
}

static void Ipcs(void) {
  struct shm_info info;
  int most = shmctl(0, SHM_INFO, (struct shmid_ds *)&info);
  printf("ipcs: %d segment(s)", info.used_ids);
  for (int i = 0; i <= most; ++i) {
    struct shmid_ds ds;
    if (shmctl(i, SHM_STAT, &ds) >= 0) printf(", key 0x%x %zu bytes", ds.shm_perm.__key, (size_t)ds.shm_segsz);
  }
  printf("\n");
}

int main(int argc, char **argv) {
  self = argv[0];
  setvbuf(stdout, 0, _IOLBF, 0);
  const char *mode = argc > 1 ? argv[1] : "";
  if (!strcmp(mode, "attach") && argc == 3) {
    int *p = shmat(atoi(argv[2]), 0, 0);
    if (p == (void *)-1) printf("shmat: %s\n", strerror(errno)); else printf("attach: %d\n", p[0]);
  } else if (!strcmp(mode, "key") && argc == 3) {
    int id = shmget((key_t)strtol(argv[2], 0, 0), 0, 0);
    if (id == -1) printf("shmget: %s\n", strerror(errno)); else printf("key: %d\n", ((int *)shmat(id, 0, SHM_RDONLY))[0]);
  } else if (!strcmp(mode, "open") && argc == 3) {
    int fd = shm_open(argv[2], O_RDONLY, 0);
    if (fd == -1) printf("shm_open: %s\n", strerror(errno)); else printf("open: %d\n", ((int *)mmap(0, 4096, PROT_READ, MAP_SHARED, fd, 0))[0]);
  } else if (!strcmp(mode, "ipcs")) {
    Ipcs();
  } else if (!strcmp(mode, "hold")) {
    int *p = shmat(shmget(0x5ee, 4096, IPC_CREAT | 0600), 0, 0);
    p[0] = 4242;
    shm_unlink("/ossys-held");
    int fd = shm_open("/ossys-held", O_CREAT | O_RDWR, 0600);
    if (ftruncate(fd, 4096)) perror("ftruncate");
    ((int *)mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0))[0] = 4343;
    printf("held %d\n", shmget(0x5ee, 0, 0));
    Ipcs();
    sleep(60);
  } else if (!strcmp(mode, "leak")) {
    memset(Shared(1 << 20), 1, 1 << 20);
    int id = shmget(IPC_PRIVATE, 1 << 20, IPC_CREAT | 0600);
    memset(shmat(id, 0, 0), 2, 1 << 20);
    shmctl(id, IPC_RMID, 0);
    pid_t pid = fork();
    if (!pid) { sleep(60); _exit(0); }
    printf("pids %d %d\n", getpid(), pid);
    sleep(60);
  } else if (!strcmp(mode, "all")) {
    Counter();
    PingPong();
    SysV();
    Posix();
    Futex();
    File();
  }
  return 0;
}
