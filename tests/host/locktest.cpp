// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of the kernel's locks (built for Android, run on the device): shm::Lock,
// mutual exclusion across processes and recovery of a lock whose owner was killed while
// holding it, and fcntl's advisory locks, whose owner a query reports as a guest pid.
//   scripts/test-host.sh
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

#include <sys/mman.h>

#include "../../kernel/bsd_lock.h"
#include "../../kernel/proc.h"
#include "../../kernel/shm.h"
#include "../../kernel/vm.h"

namespace idroid {
void logf(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
}
[[noreturn]] void fatal(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
  abort();
}
}  // namespace idroid

using namespace idroid;

struct Shared {
  shm::Lock lock;
  uint64_t counter;
  std::atomic<uint32_t> held;
};

static double now() {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec + ts.tv_nsec / 1e9;
}

// Darwin's struct flock, as a guest passes it: the ABI the kernel converts.
struct DFlock {
  int64_t start, len;
  int32_t pid;
  int16_t type, whence;
};
enum : int16_t { kRead = 1, kUnlock = 2, kWrite = 3 };
enum : int { kGetlk = 7, kSetlk = 8, kOfdSetlk = 90, kOfdGetlk = 92 };

static DFlock* g_lock_buf;  // a page in the guest's address range

// Runs one of fcntl's lock commands on a Darwin struct flock in guest memory.
static trap::Sys guest_lock(int fd, int cmd, DFlock& df) {
  memcpy(g_lock_buf, &df, sizeof df);
  trap::Sys r = trap::do_fcntl_lock(fd, cmd, reinterpret_cast<uint64_t>(g_lock_buf));
  memcpy(&df, g_lock_buf, sizeof df);
  return r;
}

// What a query found: type, owner pid and range. A query that finds nothing reports
// only F_UNLCK; the other fields are not defined then.
struct Found {
  int16_t type;
  int32_t pid;
  int64_t start, len;
};

// Asks a query in a child process - another guest process - and checks its answer.
// `path` opens the child its own descriptor (its own open file description), for an
// OFD lock, which a query from the holder's own description does not see.
static void check_query(const char* what, const char* path, int fd, int cmd, DFlock df,
                        Found want, int& failures) {
  fflush(stdout);  // a child's flush must not print the parent's buffered lines again
  pid_t c = fork();
  if (c == 0) {
    int qfd = path ? open(path, O_RDWR) : fd;
    trap::Sys r = guest_lock(qfd, cmd, df);
    bool ok = r.err == 0 && df.type == want.type;
    if (want.type != kUnlock)
      ok = ok && df.pid == want.pid && df.start == want.start && df.len == want.len;
    printf("%s: %s (err %d, type %d, pid %d, %lld+%lld)\n", what, ok ? "ok" : "FAILED", r.err,
           df.type, df.pid, (long long)df.start, (long long)df.len);
    fflush(stdout);
    _exit(ok ? 0 : 1);
  }
  int st = 0;
  waitpid(c, &st, 0);
  if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) failures++;
}

int main() {
  shm::init();
  Shared* s = shm::make<Shared>();
  int failures = 0;

  // 1. Eight processes add to a counter under the lock.
  constexpr int kProcs = 8, kRounds = 200000;
  for (int p = 0; p < kProcs; ++p)
    if (fork() == 0) {
      for (int i = 0; i < kRounds; ++i) {
        shm::Hold h(s->lock);
        s->counter++;
      }
      _exit(0);
    }
  while (wait(nullptr) > 0) {}
  printf("exclusion: counter %llu of %d\n", (unsigned long long)s->counter, kProcs * kRounds);
  failures += s->counter != static_cast<uint64_t>(kProcs) * kRounds;

  // 2. The owner is killed holding the lock; three lockers wait for it.
  pid_t owner = fork();
  if (owner == 0) {
    s->lock.lock();
    s->held.store(1);
    pause();
    _exit(0);
  }
  while (!s->held.load()) usleep(1000);
  s->counter = 0;
  pid_t waiters[3];
  for (pid_t& w : waiters)
    if ((w = fork()) == 0) {
      {
        shm::Hold h(s->lock);
        s->counter++;
      }
      _exit(0);
    }
  usleep(300 * 1000);
  printf("while the owner lives: %llu lockers got in\n", (unsigned long long)s->counter);
  failures += s->counter != 0;
  double t = now();
  kill(owner, SIGKILL);  // not reaped yet: a zombie holds nothing either
  for (pid_t w : waiters) {
    int st;
    waitpid(w, &st, 0);
  }
  printf("after the owner is killed: %llu of 3 lockers got in, %.2f s\n", (unsigned long long)s->counter, now() - t);
  failures += s->counter != 3;
  waitpid(owner, nullptr, 0);

  // 3. fcntl's advisory locks: another guest process sees a lock's type, range and
  //    its owner's guest pid, not the host process id Linux reports.
  proc::init_first(1);  // this process is guest pid 1
  void* buf = mmap(reinterpret_cast<void*>(vm::kGuestLo), vm::kPage, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  g_lock_buf = static_cast<DFlock*>(buf);
  if (buf == MAP_FAILED || !vm::range_in_guest(reinterpret_cast<uint64_t>(buf), sizeof(DFlock))) {
    printf("no guest memory at %p: FAILED\n", buf);
    failures++;
  } else {
    char name[64] = "/tmp/locktestXXXXXX";
    int fd = mkstemp(name);
    if (fd < 0) {  // a phone's shell has no /tmp
      snprintf(name, sizeof name, "/data/local/tmp/locktestXXXXXX");
      fd = mkstemp(name);
    }
    DFlock held{10, 20, 0, kWrite, SEEK_SET};
    if (fd < 0 || guest_lock(fd, kSetlk, held).err) {
      printf("F_SETLK: FAILED\n");
      failures++;
    } else {
      check_query("F_GETLK: a held lock's type, range and owner's guest pid", nullptr, fd,
                  kGetlk, DFlock{0, 0, 0, kRead, SEEK_SET}, {kWrite, 1, 10, 20}, failures);
      // Unlock: the OFD query below must find only its lock.
      DFlock unlocked{0, 0, 0, kUnlock, SEEK_SET};
      guest_lock(fd, kSetlk, unlocked);
      int ofd = open(name, O_RDWR);
      DFlock ofd_held{0, 0, 0, kWrite, SEEK_SET};
      if (guest_lock(ofd, kOfdSetlk, ofd_held).err) {
        printf("F_OFD_SETLK: FAILED\n");
        failures++;
      } else {
        check_query("F_OFD_GETLK: no process named for an OFD lock", name, ofd, kOfdGetlk,
                    DFlock{0, 0, 0, kRead, SEEK_SET}, {kWrite, -1, 0, 0}, failures);
        guest_lock(ofd, kOfdSetlk, unlocked);
      }
      check_query("F_GETLK: no lock when nothing holds one", nullptr, fd, kGetlk,
                  DFlock{0, 0, 0, kRead, SEEK_SET}, {kUnlock, 0, 0, 0}, failures);
      close(ofd);
    }
    if (fd >= 0) {
      close(fd);
      unlink(name);
    }
  }

  // 4. And the lock works afterwards.
  s->lock.lock();
  s->lock.unlock();
  printf(failures ? "FAILED\n" : "done\n");
  return failures != 0;
}
