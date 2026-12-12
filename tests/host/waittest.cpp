// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of shm::wait (built for Android, run on the device): a wait ends at its
// timeout, at a wake from another process, or at a signal, which is reported so that an
// abortable wait is not re-entered as if it had been woken.
//   scripts/test-host.sh
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <new>

#include "../../kernel/shm.h"

namespace idroid {
void logf(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc(10, stderr);
}
[[noreturn]] void fatal(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  abort();
}
}  // namespace idroid

using namespace idroid;

static int failures;

static double now() {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void check(bool ok, const char* what) {
  if (ok) {
    printf("ok %s\n", what);
  } else {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  }
}

static volatile sig_atomic_t got_alarm;

static void on_alarm(int) { got_alarm = 1; }

int main() {
  auto* word = static_cast<std::atomic<uint32_t>*>(
      mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
  if (word == MAP_FAILED) {
    perror("mmap");
    return 2;
  }
  new (word) std::atomic<uint32_t>(0);

  // A wait with nothing to wake it ends at its timeout, not as an interruption.
  bool interrupted = true;
  double t0 = now();
  bool woken = shm::wait(word, 0, 100 * 1000 * 1000, &interrupted);
  double took = now() - t0;
  check(!woken && !interrupted && took >= 0.09, "a timeout is not a wake");

  // A signal ends the wait early and is reported (no SA_RESTART: futex says EINTR).
  struct sigaction sa {};
  sa.sa_handler = on_alarm;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGALRM, &sa, nullptr);
  struct itimerval it {};
  it.it_value.tv_usec = 100 * 1000;
  setitimer(ITIMER_REAL, &it, nullptr);
  interrupted = false;
  t0 = now();
  shm::wait(word, 0, 5 * 1000 * 1000 * 1000ll, &interrupted);
  took = now() - t0;
  check(got_alarm && interrupted && took < 4.0, "a signal ends the wait");

  // A wake from another process ends it, and is not an interruption.
  pid_t pid = fork();
  if (pid == 0) {
    struct timespec ts = {0, 200 * 1000 * 1000};
    nanosleep(&ts, nullptr);
    shm::futex_wake_one(word);
    _exit(0);
  }
  interrupted = false;
  t0 = now();
  woken = shm::wait(word, 0, 5 * 1000 * 1000 * 1000ll, &interrupted);
  took = now() - t0;
  int status = 0;
  waitpid(pid, &status, 0);
  check(woken && !interrupted && took < 4.0, "a wake is not an interruption");
  check(WIFEXITED(status) && WEXITSTATUS(status) == 0, "the waker exited cleanly");

  if (failures) {
    fprintf(stderr, "waittest: %d failed\n", failures);
    return 1;
  }
  printf("waittest: all ok\n");
  return 0;
}
