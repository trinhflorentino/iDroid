// SPDX-License-Identifier: GPL-3.0-or-later
#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <unistd.h>

static volatile sig_atomic_t fired;
static void tick(int sig) { fired = sig; }

// A timer value whose timevals' padding (after the 32-bit microseconds) is not zero, so
// that a kernel reading the padding as part of the time gets a different answer.
static struct itimerval timer(long isec, int iusec, long vsec, int vusec) {
  struct itimerval v;
  memset(&v, 0xa5, sizeof v);
  v.it_interval.tv_sec = isec, v.it_interval.tv_usec = iusec;
  v.it_value.tv_sec = vsec, v.it_value.tv_usec = vusec;
  return v;
}

static int armed_for(int t, long at_least) {
  struct itimerval now;
  assert(getitimer(t, &now) == 0);
  return now.it_value.tv_sec >= at_least;
}

int main(void) {
  struct itimerval off = timer(0, 0, 0, 0), old, current;
  struct itimerval armed = timer(2, 123456, 10, 456789);
  int timers[] = {ITIMER_REAL, ITIMER_VIRTUAL, ITIMER_PROF};
  for (int i = 0; i < 3; ++i) {
    int t = timers[i];
    assert(setitimer(t, &armed, NULL) == 0);
    assert(setitimer(t, NULL, &old) == 0 && old.it_value.tv_sec > 0);
    assert(getitimer(t, &current) == 0);
    assert(current.it_value.tv_sec > 0 && current.it_value.tv_sec <= 11);
    assert(current.it_interval.tv_sec == 2);
    assert(current.it_interval.tv_usec >= 123000 && current.it_interval.tv_usec < 1000000);
    assert(setitimer(t, &off, &old) == 0 && old.it_value.tv_sec > 0);
    assert(getitimer(t, &current) == 0);
    assert(!current.it_value.tv_sec && !current.it_value.tv_usec);
  }
  assert(getitimer(-1, &old) == -1 && errno == EINVAL);
  assert(setitimer(3, &armed, NULL) == -1 && errno == EINVAL);

  // Bad values are refused and leave the armed timer alone. The old value is still
  // returned, as XNU copies it out before checking the new one.
  assert(setitimer(ITIMER_REAL, &armed, NULL) == 0);
  struct itimerval bad = timer(0, 0, 1, 1000000);
  assert(setitimer(ITIMER_REAL, &bad, NULL) == -1 && errno == EINVAL);
  bad = timer(0, -1, 1, 0);
  assert(setitimer(ITIMER_REAL, &bad, NULL) == -1 && errno == EINVAL);
  bad = timer(0, 0, 100000001, 0);
  memset(&old, 0, sizeof old);
  assert(setitimer(ITIMER_REAL, &bad, &old) == -1 && errno == EINVAL);
  assert(old.it_value.tv_sec > 0 && old.it_interval.tv_sec == 2);
  bad = timer(100000001, 0, 1, 0);
  assert(setitimer(ITIMER_REAL, &bad, NULL) == -1 && errno == EINVAL);
  bad = timer(0, 0, -1, 0);
  assert(setitimer(ITIMER_REAL, &bad, NULL) == -1 && errno == EINVAL);
  assert(armed_for(ITIMER_REAL, 1));
  struct itimerval longest = timer(100000000, 0, 100000000, 0);
  assert(setitimer(ITIMER_REAL, &longest, NULL) == 0);
  assert(armed_for(ITIMER_REAL, 99999000));

  // An old value that cannot be written fails the call and leaves the timer armed.
  struct itimerval *ro = mmap(NULL, 16384, PROT_READ, MAP_PRIVATE | MAP_ANON, -1, 0);
  assert(ro != MAP_FAILED);
  assert(setitimer(ITIMER_REAL, &off, ro) == -1 && errno == EFAULT);
  assert(armed_for(ITIMER_REAL, 99999000));
  assert(getitimer(ITIMER_REAL, ro) == -1 && errno == EFAULT);
  // An unreadable new value fails before the old value is copied out.
  assert(mprotect(ro, 16384, PROT_NONE) == 0);
  old = off;
  assert(setitimer(ITIMER_REAL, ro, &old) == -1 && errno == EFAULT);
  assert(old.it_value.tv_sec == 0 && armed_for(ITIMER_REAL, 99999000));
  assert(setitimer(ITIMER_REAL, &off, NULL) == 0 && !armed_for(ITIMER_REAL, 1));
  munmap(ro, 16384);

  assert(signal(SIGALRM, tick) != SIG_ERR);
  struct itimerval once = timer(0, 0, 0, 50000);
  assert(setitimer(ITIMER_REAL, &once, NULL) == 0);
  for (int i = 0; !fired && i < 100; ++i) usleep(10000);
  assert(fired == SIGALRM);
  puts("done");
}
