// SPDX-License-Identifier: GPL-3.0-or-later

#include <mach/mach_time.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/event.h>
#include <sys/sysctl.h>
#include <sys/time.h>

static int64_t wall_us(void) {
  struct timeval tv;
  gettimeofday(&tv, NULL);
  return (int64_t)tv.tv_sec * 1000000 + tv.tv_usec;
}

int main(void) {
  mach_timebase_info_data_t tb;
  uint64_t hz = 0;
  size_t size = sizeof hz;
  if (mach_timebase_info(&tb) || sysctlbyname("hw.tbfrequency", &hz, &size, NULL, 0)) return 1;
  printf("Mach timebase %u/%u, frequency %llu Hz\n", tb.numer, tb.denom, (unsigned long long)hz);
  if (hz != 24000000 || tb.numer * 3ull != tb.denom * 125ull) return 1;

  // Bracket both Mach clocks with wall time so preemption does not skew the comparison.
  int64_t before = wall_us();
  uint64_t start = mach_absolute_time();
  uint64_t continuous = mach_continuous_time();
  int64_t after = wall_us();
  if (mach_wait_until(start + hz / 10)) return 1;
  int64_t earliest = wall_us() - after;
  uint64_t ticks = mach_absolute_time() - start;
  uint64_t continuous_ticks = mach_continuous_time() - continuous;
  int64_t latest = wall_us() - before;
  int64_t elapsed = (int64_t)(ticks / 24), continuous_us = (int64_t)(continuous_ticks / 24);
  if (ticks < hz / 10 || elapsed < earliest - 1000 || elapsed > latest + 1000 ||
      continuous_us < earliest - 1000 || continuous_us > latest + 1000) return 1;
  int kq = kqueue();
  if (kq < 0) return 1;
  uint64_t deadline = mach_continuous_time() + hz / 10;
  struct kevent64_s timer = {.ident = 1, .filter = EVFILT_TIMER, .flags = EV_ADD | EV_ONESHOT,
      .fflags = NOTE_ABSOLUTE | NOTE_MACHTIME | NOTE_MACH_CONTINUOUS_TIME, .data = (int64_t)deadline};
  struct kevent64_s fired;
  struct timespec limit = {.tv_sec = 1};
  if (kevent64(kq, &timer, 1, &fired, 1, 0, &limit) != 1 || fired.filter != EVFILT_TIMER ||
      fired.ident != timer.ident || (fired.flags & EV_ERROR) || mach_continuous_time() < deadline) {
    puts("continuous timer missed its delivery window");
    return 1;
  }
  puts("done");
  return 0;
}
