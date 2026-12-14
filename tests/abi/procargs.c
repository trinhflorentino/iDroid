// SPDX-License-Identifier: GPL-3.0-or-late

// KERN_PROCARGS2: sizing, layout, argument validation, read-only enforcement, and
// cross-UID access control (a non-root caller may read its own process, not pid 1).
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>

#include "abi.h"

#ifndef KERN_PROCARGS2
#define KERN_PROCARGS2 49
#endif

static void run_checks(void) {
  if (geteuid() == 0 && (setgid(501) != 0 || setuid(501) != 0)) _exit(1);

  int mib[3] = {CTL_KERN, KERN_PROCARGS2, getpid()};
  size_t need = 0;
  errno = 0;
  int r = sysctl(mib, 3, NULL, &need, NULL, 0);
  REC("self sizing", "r=%d errno=%d has_len=%d", r, r ? errno : 0, need > sizeof(int));

  size_t cap = need > 4096 ? need + 64 : 4096;
  char* buf = (char*)calloc(1, cap);
  if (!buf) _exit(2);
  size_t len = cap;
  errno = 0;
  r = sysctl(mib, 3, buf, &len, NULL, 0);
  int argc = 0;
  int has_path = 0, has_argv0 = 0;
  if (r == 0 && len > sizeof(int)) {
    memcpy(&argc, buf, sizeof argc);
    size_t pos = sizeof(int);
    size_t path_start = pos;
    while (pos < len && buf[pos] != '\0') ++pos;
    has_path = pos > path_start && pos < len;
    while (pos < len && buf[pos] == '\0') ++pos;
    size_t argv0_start = pos;
    while (pos < len && buf[pos] != '\0') ++pos;
    has_argv0 = pos > argv0_start && pos < len;
  }
  REC("self read", "r=%d errno=%d argc_pos=%d has_path=%d has_argv0=%d",
      r, r ? errno : 0, argc >= 1, has_path, has_argv0);

  len = 0;
  errno = 0;
  r = sysctl(mib, 3, buf, &len, NULL, 0);
  REC("self buffer 0", "r=%d errno=%d", r, r ? errno : 0);

  len = sizeof(int);
  errno = 0;
  r = sysctl(mib, 3, buf, &len, NULL, 0);
  REC("self buffer 4", "r=%d errno=%d", r, r ? errno : 0);

  int dummy = 0;
  len = cap;
  errno = 0;
  r = sysctl(mib, 3, buf, &len, &dummy, sizeof dummy);
  REC("self write", "r=%d errno=%d", r, r ? errno : 0);

  mib[2] = -1;
  len = cap;
  errno = 0;
  r = sysctl(mib, 3, buf, &len, NULL, 0);
  REC("missing pid", "r=%d errno=%d", r, r ? errno : 0);

  mib[2] = 1;
  len = cap;
  errno = 0;
  r = sysctl(mib, 3, buf, &len, NULL, 0);
  REC("other uid (pid 1)", "r=%d errno=%d", r, r ? errno : 0);

  free(buf);
}

int main(void) {
  fflush(stdout);
  pid_t child = fork();
  if (child == 0) {
    run_checks();
    fflush(stdout);
    _exit(0);
  }
  int st = 0;
  if (child < 0 || waitpid(child, &st, 0) != child || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
    return 1;
  ABI_END();
  return 0;
}
