// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once
#ifdef __ANDROID__
#include <android/api-level.h>
#endif
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>

namespace idroid::pidfd {

// Android's app filter can deliver SIGSYS instead of ENOSYS. The two calls
// became available to apps in different releases. A static Android build
// running on ordinary Linux reports a negative API level.
inline bool allowed(int since) {
#ifdef __ANDROID__
  static const int api = android_get_device_api_level();
  return api < 0 || api >= since;
#else
  return true;
#endif
}

inline int open(pid_t pid) {
  if (!allowed(30)) {
    errno = ENOSYS;
    return -1;
  }
  return static_cast<int>(syscall(SYS_pidfd_open, pid, 0u));
}

inline int duplicate(pid_t pid, int fd) {
  if (!allowed(31)) {
    errno = ENOSYS;
    return -1;
  }
  int pfd = open(pid);
  if (pfd < 0) return -1;
  int copy = static_cast<int>(syscall(SYS_pidfd_getfd, pfd, fd, 0u));
  int err = errno;
  close(pfd);
  errno = err;
  return copy;
}

}  // namespace idroid::pidfd
