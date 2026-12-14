// SPDX-License-Identifier: GPL-3.0-or-late

// fork(): the child runs on as a copy (its own pid, the parent's memory), then becomes
// another program with execv; the parent reaps both and checks what it prints.
#include <errno.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef KERN_PROCARGS2
#define KERN_PROCARGS2 49
#endif

extern int __proc_info(int callnum, int pid, uint32_t flavor, uint64_t arg, void* buffer, int buffersize);

// syscall(2) is deprecated on Darwin; task_read_for_pid (BSD 539) is private on iOS.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static int call_task_read_for_pid(mach_port_name_t target_tport, int pid, mach_port_name_t* t) {
  return syscall(539, target_tport, pid, t);
}
#pragma clang diagnostic pop

static int sees_family(pid_t parent) {
  // PROC_INFO_CALL_LISTPIDS, PROC_ALL_PIDS: results and sizing are in bytes.
  int size = __proc_info(1, 1, 0, 0, NULL, 0);
  if (size < (int)(2 * sizeof(pid_t))) return 0;
  pid_t* list = malloc(size);
  if (!list) return 0;
  int bytes = __proc_info(1, 1, 0, 0, list, size);
  int has_parent = 0, has_child = 0;
  if (bytes > 0 && bytes <= size && bytes % sizeof(pid_t) == 0) {
    for (int i = 0; i < bytes / (int)sizeof(pid_t); ++i) {
      has_parent |= list[i] == parent;
      has_child |= list[i] == getpid();
    }
  }
  free(list);
  // Buffers too small or negative must fail with ENOMEM, never overflow.
  pid_t slot = 0;
  errno = 0;
  int zero_bad = __proc_info(1, 1, 0, 0, &slot, 0) == -1 && errno == ENOMEM;
  errno = 0;
  int neg_bad = __proc_info(1, 1, 0, 0, &slot, -1) == -1 && errno == ENOMEM;
  return has_parent && has_child && zero_bad && neg_bad;
}

static int uniqid_consistent(pid_t parent) {
  uint8_t bsd_uniq[192] = {}, uniq[56] = {};
  if (__proc_info(2, getpid(), 18, 0, bsd_uniq, sizeof bsd_uniq) != (int)sizeof bsd_uniq) return 0;
  if (__proc_info(2, getpid(), 17, 0, uniq, sizeof uniq) != (int)sizeof uniq) return 0;
  uint64_t u1 = 0, p1 = 0, u2 = 0, p2 = 0;
  int32_t v1 = 0, v2 = 0;
  memcpy(&u1, bsd_uniq + 136 + 16, 8);
  memcpy(&p1, bsd_uniq + 136 + 24, 8);
  memcpy(&v1, bsd_uniq + 136 + 32, 4);
  memcpy(&u2, uniq + 16, 8);
  memcpy(&p2, uniq + 24, 8);
  memcpy(&v2, uniq + 32, 4);
  return u1 == (uint64_t)getpid() && p1 == (uint64_t)parent && v1 == 1 &&
         u1 == u2 && p1 == p2 && v1 == v2;
}

static int nonroot_restrictions(pid_t parent) {
  if (geteuid() == 0 && (setgid(501) != 0 || setuid(501) != 0)) return 0;
  // On iOS, non-root PROC_ALL_PIDS stays restricted to the caller itself.
  pid_t list[64] = {};
  int bytes = __proc_info(1, 1, 0, 0, list, sizeof list);
  if (bytes != (int)sizeof(pid_t) || list[0] != getpid()) return 0;

  // Non-root KERN_PROCARGS2 works for self and rejects root parent.
  char buf[1024] = {};
  int mib[3] = {CTL_KERN, KERN_PROCARGS2, getpid()};
  size_t len = sizeof buf;
  if (sysctl(mib, 3, buf, &len, NULL, 0) != 0 || len <= sizeof(int)) return 0;
  mib[2] = parent;
  len = sizeof buf;
  errno = 0;
  if (sysctl(mib, 3, buf, &len, NULL, 0) != -1 || errno != EINVAL) return 0;

  // Non-root task_read_for_pid rejects root parent, allows self.
  mach_port_name_t port = MACH_PORT_NULL;
  errno = 0;
  if (call_task_read_for_pid(mach_task_self(), parent, &port) == 0 || errno != EPERM || port != MACH_PORT_NULL)
    return 0;
  if (call_task_read_for_pid(mach_task_self(), getpid(), &port) != 0 || port == MACH_PORT_NULL)
    return 0;
  int resolved = -1;
  int ok = pid_for_task(port, &resolved) == KERN_SUCCESS && resolved == getpid();
  mach_port_deallocate(mach_task_self(), port);
  return ok;
}

static int check_task_read_port(void) {
  int fds[2];
  if (pipe(fds) != 0) return 0;
  fflush(stdout);
  pid_t child = fork();
  if (child == 0) {
    close(fds[1]);
    char c = 0;
    (void)read(fds[0], &c, 1);
    close(fds[0]);
    _exit(0);
  }
  close(fds[0]);
  if (child < 0) {
    close(fds[1]);
    return 0;
  }

  mach_port_name_t port = MACH_PORT_NULL;
  int ok = call_task_read_for_pid(mach_task_self(), child, &port) == 0 && port != MACH_PORT_NULL;
  if (ok) {
    int resolved = -1;
    ok &= pid_for_task(port, &resolved) == KERN_SUCCESS && resolved == child;

    audit_token_t tok;
    mach_msg_type_number_t cnt = TASK_AUDIT_TOKEN_COUNT;
    ok &= task_info(port, TASK_AUDIT_TOKEN, (task_info_t)&tok, &cnt) == KERN_SUCCESS &&
          tok.val[5] == (unsigned int)child;

    // Non-task_info MIG calls must be rejected on the read-only handle.
    mach_port_t special = MACH_PORT_NULL;
    ok &= task_get_special_port(port, TASK_BOOTSTRAP_PORT, &special) != KERN_SUCCESS;
    if (special != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), special);
  }

  // Let the child exit and reap it; the stale handle must stop resolving.
  close(fds[1]);
  int st = 0;
  ok &= waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 0;
  if (port != MACH_PORT_NULL) {
    audit_token_t tok;
    mach_msg_type_number_t cnt = TASK_AUDIT_TOKEN_COUNT;
    ok &= task_info(port, TASK_AUDIT_TOKEN, (task_info_t)&tok, &cnt) != KERN_SUCCESS;
    int resolved = -1;
    ok &= pid_for_task(port, &resolved) != KERN_SUCCESS;
    mach_port_deallocate(mach_task_self(), port);
  }
  return ok;
}

int main(void) {
  int bad = 0;
  int value = 41;
  pid_t parent = getpid();
  pid_t pid = fork();
  if (pid == 0) {
    value++;  // the child's copy
    _exit(getpid() != parent && getppid() == parent && value == 42 &&
          sees_family(parent) && uniqid_consistent(parent) && nonroot_restrictions(parent) ? 7 : 1);
  }
  int st = 0;
  pid_t r = waitpid(pid, &st, 0);
  printf("child %s: exit %d, parent's value %d\n", r == pid ? "reaped" : "lost",
         WIFEXITED(st) ? WEXITSTATUS(st) : -1, value);
  bad += !(r == pid && WIFEXITED(st) && WEXITSTATUS(st) == 7);
  bad += value != 41;  // the child incremented its copy, not the parent's

  bad += !check_task_read_port();

  fflush(stdout);
  pid = fork();
  if (pid == 0) {
    char* argv[] = {"/usr/local/bin/hello", "forked", NULL};
    execv(argv[0], argv);
    _exit(127);
  }
  r = waitpid(pid, &st, 0);
  printf("exec child %s: exit %d\n", r == pid ? "reaped" : "lost", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
  bad += !(r == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
  printf(bad ? "FAILED\n" : "done\n");
  return bad != 0;
}
