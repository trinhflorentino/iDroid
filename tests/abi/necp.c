// SPDX-License-Identifier: GPL-3.0-or-later

// An NECP client's result, and when its descriptor is readable: what Network.framework's
// path evaluators and monitors wait for. A client that only evaluates (no endpoint, no flow)
// is added, and its result is read through each of the copy actions. Whether the machine has
// a route is its own; the records keep only relations that hold either way. The action
// numbers and the result's TLV layout (a one-byte type, a 32-bit length) are XNU's
// bsd/net/necp.h.
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "abi.h"

// syscall(2) is deprecated on macOS, and NECP has no other user-space interface.
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

enum { sys_necp_open = 501, sys_necp_client_action = 502 };
enum {
  add = 1, remove_ = 2, copy_result = 4, copy_updated = 16, copy_updated_final = 26,
};
enum {
  r_client_id = 1, r_policy = 2, r_interface_index = 5, r_flags = 7, r_interface = 8,
};
enum { flag_satisfied = 0x20 };

static int necp_open(int flags) { return syscall(sys_necp_open, flags); }
static int necp_action(int fd, int action, uint8_t* id, size_t id_len, void* buf, size_t len) {
  return syscall(sys_necp_client_action, fd, action, id, id_len, buf, len);
}

static int readable(int fd) {
  struct pollfd p = {fd, POLLIN, 0};
  return poll(&p, 1, 0) == 1 && (p.revents & POLLIN);
}

// One copy action: its answer, and what the result it gave holds.
static void copy(const char* key, int fd, int action, uint8_t* id, const uint8_t* expect) {
  uint8_t buf[2048];
  memset(buf, 0, sizeof buf);
  errno = 0;
  int r = necp_action(fd, action, id, 16, buf, sizeof buf);
  if (r <= 0) {
    REC(key, "r=%d errno=%d readable=%d", r < 0 ? -1 : r, r < 0 ? errno : 0, readable(fd));
    return;
  }
  int first = -1, names = 0, policy = 0, index = 0, iface = 0, satisfied = 0, well_formed = 1;
  uint32_t routed = 0, iface_index = 0;
  for (size_t at = 0; at < (size_t)r;) {
    if (at + 5 > (size_t)r) { well_formed = 0; break; }
    uint8_t type = buf[at];
    uint32_t length;
    memcpy(&length, buf + at + 1, 4);
    const uint8_t* value = buf + at + 5;
    if (at + 5 + length > (size_t)r) { well_formed = 0; break; }
    if (first < 0) first = type;
    if (type == r_client_id) names = length == 16 && !memcmp(value, expect, 16);
    if (type == r_policy) policy = length == 4;
    if (type == r_interface_index && length == 4) index = 1, memcpy(&routed, value, 4);
    // struct necp_client_result_interface: the generation, then the index.
    if (type == r_interface && length == 8) iface = 1, memcpy(&iface_index, value + 4, 4);
    if (type == r_flags && length == 4) {
      uint32_t f;
      memcpy(&f, value, 4);
      satisfied = !!(f & flag_satisfied);
    }
    at += 5 + length;
  }
  REC(key, "well-formed=%d first=%d names the client=%d policy=%d interface index iff satisfied=%d "
      "interface iff satisfied=%d interface is the routed one=%d readable=%d",
      well_formed, first, names, policy, index == satisfied, iface == satisfied, iface_index == routed,
      readable(fd));
}

extern char** environ;
static int child_exit(pid_t child) {
  int st;
  return child > 0 && waitpid(child, &st, 0) == child && WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

int main(int argc, char** argv) {
  if (argc > 1 && !strcmp(argv[1], "inherited")) {
    uint8_t wild[16] = {0}, buf[2048];
    return necp_action(42, copy_updated, wild, 16, buf, sizeof buf) > 0;
  }
  int fd = necp_open(0);
  REC("open", "%s", fd >= 0 ? "a descriptor" : "failed");
  REC("readable with no client", "%d", readable(fd));

  // A client's parameters: one flags TLV of 0 (NECP_CLIENT_PARAMETER_FLAGS, 250).
  uint8_t params[9] = {250, 4, 0, 0, 0, 0, 0, 0, 0};
  uint8_t id[16] = {0}, client[16] = {0};
  errno = 0;
  int r = necp_action(fd, add, id, sizeof id, params, sizeof params);
  memcpy(client, id, 16);
  static const uint8_t none[16];
  REC("add", "r=%d errno=%d an id=%d", r, r ? errno : 0, memcmp(client, none, 16) != 0);
  REC("readable after add", "%d", readable(fd));

  // Nothing read yet: the wildcard (a zero id) finds the client.
  uint8_t wild[16] = {0};
  copy("updated result, wildcard", fd, copy_updated, wild, client);
  REC("wildcard id left as it was", "%d", !memcmp(wild, none, 16));
  copy("updated result, wildcard, again", fd, copy_updated, wild, client);
  memcpy(id, client, 16);
  copy("updated result, the client, read", fd, copy_updated, id, client);
  copy("updated result final, the client, read", fd, copy_updated_final, id, client);
  copy("result, the client, read", fd, copy_result, id, client);
  copy("result, wildcard, read", fd, copy_result, wild, client);

  // A second client is unread again, and reading it by its id reads it.
  uint8_t second[16] = {0};
  r = necp_action(fd, add, second, sizeof second, params, sizeof params);
  REC("add a second", "r=%d different=%d readable=%d", r, memcmp(second, client, 16) != 0,
      readable(fd));
  memcpy(id, second, 16);
  copy("result, the second", fd, copy_result, id, second);
  copy("updated result, wildcard, both read", fd, copy_updated, wild, client);

  // A removed client is gone, whatever it was.
  r = necp_action(fd, remove_, second, sizeof second, NULL, 0);
  REC("remove the second", "r=%d errno=%d", r, r ? errno : 0);
  memcpy(id, second, 16);
  copy("result, the removed one", fd, copy_result, id, second);

  // A third, removed before it is read: the descriptor is not readable for it.
  uint8_t third[16] = {0};
  necp_action(fd, add, third, sizeof third, params, sizeof params);
  REC("readable with an unread third", "%d", readable(fd));
  r = necp_action(fd, remove_, third, sizeof third, NULL, 0);
  REC("readable once it is removed", "r=%d readable=%d", r, readable(fd));

  // Wrong lengths.
  errno = 0;
  r = necp_action(fd, copy_result, client, 8, (uint8_t[64]){0}, 64);
  REC("result, an 8-byte id", "r=%d errno=%d", r, r ? errno : 0);

  int alias = dup(fd);
  REC("descriptor flags", "opened=%d duplicated=%d", fcntl(fd, F_GETFD), fcntl(alias, F_GETFD));
  // The duplicate keeps the client alive in the child. The original number
  // must be free even when the child starts watching the route on its own.
  necp_action(fd, add, third, sizeof third, params, sizeof params);
  pid_t child = fork();
  if (child == 0) {
    int closed = fcntl(fd, F_GETFD) < 0 && errno == EBADF;
    int kept = fcntl(alias, F_GETFD) == 0;
    uint8_t buf[2048];
    int copied = necp_action(alias, copy_updated, third, 16, buf, sizeof buf) > 0;
    _exit(closed | (kept << 1) | (copied << 2));
  }
  int flags = child_exit(child);
  REC("after fork", "original closed=%d duplicate kept=%d copied=%d readable=%d",
      flags & 1, (flags >> 1) & 1, flags >> 2, readable(fd));
  copy("updated after child copy", fd, copy_updated, third, third);
  necp_action(fd, remove_, third, sizeof third, NULL, 0);
  // A spawn file action can duplicate a close-on-exec descriptor before exec.
  necp_action(fd, add, third, sizeof third, params, sizeof params);
  int source = fcntl(fd, F_DUPFD_CLOEXEC, 43);
  posix_spawn_file_actions_t fa;
  posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_adddup2(&fa, source, 42);
  char* args[] = {argv[0], "inherited", NULL};
  int err = posix_spawn(&child, argv[0], &fa, NULL, args, environ);
  posix_spawn_file_actions_destroy(&fa);
  int copied = err ? -1 : child_exit(child);
  REC("spawn with CLOEXEC source", "err=%d copied=%d readable=%d", err, copied, readable(fd));
  close(source);
  necp_action(fd, remove_, third, sizeof third, NULL, 0);
  close(fd);
  copy("duplicate after original close", alias, copy_result, client, client);
  close(alias);
  ABI_END();
  return 0;
}
