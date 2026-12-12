// SPDX-License-Identifier: GPL-3.0-or-later

// POSIX_SPAWN_SETPGROUP with pgroup 0 asks for a group led by the new
// image's process. With SETEXEC that process may already lead a session.
#include <spawn.h>
#include <string.h>

#include "abi.h"

extern char** environ;
static char* program;

static int spawn_group(pid_t* pid, short flags) {
  posix_spawnattr_t attr;
  posix_spawnattr_init(&attr);
  posix_spawnattr_setpgroup(&attr, 0);
  posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP | flags);
  char* args[] = {program, "replacement", NULL};
  int err = posix_spawn(pid, program, NULL, &attr, args, environ);
  posix_spawnattr_destroy(&attr);
  return err;
}

static void replace(void) {
  pid_t pid;
  _exit(spawn_group(&pid, POSIX_SPAWN_SETEXEC));
}

static void replace_session_leader(void) {
  if (setsid() < 0) _exit(100);
  replace();
}

int main(int argc, char** argv) {
  if (argc > 1 && !strcmp(argv[1], "replacement")) return getpgrp() == getpid() ? 42 : 43;
  program = argv[0];
  pid_t child;
  int err = spawn_group(&child, 0);
  REC("spawn", "err=%d", err);
  if (!err) {
    int st;
    if (waitpid(child, &st, 0) == child && WIFEXITED(st))
      REC("child leads group", "%d", WEXITSTATUS(st) == 42);
  }
  abi_child("setexec", replace);
  abi_child("setexec as session leader", replace_session_leader);
  ABI_END();
  return 0;
}
