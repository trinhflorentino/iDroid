// SPDX-License-Identifier: GPL-3.0-or-later

// fork(): the child runs on as a copy (its own pid, the parent's memory), then becomes
// another program with execv; the parent reaps both and checks what it prints.
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
  int bad = 0;
  int value = 41;
  pid_t parent = getpid();
  pid_t pid = fork();
  if (pid == 0) {
    value++;  // the child's copy
    _exit(getpid() != parent && getppid() == parent && value == 42 ? 7 : 1);
  }
  int st = 0;
  pid_t r = waitpid(pid, &st, 0);
  printf("child %s: exit %d, parent's value %d\n", r == pid ? "reaped" : "lost",
         WIFEXITED(st) ? WEXITSTATUS(st) : -1, value);
  bad += !(r == pid && WIFEXITED(st) && WEXITSTATUS(st) == 7);
  bad += value != 41;  // the child incremented its copy, not the parent's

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
