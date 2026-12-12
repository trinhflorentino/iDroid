// SPDX-License-Identifier: GPL-3.0-or-later
// A display-power request made through one connection is visible through another process's connection.
// Run in a standalone guest, with its own panel state and no active desktop.
#include <IOKit/IOKitLib.h>
#include <mach/mach.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

static io_connect_t open_panel(void) {
  io_service_t s = IOServiceGetMatchingService(0, IOServiceMatching("IOMobileFramebufferShim"));
  io_connect_t conn = MACH_PORT_NULL;
  if (s) {
    IOServiceOpen(s, mach_task_self(), 0, &conn);
    IOObjectRelease(s);
  }
  return conn;
}

int main(void) {
  io_connect_t conn = open_panel();
  uint64_t state = 0;
  uint32_t count = 1;
  if (!conn || IOConnectCallScalarMethod(conn, 25, NULL, 0, &state, &count) || state != 1) return 1;
  puts("initial=1");
  fflush(stdout);
  pid_t child = fork();
  if (child == 0) {
    io_connect_t other = open_panel();
    uint64_t off = 0;
    _exit(!other || IOConnectCallScalarMethod(other, 12, &off, 1, NULL, NULL));
  }
  int status;
  if (child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 2;
  count = 1;
  if (IOConnectCallScalarMethod(conn, 25, NULL, 0, &state, &count)) return 3;
  printf("read after child set off=%llu\n", (unsigned long long)state);
  if (state != 0) return 4;
  puts("done");
  return 0;
}
