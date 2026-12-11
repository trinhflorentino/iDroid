// SPDX-License-Identifier: GPL-3.0-or-later
// Check the built-in virtual panel through the guest framebuffer framework.
#include <IOKit/IOKitLib.h>
#include <dlfcn.h>
#include <stdbool.h>
#include <stdio.h>

int main(void) {
  void* lib = dlopen("/System/Library/PrivateFrameworks/IOMobileFramebuffer.framework/IOMobileFramebuffer", RTLD_LAZY);
  if (!lib) return 1;
  int (*open_panel)(io_service_t, task_t, unsigned, void**) = dlsym(lib, "IOMobileFramebufferOpen");
  int (*is_main)(void*, bool*) = dlsym(lib, "IOMobileFramebufferIsMainDisplay");
  if (!open_panel || !is_main) return 2;
  io_service_t svc = IOServiceGetMatchingService(0, IOServiceMatching("IOMobileFramebufferShim"));
  void* screen = NULL;
  if (!svc || open_panel(svc, mach_task_self(), 0, &screen) || !screen) return 3;
  IOObjectRelease(svc);
  bool primary = false;
  int result = is_main(screen, &primary);
  printf("main display: result=%d primary=%d\n", result, (int)primary);
  if (result || !primary) return 4;
  puts("done");
  return 0;
}
