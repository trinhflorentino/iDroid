// SPDX-License-Identifier: GPL-3.0-or-later
// Only the installer daemon can request the host-side reader for guest quick actions.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
  const int modes[] = {O_RDONLY, O_WRONLY, O_RDWR};
  for (unsigned i = 0; i < sizeof modes / sizeof *modes; ++i) {
    int fd = open("/dev/idroid-quick-actions", modes[i] | O_NONBLOCK);
    if (fd >= 0) { close(fd); return 1; }
    if (errno != EACCES) { perror("quick-actions"); return 1; }
  }
  puts("done");
  return 0;
}
