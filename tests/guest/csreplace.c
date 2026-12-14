// SPDX-License-Identifier: GPL-3.0-or-later

// csops of a process whose executable is replaced at its path while it runs, as when an app
// is reinstalled into its container: the process keeps the signature of the file it was
// started from (XNU ties it to that vnode), and a process started from the path afterwards
// gets the new file's. Two copies of this program, told apart by their signing identifier,
// play the old and the new build.
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;
int csops(pid_t pid, unsigned int ops, void* useraddr, size_t usersize);
#define CS_OPS_IDENTITY 11

static int failures;
static uint8_t* image;
static size_t image_len;
static char* ident;  // the signing identifier, inside image

static void check(int ok, const char* what) {
  printf("%s %s\n", ok ? "ok  " : "FAIL", what);
  if (!ok) ++failures;
}

static uint32_t be32(const uint8_t* p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

// Reads this program and finds its CodeDirectory's identifier.
static int read_self(void) {
  char path[1024];
  uint32_t size = sizeof path;
  if (_NSGetExecutablePath(path, &size)) return 0;
  int fd = open(path, O_RDONLY);
  struct stat st;
  if (fd < 0 || fstat(fd, &st)) return 0;
  image_len = (size_t)st.st_size;
  image = malloc(image_len);
  if (read(fd, image, image_len) != (ssize_t)image_len) return 0;
  close(fd);
  uint32_t ncmds, off = 32;
  memcpy(&ncmds, image + 16, 4);
  for (uint32_t i = 0; i < ncmds && off + 16 <= image_len; ++i) {
    uint32_t cmd, csz, dataoff;
    memcpy(&cmd, image + off, 4);
    memcpy(&csz, image + off + 4, 4);
    if (cmd == 0x1d) {  // LC_CODE_SIGNATURE
      memcpy(&dataoff, image + off + 8, 4);
      const uint8_t* sb = image + dataoff;
      for (uint32_t k = 0; k < be32(sb + 8); ++k) {
        if (be32(sb + 12 + k * 8) != 0) continue;  // CSSLOT_CODEDIRECTORY
        uint8_t* cd = image + dataoff + be32(sb + 16 + k * 8);
        ident = (char*)cd + be32(cd + 20);
        return ident[0] != 0;
      }
    }
    off += csz;
  }
  return 0;
}

// Puts a copy of this program signed as "<tag><identifier minus its first letter>" at
// path, replacing what is there (a new file, renamed over the old one, as installers do).
static void install(const char* path, char tag, char* expect, size_t cap) {
  const char saved = ident[0];
  ident[0] = tag;
  snprintf(expect, cap, "%s", ident);
  char tmp[1100];
  snprintf(tmp, sizeof tmp, "%s.new", path);
  int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0755);
  int ok = fd >= 0 && write(fd, image, image_len) == (ssize_t)image_len;
  if (fd >= 0) close(fd);
  ident[0] = saved;
  check(ok && rename(tmp, path) == 0, expect);
}

// Starts path in "wait" mode and returns once it runs; it ends when *hold is closed.
static pid_t start(const char* path, int* hold) {
  int in[2], ready[2];
  pipe(in);
  pipe(ready);
  posix_spawn_file_actions_t fa;
  posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_adddup2(&fa, in[0], 0);
  posix_spawn_file_actions_adddup2(&fa, ready[1], 1);
  posix_spawn_file_actions_addclose(&fa, in[1]);
  posix_spawn_file_actions_addclose(&fa, ready[0]);
  char* argv[] = {(char*)path, "wait", NULL};
  pid_t pid = 0;
  int r = posix_spawn(&pid, path, &fa, NULL, argv, environ);
  posix_spawn_file_actions_destroy(&fa);
  close(in[0]);
  close(ready[1]);
  char c = 0;
  if (r || read(ready[0], &c, 1) != 1 || c != 'r') pid = 0;
  close(ready[0]);
  *hold = in[1];
  return pid;
}

static int has_identity(pid_t pid, const char* want) {
  uint8_t buf[300] = {0};
  if (csops(pid, CS_OPS_IDENTITY, buf, sizeof buf)) return 0;
  printf("     pid %d: %s\n", pid, (const char*)buf + 8);
  return strcmp((const char*)buf + 8, want) == 0;
}

int main(int argc, char** argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  if (argc > 1 && !strcmp(argv[1], "wait")) {
    char c;
    write(1, "r", 1);
    while (read(0, &c, 1) > 0) {}
    return 0;
  }
  check(read_self(), "this program's signing identifier");
  if (failures) return 1;

  char dir[] = "/tmp/csreplace_XXXXXX";
  check(mkdtemp(dir) != NULL, dir);
  char path[1024], old_id[256], new_id[256];
  snprintf(path, sizeof path, "%s/prog", dir);
  install(path, 'A', old_id, sizeof old_id);
  int hold1, hold2, hold3;
  pid_t old1 = start(path, &hold1), old2 = start(path, &hold2);
  check(old1 > 0 && old2 > 0, "two processes of the old build run");
  check(has_identity(old1, old_id), "the first, asked before the update, has the old signature");

  install(path, 'B', new_id, sizeof new_id);
  check(has_identity(old2, old_id), "the second, first asked after the update, keeps the old signature");
  check(has_identity(old1, old_id), "the first still has the old signature");
  pid_t new1 = start(path, &hold3);
  check(new1 > 0, "a process of the new build runs");
  check(has_identity(new1, new_id), "it has the new signature");
  check(has_identity(old2, old_id), "the old ones keep theirs beside it");

  close(hold1);
  close(hold2);
  close(hold3);
  int status;
  waitpid(old1, &status, 0);
  waitpid(old2, &status, 0);
  waitpid(new1, &status, 0);
  unlink(path);
  rmdir(dir);
  if (failures) return 1;
  printf("done\n");
  return 0;
}
