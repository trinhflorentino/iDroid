// SPDX-License-Identifier: GPL-3.0-or-later

// setattrlist, fsetattrlist, setattrlistat and utimensat, as the superuser and as a user who
// does not own the file. What a Mac's XNU can be asked as well (the order of the checks, the
// buffer's layout, the lookup's options) is in tests/abi/setattrlist.c; here is what needs
// the superuser: owners, and what another user is refused.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_dir = -1;

#define CHECK(cond)                                                          \
  do {                                                                       \
    if (!(cond)) {                                                           \
      fprintf(stderr, "FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #cond, errno); \
      exit(1);                                                               \
    }                                                                        \
  } while (0)

// setattrlistat of `common` on `name` in the test's directory: 0 or the errno.
static int set_at(const char* name, attrgroup_t common, void* buf, size_t size, uint32_t options) {
  struct attrlist al = {0};
  al.bitmapcount = ATTR_BIT_MAP_COUNT;
  al.commonattr = common;
  return setattrlistat(g_dir, name, &al, buf, size, options) == 0 ? 0 : errno;
}

// What a user who owns nothing here is refused, and the one thing it is not.
static void as_another_user(void) {
  CHECK(setgid(501) == 0 && setuid(501) == 0);
  struct timespec ts[2] = {{1700001000, 0}, {1700001100, 0}};
  uint32_t word = 0600;
  // Times of its choosing are the owner's to set; the current time whoever may write.
  errno = 0;
  CHECK(utimensat(g_dir, "roots", ts, 0) == -1 && errno == EACCES);
  CHECK(utimensat(g_dir, "roots", NULL, 0) == -1 && errno == EACCES);
  CHECK(utimensat(g_dir, "writable", ts, 0) == -1 && errno == EACCES);
  CHECK(utimensat(g_dir, "writable", NULL, 0) == 0);
  CHECK(set_at("writable", ATTR_CMN_ACCESSMASK, &word, 4, 0) == EACCES);
  word = UF_HIDDEN;
  CHECK(set_at("writable", ATTR_CMN_FLAGS, &word, 4, 0) == EPERM);
  word = 501;
  CHECK(set_at("writable", ATTR_CMN_OWNERID, &word, 4, 0) == EPERM);
  CHECK(set_at("writable", ATTR_CMN_GRPID, &word, 4, 0) == EPERM);
  // What it would not change is not refused.
  word = 0666;
  CHECK(set_at("writable", ATTR_CMN_ACCESSMASK, &word, 4, 0) == 0);
  word = 0;
  CHECK(set_at("writable", ATTR_CMN_OWNERID, &word, 4, 0) == 0);
  // Its own file: the group to its own, not the owner.
  int fd = openat(g_dir, "mine", O_CREAT | O_RDWR, 0644);
  CHECK(fd >= 0);
  close(fd);
  CHECK(utimensat(g_dir, "mine", ts, 0) == 0);
  word = 0;
  CHECK(set_at("mine", ATTR_CMN_OWNERID, &word, 4, 0) == EPERM);
  CHECK(set_at("mine", ATTR_CMN_GRPID, &word, 4, 0) == EPERM);
  word = 0600;
  CHECK(set_at("mine", ATTR_CMN_ACCESSMASK, &word, 4, 0) == 0);
  // Set-group-id only for a group it is in ("theirs" is its own, in the superuser's group).
  word = 02644;
  CHECK(set_at("mine", ATTR_CMN_ACCESSMASK, &word, 4, 0) == 0);
  CHECK(set_at("theirs", ATTR_CMN_ACCESSMASK, &word, 4, 0) == EPERM);
  word = 04644;
  CHECK(set_at("theirs", ATTR_CMN_ACCESSMASK, &word, 4, 0) == 0);
}

int main(void) {
  CHECK(geteuid() == 0);
  char dir[] = "/tmp/setattrlist-XXXXXX";
  CHECK(mkdtemp(dir) != NULL);
  CHECK(chmod(dir, 0777) == 0);
  g_dir = open(dir, O_RDONLY | O_DIRECTORY);
  CHECK(g_dir >= 0);
  struct stat st;

  // What an archive's extraction does (iSH's first run): a directory, then its times.
  struct timespec ts[2] = {{1700000100, 123456789}, {1700000200, 987654321}};
  CHECK(mkdirat(g_dir, "made", 0755) == 0);
  CHECK(utimensat(g_dir, "made", ts, 0) == 0);
  CHECK(fstatat(g_dir, "made", &st, 0) == 0);
  CHECK(st.st_atimespec.tv_sec == 1700000100 && st.st_atimespec.tv_nsec == 123456789);
  CHECK(st.st_mtimespec.tv_sec == 1700000200 && st.st_mtimespec.tv_nsec == 987654321);

  // A link's own times, and its file's left alone.
  int fd = openat(g_dir, "roots", O_CREAT | O_RDWR, 0644);
  CHECK(fd >= 0);
  CHECK(futimens(fd, ts) == 0);
  CHECK(symlinkat("roots", g_dir, "link") == 0);
  struct timespec lts[2] = {{1700000300, 1}, {1700000400, 2}};
  CHECK(utimensat(g_dir, "link", lts, AT_SYMLINK_NOFOLLOW) == 0);
  CHECK(fstatat(g_dir, "link", &st, AT_SYMLINK_NOFOLLOW) == 0);
  CHECK(st.st_mtimespec.tv_sec == 1700000400 && st.st_mtimespec.tv_nsec == 2);
  CHECK(fstat(fd, &st) == 0);
  CHECK(st.st_mtimespec.tv_sec == 1700000200 && st.st_mtimespec.tv_nsec == 987654321);

  // The superuser gives a file away, in one call with its mode and by descriptor.
  struct {
    uint32_t uid, gid, mode;
  } own = {33, 34, 0640};
  CHECK(set_at("roots", ATTR_CMN_OWNERID | ATTR_CMN_GRPID | ATTR_CMN_ACCESSMASK, &own, sizeof own, 0) == 0);
  CHECK(fstat(fd, &st) == 0);
  CHECK(st.st_uid == 33 && st.st_gid == 34 && (st.st_mode & 07777) == 0640);
  struct attrlist al = {0};
  al.bitmapcount = ATTR_BIT_MAP_COUNT;
  al.commonattr = ATTR_CMN_GRPID;
  uint32_t word = 35;
  CHECK(fsetattrlist(fd, &al, &word, 4, 0) == 0);
  CHECK(fstat(fd, &st) == 0);
  CHECK(st.st_uid == 33 && st.st_gid == 35);
  own.uid = own.gid = 0;
  own.mode = 0644;
  CHECK(set_at("roots", ATTR_CMN_OWNERID | ATTR_CMN_GRPID | ATTR_CMN_ACCESSMASK, &own, sizeof own, 0) == 0);
  CHECK(fstat(fd, &st) == 0);
  CHECK(st.st_uid == 0 && st.st_gid == 0 && (st.st_mode & 07777) == 0644);
  // A new owner takes the set-id bits away, unless the call gives the mode as well.
  CHECK(fchmod(fd, 06755) == 0);
  word = 33;
  CHECK(set_at("roots", ATTR_CMN_OWNERID, &word, 4, 0) == 0);
  CHECK(fstat(fd, &st) == 0 && st.st_uid == 33 && (st.st_mode & 07777) == 0755);
  own.uid = own.gid = 0;
  own.mode = 06755;
  CHECK(set_at("roots", ATTR_CMN_OWNERID | ATTR_CMN_GRPID | ATTR_CMN_ACCESSMASK, &own, sizeof own, 0) == 0);
  CHECK(fstat(fd, &st) == 0 && st.st_uid == 0 && (st.st_mode & 07777) == 06755);
  CHECK(fchmod(fd, 0644) == 0);
  word = 35;
  // A link's owner is not kept, and giving it one is not an error.
  CHECK(set_at("link", ATTR_CMN_OWNERID, &word, 4, FSOPT_NOFOLLOW) == 0);
  CHECK(fstat(fd, &st) == 0 && st.st_uid == 0);
  // A flag of the superuser's.
  word = SF_ARCHIVED | UF_HIDDEN;
  CHECK(set_at("roots", ATTR_CMN_FLAGS, &word, 4, 0) == 0);
  CHECK(fstat(fd, &st) == 0 && st.st_flags == (SF_ARCHIVED | UF_HIDDEN));
  word = 0;
  CHECK(set_at("roots", ATTR_CMN_FLAGS, &word, 4, 0) == 0);
  close(fd);

  fd = openat(g_dir, "theirs", O_CREAT | O_RDWR, 0644);
  CHECK(fd >= 0 && fchown(fd, 501, 0) == 0);
  close(fd);
  fd = openat(g_dir, "writable", O_CREAT | O_RDWR, 0666);
  CHECK(fd >= 0 && fchmod(fd, 0666) == 0);
  close(fd);
  fflush(NULL);
  pid_t pid = fork();
  CHECK(pid >= 0);
  if (pid == 0) {
    as_another_user();
    _exit(0);
  }
  int status = 0;
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

  unlinkat(g_dir, "mine", 0);
  unlinkat(g_dir, "theirs", 0);
  unlinkat(g_dir, "writable", 0);
  unlinkat(g_dir, "link", 0);
  unlinkat(g_dir, "roots", 0);
  unlinkat(g_dir, "made", AT_REMOVEDIR);
  close(g_dir);
  rmdir(dir);
  printf("done\n");
  return 0;
}
