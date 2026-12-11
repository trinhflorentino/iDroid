// SPDX-License-Identifier: GPL-3.0-or-later

// setattrlist, fsetattrlist, setattrlistat and utimensat (which libsystem makes of
// setattrlistat): what is set and read back, the order in which a list is refused (the
// file, the list, the buffer), who may set what, and the lookup's options.
//
// Who may set what depends on who asks: the test gives up the superuser where it has it
// (under ikernel a test starts as root, on a Mac as a user), so both kernels are asked by
// a user who owns the files it made and nothing else.
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "abi.h"

static int g_dir = -1;

// setattrlistat of `common` on `name` in the test's directory.
static void set_at(const char* key, const char* name, attrgroup_t common, void* buf, size_t size, uint32_t options) {
  struct attrlist al = {0};
  al.bitmapcount = ATTR_BIT_MAP_COUNT;
  al.commonattr = common;
  errno = 0;
  int r = setattrlistat(g_dir, name, &al, buf, size, options);
  REC(key, "r=%d errno=%d", r, r ? errno : 0);
}

// The same with a whole list, for the groups that have nothing to set.
static void set_list(const char* key, struct attrlist* al, void* buf, size_t size) {
  errno = 0;
  int r = setattrlistat(g_dir, "file", al, buf, size, 0);
  REC(key, "r=%d errno=%d", r, r ? errno : 0);
}

static void times(const char* key, const char* name, int flag) {
  struct stat st;
  if (fstatat(g_dir, name, &st, flag) != 0) {
    REC(key, "errno=%d", errno);
    return;
  }
  REC(key, "access %lld.%09ld modification %lld.%09ld", (long long)st.st_atimespec.tv_sec, st.st_atimespec.tv_nsec,
      (long long)st.st_mtimespec.tv_sec, st.st_mtimespec.tv_nsec);
}

// A link's own: the modification time only (walking through a link may count as access).
static void link_time(const char* key) {
  struct stat st;
  if (fstatat(g_dir, "link", &st, AT_SYMLINK_NOFOLLOW) != 0) REC(key, "errno=%d", errno);
  else REC(key, "modification %lld.%09ld", (long long)st.st_mtimespec.tv_sec, st.st_mtimespec.tv_nsec);
}

static void mode_flags(const char* key) {
  struct stat st;
  if (fstatat(g_dir, "file", &st, 0) != 0) REC(key, "errno=%d", errno);
  else REC(key, "mode %o flags %#x", st.st_mode & 07777, st.st_flags);
}

int main(void) {
  if (geteuid() == 0 && (setgid(501) != 0 || setuid(501) != 0)) return 1;
  char dir[] = "/tmp/abi-setattrlist-XXXXXX";
  if (!mkdtemp(dir)) return 1;
  g_dir = open(dir, O_RDONLY | O_DIRECTORY);
  int fd = openat(g_dir, "file", O_CREAT | O_RDWR, 0644);
  if (g_dir < 0 || fd < 0 || symlinkat("file", g_dir, "link") != 0 || mkdirat(g_dir, "sub", 0755) != 0 ||
      symlinkat("sub", g_dir, "sublink") != 0)
    return 1;
  close(openat(g_dir, "sub/inner", O_CREAT | O_RDWR, 0644));

  // Times, to the nanosecond.
  struct timespec two[2] = {{1700000100, 123456789}, {1700000200, 987654321}};
  errno = 0;
  int r = utimensat(g_dir, "file", two, 0);
  REC("utimensat", "r=%d errno=%d", r, r ? errno : 0);
  times("after utimensat", "file", 0);
  struct timespec omit[2] = {{0, UTIME_OMIT}, {1700000250, 1}};
  r = utimensat(g_dir, "file", omit, 0);
  REC("utimensat, the access time omitted", "r=%d errno=%d", r, r ? errno : 0);
  times("after the access time omitted", "file", 0);
  r = utimensat(g_dir, "file", NULL, 0);
  REC("utimensat of the current time", "r=%d errno=%d", r, r ? errno : 0);
  utimensat(g_dir, "file", two, 0);
  struct timespec one = {1700000300, 5};
  set_at("the modification time", "file", ATTR_CMN_MODTIME, &one, sizeof one, 0);
  times("after the modification time", "file", 0);
  struct timespec pair[2] = {{1700000350, 7}, {9, 9}};
  set_at("the modification time, with bytes after it", "file", ATTR_CMN_MODTIME, pair, sizeof pair, 0);
  times("after the one with bytes after it", "file", 0);

  // Several attributes in one buffer are in the order of their bits, whatever is between.
  struct {
    struct timespec creation, modification, access;
    uint8_t finder[32];
    uint32_t mode, flags;
  } __attribute__((packed)) many = {{1600000000, 0}, {1700000400, 0}, {1700000500, 0}, {0}, 0640, UF_HIDDEN};
  set_at("creation, modification, access, Finder info, mode, flags", "file",
         ATTR_CMN_CRTIME | ATTR_CMN_MODTIME | ATTR_CMN_ACCTIME | ATTR_CMN_FNDRINFO | ATTR_CMN_ACCESSMASK | ATTR_CMN_FLAGS,
         &many, sizeof many, 0);
  times("times after the six", "file", 0);
  mode_flags("mode and flags after the six");
  uint32_t word = S_IFREG | 0600;
  set_at("a mode with the type's bits", "file", ATTR_CMN_ACCESSMASK, &word, 4, 0);
  word = 0;
  set_at("no flags", "file", ATTR_CMN_FLAGS, &word, 4, 0);
  mode_flags("mode and flags after that");

  // By descriptor.
  struct attrlist al = {0};
  al.bitmapcount = ATTR_BIT_MAP_COUNT;
  al.commonattr = ATTR_CMN_MODTIME;
  one.tv_sec = 1700000600;
  errno = 0;
  r = fsetattrlist(fd, &al, &one, sizeof one, 0);
  REC("fsetattrlist", "r=%d errno=%d", r, r ? errno : 0);
  times("after fsetattrlist", "file", 0);
  errno = 0;
  r = fsetattrlist(-1, &al, &one, sizeof one, 0);
  REC("fsetattrlist of -1", "r=%d errno=%d", r, r ? errno : 0);
  int closed = dup(fd);
  close(closed);
  errno = 0;
  r = fsetattrlist(closed, &al, &one, sizeof one, 0);
  REC("fsetattrlist of a closed descriptor", "r=%d errno=%d", r, r ? errno : 0);

  // A link itself, and the file through it.
  struct timespec link_times[2] = {{1700000700, 0}, {1700000800, 0}};
  r = utimensat(g_dir, "link", link_times, AT_SYMLINK_NOFOLLOW);
  REC("utimensat of a link", "r=%d errno=%d", r, r ? errno : 0);
  link_time("the link after it");
  times("the file after it", "file", 0);
  one.tv_sec = 1700000900;
  set_at("the modification time through a link", "link", ATTR_CMN_MODTIME, &one, sizeof one, 0);
  times("the file after that", "file", 0);
  link_time("the link after that");

  // What is refused, and before what: a file that is not there before a list that is
  // wrong, the list before the buffer.
  set_at("a missing file", "missing", ATTR_CMN_MODTIME, &one, sizeof one, 0);
  set_at("a missing file, nothing to set", "missing", 0, NULL, 0, 0);
  set_at("a missing file, an attribute that cannot be set", "missing", ATTR_CMN_NAME, &one, sizeof one, 0);
  set_at("nothing to set", "file", 0, NULL, 0, 0);
  set_at("a buffer too short", "file", ATTR_CMN_MODTIME, &one, 8, 0);
  set_at("the second attribute cut short", "file", ATTR_CMN_MODTIME | ATTR_CMN_ACCESSMASK, &many.modification, 16, 0);
  set_at("an attribute that cannot be set", "file", ATTR_CMN_NAME | ATTR_CMN_MODTIME, &many, sizeof many, 0);
  set_at("the attributes returned", "file", ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_MODTIME, &many, sizeof many, 0);
  set_at("an attribute that cannot be set, no buffer", "file", ATTR_CMN_NAME, NULL, 0, 0);
  al.bitmapcount = 4;
  set_list("a count of 4 bitmaps", &al, &one, sizeof one);
  al.bitmapcount = ATTR_BIT_MAP_COUNT;
  al.commonattr = 0;
  al.dirattr = ATTR_DIR_LINKCOUNT;
  set_list("an attribute of a directory", &al, &many, sizeof many);
  al.dirattr = 0;
  al.fileattr = ATTR_FILE_TOTALSIZE;
  set_list("an attribute of a file", &al, &many, sizeof many);
  al.fileattr = ATTR_FILE_DEVTYPE;
  set_list("the device type", &al, &many, sizeof many);
  al.fileattr = 0;
  al.forkattr = ATTR_FORK_TOTALSIZE;
  set_list("an attribute of a fork", &al, &many, sizeof many);
  times("after all that was refused", "file", 0);

  // Memory that cannot be read: a page of none, after one that can.
  size_t page = (size_t)getpagesize();
  char* mem = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  if (mem == MAP_FAILED || mprotect(mem + page, page, PROT_NONE) != 0) return 1;
  char* none = mem + page;
  memcpy(none - 8, &one, 8);
  set_at("no buffer", "file", ATTR_CMN_MODTIME, NULL, sizeof one, 0);
  set_at("a buffer that cannot be read", "file", ATTR_CMN_MODTIME, none, sizeof one, 0);
  set_at("a buffer half of which can be read", "file", ATTR_CMN_MODTIME, none - 8, sizeof one, 0);
  set_at("a buffer that ends where it can be read", "file", ATTR_CMN_MODTIME, memcpy(none - sizeof one, &one, sizeof one),
         sizeof one, 0);
  errno = 0;
  r = setattrlistat(g_dir, "file", NULL, &one, sizeof one, 0);
  REC("no list", "r=%d errno=%d", r, r ? errno : 0);
  errno = 0;
  r = setattrlistat(g_dir, "file", none, &one, sizeof one, 0);
  REC("a list that cannot be read", "r=%d errno=%d", r, r ? errno : 0);
  errno = 0;
  r = setattrlistat(g_dir, "missing", none, &one, sizeof one, 0);
  REC("a list that cannot be read, of a missing file", "r=%d errno=%d", r, r ? errno : 0);
  al.forkattr = 0;
  al.commonattr = ATTR_CMN_MODTIME;
  errno = 0;
  r = setattrlistat(g_dir, NULL, &al, &one, sizeof one, 0);
  REC("no path", "r=%d errno=%d", r, r ? errno : 0);
  errno = 0;
  r = setattrlistat(g_dir, none, &al, &one, sizeof one, 0);
  REC("a path that cannot be read", "r=%d errno=%d", r, r ? errno : 0);
  memcpy(none - 4, "file", 4);
  errno = 0;
  r = setattrlistat(g_dir, none - 4, &al, &one, sizeof one, 0);
  REC("a path that does not end where it can be read", "r=%d errno=%d", r, r ? errno : 0);
  static char long_name[2048];
  memset(long_name, 'a', sizeof long_name - 1);
  set_at("a path of 2047 bytes", long_name, ATTR_CMN_MODTIME, &one, sizeof one, 0);
  set_at("an empty path", "", ATTR_CMN_MODTIME, &one, sizeof one, 0);
  static struct timespec large[1024];
  large[0] = one;
  set_at("a buffer of 8192 bytes", "file", ATTR_CMN_MODTIME, large, 8192, 0);
  set_at("a buffer of 8193 bytes", "file", ATTR_CMN_MODTIME, large, 8193, 0);
  set_at("a buffer of 8193 bytes, nothing to set", "file", 0, large, 8193, 0);

  // Nanoseconds that are none.
  utimensat(g_dir, "file", two, 0);
  struct timespec odd = {1700001000, 1000000000};
  set_at("a second of nanoseconds", "file", ATTR_CMN_MODTIME, &odd, sizeof odd, 0);
  times("after a second of nanoseconds", "file", 0);
  odd.tv_nsec = -1;
  set_at("nanoseconds below zero", "file", ATTR_CMN_MODTIME, &odd, sizeof odd, 0);
  times("after nanoseconds below zero", "file", 0);
  odd.tv_nsec = 0x3fffffff;
  set_at("0x3fffffff nanoseconds", "file", ATTR_CMN_MODTIME, &odd, sizeof odd, 0);
  times("after 0x3fffffff nanoseconds", "file", 0);
  // Seconds a carry would take out of range: only whether the call is refused (what a
  // file system makes of such a time is its own).
  odd.tv_sec = INT64_MAX;
  odd.tv_nsec = 1000000000;
  set_at("the last second and a second of nanoseconds", "file", ATTR_CMN_MODTIME, &odd, sizeof odd, 0);
  odd.tv_sec = INT64_MIN;
  odd.tv_nsec = -1;
  set_at("the first second and nanoseconds below zero", "file", ATTR_CMN_MODTIME, &odd, sizeof odd, 0);

  // Who may set what: the owner of a file, who is not the superuser.
  utimensat(g_dir, "file", two, 0);
  struct stat st;
  fstat(fd, &st);
  word = st.st_uid;
  set_at("the owner it has", "file", ATTR_CMN_OWNERID, &word, 4, 0);
  word = st.st_gid;
  set_at("the group it has", "file", ATTR_CMN_GRPID, &word, 4, 0);
  word = st.st_uid + 1;
  set_at("another owner", "file", ATTR_CMN_OWNERID, &word, 4, 0);
  word = 0xffffffffu;
  set_at("the owner -1", "file", ATTR_CMN_OWNERID, &word, 4, 0);
  set_at("the group -1", "file", ATTR_CMN_GRPID, &word, 4, 0);
  word = 2000000000;
  set_at("a group it is not in", "file", ATTR_CMN_GRPID, &word, 4, 0);
  struct stat after;
  fstat(fd, &after);
  REC("owner and group after those", "%s", after.st_uid == st.st_uid && after.st_gid == st.st_gid ? "as before" : "changed");
  word = SF_ARCHIVED;
  set_at("a flag of the superuser's", "file", ATTR_CMN_FLAGS, &word, 4, 0);
  // /private/var is the superuser's, here and on a Mac.
  int saved = g_dir;
  g_dir = AT_FDCWD;
  set_at("times of another's file", "/private/var", ATTR_CMN_MODTIME, &one, sizeof one, 0);
  word = 0700;
  set_at("the mode of another's file", "/private/var", ATTR_CMN_ACCESSMASK, &word, 4, 0);
  word = UF_HIDDEN;
  set_at("the flags of another's file", "/private/var", ATTR_CMN_FLAGS, &word, 4, 0);
  g_dir = saved;

  // A relative path from a descriptor that is no directory's.
  errno = 0;
  r = setattrlistat(fd, "../file", &al, &one, sizeof one, 0);
  REC("a path from a file's descriptor", "r=%d errno=%d", r, r ? errno : 0);
  errno = 0;
  r = setattrlistat(closed, "file", &al, &one, sizeof one, 0);
  REC("a path from a closed descriptor", "r=%d errno=%d", r, r ? errno : 0);
  snprintf(long_name, sizeof long_name, "%s/file", dir);
  errno = 0;
  r = setattrlistat(fd, long_name, &al, &one, sizeof one, 0);
  REC("a path from the root, with a file's descriptor", "r=%d errno=%d", r, r ? errno : 0);
  times("the file after those", "file", 0);

  // A path that ends in a slash is a directory's, and a link there is followed.
  one.tv_sec = 1700000950;
  set_at("a file with a slash after it", "file/", ATTR_CMN_MODTIME, &one, sizeof one, 0);
  set_at("a directory with a slash after it", "sub/", ATTR_CMN_MODTIME, &one, sizeof one, 0);
  one.tv_sec = 1700000960;
  set_at("a link to a directory with a slash after it, itself", "sublink/", ATTR_CMN_MODTIME, &one, sizeof one,
         FSOPT_NOFOLLOW);
  if (fstatat(g_dir, "sub", &after, 0) != 0) REC("the directory after those", "errno=%d", errno);
  else REC("the directory after those", "modification %lld.%09ld", (long long)after.st_mtimespec.tv_sec, after.st_mtimespec.tv_nsec);
  times("the file after the slashes", "file", 0);

  // An ACL comes as a reference to a kauth_filesec, which has to be whole: here one that
  // says there is no ACL, then the same without its magic. (The SDK does not give the
  // structure to a program; the layout and the two values are those of XNU's
  // bsd/sys/kauth.h: kauth_filesec, KAUTH_FILESEC_MAGIC, KAUTH_FILESEC_NOACL.) A reference
  // that ends before the count, with no ACL after it, is asked first.
  struct {
    struct timespec modification;
    attrreference_t ref;
    struct {
      uint32_t magic;
      uint8_t owner[16], group[16];
      uint32_t entry_count, flags;
    } sec;
  } __attribute__((packed)) acl;
  memset(&acl, 0, sizeof acl);
  acl.modification.tv_sec = 1700000970;
  acl.ref.attr_dataoffset = sizeof acl.ref;
  acl.ref.attr_length = 36;
  acl.sec.magic = 0x012cc16d;
  acl.sec.entry_count = 0xffffffffu;
  set_at("a time and no ACL, up to the count", "file", ATTR_CMN_MODTIME | ATTR_CMN_EXTENDED_SECURITY, &acl, sizeof acl, 0);
  times("after a time and no ACL, up to the count", "file", 0);
  acl.ref.attr_length = sizeof acl.sec;
  set_at("a time and no ACL", "file", ATTR_CMN_MODTIME | ATTR_CMN_EXTENDED_SECURITY, &acl, sizeof acl, 0);
  times("after a time and no ACL", "file", 0);
  acl.modification.tv_sec = 1700000980;
  acl.sec.magic = 0;
  set_at("a time and an ACL without its magic", "file", ATTR_CMN_MODTIME | ATTR_CMN_EXTENDED_SECURITY, &acl, sizeof acl, 0);
  times("after a time and an ACL without its magic", "file", 0);

  // A link's own descriptor.
  int link_fd = openat(g_dir, "link", O_SYMLINK);
  one.tv_sec = 1700000990;
  errno = 0;
  r = fsetattrlist(link_fd, &al, &one, sizeof one, 0);
  REC("fsetattrlist of a link's descriptor", "r=%d errno=%d", r, r ? errno : 0);
  link_time("the link after its descriptor");
  times("the file after the link's descriptor", "file", 0);
  close(link_fd);

  // An ACL's reference that points back: at a kauth_filesec which is whole, laid over the
  // modification time and the Finder info before the reference.
  struct {
    uint32_t magic;
    uint8_t ids[32];
    uint32_t entry_count;
    uint8_t rest[8];
    attrreference_t ref;
  } __attribute__((packed)) back;
  memset(&back, 0, sizeof back);
  back.magic = 0x012cc16d;
  back.entry_count = 0xffffffffu;
  back.ref.attr_dataoffset = -48;
  back.ref.attr_length = 44;
  set_at("an ACL before its reference", "file", ATTR_CMN_MODTIME | ATTR_CMN_FNDRINFO | ATTR_CMN_EXTENDED_SECURITY, &back,
         sizeof back, 0);
  times("after an ACL before its reference", "file", 0);

  // A descriptor that is no file's.
  int sock = socket(AF_INET, SOCK_DGRAM, 0);
  errno = 0;
  r = fsetattrlist(sock, &al, &one, sizeof one, 0);
  REC("fsetattrlist of a socket", "r=%d errno=%d", r, r ? errno : 0);
  al.commonattr = 0;
  errno = 0;
  r = fsetattrlist(sock, &al, NULL, 0, 0);
  REC("fsetattrlist of a socket, nothing to set", "r=%d errno=%d", r, r ? errno : 0);
  int ends[2] = {-1, -1};
  if (pipe(ends) != 0) return 1;
  errno = 0;
  r = fsetattrlist(ends[0], &al, NULL, 0, 0);
  REC("fsetattrlist of a pipe, nothing to set", "r=%d errno=%d", r, r ? errno : 0);
  int queue = kqueue();
  errno = 0;
  r = fsetattrlist(queue, &al, NULL, 0, 0);
  REC("fsetattrlist of a kqueue, nothing to set", "r=%d errno=%d", r, r ? errno : 0);
  al.commonattr = ATTR_CMN_MODTIME;
  close(sock);
  close(ends[0]);
  close(ends[1]);
  close(queue);

  // The owner a file has, given again, takes its set-user-id bit as a new one would.
  fchmod(fd, 04600);
  word = st.st_uid;
  set_at("the owner it has, of a set-user-id file", "file", ATTR_CMN_OWNERID, &word, 4, 0);
  mode_flags("the set-user-id file after the owner it has");
  fchmod(fd, 0600);

  // A file its owner has made immutable: nothing of it is set, except with the flag.
  errno = 0;
  r = fchflags(fd, UF_IMMUTABLE);
  REC("make the file immutable", "r=%d errno=%d", r, r ? errno : 0);
  one.tv_sec = 1700000995;
  set_at("a time of an immutable file", "file", ATTR_CMN_MODTIME, &one, sizeof one, 0);
  word = 0640;
  set_at("the mode of an immutable file", "file", ATTR_CMN_ACCESSMASK, &word, 4, 0);
  times("the immutable file after those", "file", 0);
  struct {
    struct timespec modification;
    uint32_t flags;
  } __attribute__((packed)) mutable_again = {{1700000996, 0}, 0};
  set_at("a time and no flags, of an immutable file", "file", ATTR_CMN_MODTIME | ATTR_CMN_FLAGS, &mutable_again,
         sizeof mutable_again, 0);
  fchflags(fd, 0);
  times("the file after a time and no flags", "file", 0);

  // The lookup's options.
  one.tv_sec = 1700001100;
  set_at("the link itself", "link", ATTR_CMN_MODTIME, &one, sizeof one, FSOPT_NOFOLLOW);
  link_time("the link after its own time");
  times("the file after the link's own time", "file", 0);
#ifdef FSOPT_NOFOLLOW_ANY
  set_at("no link anywhere, and none", "sub/inner", ATTR_CMN_MODTIME, &one, sizeof one, FSOPT_NOFOLLOW_ANY);
  set_at("no link anywhere, a link on the way", "sublink/inner", ATTR_CMN_MODTIME, &one, sizeof one, FSOPT_NOFOLLOW_ANY);
  one.tv_sec = 1700001200;
  set_at("no link anywhere, a link at the end", "link", ATTR_CMN_MODTIME, &one, sizeof one, FSOPT_NOFOLLOW_ANY);
  link_time("the link after no link anywhere");
  times("the file after no link anywhere", "file", 0);
#endif
#ifdef FSOPT_RESOLVE_BENEATH
  char up[PATH_MAX];
  snprintf(up, sizeof up, "../%s/file", strrchr(dir, '/') + 1);
  set_at("beneath, and below", "sub/inner", ATTR_CMN_MODTIME, &one, sizeof one, FSOPT_RESOLVE_BENEATH);
  set_at("beneath, up and down inside", "sub/../file", ATTR_CMN_MODTIME, &one, sizeof one, FSOPT_RESOLVE_BENEATH);
  set_at("beneath, through a link inside", "sublink/inner", ATTR_CMN_MODTIME, &one, sizeof one, FSOPT_RESOLVE_BENEATH);
  set_at("beneath, out and back", up, ATTR_CMN_MODTIME, &one, sizeof one, FSOPT_RESOLVE_BENEATH);
  set_at("beneath, the directory above", "..", ATTR_CMN_MODTIME, &one, sizeof one, FSOPT_RESOLVE_BENEATH);
  snprintf(up, sizeof up, "%s/file", dir);
  set_at("beneath, from the root", up, ATTR_CMN_MODTIME, &one, sizeof one, FSOPT_RESOLVE_BENEATH);
#endif

  close(fd);
  unlinkat(g_dir, "sub/inner", 0);
  unlinkat(g_dir, "sublink", 0);
  unlinkat(g_dir, "sub", AT_REMOVEDIR);
  unlinkat(g_dir, "link", 0);
  unlinkat(g_dir, "file", 0);
  close(g_dir);
  rmdir(dir);
  ABI_END();
  return 0;
}
