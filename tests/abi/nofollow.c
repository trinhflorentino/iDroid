// SPDX-License-Identifier: GPL-3.0-or-later

// "/.nofollow/" prefix and getattrlist(FSOPT_NOFOLLOW_ANY): the prefix forbids traversing
// any symbolic link (ELOOP for intermediate links, and for a final link on calls that
// follow it) without altering non-link behavior (access X_OK on a 0644 file, truncate on a
// directory -> EISDIR) or calls that operate on a final link itself (lstat, O_SYMLINK,
// FSOPT_NOFOLLOW).
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "abi.h"

static void rec_err(const char* key, int r) {
  REC(key, "r=%d errno=%d", r, r ? errno : 0);
}

int main(void) {
  if (geteuid() == 0 && (setgid(501) != 0 || setuid(501) != 0)) return 1;

  // Resolve the temp directory through realpath so no symlink (/tmp -> /private/tmp on
  // macOS, /tmp -> /private/var/tmp on iOS) precedes the test paths under "/.nofollow/".
  char raw_dir[] = "/tmp/abi-nofollow-XXXXXX";
  if (!mkdtemp(raw_dir)) return 1;
  char dir[PATH_MAX];
  if (!realpath(raw_dir, dir)) return 1;

  char reg[PATH_MAX], ro[PATH_MAX], sub[PATH_MAX], subfile[PATH_MAX], lnk[PATH_MAX], lnkdir[PATH_MAX];
  snprintf(reg, sizeof reg, "%s/reg", dir);
  snprintf(ro, sizeof ro, "%s/ro", dir);
  snprintf(sub, sizeof sub, "%s/sub", dir);
  snprintf(subfile, sizeof subfile, "%s/sub/inner", dir);
  snprintf(lnk, sizeof lnk, "%s/lnk", dir);
  snprintf(lnkdir, sizeof lnkdir, "%s/lnkdir", dir);

  int fd = open(reg, O_CREAT | O_RDWR, 0644);
  if (fd < 0) return 1;
  close(fd);
  if (chflags(reg, UF_HIDDEN) != 0) return 1;
  fd = open(ro, O_CREAT | O_RDWR, 0644);
  if (fd < 0) return 1;
  close(fd);
  if (chmod(ro, 0444) != 0) return 1;
  if (mkdir(sub, 0755) != 0) return 1;
  fd = open(subfile, O_CREAT | O_RDWR, 0644);
  if (fd < 0) return 1;
  close(fd);
  // Relative symlinks so host lgetxattr vs getxattr resolves the target when following.
  if (symlink("reg", lnk) != 0 || symlink("sub", lnkdir) != 0) return 1;

  char nf_reg[PATH_MAX], nf_ro[PATH_MAX], nf_sub[PATH_MAX], nf_lnk[PATH_MAX], nf_mid[PATH_MAX], mid[PATH_MAX];
  char nf_lnkdir_slash[PATH_MAX], lnkdir_slash[PATH_MAX], reg_slash[PATH_MAX];
  snprintf(nf_reg, sizeof nf_reg, "/.nofollow%s", reg);
  snprintf(nf_ro, sizeof nf_ro, "/.nofollow%s", ro);
  snprintf(nf_sub, sizeof nf_sub, "/.nofollow%s", sub);
  snprintf(nf_lnk, sizeof nf_lnk, "/.nofollow%s", lnk);
  snprintf(nf_mid, sizeof nf_mid, "/.nofollow%s/inner", lnkdir);
  snprintf(mid, sizeof mid, "%s/inner", lnkdir);
  snprintf(nf_lnkdir_slash, sizeof nf_lnkdir_slash, "/.nofollow%s/", lnkdir);
  snprintf(lnkdir_slash, sizeof lnkdir_slash, "%s/", lnkdir);
  snprintf(reg_slash, sizeof reg_slash, "%s/", reg);

  struct stat st;
  errno = 0;
  rec_err("stat bare prefix", stat("/.nofollow/", &st));
  errno = 0;
  rec_err("stat reg", stat(nf_reg, &st));
  errno = 0;
  rec_err("stat final link", stat(nf_lnk, &st));
  errno = 0;
  int r = lstat(nf_lnk, &st);
  REC("lstat final link", "r=%d errno=%d islnk=%d", r, r ? errno : 0, r == 0 && S_ISLNK(st.st_mode));
  errno = 0;
  rec_err("stat intermediate link", stat(nf_mid, &st));
  errno = 0;
  rec_err("lstat intermediate link", lstat(nf_mid, &st));

  errno = 0;
  fd = open(nf_reg, O_RDONLY);
  REC("open reg", "ok=%d errno=%d", fd >= 0, fd < 0 ? errno : 0);
  if (fd >= 0) close(fd);
  errno = 0;
  fd = open(nf_lnk, O_RDONLY);
  REC("open final link", "ok=%d errno=%d", fd >= 0, fd < 0 ? errno : 0);
  if (fd >= 0) close(fd);
  errno = 0;
  fd = open(nf_lnk, O_RDONLY | O_NOFOLLOW);
  REC("open final link O_NOFOLLOW", "ok=%d errno=%d", fd >= 0, fd < 0 ? errno : 0);
  if (fd >= 0) close(fd);
  errno = 0;
  fd = open(nf_lnk, O_RDONLY | O_SYMLINK);
  int islnk = 0;
  if (fd >= 0) {
    struct stat fst;
    if (fstat(fd, &fst) == 0) islnk = S_ISLNK(fst.st_mode);
    close(fd);
  }
  REC("open final link O_SYMLINK", "ok=%d errno=%d islnk=%d", fd >= 0, fd < 0 ? errno : 0, islnk);

  errno = 0;
  rec_err("access reg R_OK", access(nf_reg, R_OK));
  errno = 0;
  rec_err("access reg X_OK", access(nf_reg, X_OK));
  errno = 0;
  rec_err("access ro R_OK", access(ro, R_OK));
  errno = 0;
  rec_err("access ro W_OK", access(ro, W_OK));
  errno = 0;
  rec_err("access prefix ro R_OK", access(nf_ro, R_OK));
  errno = 0;
  rec_err("access prefix ro W_OK", access(nf_ro, W_OK));
  errno = 0;
  rec_err("faccessat prefix ro W_OK AT_EACCESS", faccessat(AT_FDCWD, nf_ro, W_OK, AT_EACCESS));
  errno = 0;
  rec_err("access final link F_OK", access(nf_lnk, F_OK));

  errno = 0;
  rec_err("chmod final link", chmod(nf_lnk, 0644));
  errno = 0;
  rec_err("utimes final link", utimes(nf_lnk, NULL));
  errno = 0;
  rec_err("truncate reg", truncate(nf_reg, 0));
  errno = 0;
  rec_err("truncate dir", truncate(nf_sub, 0));
  errno = 0;
  rec_err("truncate final link", truncate(nf_lnk, 0));

  char xbuf[16];
  errno = 0;
  rec_err("getxattr final link", (int)getxattr(nf_lnk, "com.example.none", xbuf, sizeof xbuf, 0, 0));

  struct attrlist al = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_OBJTYPE | ATTR_CMN_FLAGS};
  struct {
    uint32_t len;
    fsobj_type_t type;
    uint32_t flags;
  } abuf;
  errno = 0;
  rec_err("getattrlist prefix final link", getattrlist(nf_lnk, &al, &abuf, sizeof abuf, 0));
  errno = 0;
  r = getattrlist(lnk, &al, &abuf, sizeof abuf, 0);
  REC("getattrlist link follow", "r=%d errno=%d type=%u flags=%#x", r, r ? errno : 0,
      r == 0 ? (unsigned)abuf.type : 0u, r == 0 ? abuf.flags : 0u);
  errno = 0;
  r = getattrlist(nf_lnk, &al, &abuf, sizeof abuf, FSOPT_NOFOLLOW);
  REC("getattrlist prefix final link NOFOLLOW", "r=%d errno=%d type=%u flags=%#x", r, r ? errno : 0,
      r == 0 ? (unsigned)abuf.type : 0u, r == 0 ? abuf.flags : 0u);
  errno = 0;
  r = getattrlist(reg, &al, &abuf, sizeof abuf, FSOPT_NOFOLLOW_ANY);
  REC("getattrlist reg NOFOLLOW_ANY", "r=%d errno=%d type=%u flags=%#x", r, r ? errno : 0,
      r == 0 ? (unsigned)abuf.type : 0u, r == 0 ? abuf.flags : 0u);
  errno = 0;
  r = getattrlist(lnk, &al, &abuf, sizeof abuf, FSOPT_NOFOLLOW_ANY);
  REC("getattrlist final link NOFOLLOW_ANY", "r=%d errno=%d type=%u flags=%#x", r, r ? errno : 0,
      r == 0 ? (unsigned)abuf.type : 0u, r == 0 ? abuf.flags : 0u);
  errno = 0;
  rec_err("getattrlist intermediate link NOFOLLOW_ANY", getattrlist(mid, &al, &abuf, sizeof abuf, FSOPT_NOFOLLOW_ANY));
  errno = 0;
  rec_err("getattrlist prefix dir link slash", getattrlist(nf_lnkdir_slash, &al, &abuf, sizeof abuf, 0));
  errno = 0;
  rec_err("getattrlist prefix dir link slash NOFOLLOW",
          getattrlist(nf_lnkdir_slash, &al, &abuf, sizeof abuf, FSOPT_NOFOLLOW));
  errno = 0;
  rec_err("getattrlist prefix dir link slash NOFOLLOW_ANY",
          getattrlist(nf_lnkdir_slash, &al, &abuf, sizeof abuf, FSOPT_NOFOLLOW_ANY));
  errno = 0;
  r = getattrlist(lnkdir_slash, &al, &abuf, sizeof abuf, FSOPT_NOFOLLOW);
  REC("getattrlist dir link slash NOFOLLOW", "r=%d errno=%d type=%u", r, r ? errno : 0,
      r == 0 ? (unsigned)abuf.type : 0u);
  errno = 0;
  rec_err("getattrlist dir link slash NOFOLLOW_ANY",
          getattrlist(lnkdir_slash, &al, &abuf, sizeof abuf, FSOPT_NOFOLLOW_ANY));
  errno = 0;
  rec_err("getattrlist reg slash", getattrlist(reg_slash, &al, &abuf, sizeof abuf, 0));

  struct attrlist empty = {.bitmapcount = ATTR_BIT_MAP_COUNT};
  errno = 0;
  rec_err("setattrlist prefix final link", setattrlist(nf_lnk, &empty, NULL, 0, 0));
  errno = 0;
  rec_err("setattrlist prefix final link NOFOLLOW", setattrlist(nf_lnk, &empty, NULL, 0, FSOPT_NOFOLLOW));

  chflags(reg, 0);
  chmod(ro, 0644);
  unlink(lnk);
  unlink(lnkdir);
  unlink(subfile);
  unlink(ro);
  unlink(reg);
  rmdir(sub);
  rmdir(dir);

  ABI_END();
  return 0;
}
