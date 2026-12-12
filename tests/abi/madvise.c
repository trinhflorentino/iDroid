// SPDX-License-Identifier: GPL-3.0-or-later

// madvise(MADV_ZERO): which pages read as zeroes afterwards, and what it answers, and leaves
// alone, where a page cannot be written, is a file's, or is a copy's that is still shared with
// what it was copied from. WebKit's allocators ask whether the kernel knows this advice by
// giving it for a page they mapped PROT_NONE.
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "abi.h"

// The iOS SDK's mach_vm.h declares nothing.
extern kern_return_t mach_vm_copy(vm_map_t task, uint64_t source, uint64_t size, uint64_t dest);
extern kern_return_t mach_vm_remap(vm_map_t task, uint64_t* target, uint64_t size, uint64_t mask, int flags,
                                   vm_map_t source_task, uint64_t source, boolean_t copy, vm_prot_t* cur,
                                   vm_prot_t* max, vm_inherit_t inheritance);

static size_t page;

static char* map(size_t pages, int flags) {
  return mmap(NULL, pages * page, PROT_READ | PROT_WRITE, MAP_ANON | flags, -1, 0);
}

// Pages with something in them whose first byte is a zero: one byte does not say that a page
// is clear.
static void fill(char* m, size_t pages) {
  for (size_t i = 0; i < pages; ++i) {
    memset(m + i * page, 5, page);
    m[i * page] = 0;
  }
}

// What is in each page: 0 all zeroes, 5 what fill() put there, ? neither; - not readable.
static const char* look(const char* m, size_t pages, const char* unreadable) {
  static char s[16];
  for (size_t i = 0; i < pages; ++i) {
    size_t fives = 0, zeroes = 0;
    if (unreadable && unreadable[i] == '-') {
      s[i] = '-';
      continue;
    }
    for (size_t k = 0; k < page; ++k) {
      fives += m[i * page + k] == 5;
      zeroes += m[i * page + k] == 0;
    }
    s[i] = zeroes == page ? '0' : fives == page - 1 ? '5' : '?';
  }
  s[pages] = 0;
  return s;
}

// How many of the first pages are all as look() says.
static size_t run(const char* m, size_t pages, char what) {
  size_t n = 0;
  while (n < pages && look(m + n * page, 1, NULL)[0] == what) ++n;
  return n;
}

// A file of `bytes`, its pages as fill() leaves them, and how many of those bytes are still there.
static int file_of(size_t bytes) {
  char name[] = "/tmp/idroid-abi-madvise.XXXXXX";
  int fd = mkstemp(name);
  unlink(name);
  char* b = malloc(page);
  memset(b, 5, page);
  b[0] = 0;
  for (size_t at = 0; at < bytes; at += page) pwrite(fd, b, bytes - at < page ? bytes - at : page, (off_t)at);
  free(b);
  return fd;
}

static size_t kept(int fd, size_t bytes) {
  char* b = calloc(1, bytes);
  size_t n = 0;
  if (pread(fd, b, bytes, 0) == (ssize_t)bytes)
    for (size_t i = 0; i < bytes; ++i) n += b[i] == 5;
  free(b);
  return n;
}

#define ZERO(key, addr, len, m, pages, unreadable)                                   \
  do {                                                                               \
    errno = 0;                                                                       \
    int r_ = madvise(addr, len, MADV_ZERO);                                          \
    int e_ = r_ ? errno : 0;                                                         \
    REC(key, "r=%d errno=%d pages %s", r_, e_, look(m, pages, unreadable));          \
  } while (0)

int main(void) {
  page = (size_t)getpagesize();

  // Memory that can be written.
  char* m = map(4, MAP_PRIVATE);
  ZERO("never touched", m, 4 * page, m, 4, NULL);
  fill(m, 4);
  ZERO("two pages of four", m + page, 2 * page, m, 4, NULL);
  fill(m, 4);
  ZERO("no length", m, 0, m, 4, NULL);
  ZERO("a hundred bytes", m, 100, m, 4, NULL);
  fill(m, 4);
  ZERO("a page from a hundred bytes in", m + 100, page, m, 4, NULL);
  fill(m, 4);
  ZERO("a page from 4096 bytes in", m + 4096, page, m, 4, NULL);
  m[3 * page + 1] = 1;
  REC("a byte written after", "%d", m[3 * page + 1]);

  // A page that cannot be: what WebKit asks first.
  char* none = map(1, MAP_PRIVATE);
  mprotect(none, page, PROT_NONE);
  errno = 0;
  int r = madvise(none, page, MADV_ZERO);
  REC("no access, never touched", "r=%d errno=%d", r, r ? errno : 0);
  fill(m, 4);
  mprotect(m, 4 * page, PROT_NONE);
  errno = 0;
  r = madvise(m, 4 * page, MADV_ZERO);
  int e = r ? errno : 0;
  mprotect(m, 4 * page, PROT_READ | PROT_WRITE);
  REC("no access", "r=%d errno=%d pages %s", r, e, look(m, 4, NULL));
  fill(m, 4);
  mprotect(m, 4 * page, PROT_READ);
  ZERO("read only", m, 4 * page, m, 4, NULL);
  mprotect(m, 4 * page, PROT_WRITE);
  errno = 0;
  r = madvise(m, 4 * page, MADV_ZERO);
  e = r ? errno : 0;
  mprotect(m, 4 * page, PROT_READ | PROT_WRITE);
  REC("write only", "r=%d errno=%d pages %s", r, e, look(m, 4, NULL));

  // One such page among others.
  fill(m, 4);
  mprotect(m + 2 * page, page, PROT_READ);
  ZERO("the third of four read only", m, 4 * page, m, 4, NULL);
  mprotect(m + 2 * page, page, PROT_NONE);
  fill(m, 2);
  ZERO("the third of four no access", m, 4 * page, m, 4, "  - ");
  munmap(m + 2 * page, page);
  fill(m, 2);
  ZERO("the third of four unmapped", m, 4 * page, m, 4, "  - ");
  fill(m, 1);
  mprotect(m, page, PROT_READ);
  fill(m + page, 1);
  ZERO("the first of two read only", m, 2 * page, m, 2, NULL);
  errno = 0;
  r = madvise(m + 2 * page, page, MADV_ZERO);
  REC("unmapped", "r=%d errno=%d", r, r ? errno : 0);

  // Memory others see as well: shared, and mapped a second time.
  char* s = map(4, MAP_SHARED);
  fill(s, 4);
  ZERO("shared", s, 3 * page, s, 4, NULL);
  char* w = map(4, MAP_PRIVATE);
  fill(w, 4);
  uint64_t twice = 0;
  vm_prot_t cur, max;
  kern_return_t kr = mach_vm_remap(mach_task_self(), &twice, 4 * page, 0, VM_FLAGS_ANYWHERE, mach_task_self(),
                                   (uint64_t)w, FALSE, &cur, &max, VM_INHERIT_DEFAULT);
  ZERO("mapped twice", w, 3 * page, w, 4, NULL);
  REC("mapped twice, the other mapping", "kr=%d pages %s", kr, kr ? "" : look((char*)twice, 4, NULL));

  shm_unlink("/idroid-abi-madvise");
  int fd = shm_open("/idroid-abi-madvise", O_RDWR | O_CREAT | O_EXCL, 0600);
  shm_unlink("/idroid-abi-madvise");
  ftruncate(fd, (off_t)(2 * page));
  s = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  fill(s, 2);
  ZERO("a shared memory object", s, page, s, 2, NULL);
  close(fd);

  // Many pages, the last but one not writable.
  enum { kMany = 600 };
  char* b = map(kMany, MAP_PRIVATE);
  fill(b, kMany);
  mprotect(b + (kMany - 2) * page, page, PROT_READ);
  errno = 0;
  r = madvise(b, kMany * page, MADV_ZERO);
  e = r ? errno : 0;
  REC("600 pages, the last but one read only", "r=%d errno=%d zeroed %zu", r, e, run(b, kMany, '0'));

  // Files: one shorter than a page (its mapping is not read past the end), and the page after.
  enum { kShort = 4096 };
  fd = file_of(kShort);
  for (int shared = 0; shared < 2; ++shared) {
    char key[64];
    char* f = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, shared ? MAP_SHARED : MAP_PRIVATE, fd, 0);
    const char* how = shared ? "shared" : "private";
    errno = 0;
    r = madvise(f, page, MADV_ZERO);
    e = r ? errno : 0;
    size_t seen = 0;
    for (size_t i = 0; i < kShort; ++i) seen += f[i] == 5;
    snprintf(key, sizeof key, "a short file, %s", how);
    REC(key, "r=%d errno=%d mapping %zu file %zu", r, e, seen, kept(fd, kShort));
    errno = 0;
    r = madvise(f + page, page, MADV_ZERO);
    snprintf(key, sizeof key, "past the file's end, %s", how);
    REC(key, "r=%d errno=%d", r, r ? errno : 0);
    mprotect(f, page, PROT_READ);
    errno = 0;
    r = madvise(f, page, MADV_ZERO);
    snprintf(key, sizeof key, "a short file, %s, read only", how);
    REC(key, "r=%d errno=%d file %zu", r, r ? errno : 0, kept(fd, kShort));
  }
  close(fd);

  // A file's page between two that are not.
  fd = file_of(page);
  char* a = map(3, MAP_PRIVATE);
  fill(a, 3);
  mmap(a + page, page, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, 0);
  ZERO("the second of three a shared file", a, 3 * page, a, 3, NULL);
  mmap(a + page, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, 0);
  fill(a, 2);
  ZERO("the second of three a private file", a, 3 * page, a, 3, NULL);
  REC("the file after both", "%d", kept(fd, page) == page - 1);
  close(fd);

  // Copies: of one page, and one large enough to share its pages until they are written.
  enum { kCopy = 64 };
  char* from = map(kCopy, MAP_PRIVATE);
  char* to = map(kCopy, MAP_PRIVATE);
  fill(from, kCopy);
  kr = mach_vm_copy(mach_task_self(), (uint64_t)from, page, (uint64_t)to);
  ZERO("a copy of one page", to, page, to, 1, NULL);
  kr |= mach_vm_copy(mach_task_self(), (uint64_t)from, kCopy * page, (uint64_t)to);
  REC("copies", "kr=%d", kr);
  errno = 0;
  r = madvise(to, kCopy * page, MADV_ZERO);
  e = r ? errno : 0;
  REC("a copy of 64 pages", "r=%d errno=%d pages left %zu", r, e, run(to, kCopy, '5'));
  errno = 0;
  r = madvise(from, kCopy * page, MADV_ZERO);
  e = r ? errno : 0;
  REC("what it was copied from", "r=%d errno=%d pages left %zu", r, e, run(from, kCopy, '5'));
  fill(to, kCopy);
  errno = 0;
  r = madvise(to, kCopy * page, MADV_ZERO);
  e = r ? errno : 0;
  REC("the copy, written all over", "r=%d errno=%d zeroed %zu", r, e, run(to, kCopy, '0'));
  REC("what it was copied from, after", "pages left %zu", run(from, kCopy, '5'));
  ABI_END();
  return 0;
}
