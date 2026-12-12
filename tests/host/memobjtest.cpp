// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of memobj remote mappings (kernel/memobj.cpp):
//  1. Partial deallocation (prefix, suffix, interior hole, and table-full fallback) of a
//     pending remote mapping preserves surviving pages and their backing offsets.
//  2. Concurrent first access after a peer thread finishes realization and frees the pending
//     slot retries once cleanly, while genuine protection faults still return false.
//  3. Unmapping a realized mapping invalidates completed-retry state immediately.
//   scripts/test-host.sh
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "../../kernel/ipc.h"
#include "../../kernel/log.h"
#include "../../kernel/memobj.h"
#include "../../kernel/path.h"
#include "../../kernel/proc.h"
#include "../../kernel/shm.h"
#include "../../kernel/vm.h"

namespace idroid {

uint32_t g_log_mask = 0;

void logf(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
}

[[noreturn]] void fatal(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
  abort();
}

namespace path {
static char g_shm_dir[256];
const char* shm_dir() { return g_shm_dir; }
}  // namespace path

namespace proc {
int host_pids(int32_t* out, int cap) {
  if (cap <= 0) return 0;
  out[0] = static_cast<int32_t>(getpid());
  return 1;
}
}  // namespace proc

namespace ipc {
static std::atomic<int> g_self_task{1};
static uint64_t g_port_entry[1024];
static std::atomic<uint32_t> g_next_port{1};

int current_task() { return g_self_task.load(std::memory_order_relaxed); }
int32_t pid_of_task(int task) { return task > 0 ? static_cast<int32_t>(getpid()) : -1; }

uint32_t kobject_port(mig::Kobj kind, uint64_t data) {
  (void)kind;
  uint32_t p = g_next_port.fetch_add(1, std::memory_order_relaxed);
  if (p < 1024) g_port_entry[p] = data;
  return p;
}

mig::Kobj kobject_of(uint32_t name, uint64_t* data) {
  if (name == 0 || name >= 1024 || g_port_entry[name] == 0) return mig::Kobj::kNone;
  if (data) *data = g_port_entry[name];
  return mig::Kobj::kMemEntry;
}

int port_deallocate(uint32_t name) {
  if (name > 0 && name < 1024 && g_port_entry[name]) {
    uint64_t idx = g_port_entry[name];
    g_port_entry[name] = 0;
    memobj::port_gone(idx);
  }
  return 0;
}
}  // namespace ipc

namespace vm {
bool is_free(uint64_t, uint64_t) { return true; }
bool make_shareable(uint64_t, uint64_t, int) { return false; }
int map_anon(uint64_t*, uint64_t, uint64_t, uint32_t, int) { return 3; }
void mark(uint64_t, uint64_t, bool) {}
void note_ro_cache_write(uint64_t, uint64_t) {}
void release(uint64_t addr, uint64_t len) {
  len = round_up(len);
  memobj::on_unmap(addr, len);
  mmap(reinterpret_cast<void*>(addr), len, PROT_NONE,
       MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED, -1, 0);
}
bool share_at(uint64_t, uint64_t, uint64_t) { return false; }
bool write_held(uint64_t) { return false; }
}  // namespace vm

}  // namespace idroid

using namespace idroid;

static int g_pass = 0;
static int g_fail = 0;

static void check(bool ok, const char* msg) {
  if (ok) {
    ++g_pass;
    printf("ok %s\n", msg);
  } else {
    ++g_fail;
    fprintf(stderr, "FAIL %s\n", msg);
  }
}

static uint32_t make_4page_entry(uint8_t base_tag, uint64_t* entry_id_out) {
  const uint64_t len = 4 * vm::kPage;
  void* src = mmap(reinterpret_cast<void*>(0x400000000ull), len, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
  if (src == MAP_FAILED) fatal("mmap src failed");
  uint8_t* p = static_cast<uint8_t*>(src);
  for (int pg = 0; pg < 4; ++pg) {
    uint8_t tag = static_cast<uint8_t>(base_tag + pg);
    memset(p + pg * vm::kPage, tag, vm::kPage);
  }
  uint64_t sz = len;
  uint32_t port = 0;
  int kr = memobj::make_entry(&sz, reinterpret_cast<uint64_t>(src),
                              PROT_READ | PROT_WRITE | 0x200000u /*VM_COPY*/, 0, &port);
  vm::release(reinterpret_cast<uint64_t>(src), len);
  if (kr != 0) fatal("make_entry failed: %d", kr);
  uint64_t eid = 0;
  if (ipc::kobject_of(port, &eid) != mig::Kobj::kMemEntry) fatal("bad entry port");
  *entry_id_out = eid;
  return port;
}

static uint64_t map_remote_4page(int task, uint64_t eid, int prot) {
  uint64_t addr = 0;
  int kr = memobj::map_entry_remote(task, eid, &addr, 4 * vm::kPage, 0, 0, 0, true, prot);
  if (kr != 0) fatal("map_entry_remote failed: %d", kr);
  return addr;
}

static void unmap_backing(uint64_t addr, uint64_t len) {
  vm::release(addr, len);
}

static thread_local sigjmp_buf g_jmp;
static thread_local volatile sig_atomic_t g_jmp_armed = 0;

static void segv_handler(int, siginfo_t* si, void*) {
  uint64_t fault = reinterpret_cast<uint64_t>(si->si_addr);
  if (memobj::on_remote_fault(fault)) return;
  if (g_jmp_armed) {
    g_jmp_armed = 0;
    siglongjmp(g_jmp, 1);
  }
  _exit(99);
}

struct PeerRetryArgs {
  uint64_t addr;
  bool first_retry;
  bool second_retry;
};

static void* peer_retry_thread(void* arg) {
  auto* a = static_cast<PeerRetryArgs*>(arg);
  a->first_retry = memobj::on_remote_fault(a->addr);
  a->second_retry = memobj::on_remote_fault(a->addr);
  return nullptr;
}

struct RaceArgs {
  uint64_t addr;
  uint8_t expect;
  std::atomic<int>* ready;
  std::atomic<bool>* go;
  bool ok;
};

static void* race_reader_thread(void* arg) {
  auto* a = static_cast<RaceArgs*>(arg);
  a->ready->fetch_add(1, std::memory_order_release);
  while (!a->go->load(std::memory_order_acquire)) {}
  uint8_t v = *reinterpret_cast<const volatile uint8_t*>(a->addr);
  a->ok = (v == a->expect);
  return nullptr;
}

static void cleanup_dir(const char* dir) {
  DIR* d = opendir(dir);
  if (!d) return;
  struct dirent* de;
  while ((de = readdir(d)) != nullptr) {
    if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
    char p[512];
    snprintf(p, sizeof p, "%s/%s", dir, de->d_name);
    unlink(p);
  }
  closedir(d);
  rmdir(dir);
}

int main() {
  const char* base = getenv("TMPDIR");
  if (!base || !*base) base = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
  snprintf(path::g_shm_dir, sizeof path::g_shm_dir, "%s/memobjtest.%d", base, getpid());
  if (mkdir(path::g_shm_dir, 0700) != 0) fatal("mkdir %s failed", path::g_shm_dir);

  // Reserve a portion of the remote VA window as PROT_NONE so MAP_FIXED is safe on any host.
  void* res = mmap(reinterpret_cast<void*>(0x410000000ull), 64ull << 20, PROT_NONE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED, -1, 0);
  if (res == MAP_FAILED) fatal("reserve remote window failed");

  shm::init();
  memobj::init();

  struct sigaction sa {};
  sa.sa_sigaction = segv_handler;
  sa.sa_flags = SA_SIGINFO;
  sigaction(SIGSEGV, &sa, nullptr);

  // 1. Prefix partial deallocation: unmap page 0 of [0..4), keep pages [1..4).
  {
    uint64_t eid = 0;
    uint32_t port = make_4page_entry(0x10, &eid);
    uint64_t va = map_remote_4page(1, eid, PROT_READ);
    unmap_backing(va, vm::kPage);
    check(!memobj::on_remote_fault(va), "prefix unmap: page 0 is unmapped");
    check(memobj::on_remote_fault(va + vm::kPage), "prefix unmap: page 1 faults in");
    const auto* p = reinterpret_cast<const uint8_t*>(va);
    check(p[vm::kPage] == 0x11 && p[2 * vm::kPage] == 0x12 && p[3 * vm::kPage] == 0x13,
          "prefix unmap: surviving pages preserve exact backing offsets");
    unmap_backing(va + vm::kPage, 3 * vm::kPage);
    ipc::port_deallocate(port);
  }

  // 2. Suffix partial deallocation: unmap page 3 of [0..4), keep pages [0..3).
  {
    uint64_t eid = 0;
    uint32_t port = make_4page_entry(0x20, &eid);
    uint64_t va = map_remote_4page(1, eid, PROT_READ);
    unmap_backing(va + 3 * vm::kPage, vm::kPage);
    check(!memobj::on_remote_fault(va + 3 * vm::kPage), "suffix unmap: page 3 is unmapped");
    check(memobj::on_remote_fault(va), "suffix unmap: page 0 faults in");
    const auto* p = reinterpret_cast<const uint8_t*>(va);
    check(p[0] == 0x20 && p[vm::kPage] == 0x21 && p[2 * vm::kPage] == 0x22,
          "suffix unmap: surviving pages preserve exact backing offsets");
    unmap_backing(va, 3 * vm::kPage);
    ipc::port_deallocate(port);
  }

  // 3. Interior hole deallocation: unmap page 1 of [0..4), split into [0..1) and [2..4).
  {
    uint64_t eid = 0;
    uint32_t port = make_4page_entry(0x30, &eid);
    uint64_t va = map_remote_4page(1, eid, PROT_READ);
    unmap_backing(va + vm::kPage, vm::kPage);
    check(!memobj::on_remote_fault(va + vm::kPage), "hole unmap: hole page 1 is unmapped");
    check(memobj::on_remote_fault(va), "hole unmap: left page 0 faults in");
    check(memobj::on_remote_fault(va + 2 * vm::kPage), "hole unmap: right pages 2..3 fault in");
    const auto* p = reinterpret_cast<const uint8_t*>(va);
    check(p[0] == 0x30 && p[2 * vm::kPage] == 0x32 && p[3 * vm::kPage] == 0x33,
          "hole unmap: both split halves preserve exact backing offsets");
    unmap_backing(va, vm::kPage);
    unmap_backing(va + 2 * vm::kPage, 2 * vm::kPage);
    ipc::port_deallocate(port);
  }

  // 4. Interior hole when all 512 pending slots are full: realizes mapping before unmap.
  {
    uint64_t eid = 0;
    uint32_t port = make_4page_entry(0x40, &eid);
    uint64_t va = map_remote_4page(1, eid, PROT_READ);
    int filled = 0;
    for (;;) {
      uint64_t dummy_va = 0;
      int kr = memobj::map_entry_remote(2, eid, &dummy_va, vm::kPage, 0, 0, 0, true, PROT_READ);
      if (kr != 0) break;
      ++filled;
    }
    check(filled == 511, "table-full setup fills remaining 511 pending slots");
    unmap_backing(va + vm::kPage, vm::kPage);
    const auto* p = reinterpret_cast<const uint8_t*>(va);
    check(p[0] == 0x40 && p[2 * vm::kPage] == 0x42 && p[3 * vm::kPage] == 0x43,
          "table-full hole fallback: surviving halves mapped at exact offsets");
    check(!memobj::on_remote_fault(va + vm::kPage),
          "table-full hole fallback: hole page 1 is unmapped and invalidated");
    unmap_backing(va, vm::kPage);
    unmap_backing(va + 2 * vm::kPage, 2 * vm::kPage);
    memobj::task_gone(2);
    ipc::port_deallocate(port);
  }

  // 5. Completed-mapping single retry for late peer fault, followed by genuine fault rejection.
  {
    uint64_t eid = 0;
    uint32_t port = make_4page_entry(0x50, &eid);
    uint64_t va = map_remote_4page(1, eid, PROT_READ);
    check(memobj::on_remote_fault(va), "first thread realizes PROT_READ mapping");
    PeerRetryArgs pa{va, false, true};
    pthread_t th;
    pthread_create(&th, nullptr, peer_retry_thread, &pa);
    pthread_join(th, nullptr);
    check(pa.first_retry, "late peer thread gets single retry after slot cleared");
    check(!pa.second_retry, "second fault on same page+generation rejected (genuine fault)");

    // Real SIGSEGV write to PROT_READ realized mapping must deliver a fault (not loop).
    g_jmp_armed = 1;
    bool caught_prot_fault = false;
    if (sigsetjmp(g_jmp, 1) == 0) {
      *reinterpret_cast<volatile uint8_t*>(va) = 0xFF;
    } else {
      caught_prot_fault = true;
    }
    g_jmp_armed = 0;
    check(caught_prot_fault, "write to PROT_READ realized remote mapping delivers SIGSEGV");

    // 6. After unmap, a fresh thread gets no retry on the unmapped address.
    unmap_backing(va, 4 * vm::kPage);
    PeerRetryArgs pa2{va, true, true};
    pthread_create(&th, nullptr, peer_retry_thread, &pa2);
    pthread_join(th, nullptr);
    check(!pa2.first_retry, "unmap invalidates completed-retry state");
    ipc::port_deallocate(port);
  }

  // 7. Real multi-threaded SIGSEGV first-access race across 32 iterations.
  {
    bool all_ok = true;
    for (int iter = 0; iter < 32; ++iter) {
      uint64_t eid = 0;
      uint8_t tag = static_cast<uint8_t>(0x60 + (iter & 0x3f));
      uint32_t port = make_4page_entry(tag, &eid);
      uint64_t va = map_remote_4page(1, eid, PROT_READ);
      std::atomic<int> ready{0};
      std::atomic<bool> go{false};
      RaceArgs a1{va, tag, &ready, &go, false};
      RaceArgs a2{va + 2 * vm::kPage, static_cast<uint8_t>(tag + 2), &ready, &go, false};
      pthread_t t1, t2;
      pthread_create(&t1, nullptr, race_reader_thread, &a1);
      pthread_create(&t2, nullptr, race_reader_thread, &a2);
      while (ready.load(std::memory_order_acquire) < 2) {}
      go.store(true, std::memory_order_release);
      pthread_join(t1, nullptr);
      pthread_join(t2, nullptr);
      if (!a1.ok || !a2.ok) all_ok = false;
      unmap_backing(va, 4 * vm::kPage);
      ipc::port_deallocate(port);
    }
    check(all_ok, "32x concurrent two-thread SIGSEGV first-access race succeeded");
  }

  // 8. Concurrent first accesses to distinct remote mappings (4 threads x 32 iterations):
  //    unrelated busy slots earlier in the table must not block or abort a later matching slot.
  {
    bool all_ok = true;
    for (int iter = 0; iter < 32; ++iter) {
      constexpr int kN = 4;
      uint32_t ports[kN];
      uint64_t vas[kN];
      uint8_t tags[kN];
      for (int k = 0; k < kN; ++k) {
        uint64_t eid = 0;
        tags[k] = static_cast<uint8_t>(0x80 + ((iter * kN + k) & 0x7f));
        ports[k] = make_4page_entry(tags[k], &eid);
        vas[k] = map_remote_4page(1, eid, PROT_READ);
      }
      std::atomic<int> ready{0};
      std::atomic<bool> go{false};
      RaceArgs args[kN];
      pthread_t ths[kN];
      for (int k = 0; k < kN; ++k) {
        args[k] = {vas[k] + static_cast<uint64_t>(k) * vm::kPage,
                   static_cast<uint8_t>(tags[k] + k), &ready, &go, false};
        pthread_create(&ths[k], nullptr, race_reader_thread, &args[k]);
      }
      while (ready.load(std::memory_order_acquire) < kN) {}
      go.store(true, std::memory_order_release);
      for (int k = 0; k < kN; ++k) {
        pthread_join(ths[k], nullptr);
        if (!args[k].ok) all_ok = false;
        unmap_backing(vas[k], 4 * vm::kPage);
        ipc::port_deallocate(ports[k]);
      }
    }
    check(all_ok, "32x concurrent 4-thread SIGSEGV first access on distinct remote mappings");
  }

  cleanup_dir(path::g_shm_dir);
  printf("memobjtest: %d passed, %d failed\n", g_pass, g_fail);
  return g_fail ? 1 : 0;
}
