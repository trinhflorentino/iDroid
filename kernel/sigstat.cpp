// SPDX-License-Identifier: GPL-3.0-or-later

#include "sigstat.h"

#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>

#include "loader.h"
#include "log.h"

namespace idroid {
extern char g_exe_path[1024];
}

namespace idroid::sigstat {
namespace {

// Sites, by open addressing on the pc, emptied each second (and so not left full by the
// program before an exec). A site that finds the table full is counted in its kind alone.
constexpr unsigned kSlots = 1024;
struct Site {
  std::atomic<uint64_t> pc{0};
  std::atomic<uint32_t> insn{0};
  std::atomic<uint8_t> kind{0};
  std::atomic<uint32_t> count{0};
};
Site g_sites[kSlots];
std::atomic<uint32_t> g_kinds[static_cast<unsigned>(Kind::kCount)];
std::atomic<uint64_t> g_next_ms{0};
std::atomic<uint64_t> g_since_ms{0};

uint64_t now_ms() {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000 + static_cast<uint64_t>(ts.tv_nsec) / 1000000;
}

const char* kind_name(unsigned k) {
  switch (static_cast<Kind>(k)) {
    case Kind::kFastSvc: return "fast-svc";
    case Kind::kSigsys: return "sigsys";
    case Kind::kEmulated: return "emulated";
    case Kind::kCow: return "cow";
    case Kind::kHeld: return "held";
    default: return "?";
  }
}

// The shared cache's images, for the log to name the one a site is in: each one's __TEXT
// and the offset of its path. Read once, the first time a site is in the cache.
struct CacheImage {
  uint64_t lo, hi;
  uint32_t path;
};
constexpr unsigned kMaxImages = 8192;
CacheImage g_images[kMaxImages];
int g_nimages = -1;

bool read(uint64_t addr, void* out, size_t n) {
  iovec local = {out, n}, remote = {reinterpret_cast<void*>(addr), n};
  return process_vm_readv(getpid(), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(n);
}

void read_images(uint64_t base) {
  g_nimages = 0;
  uint32_t images[2];  // imagesOffset, imagesCount
  if (!read(base + 0x1c0, images, sizeof images)) return;
  for (uint32_t i = 0; i < images[1] && g_nimages < static_cast<int>(kMaxImages); ++i) {
    struct { uint64_t address, mod_time, inode; uint32_t path_offset, pad; } info;
    uint32_t mh[8];  // mach_header_64: magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds
    if (!read(base + images[0] + i * sizeof info, &info, sizeof info)) return;
    if (!read(info.address, mh, sizeof mh) || mh[0] != 0xfeedfacf) continue;
    for (uint64_t at = info.address + sizeof mh, k = 0; k < mh[4]; ++k) {
      uint8_t cmd[56];  // LC_SEGMENT_64 to its vmsize
      if (!read(at, cmd, sizeof cmd)) break;
      uint32_t type, size;
      memcpy(&type, cmd, 4);
      memcpy(&size, cmd + 4, 4);
      if (size < 8) break;
      if (type == 0x19 && strncmp(reinterpret_cast<const char*>(cmd + 8), "__TEXT", 16) == 0) {
        CacheImage& im = g_images[g_nimages++];
        memcpy(&im.lo, cmd + 24, 8);
        memcpy(&im.hi, cmd + 32, 8);
        im.hi += im.lo;
        im.path = info.path_offset;
        break;
      }
      at += size;
    }
  }
}

// The file name of the cache's image whose __TEXT holds pc, or "".
void image_name(uint64_t base, uint64_t pc, char* out, size_t cap) {
  out[0] = 0;
  if (g_nimages < 0) read_images(base);
  for (int i = 0; i < g_nimages; ++i) {
    if (pc < g_images[i].lo || pc >= g_images[i].hi) continue;
    char path[256] = {};
    for (size_t n = 0; n + 1 < sizeof path; n += 16)  // to the end of the name
      if (!read(base + g_images[i].path + n, path + n, std::min<size_t>(16, sizeof path - 1 - n)) ||
          memchr(path + n, 0, std::min<size_t>(16, sizeof path - 1 - n)))
        break;
    const char* name = strrchr(path, '/');
    snprintf(out, cap, "%s", name ? name + 1 : path);
    return;
  }
}

void report(uint64_t now) {
  const uint64_t since = g_since_ms.exchange(now, std::memory_order_relaxed);
  const char* base = strrchr(g_exe_path, '/');
  base = base ? base + 1 : g_exe_path;
  char line[4096];
  int n = snprintf(line, sizeof line, "signals: %s in %llu ms:", base,
                   static_cast<unsigned long long>(since ? now - since : 0));
  uint32_t kinds[static_cast<unsigned>(Kind::kCount)];
  bool any = false;
  for (unsigned k = 0; k < static_cast<unsigned>(Kind::kCount); ++k) {
    kinds[k] = g_kinds[k].exchange(0, std::memory_order_relaxed);
    if (kinds[k]) any = true;
    if (n < static_cast<int>(sizeof line))
      n += snprintf(line + n, sizeof line - n, " %s %u", kind_name(k), kinds[k]);
  }
  if (!any) return;
  // The busiest sites, each taken once: "kind pc (cache+offset) insn count".
  // Taken out of the table, which is left empty for the next second.
  uint32_t counts[kSlots], insns[kSlots];
  uint64_t pcs[kSlots];
  uint8_t site_kinds[kSlots];
  for (unsigned i = 0; i < kSlots; ++i) {
    Site& s = g_sites[i];
    pcs[i] = s.pc.load(std::memory_order_acquire);
    insns[i] = s.insn.load(std::memory_order_relaxed);
    site_kinds[i] = s.kind.load(std::memory_order_relaxed);
    counts[i] = s.count.exchange(0, std::memory_order_relaxed);
    if (!pcs[i]) counts[i] = 0;  // a count that came in as the site was taken out
    else s.pc.store(0, std::memory_order_release);
  }
  const uint64_t cache = loader::g_cache.base, cache_end = cache + loader::g_cache.size;
  for (int shown = 0; shown < 12; ++shown) {
    unsigned best = kSlots;
    for (unsigned i = 0; i < kSlots; ++i)
      if (counts[i] && (best == kSlots || counts[i] > counts[best])) best = i;
    if (best == kSlots) break;
    const uint64_t pc = pcs[best];
    if (n >= static_cast<int>(sizeof line)) break;
    if (cache && pc >= cache && pc < cache_end) {
      char image[64];
      image_name(cache, pc, image, sizeof image);
      n += snprintf(line + n, sizeof line - n, "; %s %#llx (cache+%#llx %s) %08x x%u", kind_name(site_kinds[best]),
                    static_cast<unsigned long long>(pc), static_cast<unsigned long long>(pc - cache),
                    image[0] ? image : "no image", insns[best], counts[best]);
    } else {
      n += snprintf(line + n, sizeof line - n, "; %s %#llx %08x x%u", kind_name(site_kinds[best]),
                    static_cast<unsigned long long>(pc), insns[best], counts[best]);
    }
    counts[best] = 0;
  }
  logf("%s", line);
}

}  // namespace

void note(Kind kind, uint64_t pc, uint32_t insn) {
  if (!log_on(Log::kSignals)) return;
  g_kinds[static_cast<unsigned>(kind)].fetch_add(1, std::memory_order_relaxed);
  if (kind != Kind::kFastSvc && pc) {
    unsigned i = static_cast<unsigned>((pc >> 2) * 0x9E3779B97F4A7C15ull >> 54) & (kSlots - 1);
    for (unsigned probe = 0; probe < 16; ++probe, i = (i + 1) & (kSlots - 1)) {
      Site& s = g_sites[i];
      uint64_t held = s.pc.load(std::memory_order_acquire);
      if (held == 0) {
        uint64_t expected = 0;
        if (s.pc.compare_exchange_strong(expected, pc, std::memory_order_acq_rel)) {
          s.insn.store(insn, std::memory_order_relaxed);
          s.kind.store(static_cast<uint8_t>(kind), std::memory_order_relaxed);
          held = pc;
        } else {
          held = expected;
        }
      }
      if (held == pc) {
        s.count.fetch_add(1, std::memory_order_relaxed);
        break;
      }
    }
  }
  // Once a second, by whichever thread first sees the second over.
  const uint64_t now = now_ms();
  uint64_t next = g_next_ms.load(std::memory_order_relaxed);
  if (next == 0) {
    g_next_ms.compare_exchange_strong(next, now + 1000, std::memory_order_relaxed);
    g_since_ms.store(now, std::memory_order_relaxed);
    return;
  }
  if (now < next) return;
  if (!g_next_ms.compare_exchange_strong(next, now + 1000, std::memory_order_relaxed)) return;
  report(now);
}

}  // namespace idroid::sigstat
