// SPDX-License-Identifier: GPL-3.0-or-later

#include "sigstat.h"

#include <time.h>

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

// Sites, by open addressing on the pc. A site keeps its slot for the life of the process;
// its count restarts each second. A site that finds the table full is counted in its kind
// alone.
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
  uint32_t counts[kSlots];
  for (unsigned i = 0; i < kSlots; ++i) counts[i] = g_sites[i].count.exchange(0, std::memory_order_relaxed);
  const uint64_t cache = loader::g_cache.base, cache_end = cache + loader::g_cache.size;
  for (int shown = 0; shown < 12; ++shown) {
    unsigned best = kSlots;
    for (unsigned i = 0; i < kSlots; ++i)
      if (counts[i] && (best == kSlots || counts[i] > counts[best])) best = i;
    if (best == kSlots) break;
    const Site& s = g_sites[best];
    const uint64_t pc = s.pc.load(std::memory_order_relaxed);
    if (n >= static_cast<int>(sizeof line)) break;
    if (cache && pc >= cache && pc < cache_end)
      n += snprintf(line + n, sizeof line - n, "; %s %#llx (cache+%#llx) %08x x%u",
                    kind_name(s.kind.load(std::memory_order_relaxed)), static_cast<unsigned long long>(pc),
                    static_cast<unsigned long long>(pc - cache), s.insn.load(std::memory_order_relaxed),
                    counts[best]);
    else
      n += snprintf(line + n, sizeof line - n, "; %s %#llx %08x x%u",
                    kind_name(s.kind.load(std::memory_order_relaxed)), static_cast<unsigned long long>(pc),
                    s.insn.load(std::memory_order_relaxed), counts[best]);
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
