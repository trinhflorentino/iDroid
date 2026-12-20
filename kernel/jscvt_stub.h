// SPDX-License-Identifier: GPL-3.0-or-later

// Pure ARM64 encoding and stub-tracking helpers for FJCVTZS software stubs.
// Split out of kernel/isa_compat.cpp so tests/host/jscvttest.cpp exercises the exact
// same logic on host and device builds.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace idroid::jscvt_detail {

inline constexpr uint64_t kStubAreaLen = 0x10000;  // routine, then a stub every kStubLen bytes
inline constexpr uint64_t kStubLen = 64;
inline constexpr uint64_t kStubFirst = 0x140;
inline constexpr uint64_t kBranchReach = 0x07800000;  // 120 MiB, short of B's +/-128 MiB limit

inline bool encode_branch(uint64_t from, uint64_t to, uint32_t op, uint32_t* out) {
  const int64_t delta = static_cast<int64_t>(to - from);
  if ((delta & 3) || delta < -(int64_t{1} << 27) || delta >= (int64_t{1} << 27)) return false;
  *out = op | (static_cast<uint32_t>(delta >> 2) & 0x03FFFFFFu);
  return true;
}

inline uint64_t distance(uint64_t a, uint64_t b) { return a > b ? a - b : b - a; }

// Encodes the stub at `stub` that executes `insn` (FJCVTZS Wd, Dn) via the shared `routine`
// and branches back to `site + 4`, preserving SP (past the 128-byte red zone) and every
// register except Wd (zero-extended into Xd) and NZCV/FPSR. Returns word count, or 0 if a
// branch is out of range.
inline int encode_stub(uint64_t stub, uint64_t routine, uint64_t site, uint32_t insn,
                       uint32_t out[16]) {
  const unsigned d = insn & 31, n = (insn >> 5) & 31;
  int k = 0;
  out[k++] = 0xD102C3FFu;              // sub sp, sp, #176: past the red zone (128 bytes)
  out[k++] = 0xA90007E0u;              // stp x0, x1, [sp]
  out[k++] = 0xA9010FE2u;              // stp x2, x3, [sp, #16]
  out[k++] = 0xF90013FEu;              // str x30, [sp, #32]
  out[k++] = 0x9E660000u | (n << 5);   // fmov x0, dN
  if (!encode_branch(stub + 4 * k, routine, 0x94000000u, &out[k])) return 0;  // bl routine
  k++;
  if (d < 4) out[k++] = 0xF90003E0u | (d << 10);   // str x0, [sp, #8 * d]: restored below
  else if (d == 30) out[k++] = 0xF90013E0u;         // str x0, [sp, #32]
  else if (d != 31) out[k++] = 0x2A0003E0u | d;     // mov wD, w0
  out[k++] = 0xA94007E0u;              // ldp x0, x1, [sp]
  out[k++] = 0xA9410FE2u;              // ldp x2, x3, [sp, #16]
  out[k++] = 0xF94013FEu;              // ldr x30, [sp, #32]
  out[k++] = 0x9102C3FFu;              // add sp, sp, #176 (neither touches NZCV)
  if (!encode_branch(stub + 4 * k, site + 4, 0x14000000u, &out[k])) return 0;  // b site + 4
  return k + 1;
}

// Direct-mapped (pc, insn) -> stub cache protected by the caller's stub lock so JIT code
// re-emitted at the same PC with the same FJCVTZS word reuses its existing stub instead of
// consuming a fresh slot in the stub area.
struct StubSiteCache {
  static constexpr size_t kCap = 512;
  struct Entry {
    uint64_t pc;
    uint64_t stub;
    uint32_t insn;
  };
  Entry entries[kCap]{};

  static size_t slot_of(uint64_t pc) { return static_cast<size_t>((pc >> 2) & (kCap - 1)); }

  uint64_t find(uint64_t pc, uint32_t insn) const {
    const Entry& e = entries[slot_of(pc)];
    return (e.pc == pc && e.insn == insn) ? e.stub : 0;
  }

  void put(uint64_t pc, uint32_t insn, uint64_t stub) {
    entries[slot_of(pc)] = {pc, stub, insn};
  }

  void clear() { memset(entries, 0, sizeof entries); }
};

// Tracks 16 MiB address buckets where stub area allocation failed so we do not retry every
// trap in an exhausted neighborhood while still allowing stub allocation in other regions
// (e.g. MAP_JIT vs shared cache). Protected by the caller's stub lock.
struct FailedRegions {
  static constexpr size_t kCap = 16;
  uint64_t buckets[kCap]{};
  size_t count = 0;

  static uint64_t bucket_of(uint64_t pc) { return (pc >> 24) | 1ull; }

  bool contains(uint64_t pc) const {
    const uint64_t b = bucket_of(pc);
    for (size_t i = 0; i < count; ++i)
      if (buckets[i] == b) return true;
    return false;
  }

  void record(uint64_t pc) {
    if (contains(pc)) return;
    if (count < kCap) buckets[count++] = bucket_of(pc);
  }

  void clear() {
    memset(buckets, 0, sizeof buckets);
    count = 0;
  }
};

}  // namespace idroid::jscvt_detail
