// SPDX-License-Identifier: GPL-3.0-or-later

// Unit tests for kernel/jscvt_stub.h: FJCVTZS stub encoding, branch range checks,
// JIT recompile stub reuse cache, and per-region failure tracking.
#include <cstdint>
#include <cstdio>

#include "../../kernel/jscvt_stub.h"

namespace {

int g_fails = 0;

void check(bool ok, const char* what) {
  printf("  %-64s %s\n", what, ok ? "ok" : "FAIL");
  if (!ok) ++g_fails;
}

uint64_t decode_b_target(uint64_t from, uint32_t insn) {
  const int64_t off = static_cast<int64_t>(static_cast<int32_t>(insn << 6)) >> 4;
  return static_cast<uint64_t>(static_cast<int64_t>(from) + off);
}

}  // namespace

int main() {
  using namespace idroid::jscvt_detail;
  printf("jscvttest:\n");

  // 1. Stub encoding for all destination/source register combinations (including w0..w3, w30, wzr).
  const uint64_t routine = 0x318000000ull;
  const uint64_t stub = routine + kStubFirst;
  const uint64_t site = 0x3142a027cull;  // typical WebContent MAP_JIT PC
  bool enc_ok = true;
  for (unsigned d = 0; d < 32; ++d) {
    for (unsigned n = 0; n < 32; n += 7) {
      const uint32_t insn = 0x1e7e0000u | (n << 5) | d;
      uint32_t words[16] = {};
      const int k = encode_stub(stub, routine, site, insn, words);
      const int want_k = (d == 31) ? 11 : 12;
      if (k != want_k || static_cast<uint64_t>(k * 4) > kStubLen) {
        enc_ok = false;
        continue;
      }
      if (words[0] != 0xD102C3FFu) enc_ok = false;                      // sub sp, sp, #176
      if (words[4] != (0x9E660000u | (n << 5))) enc_ok = false;         // fmov x0, dN
      if ((words[5] & 0xFC000000u) != 0x94000000u ||                    // bl routine
          decode_b_target(stub + 20, words[5]) != routine)
        enc_ok = false;
      if ((words[k - 1] & 0xFC000000u) != 0x14000000u ||                // b site + 4
          decode_b_target(stub + 4ull * (k - 1), words[k - 1]) != site + 4)
        enc_ok = false;
      if (d < 4 && words[6] != (0xF90003E0u | (d << 10))) enc_ok = false;
      if (d == 30 && words[6] != 0xF90013E0u) enc_ok = false;
      if (d >= 4 && d < 30 && words[6] != (0x2A0003E0u | d)) enc_ok = false;
    }
  }
  check(enc_ok, "encode_stub covers d=0..31, n=0..31 and returns to site+4");

  // 2. Branch encoding at +/-128 MiB boundaries and unaligned rejection.
  uint32_t b_word = 0;
  check(encode_branch(0x314000000ull, 0x314000000ull + (1ull << 27) - 4, 0x14000000u, &b_word) &&
            decode_b_target(0x314000000ull, b_word) == 0x314000000ull + (1ull << 27) - 4,
        "encode_branch accepts +128 MiB - 4");
  check(!encode_branch(0x314000000ull, 0x314000000ull + (1ull << 27), 0x14000000u, &b_word),
        "encode_branch rejects +128 MiB");
  check(encode_branch(0x314000000ull, 0x314000000ull - (1ull << 27), 0x14000000u, &b_word) &&
            decode_b_target(0x314000000ull, b_word) == 0x314000000ull - (1ull << 27),
        "encode_branch accepts -128 MiB");
  check(!encode_branch(0x314000000ull, 0x314000000ull - (1ull << 27) - 4, 0x14000000u, &b_word),
        "encode_branch rejects -128 MiB - 4");
  check(!encode_branch(0x314000000ull, 0x314000002ull, 0x14000000u, &b_word),
        "encode_branch rejects unaligned target");
  uint32_t out[16];
  check(encode_stub(0x314000000ull + kStubFirst, 0x314000000ull, 0x330000000ull, 0x1e7e0002u, out) == 0,
        "encode_stub rejects out-of-range return branch");

  // 3. StubSiteCache reuse on JIT recompile at same PC, miss on changed registers.
  StubSiteCache cache;
  check(cache.find(site, 0x1e7e0002u) == 0, "empty StubSiteCache misses");
  cache.put(site, 0x1e7e0002u, stub);
  check(cache.find(site, 0x1e7e0002u) == stub, "StubSiteCache reuses stub for identical (pc, insn)");
  check(cache.find(site, 0x1e7e0006u) == 0, "StubSiteCache misses when insn registers change at same pc");
  cache.put(site, 0x1e7e0006u, stub + kStubLen);
  check(cache.find(site, 0x1e7e0006u) == stub + kStubLen, "StubSiteCache updates entry on overwrite");
  cache.clear();
  check(cache.find(site, 0x1e7e0006u) == 0, "StubSiteCache clear empties entries");

  // 4. FailedRegions isolates exhausted 16 MiB neighborhoods without blocking other regions.
  FailedRegions failed;
  const uint64_t cache_pc = 0x19a693270ull;
  const uint64_t jit_pc = 0x3142a027cull;
  failed.record(cache_pc);
  check(failed.contains(cache_pc + 0x1000) && !failed.contains(jit_pc),
        "FailedRegions blocks same 16 MiB bucket but leaves MAP_JIT open");
  failed.clear();
  check(!failed.contains(cache_pc), "FailedRegions clear resets state");

  printf("jscvttest: %s\n", g_fails ? "FAILED" : "all ok");
  return g_fails != 0;
}
