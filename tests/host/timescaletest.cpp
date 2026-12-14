// SPDX-License-Identifier: GPL-3.0-or-later

// Unit tests for kernel/time_scale.h: exactness, monotonicity, and C++/asm equivalence
// across common ARM64 arch-timer rates (including Exynos 26 MHz and MediaTek 13 MHz).
#include <cstdint>
#include <cstdio>

#include "../../kernel/time_scale.h"

namespace {

int g_fails = 0;

void check(bool ok, const char* what) {
  printf("  %-64s %s\n", what, ok ? "ok" : "FAIL");
  if (!ok) ++g_fails;
}

uint64_t exact_floor(uint64_t elapsed, uint64_t host_hz, uint64_t target_hz) {
  return static_cast<uint64_t>(
      (static_cast<unsigned __int128>(elapsed) * target_hz) / host_hz);
}

// Mirrors kernel/entry.S .Lfast_time instruction-for-instruction.
uint64_t asm_model(uint64_t elapsed, const idroid::time_scale::Scale& s) {
  uint64_t x0 = elapsed;
  uint32_t w15 = s.mode;
  if (w15 == 0) return 0;
  if (--w15 == 0) return x0;               // mode 1
  if (--w15 == 0) return x0 + (x0 >> 2);   // mode 2
  const uint64_t mult = s.mult;
  if (--w15 == 0)                          // mode 3: umulh
    return static_cast<uint64_t>((static_cast<unsigned __int128>(x0) * mult) >> 64);
  // mode 4: umulh + madd
  const uint64_t x16 = static_cast<uint64_t>((static_cast<unsigned __int128>(x0) * mult) >> 64);
  return x0 * s.quot + x16;
}

}  // namespace

int main() {
  using namespace idroid::time_scale;
  constexpr uint64_t kTarget = 24000000;
  printf("timescaletest:\n");

  const Scale s24 = compute(24000000, kTarget);
  check(s24.mode == 1, "24 MHz selects mode 1 (1:1)");
  const Scale s192 = compute(19200000, kTarget);
  check(s192.mode == 2, "19.2 MHz selects mode 2 (5/4)");
  const Scale s26 = compute(26000000, kTarget);
  check(s26.mode == 3 && s26.quot == 0 && s26.mult == 0xEC4EC4EC4EC4EC4Full,
        "26 MHz (Exynos) selects mode 3 (umulh 12/13)");
  const Scale s13 = compute(13000000, kTarget);
  check(s13.mode == 4 && s13.quot == 1, "13 MHz selects mode 4 (madd + umulh)");
  const Scale s12 = compute(12000000, kTarget);
  check(s12.mode == 4 && s12.quot == 2 && s12.mult == 0,
        "12 MHz exact multiple selects mode 4 with mult=0");
  check(compute(0, kTarget).mode == 0, "0 Hz disables fast path");

  // Exact 0-tick match for standard timer frequencies up to ~100 years of ticks.
  const uint64_t exact_rates[] = {
      12000000, 13000000, 19200000, 24000000, 25000000, 26000000, 38400000, 48000000, 50000000,
      1000000000,
  };
  bool all_exact = true;
  bool all_mono = true;
  bool all_asm_match = true;
  for (uint64_t hz : exact_rates) {
    const Scale s = compute(hz, kTarget);
    // Test small ticks 0..5000 densely, then exponential jumps up to 100 years.
    uint64_t prev = 0;
    for (uint64_t e = 0; e <= 5000; ++e) {
      const uint64_t got = scale(e, s);
      const uint64_t want = exact_floor(e, hz, kTarget);
      if (got != want) all_exact = false;
      if (got < prev) all_mono = false;
      if (got != asm_model(e, s)) all_asm_match = false;
      prev = got;
    }
    prev = 0;
    const uint64_t hundred_years = hz * 3600ull * 24 * 365 * 100;
    for (uint64_t step = 1; step <= hundred_years; step = step * 7 + 13) {
      for (uint64_t d = 0; d < 16; ++d) {
        const uint64_t e = step + d;
        const uint64_t got = scale(e, s);
        const uint64_t want = exact_floor(e, hz, kTarget);
        if (got != want) all_exact = false;
        if (got < prev) all_mono = false;
        if (got != asm_model(e, s)) all_asm_match = false;
        prev = got;
      }
      if (step > UINT64_MAX / 8) break;
    }
  }
  check(all_exact, "standard rates (12..1000 MHz) are 0-tick exact over 100 years");
  check(all_mono, "standard rates are strictly monotonic");
  check(all_asm_match, "C++ scale() matches entry.S .Lfast_time bit-for-bit");

  // Arbitrary coprime/odd frequencies: within <= 1 tick, monotonic, C++ == asm.
  const uint64_t odd_rates[] = {13000007, 25999993, 26000007, 38400011, 999999937};
  bool odd_ok = true;
  for (uint64_t hz : odd_rates) {
    const Scale s = compute(hz, kTarget);
    uint64_t prev = 0;
    const uint64_t ten_years = hz * 3600ull * 24 * 365 * 10;
    for (uint64_t e = 0; e < 2000; ++e) {
      const uint64_t got = scale(e, s);
      const uint64_t want = exact_floor(e, hz, kTarget);
      if (got < want || got > want + 1 || got < prev || got != asm_model(e, s)) odd_ok = false;
      prev = got;
    }
    for (uint64_t e = 2000; e <= ten_years; e = e * 11 + 17) {
      const uint64_t got = scale(e, s);
      const uint64_t want = exact_floor(e, hz, kTarget);
      if (got < want || got > want + 1 || got < prev || got != asm_model(e, s)) odd_ok = false;
      prev = got;
      if (e > UINT64_MAX / 12) break;
    }
  }
  check(odd_ok, "arbitrary coprime rates stay within 1 tick and monotonic");

  printf("timescaletest: %s\n", g_fails ? "FAILED" : "all ok");
  return g_fails != 0;
}
