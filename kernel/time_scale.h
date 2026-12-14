// SPDX-License-Identifier: GPL-3.0-or-later

// Fixed-point conversion from an arbitrary host CNTVCT_EL0 frequency to Darwin's 24 MHz
// mach_absolute_time() ticks. Shared between commpage::absolute_time() and entry.S's
// zero-context-save fast-time path so both paths agree bit-for-bit and never jump backwards.
#pragma once

#include <cstdint>
#include <numeric>

namespace idroid::time_scale {

struct Scale {
  // 0: disabled (fall back to slow path)
  // 1: 1:1 (host_hz == target_hz, e.g. 24 MHz)
  // 2: 5/4 (host_hz == 19.2 MHz -> 24 MHz: elapsed + (elapsed >> 2))
  // 3: umulh(elapsed, mult) when target_hz < host_hz (quot == 0, e.g. Exynos 26 MHz, 38.4 MHz, 1 GHz)
  // 4: elapsed * quot + umulh(elapsed, mult) when target_hz > host_hz (quot >= 1, e.g. 13 MHz)
  uint32_t mode;
  uint64_t quot;
  uint64_t mult;
};

inline constexpr Scale compute(uint64_t host_hz, uint64_t target_hz = 24000000) {
  if (host_hz == 0) return {0, 0, 0};
  if (host_hz == target_hz) return {1, 1, 0};
  if (host_hz <= UINT64_MAX / 5 && target_hz <= UINT64_MAX / 4 && host_hz * 5 == target_hz * 4)
    return {2, 1, 0};
  const uint64_t q = target_hz / host_hz;
  const uint64_t rem = target_hz % host_hz;
  if (rem == 0) return {4, q, 0};
  const uint64_t g = std::gcd(rem, host_hz);
  const uint64_t rn = rem / g;
  const uint64_t rd = host_hz / g;
  // ceil((rn * 2^64) / rd): fits in uint64_t since 1 <= rn < rd. Exact to 0 ticks for all
  // elapsed < 2^64 / ((mult * rd) % 2^64) (e.g. >3,700 years at 26 MHz: 12/13) and within
  // <= 1 tick with strict monotonicity for every rate over the full 64-bit counter range.
  const unsigned __int128 num = (static_cast<unsigned __int128>(rn) << 64) + (rd - 1);
  const uint64_t mult = static_cast<uint64_t>(num / rd);
  return {q == 0 ? 3u : 4u, q, mult};
}

inline uint64_t scale(uint64_t elapsed, const Scale& s) {
  switch (s.mode) {
    case 1: return elapsed;
    case 2: return elapsed + (elapsed >> 2);
    case 3: return static_cast<uint64_t>((static_cast<unsigned __int128>(elapsed) * s.mult) >> 64);
    case 4: {
      const uint64_t frac =
          static_cast<uint64_t>((static_cast<unsigned __int128>(elapsed) * s.mult) >> 64);
      return elapsed * s.quot + frac;
    }
    default: return elapsed;
  }
}

}  // namespace idroid::time_scale
