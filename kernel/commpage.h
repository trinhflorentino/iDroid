// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once
#include <cstdint>

namespace idroid::commpage {
// Maps and fills both commpages. Call after vm::reserve_all().
void install();
// mach_timebase_info: ticks * numer / denom = nanoseconds.
inline constexpr uint64_t kTimebaseNumer = 125, kTimebaseDenom = 3;
inline constexpr uint64_t kFrequency = 24000000;
uint64_t frequency();
uint64_t absolute_time();
}  // namespace idroid::commpage
