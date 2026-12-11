// SPDX-License-Identifier: GPL-3.0-or-later

// --log signals: how often guest code reaches the kernel through a host signal rather than
// the fast userspace svc path, and from where. Each signal costs a trip through the Linux
// kernel (frame setup, handler, sigreturn), so a site that takes one per call shows here.
// Once a second each process logs its counts by kind and its busiest guest sites, with the
// shared cache's offset of each site in it, for `scripts/sym.sh`.
#pragma once

#include <cstdint>

namespace idroid::sigstat {

enum class Kind : uint8_t {
  kFastSvc,   // a rewritten svc through the userspace trampoline (counted, no site)
  kSigsys,    // an svc seccomp sent back as SIGSYS
  kEmulated,  // an instruction the processor lacks, done by isa_compat
  kCow,       // a write into a copy-on-write snapshot range, made writable
  kHeld,      // a write into memory being made shareable, which waited
  kCount
};

// Counts one entry of `kind` at guest `pc` (`insn` the instruction there, or 0). Async
// signal safe. Does nothing without --log signals.
void note(Kind kind, uint64_t pc, uint32_t insn);

}  // namespace idroid::sigstat
