// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <sys/ucontext.h>

#include <cstdint>

namespace idroid::isa_compat {

void init();
bool emulate(ucontext_t* uc);

// Rewrites, in the image whose Mach-O header is at addr (writable code mapped from its file:
// [addr, addr + len) holds the file's first len bytes), the instruction sections'
// instructions that emulate() would take a trap for and that one plain instruction does:
// authenticated branches, returns and loads, PAC/AUT, PACGA, LDAPR, as this host needs.
// fwprep does the same to the shared cache. Returns how many it rewrote.
uint64_t rewrite(uint64_t addr, uint64_t len);

}  // namespace idroid::isa_compat
