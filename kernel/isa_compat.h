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

// FJCVTZS's stubs (isa_compat.cpp): the words of the stub at `stub` that does insn's work
// for the FJCVTZS at site and returns after it, with the shared routine at `routine`, into
// out; how many, 0 if a branch cannot reach. The routine's words.
int jscvt_stub(uint64_t stub, uint64_t routine, uint64_t site, uint32_t insn, uint32_t out[16]);
const uint32_t* jscvt_routine(size_t* n);
// The cache was mapped again (exec): the stubs and JIT memory went with the old mappings.
void forget_stubs();
// MAP_JIT memory at [addr, addr + len): its PAC instructions are rewritten as they trap.
void note_jit(uint64_t addr, uint64_t len);

}  // namespace idroid::isa_compat
