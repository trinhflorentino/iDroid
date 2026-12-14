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
// MAP_JIT memory at [addr, addr + len): its PAC and FJCVTZS instructions are rewritten as they trap.
void note_jit(uint64_t addr, uint64_t len);

// Code outside the shared cache: an image whose header was mapped at `header` with the `len` bytes
// of its file after it, executable and private to this process. Its pages lose the instructions
// this processor lacks as they first trap. Nothing for bytes that are no arm64 Mach-O.
void note_image(uint64_t header, uint64_t len);
// Code of such an image mapped a second time, at dst (libobjc makes methods from blocks by
// remapping a page of trampolines, each of which ends in an authenticated branch).
void note_copy(uint64_t src, uint64_t dst, uint64_t len);
// The memory goes, or becomes something else.
void forget(uint64_t addr, uint64_t len);
// The address space starts anew (exec); and in a fork's child, whose images stay.
void forget_all();
void reset_after_fork();

}  // namespace idroid::isa_compat
