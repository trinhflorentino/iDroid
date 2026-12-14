// SPDX-License-Identifier: GPL-3.0-or-later

#include "isa_compat.h"

#include <asm/sigcontext.h>
#include <sys/auxv.h>
#include <sys/uio.h>
#include <unistd.h>

#include <sched.h>
#include <sys/mman.h>

#include <atomic>
#include <bit>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <new>

#include "loader.h"
#include "lock.h"
#include "log.h"
#include "plain_forms.h"
#include "vm.h"

namespace idroid::isa_compat {
namespace {

bool g_jscvt, g_address_pac, g_generic_pac, g_rcpc, g_sha3;
std::atomic<bool> g_cntpct{false};

// JIT code (MAP_JIT memory: anonymous, mapped shared so that JavaScriptCore's writable alias
// sees the same pages) on arm64e has the PAC instructions this host lacks at every call and
// return. The first trap at one also puts its plain form there, as rewrite() does to code
// from a file, written through an alias of the page of this process's own: the mapping keeps
// the protection JavaScriptCore gave it. A thread that trapped at the word while another
// rewrote it finds it in the ring of recent rewrites, and runs it again.
struct JitRange { uint64_t lo, hi; };
JitRange g_jit[16];
std::atomic<int> g_njit{0};
uint64_t g_host_page = 4096;

bool in_jit(uint64_t pc) {
  for (int i = 0, n = g_njit.load(std::memory_order_acquire); i < n; ++i)
    if (pc >= g_jit[i].lo && pc < g_jit[i].hi) return true;
  return false;
}

struct Rewritten { std::atomic<uint64_t> pc; std::atomic<uint32_t> word; };
Rewritten g_rewritten[256];
std::atomic<uint32_t> g_nrewritten{0};

void note_rewritten(uint64_t pc, uint32_t word) {
  Rewritten& r = g_rewritten[g_nrewritten.fetch_add(1, std::memory_order_relaxed) % 256];
  r.pc.store(0, std::memory_order_relaxed);
  r.word.store(word, std::memory_order_relaxed);
  r.pc.store(pc, std::memory_order_release);
}

bool rewritten(uint64_t pc, uint32_t word) {
  for (Rewritten& r : g_rewritten)
    if (r.pc.load(std::memory_order_acquire) == pc && r.word.load(std::memory_order_relaxed) == word)
      return true;
  return false;
}

// Puts word at addr in shared memory in place of was, through an alias of its page; not where
// the word is no longer was (JavaScriptCore wrote other code there meanwhile). False where the
// memory is not shared (mremap gives a private mapping no second view) or cannot be written.
bool write_shared_word(uint64_t addr, uint32_t was, uint32_t word) {
  const uint64_t page = addr & ~(g_host_page - 1);
  void* alias = mremap(reinterpret_cast<void*>(page), 0, g_host_page, MREMAP_MAYMOVE);
  if (alias == MAP_FAILED) return false;
  bool ok = mprotect(alias, g_host_page, PROT_READ | PROT_WRITE) == 0;
  if (ok)
    ok = __atomic_compare_exchange_n(reinterpret_cast<uint32_t*>(static_cast<char*>(alias) + (addr - page)),
                                     &was, word, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
  munmap(alias, g_host_page);
  if (ok) __builtin___clear_cache(reinterpret_cast<char*>(addr), reinterpret_cast<char*>(addr + 4));
  return ok;
}

fpsimd_context* fp_context(mcontext_t& m) {
  auto* p = m.__reserved;
  auto* end = p + sizeof m.__reserved;
  while (static_cast<size_t>(end - p) >= sizeof(_aarch64_ctx)) {
    auto* header = reinterpret_cast<_aarch64_ctx*>(p);
    if (header->size < sizeof *header || (header->size & 15) || header->size > end - p)
      break;
    if (header->magic == FPSIMD_MAGIC && header->size == sizeof(fpsimd_context))
      return reinterpret_cast<fpsimd_context*>(p);
    p += header->size;
  }
  return nullptr;
}

// FJCVTZS truncates toward zero modulo 2^32. The Z flag records whether the
// signed conversion was exact, with negative zero treated as inexact.
bool jscvt(mcontext_t& m, uint32_t insn) {
  auto* fp = fp_context(m);
  if (!fp || (fp->fpcr & 3)) return false;  // Alternate FP modes (AH/FIZ).
  const uint64_t bits = fp->vregs[(insn >> 5) & 31];
  const unsigned exponent = (bits >> 52) & 0x7ff;
  const uint64_t fraction = bits & ((1ull << 52) - 1);
  const bool negative = bits >> 63;
  constexpr uint32_t kInvalid = 1u, kInexact = 1u << 4, kInputDenormal = 1u << 7;
  uint32_t result = 0, exception = 0;
  bool exact = bits == 0;

  if (exponent == 0x7ff) {
    exception = kInvalid;
  } else if (exponent < 1023) {
    if (exponent == 0 && fraction && (fp->fpcr & (1u << 24))) {  // FZ: a denormal is a zero
      exception = kInputDenormal;
      exact = !negative;
    } else if (exponent || fraction) {
      exception = kInexact;
    }
  } else {
    const unsigned shift = exponent - 1023;
    const uint64_t significand = (1ull << 52) | fraction;
    uint64_t magnitude = 0;
    bool integral = true;
    if (shift < 52) {
      const unsigned right = 52 - shift;
      magnitude = significand >> right;
      integral = (significand & ((1ull << right) - 1)) == 0;
    } else if (shift < 84) {
      magnitude = significand << (shift - 52);
    }
    result = static_cast<uint32_t>(negative ? 0 - magnitude : magnitude);
    const bool in_range = shift <= 31 && magnitude <= (negative ? 0x80000000ull : 0x7fffffffull);
    exception = !in_range ? kInvalid : !integral ? kInexact : 0;
    exact = exception == 0;
  }
  if (fp->fpcr & (exception << 8)) return false;  // Trapping FP exceptions.
  fp->fpsr |= exception;
  if ((insn & 31) != 31) m.regs[insn & 31] = result;
  m.pstate = (m.pstate & ~0xf0000000ull) | (exact ? 1ull << 30 : 0);
  m.pc += 4;
  return true;
}

// Software PACGA: the operands' exclusive or, which one EOR computes. Code that signs data
// and code that checks it must agree, in this process and in the others it shares data
// with; the shared cache's PACGA (tools/fwprep/cache.go) and the programs' (rewrite) are
// that EOR, and what still traps (a modifier in SP, corecrypto) gets the same. No key
// protects anything here: the guest's other pointer authentication is gone too.
uint64_t generic_code(uint64_t pointer, uint64_t modifier) { return pointer ^ modifier; }

// PACGA Xd, Xn, Xm|SP.
bool generic_pac(mcontext_t& m, unsigned rm, unsigned rn, unsigned rd) {
  if (rd != 31) m.regs[rd] = generic_code(rn == 31 ? 0 : m.regs[rn], rm == 31 ? m.sp : m.regs[rm]);
  m.pc += 4;
  return true;
}

// ---- traps replaced by plain instructions ----
//
// Each instruction the processor lacks costs a signal and its return, some microseconds, every
// time. The shared cache has its plain forms already (tools/fwprep/cache.go); the programs, their
// frameworks and the GPU's Metal bundle have not, and nearly every function of theirs returns with
// one. So the first trap in a page of such an image rewrites the page: only the pages that run are
// copied, and only what the Mach-O header calls instructions is looked at. PACGA and FJCVTZS have no
// plain form and go on being done in software.
plain_forms::CodeRanges g_ranges;
Lock g_ranges_lock;

plain_forms::Lacks lacks() {
  return {g_address_pac, g_rcpc, g_cntpct.load(std::memory_order_relaxed)};
}

// The trap at pc: true when its page has been rewritten and the instruction is to run again.
bool rewrite_page(uint64_t pc) {
  static uint32_t words[vm::kPage / 4];  // (under the lock)
  const auto l = lacks();
  if (!l.address_pac && !l.rcpc && !l.cntpct) return false;
  Hold hold(g_ranges_lock);
  if (!g_ranges.contains(pc)) return false;
  const uint64_t page = vm::round_down(pc), page_end = page + vm::kPage;
  // Runs of sections are written each for itself: what lies between them may not even be mapped.
  bool done = false;
  for (int i = 0; i < g_ranges.count; ++i) {
    const auto& r = g_ranges.ranges[i];
    const uint64_t lo = r.lo > page ? r.lo : page;
    const uint64_t hi = r.hi < page_end ? r.hi : page_end;
    if (lo >= hi) continue;
    const size_t count = (hi - lo) / 4;
    memcpy(words, reinterpret_cast<const void*>(lo), count * 4);
    bool changed = false;
    for (size_t k = 0; k < count; ++k)
      if (const uint32_t p = plain_forms::plain_form(words[k], l)) words[k] = p, changed = true;
    if (!changed) continue;
    if (!vm::write_code(lo, words, count * 4)) continue;
    if (pc >= lo && pc < hi) done = true;
  }
  return done;
}

// The trap at pc was taken before another thread rewrote its page: the word is plain by now.
bool rewritten_meanwhile(uint64_t pc) {
  const auto l = lacks();
  if (!l.address_pac && !l.rcpc && !l.cntpct) return false;
  Hold hold(g_ranges_lock);
  return g_ranges.contains(pc) && plain_forms::is_plain(*reinterpret_cast<const uint32_t*>(pc));
}

// The cache already contains unsigned addresses and ikernel disables guest
// address-authentication keys on hosts that implement them. The shared cache's
// authenticated branches, PAC/AUT, XPACD and most LDRAA are rewritten to plain forms when
// it is prepared, and XPACI and the stubs' BRAA where fwprep ran on a host without PAuth
// (tools/fwprep/cache.go: rewriteCode); the code outside the cache (dyld, the programs, an
// app's dylibs) when it is mapped (rewrite). What reaches here is the LDRAA whose offset no
// LDR takes, corecrypto, and code that is no file's (JIT).
bool address_pac(mcontext_t& m, uint32_t insn) {
  const uint32_t op = insn & 0xffffe000u;
  const uint32_t unary = insn & 0xffffffe0u;
  if (op == 0xdac10000u || (op == 0xdac12000u && ((insn >> 5) & 31) == 31) ||
      unary == 0xdac143e0u || unary == 0xdac147e0u) {
    m.pc += 4;  // PAC/AUT, their zero-modifier variants, and XPAC.
    return true;
  }

  const uint32_t branch = insn & 0xffdff800u;
  const bool reg_branch = branch == 0xd71f0800u ||
      (branch == 0xd61f0800u && (insn & 31) == 31);
  const bool ret = insn == 0xd65f0bffu || insn == 0xd65f0fffu;
  if (reg_branch || ret) {
    const unsigned reg = ret ? 30 : (insn >> 5) & 31;
    if (reg == 31) return false;
    const uint64_t target = m.regs[reg];
    if ((target & 3) || !vm::range_in_guest(target, 4)) return false;
    if (!ret && (insn & (1u << 21))) m.regs[30] = m.pc + 4;
    m.pc = target;
    return true;
  }

  if ((insn & 0xff200400u) != 0xf8200400u) return false;  // LDRAA/LDRAB.
  const unsigned rn = (insn >> 5) & 31;
  const unsigned rt = insn & 31;
  const bool write_back = insn & (1u << 11);
  if (write_back && rn == rt && rn != 31) return false;
  if (rn == 31 && (m.sp & 15)) return false;
  const int imm = static_cast<int>((insn >> 12) & 0x1ff) - static_cast<int>((insn >> 13) & 0x200);
  const uint64_t addr = (rn == 31 ? m.sp : m.regs[rn]) + imm * 8;
  uint64_t value;
  if (!vm::range_in_guest(addr, sizeof value)) return false;
  iovec local{&value, sizeof value};
  iovec remote{reinterpret_cast<void*>(addr), sizeof value};
  // A bad guest operand should fail without faulting in the host signal handler.
  const int saved_errno = errno;
  const auto bytes = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
  errno = saved_errno;
  if (bytes != sizeof value) return false;
  if (rt != 31) m.regs[rt] = value;
  if (write_back) {
    if (rn == 31) m.sp = addr;
    else m.regs[rn] = addr;
  }
  m.pc += 4;
  return true;
}

// LDAPR{B,H}: a load-acquire, done as LDAR's stronger one. The shared cache's are LDAR
// already where fwprep ran on a host without RCpc (tools/fwprep/cache.go); this is for the
// rest (corecrypto, dyld, the programs).
bool ldapr(mcontext_t& m, uint32_t insn) {
  const unsigned size = 1u << (insn >> 30);
  const unsigned rn = (insn >> 5) & 31;
  const unsigned rt = insn & 31;
  const uint64_t addr = rn == 31 ? m.sp : m.regs[rn];
  // What the hardware would fault on faults here too: unaligned, or not readable (looked at
  // without touching it, so as not to fault in the signal handler).
  if ((addr & (size - 1)) || !vm::range_in_guest(addr, size)) return false;
  uint64_t probe;
  iovec local{&probe, size};
  iovec remote{reinterpret_cast<void*>(addr), size};
  const int saved_errno = errno;
  const auto bytes = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
  errno = saved_errno;
  if (bytes != static_cast<ssize_t>(size)) return false;
  uint64_t value;
  switch (size) {
    case 1: value = __atomic_load_n(reinterpret_cast<uint8_t*>(addr), __ATOMIC_ACQUIRE); break;
    case 2: value = __atomic_load_n(reinterpret_cast<uint16_t*>(addr), __ATOMIC_ACQUIRE); break;
    case 4: value = __atomic_load_n(reinterpret_cast<uint32_t*>(addr), __ATOMIC_ACQUIRE); break;
    default: value = __atomic_load_n(reinterpret_cast<uint64_t*>(addr), __ATOMIC_ACQUIRE); break;
  }
  if (rt != 31) m.regs[rt] = value;
  m.pc += 4;
  return true;
}

// FJCVTZS in the shared cache (JavaScriptCore's and WebCore's ToInt32, which every bitwise
// operation on a double in JavaScript runs) traps where the host has no JSCVT, at every run.
// The first trap at one rewrites it: a branch to a stub of its own, which does the same in
// plain instructions and returns after it. The stubs are in this process's memory in the
// shared region's gaps, within a branch's reach of the code (as the fast-svc trampolines);
// its children inherit them with the code.
//
// kJscvtRoutine: x0 = the double's bits -> w0 = FJCVTZS's result (x0's upper half zero),
// NZCV = 0Z00 (Z: the conversion was exact), FPSR |= its exceptions (IOC, IXC, or IDC for a
// denormal with FPCR.FZ, which is then +0 or -0), as jscvt() above; it uses x1-x3 and the stack not at all.
//   ubfx x1, x0, #52, #11; cmp x1, #0x7ff; b.eq nan; subs x1, x1, #1023; b.lo small
//   and x2, x0, #0xfffffffffffff; orr x2, x2, #1 << 52; cmp x1, #52; b.hs left
//   mov x3, #52; sub x3, x3, x1; lsr x1, x2, x3; lsl x3, x1, x3; cmp x3, x2; cset w3, ne
//   mov x2, #0x7fffffff; add x2, x2, x0, lsr #63; cmp x1, x2; b.hi invalid
//   cmp x0, #0; cneg x1, x1, lt; mov w0, w1; cbnz w3, inexact
//   mov x1, #0x40000000; msr nzcv, x1; ret
// inexact: mov x1, #0x10
// flag: mrs x2, fpsr; orr x2, x2, x1; msr fpsr, x2; msr nzcv, xzr; ret
// left: sub x3, x1, #52; lsl x1, x2, x3; cmp x3, #32; csel x1, x1, xzr, lo
// invalid: cmp x0, #0; cneg x1, x1, lt; mov w0, w1; mov x1, #1; b flag
// nan: mov w0, #0; mov x1, #1; b flag
// small: lsl x2, x0, #1; cbz x2, zero; mov x1, #0x10; lsr x2, x2, #53; cbnz x2, small1
//   mrs x3, fpcr; tbz x3, #24, small1; mov x1, #0x80; tbnz x0, #63, small1
//   mov w0, #0; mrs x2, fpsr; orr x2, x2, x1; msr fpsr, x2; mov x1, #0x40000000; msr nzcv, x1; ret
// small1: mov w0, #0; b flag
// zero: mov x1, x0; mov w0, #0; cbnz x1, negzero; mov x1, #0x40000000; msr nzcv, x1; ret
// negzero: msr nzcv, xzr; ret
constexpr uint32_t kJscvtRoutine[] = {
    0xD374F801u, 0xF11FFC3Fu, 0x540004E0u, 0xF10FFC21u, 0x54000503u, 0x9240CC02u, 0xB24C0042u,
    0xF100D03Fu, 0x54000302u, 0xD2800683u, 0xCB010063u, 0x9AC32441u, 0x9AC32023u, 0xEB02007Fu,
    0x1A9F07E3u, 0xB2407BE2u, 0x8B40FC42u, 0xEB02003Fu, 0x54000248u, 0xF100001Fu, 0xDA81A421u,
    0x2A0103E0u, 0x35000083u, 0xD2A80001u, 0xD51B4201u, 0xD65F03C0u, 0xD2800201u, 0xD53B4422u,
    0xAA010042u, 0xD51B4422u, 0xD51B421Fu, 0xD65F03C0u, 0xD100D023u, 0x9AC32041u, 0xF100807Fu,
    0x9A9F3021u, 0xF100001Fu, 0xDA81A421u, 0x2A0103E0u, 0xD2800021u, 0x17FFFFF3u, 0x52800000u,
    0xD2800021u, 0x17FFFFF0u, 0xD37FF802u, 0xB4000222u, 0xD2800201u, 0xD375FC42u, 0xB5000182u,
    0xD53B4403u, 0x36C00143u, 0xD2801001u, 0xB7F80100u, 0x52800000u, 0xD53B4422u, 0xAA010042u,
    0xD51B4422u, 0xD2A80001u, 0xD51B4201u, 0xD65F03C0u, 0x52800000u, 0x17FFFFDEu, 0xAA0003E1u,
    0x52800000u, 0xB5000081u, 0xD2A80001u, 0xD51B4201u, 0xD65F03C0u, 0xD51B421Fu, 0xD65F03C0u,
};
constexpr uint64_t kStubAreaLen = 0x10000;  // the routine, then a stub every kStubLen bytes
constexpr uint64_t kStubLen = 64;
constexpr uint64_t kStubFirst = 0x140;
static_assert(sizeof kJscvtRoutine <= kStubFirst);
constexpr uint64_t kBranchReach = 0x07800000;  // 120 MiB, short of a B's 128

struct StubArea { uint64_t lo, next; };
StubArea g_stub_areas[64];
std::atomic<int> g_nstub_areas{0};
std::atomic<int> g_stub_lock{0};
bool g_stubs_given_up = false;

bool encode_branch(uint64_t from, uint64_t to, uint32_t op, uint32_t* out) {
  const int64_t delta = static_cast<int64_t>(to - from);
  if ((delta & 3) || delta < -(int64_t{1} << 27) || delta >= (int64_t{1} << 27)) return false;
  *out = op | (static_cast<uint32_t>(delta >> 2) & 0x03FFFFFFu);
  return true;
}

uint64_t distance(uint64_t a, uint64_t b) { return a > b ? a - b : b - a; }

}  // namespace

int jscvt_stub(uint64_t stub, uint64_t routine, uint64_t site, uint32_t insn, uint32_t out[16]) {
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

const uint32_t* jscvt_routine(size_t* n) {
  *n = sizeof kJscvtRoutine / sizeof kJscvtRoutine[0];
  return kJscvtRoutine;
}

void forget_stubs() {
  g_nstub_areas.store(0, std::memory_order_release);
  g_stubs_given_up = false;
  g_njit.store(0, std::memory_order_release);
}

namespace {

// A branch at pc to one of the stubs: another thread rewrote the FJCVTZS that trapped here.
bool branches_to_stub(uint64_t pc, uint32_t insn) {
  if ((insn & 0xFC000000u) != 0x14000000u) return false;
  const uint64_t to = pc + (static_cast<int64_t>(static_cast<int32_t>(insn << 6)) >> 4);
  for (int i = 0, n = g_nstub_areas.load(std::memory_order_acquire); i < n; ++i)
    if (to >= g_stub_areas[i].lo + kStubFirst && to < g_stub_areas[i].lo + kStubAreaLen) return true;
  return false;
}

// After the FJCVTZS at pc (in the cache) was emulated: puts a branch to a stub in its place.
// Where there is no room, it stays and traps.
void rewrite_jscvt(uint64_t pc, uint32_t insn) {
  const auto& cache = loader::g_cache;
  if (!cache.base || pc < cache.base || pc - cache.base >= cache.size) return;
  while (g_stub_lock.exchange(1, std::memory_order_acquire)) sched_yield();
  struct Unlock { ~Unlock() { g_stub_lock.store(0, std::memory_order_release); } } unlock;
  if (*reinterpret_cast<const uint32_t*>(pc) != insn) return;
  StubArea* area = nullptr;
  int n = g_nstub_areas.load(std::memory_order_relaxed);
  for (int i = 0; i < n && !area; ++i) {
    StubArea& a = g_stub_areas[i];
    if (a.next + kStubLen <= a.lo + kStubAreaLen && distance(a.lo, pc) < kBranchReach)
      area = &a;
  }
  if (!area) {
    if (g_stubs_given_up) return;
    const uint64_t lo = n < 64 ? loader::alloc_code_near(pc, pc + 4, kStubAreaLen) : 0;
    void* mem = lo && distance(lo, pc) < kBranchReach
                    ? mmap(reinterpret_cast<void*>(lo), kStubAreaLen, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0)
                    : MAP_FAILED;
    if (mem == MAP_FAILED) {
      // Not every trap again looks for room: the rest stay emulated.
      g_stubs_given_up = true;
      logf("ikernel: no room for FJCVTZS stubs near %#llx: it stays emulated", (unsigned long long)pc);
      return;
    }
    memcpy(mem, kJscvtRoutine, sizeof kJscvtRoutine);
    __builtin___clear_cache(static_cast<char*>(mem), static_cast<char*>(mem) + sizeof kJscvtRoutine);
    if (mprotect(mem, kStubAreaLen, PROT_READ | PROT_EXEC) != 0) {
      mmap(mem, kStubAreaLen, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED, -1, 0);
      g_stubs_given_up = true;
      return;
    }
    vm::mark(lo, kStubAreaLen, true);
    g_stub_areas[n] = {lo, lo + kStubFirst};
    area = &g_stub_areas[n];
    g_nstub_areas.store(n + 1, std::memory_order_release);
  }
  uint32_t words[16], branch;
  const uint64_t stub = area->next;
  const int k = jscvt_stub(stub, area->lo, pc, insn, words);
  if (!k || !encode_branch(pc, stub, 0x14000000u, &branch)) return;
  // The stub first, then the branch to it.
  if (!vm::write_code(stub, words, 4 * k)) return;
  area->next += kStubLen;
  vm::write_code(pc, &branch, 4);
}

// FEAT_SHA3 (EOR3, BCAX, RAX1, XAR): Apple Silicon arm64e binaries (such as macOS
// Installer Progress and SecurityAgent) emit these without a runtime capability check,
// trapping with SIGILL on ARMv8.2-A CPUs like Cortex-A76/A55.
bool sha3(mcontext_t& m, uint32_t insn) {
  auto* fp = fp_context(m);
  if (!fp) return false;
  const unsigned rd = insn & 31;
  const unsigned rn = (insn >> 5) & 31;
  const unsigned rm = (insn >> 16) & 31;
  if ((insn & 0xffe08000u) == 0xce000000u) {  // EOR3 Vd.16B, Vn.16B, Vm.16B, Va.16B
    const unsigned ra = (insn >> 10) & 31;
    fp->vregs[rd] = fp->vregs[rn] ^ fp->vregs[rm] ^ fp->vregs[ra];
  } else if ((insn & 0xffe08000u) == 0xce200000u) {  // BCAX Vd.16B, Vn.16B, Vm.16B, Va.16B
    const unsigned ra = (insn >> 10) & 31;
    fp->vregs[rd] = fp->vregs[rn] ^ (fp->vregs[rm] & ~fp->vregs[ra]);
  } else if ((insn & 0xffe0fc00u) == 0xce608c00u) {  // RAX1 Vd.2D, Vn.2D, Vm.2D
    uint64_t n[2], b[2], d[2];
    memcpy(n, &fp->vregs[rn], sizeof n);
    memcpy(b, &fp->vregs[rm], sizeof b);
    d[0] = n[0] ^ std::rotl(b[0], 1);
    d[1] = n[1] ^ std::rotl(b[1], 1);
    memcpy(&fp->vregs[rd], d, sizeof d);
  } else if ((insn & 0xffe00000u) == 0xce800000u) {  // XAR Vd.2D, Vn.2D, Vm.2D, #imm6
    const int imm6 = static_cast<int>((insn >> 10) & 63u);
    uint64_t n[2], b[2], d[2];
    memcpy(n, &fp->vregs[rn], sizeof n);
    memcpy(b, &fp->vregs[rm], sizeof b);
    d[0] = std::rotr(n[0] ^ b[0], imm6);
    d[1] = std::rotr(n[1] ^ b[1], imm6);
    memcpy(&fp->vregs[rd], d, sizeof d);
  } else {
    return false;
  }
  m.pc += 4;
  return true;
}
}  // namespace

void init() {
  if (const unsigned long page = getauxval(AT_PAGESZ)) g_host_page = page;
  const unsigned long hwcap = getauxval(AT_HWCAP);
  g_jscvt = !(hwcap & HWCAP_JSCVT);
  g_address_pac = !(hwcap & HWCAP_PACA);
  g_generic_pac = !(hwcap & HWCAP_PACG);
  g_rcpc = !(hwcap & HWCAP_LRCPC);
  g_sha3 = !(hwcap & HWCAP_SHA3);
  if (g_jscvt || g_address_pac || g_generic_pac || g_rcpc || g_sha3)
    ILOG(kLoad, "software ARM64 instructions:%s%s%s%s%s", g_jscvt ? " JSCVT" : "",
         g_address_pac ? " address PAuth" : "", g_generic_pac ? " PACGA" : "",
         g_rcpc ? " RCpc" : "", g_sha3 ? " SHA3" : "");
}

// The host lets a guest read these counters only where its kernel enables them at EL0 (CNTKCTL_EL1),
// and Android leaves the physical counter off: a guest that times its frames reads CNTPCT_EL0 and
// takes SIGILL. Both counters count the same ticks at the same rate, so the physical one answers
// with the virtual one's reading, and CNTFRQ_EL0 with the host's rate.
static uint64_t host_counter() {
  uint64_t v;
  asm volatile("isb; mrs %0, cntvct_el0" : "=r"(v));
  return v;
}

static uint64_t host_frequency() {
  uint64_t f;
  asm volatile("mrs %0, cntfrq_el0" : "=r"(f));
  return f;
}

// The instruction emulate() would carry out, as one the host runs (0 where there is none).
// What emulate() does with it, the plain form does too, but for a fault: a branch to an
// address that is not the guest's faults at the target, not at the branch.
static uint32_t plain_form(uint32_t insn) {
  if (const uint32_t p = plain_forms::plain_form(insn, {g_address_pac, g_rcpc, false})) return p;
  if (g_generic_pac && (insn & 0xffe0fc00u) == 0x9ac03000u && ((insn >> 16) & 31) != 31)
    return 0xca000000u | (insn & 0x001f03ffu);  // PACGA Xd, Xn, Xm: EOR Xd, Xn, Xm
  return 0;
}

// Section flags: S_ATTR_PURE_INSTRUCTIONS, S_ATTR_SOME_INSTRUCTIONS.
constexpr uint32_t kInstructions = 0x80000000u | 0x00000400u;

uint64_t rewrite(uint64_t addr, uint64_t len) {
  if (!g_address_pac && !g_generic_pac && !g_rcpc) return 0;
  const auto* image = reinterpret_cast<const uint8_t*>(addr);
  const auto word = [&](uint64_t at) { uint32_t v; memcpy(&v, image + at, 4); return v; };
  if (len < 32 || word(0) != 0xfeedfacfu || word(4) != 0x0100000cu) return 0;
  const uint32_t ncmds = word(16);
  const uint64_t end = 32 + static_cast<uint64_t>(word(20));
  if (end > len) return 0;
  static constexpr char kCoreCrypto[] = "/usr/lib/system/libcorecrypto.dylib";
  // Twice over the load commands: an encrypted image's code is not its instructions, and
  // corecrypto's FIPS self-test hashes __TEXT.
  for (int pass = 0; pass < 2; ++pass) {
    uint64_t hits = 0;
    for (uint64_t at = 32, k = 0; k < ncmds && at + 8 <= end; ++k) {
      const uint32_t cmd = word(at), size = word(at + 4);
      if (size < 8 || at + size > end) break;
      if (pass == 0 && cmd == 0x2c /* LC_ENCRYPTION_INFO_64 */ && size >= 20 && word(at + 16) != 0)
        return 0;
      if (pass == 0 && cmd == 0xd /* LC_ID_DYLIB */ && size >= 24) {
        const uint32_t name_off = word(at + 8);
        if (name_off >= 24 && name_off + sizeof(kCoreCrypto) <= size &&
            memcmp(image + at + name_off, kCoreCrypto, sizeof(kCoreCrypto)) == 0)
          return 0;
      }
      if (pass == 1 && cmd == 0x19 /* LC_SEGMENT_64 */ && size >= 72) {
        const uint32_t nsects = word(at + 64);
        for (uint64_t s = at + 72, n = 0; n < nsects && s + 80 <= at + size; ++n, s += 80) {
          uint64_t ssize;
          memcpy(&ssize, image + s + 40, 8);
          const uint64_t from = word(s + 48);  // the section's offset in the file
          if (!(word(s + 64) & kInstructions) || from > len || ssize > len - from) continue;
          auto* w = reinterpret_cast<uint32_t*>(addr + from);
          for (uint64_t i = 0; i < ssize / 4; ++i) {
            if (const uint32_t p = plain_form(w[i])) {
              w[i] = p;
              ++hits;
            }
          }
        }
      }
      at += size;
    }
    if (pass == 1) {
      if (hits) __builtin___clear_cache(reinterpret_cast<char*>(addr), reinterpret_cast<char*>(addr + len));
      return hits;
    }
  }
  return 0;
}

namespace {

bool emulate_insn(ucontext_t* uc, uint32_t insn);

}  // namespace

void note_jit(uint64_t addr, uint64_t len) {
  if (!g_address_pac && !g_generic_pac && !g_rcpc) return;
  const int n = g_njit.load(std::memory_order_relaxed);
  for (int i = 0; i < n; ++i)
    if (addr < g_jit[i].hi && addr + len > g_jit[i].lo) {  // a range again: the larger
      if (addr < g_jit[i].lo) g_jit[i].lo = addr;
      if (addr + len > g_jit[i].hi) g_jit[i].hi = addr + len;
      return;
    }
  if (n == 16) return;
  g_jit[n] = {addr, addr + len};
  g_njit.store(n + 1, std::memory_order_release);
}

void note_image(uint64_t header, uint64_t len) {
  Hold hold(g_ranges_lock);
  g_ranges.forget(header, header + len);
  plain_forms::each_code_section(header, len, [](uint64_t lo, uint64_t hi) { g_ranges.add(lo, hi); });
}

void note_copy(uint64_t src, uint64_t dst, uint64_t len) {
  Hold hold(g_ranges_lock);
  g_ranges.copy(src, dst, len);
}

void forget(uint64_t addr, uint64_t len) {
  Hold hold(g_ranges_lock);
  g_ranges.forget(addr, addr + len);
}

void reset_after_fork() { new (&g_ranges_lock) Lock(); }  // (the lock may be another thread's, not here)

void forget_all() {
  reset_after_fork();
  g_ranges.count = 0;
  forget_stubs();
}

bool emulate(ucontext_t* uc) {
  const uint64_t pc = uc->uc_mcontext.pc;
  uint32_t insn;
  memcpy(&insn, reinterpret_cast<void*>(pc), sizeof insn);
  if (!emulate_insn(uc, insn)) return rewritten(pc, insn);  // another thread's rewrite: run it
  if (in_jit(pc))
    if (const uint32_t p = plain_form(insn); p && write_shared_word(pc, insn, p)) note_rewritten(pc, p);
  return true;
}

namespace {

bool emulate_insn(ucontext_t* uc, uint32_t insn) {
  auto& m = uc->uc_mcontext;
  // Before the feature flags: a host that has all of JSCVT, PAuth and RCpc still traps these.
  const uint32_t op = insn & 0xffffffe0u;
  if (op == 0xd53be020u) {  // mrs xN, CNTPCT_EL0
    g_cntpct.store(true, std::memory_order_relaxed);
    if (rewrite_page(m.pc)) return true;
  }
  if (op == 0xd53be000u ||  // mrs xN, CNTFRQ_EL0
      op == 0xd53be020u ||  // mrs xN, CNTPCT_EL0
      op == 0xd53be040u) {  // mrs xN, CNTVCT_EL0
    const unsigned rt = insn & 31;
    if (rt != 31) m.regs[rt] = op == 0xd53be000u ? host_frequency() : host_counter();
    m.pc += 4;
    return true;
  }
  // PACGA where fwprep found the host's cores to disagree on it: UDF #(1<<15 | m<<10 | n<<5 | d), in
  // the shared cache alone (tools/fwprep/cache.go: Options.SoftPacga).
  if ((insn & 0xffff8000u) == 0x8000u && m.pc >= vm::kSharedRegionBase && m.pc < vm::kAllocHint)
    return generic_pac(m, (insn >> 10) & 31, (insn >> 5) & 31, insn & 31);
  if (!g_jscvt && !g_address_pac && !g_generic_pac && !g_rcpc && !g_sha3) return false;
  if (plain_forms::plain_form(insn, lacks()) && rewrite_page(m.pc)) return true;
  if (g_jscvt && (insn & 0xfffffc00u) == 0x1e7e0000u) {
    const uint64_t pc = m.pc;
    if (!jscvt(m, insn)) return false;
    rewrite_jscvt(pc, insn);
    return true;
  }
  if (g_jscvt && branches_to_stub(m.pc, insn)) return true;  // run it again: the stub's turn
  if (g_sha3 && (insn & 0xff000000u) == 0xce000000u)
    return sha3(m, insn);
  if (g_generic_pac && (insn & 0xffe0fc00u) == 0x9ac03000u)
    return generic_pac(m, (insn >> 16) & 31, (insn >> 5) & 31, insn & 31);
  if (g_rcpc && (insn & 0x3ffffc00u) == 0x38bfc000u)
    return ldapr(m, insn);
  if (g_address_pac && address_pac(m, insn)) return true;
  return rewritten_meanwhile(m.pc);
}

}  // namespace

}  // namespace idroid::isa_compat
