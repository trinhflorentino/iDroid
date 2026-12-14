// SPDX-License-Identifier: GPL-3.0-or-later

#include <assert.h>
#include <stdint.h>
#include <stdio.h>

static void check_conversion(uint64_t bits, uint32_t expected, unsigned exact, uint64_t flags) {
  uint64_t value = UINT64_MAX, status;
  unsigned z;
  asm volatile("msr fpsr, xzr\n\t"
               "fmov d0, %3\n\t"
               "fjcvtzs %w0, d0\n\t"
               "cset %w1, eq\n\t"
               "mrs %2, fpsr"
               : "+&r"(value), "=&r"(z), "=r"(status) : "r"(bits) : "v0", "cc");
  assert(value == expected && z == exact && (status & 0x9f) == flags);
}

// FEAT_SHA3. The two lanes differ, and the last XAR overwrites its own input.
// The same program exercises the hardware and ikernel's SIGILL path on older CPUs.
__attribute__((target("sha3"))) static void check_sha3(void) {
  typedef uint64_t pair __attribute__((vector_size(16)));
  const pair a = {0x0123456789abcdefull, 0xdeadbeef0f0f0f0full};
  const pair b = {0x8665522110040833ull, 0x6789abcde1234567ull};
  const pair c = {0x00ff00ff11223344ull, 0x8f82cc667e513291ull};
  pair eor3, bcax, rax1, xar0, xar29, xar63 = a;
  asm volatile("eor3 %0.16b, %6.16b, %7.16b, %8.16b\n\t"
               "bcax %1.16b, %6.16b, %7.16b, %8.16b\n\t"
               "rax1 %2.2d, %6.2d, %7.2d\n\t"
               "xar %3.2d, %6.2d, %7.2d, #0\n\t"
               "xar %4.2d, %6.2d, %7.2d, #29\n\t"
               "xar %5.2d, %5.2d, %7.2d, #63"
               : "=&w"(eor3), "=&w"(bcax), "=&w"(rax1), "=&w"(xar0), "=&w"(xar29), "+w"(xar63)
               : "w"(a), "w"(b), "w"(c));
  for (int i = 0; i < 2; ++i) {
    uint64_t x = a[i] ^ b[i];
    assert(eor3[i] == (x ^ c[i]));
    assert(bcax[i] == (a[i] ^ (b[i] & ~c[i])));
    assert(rax1[i] == (a[i] ^ ((b[i] << 1) | (b[i] >> 63))));
    assert(xar0[i] == x);
    assert(xar29[i] == ((x >> 29) | (x << 35)));
    assert(xar63[i] == ((x >> 63) | (x << 1)));
  }
}

static void check_pointer_auth(void) {
  uint64_t loaded, code, repeated;
  uint64_t values[] = {0, 123};
  uint64_t* base = values;
  asm volatile("adr x9, 1f\n\t"
               "pacia x9, %4\n\t"
               "braa x9, %4\n\t"
               "brk #0\n"
               "1: ldraa %0, [%3, #8]!\n\t"
               "pacga %1, %0, %4\n\t"
               "pacga %2, %0, %4"
               : "=&r"(loaded), "=&r"(code), "=&r"(repeated), "+&r"(base)
               : "r"(0ull) : "x9", "memory");
  assert(loaded == values[1] && base == values + 1);
  assert(code == repeated && (uint32_t)code == 0);
}

static void check_pointer_auth_forms(void) {
  const uint64_t pointer = 0x0000000123456780ull;
  uint64_t a = pointer, b = pointer, c = pointer, d = pointer;
  asm volatile("pacib %0, %3\n\t"
               "autib %0, %3\n\t"
               "pacda %0, %3\n\t"
               "autda %0, %3\n\t"
               "pacdb %1, %3\n\t"
               "autdb %1, %3\n\t"
               "paciza %2\n\t"
               "autiza %2\n\t"
               "pacizb %2\n\t"
               "autizb %2"
               : "+r"(a), "+r"(b), "+r"(c)
               : "r"(0ull));
  asm volatile("xpaci %0\n\txpacd %0" : "+r"(d));
  assert(a == pointer && b == pointer && c == pointer && d == pointer);
}

static void check_pointer_auth_branches(void) {
  uint64_t got = 0;
  asm volatile("adr x9, 1f\n\t"
               "mov x10, #7\n\t"
               "braaz x9\n\t"
               "brk #0\n"
               "1: mov %0, x10"
               : "=&r"(got) : : "x9", "x10");
  assert(got == 7);
  asm volatile("adr x9, 1f\n\t"
               "blraaz x9\n\t"
               "b 2f\n"
               "1: mov x10, #9\n\t"
               "ret\n"
               "2: mov %0, x10"
               : "=&r"(got) : : "x9", "x10", "x30");
  assert(got == 9);
  asm volatile("adr x9, 1f\n\t"
               "mov x30, x9\n\t"
               "retaa\n\t"
               "brk #0\n"
               "1: mov %0, #11"
               : "=&r"(got) : : "x9", "x30");
  assert(got == 11);
}

static void check_ldapr(void) {
  uint8_t byte = 0x5a;
  uint16_t half = 0x1234;
  uint32_t word = 0x89abcdefu;
  uint64_t dword = 0x0123456789abcdefull;
  uint32_t b, h, w;
  uint64_t d;
  asm volatile("ldaprb %w0, [%4]\n\t"
               "ldaprh %w1, [%5]\n\t"
               "ldapr %w2, [%6]\n\t"
               "ldapr %3, [%7]"
               : "=&r"(b), "=&r"(h), "=&r"(w), "=&r"(d)
               : "r"(&byte), "r"(&half), "r"(&word), "r"(&dword)
               : "memory");
  assert(b == 0x5a && h == 0x1234 && w == 0x89abcdefu && d == 0x0123456789abcdefull);
}

static void check_ldraa(void) {
  static uint64_t table[300];
  for (unsigned i = 0; i < sizeof table / sizeof table[0]; ++i) table[i] = 0x1000 + i;
  uint64_t value;
  uint64_t* base = &table[33];
  asm volatile("ldraa %0, [%1, #-264]" : "=&r"(value) : "r"(base) : "memory");
  assert(value == table[0]);
  base = &table[0];
  asm volatile("ldrab %0, [%1, #2040]" : "=&r"(value) : "r"(base) : "memory");
  assert(value == table[255]);
  base = &table[10];
  asm volatile("ldraa %0, [%1, #-8]!" : "=&r"(value), "+r"(base) : : "memory");
  assert(value == table[9] && base == &table[9]);
  uint64_t code;
  asm volatile("pacga %0, %1, sp" : "=r"(code) : "r"(0x1234567890abcdefull));
  assert((uint32_t)code == 0);
}

int main(void) {
  check_conversion(0x4045000000000000ull, 42, 1, 0);
  check_conversion(0xc045c00000000000ull, 0xffffffd5u, 0, 1 << 4);
  check_conversion(0x8000000000000000ull, 0, 0, 0);  // Negative zero.
  check_conversion(0x41f0000000300000ull, 3, 0, 1);  // Wraps past 2^32.
  check_conversion(0x7ff8000000000000ull, 0, 0, 1);  // NaN.

  uint64_t fpcr;
  asm volatile("mrs %0, fpcr" : "=r"(fpcr));
  asm volatile("msr fpcr, %0" : : "r"(fpcr | (1ull << 24)));
  check_conversion(1, 0, 0, 1 << 7);  // Flush a subnormal input to zero.
  asm volatile("msr fpcr, %0" : : "r"(fpcr));

  check_sha3();
  check_pointer_auth();
  check_pointer_auth_forms();
  check_pointer_auth_branches();
  check_ldapr();
  check_ldraa();
  puts("done");
}
