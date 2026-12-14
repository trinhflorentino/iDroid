// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of Mach-O ad-hoc signing (guest/installer/adhoc_sign.h): verifies SHA-256
// test vectors, signing of unsigned thin and fat arm64 Mach-O binaries, idempotency on
// already-signed binaries, safe skipping of non-Mach-O files and symlinks, atomic
// temp-file safety without colliding with existing bundle entries, and an app's main
// executable signed with a team and entitlements (XML and DER, in their special slots).
//   scripts/test-host.sh
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "../../guest/installer/adhoc_sign.h"

static int failures;

static void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  } else {
    printf("ok %s\n", what);
  }
}

static std::string to_hex(const uint8_t* p, size_t n) {
  static const char digits[] = "0123456789abcdef";
  std::string out;
  out.reserve(n * 2);
  for (size_t i = 0; i < n; ++i) {
    out.push_back(digits[p[i] >> 4]);
    out.push_back(digits[p[i] & 0xf]);
  }
  return out;
}

static bool write_file(const std::string& path, const uint8_t* data, size_t len) {
  int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0755);
  if (fd < 0) return false;
  bool ok = adhoc_write_all(fd, data, len);
  if (close(fd) != 0) ok = false;
  return ok;
}

static bool read_file(const std::string& path, std::vector<uint8_t>* out) {
  struct stat st;
  if (lstat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) return false;
  int fd = open(path.c_str(), O_RDONLY);
  if (fd < 0) return false;
  out->resize(static_cast<size_t>(st.st_size));
  bool ok = st.st_size == 0 || adhoc_read_all(fd, out->data(), out->size());
  close(fd);
  return ok;
}

static bool has_sign_temp_files(const std::string& dirpath) {
  DIR* d = opendir(dirpath.c_str());
  if (!d) return true;
  bool found = false;
  while (struct dirent* ent = readdir(d)) {
    if (strncmp(ent->d_name, ".idroid-sign.", 13) == 0) {
      found = true;
      break;
    }
  }
  closedir(d);
  return found;
}

// Builds a minimal unsigned 64-bit arm64 Mach-O with __TEXT (of `text_size`, 16 KiB aligned)
// and __LINKEDIT (of `le_size`, intentionally unaligned if desired), plus an optional
// zero-sized LC_CODE_SIGNATURE placeholder.
static std::vector<uint8_t> make_macho(uint32_t cputype, uint32_t filetype, uint64_t text_size,
                                       uint64_t le_size, bool zero_cs_placeholder = false,
                                       bool dirty_hdr_pad = false) {
  const uint64_t total = text_size + le_size;
  std::vector<uint8_t> b(static_cast<size_t>(total), 0);

  // Fill __TEXT and __LINKEDIT payloads with deterministic non-zero bytes.
  for (uint64_t i = 0x4000; i < total; ++i) b[static_cast<size_t>(i)] = static_cast<uint8_t>((i * 131u) ^ 0x5Au);

  bool has_pagezero = (filetype == ADHOC_MH_EXECUTE);
  uint32_t ncmds = (has_pagezero ? 1u : 0u) + 3u + (zero_cs_placeholder ? 1u : 0u);
  // LC_SEGMENT_64(__PAGEZERO: 72) + LC_SEGMENT_64(__TEXT + 1 sect: 152) +
  // LC_SEGMENT_64(__LINKEDIT: 72) + LC_SYMTAB(24) + optional LC_CODE_SIGNATURE(16)
  uint32_t sizeofcmds = (has_pagezero ? 72u : 0u) + 152u + 72u + 24u + (zero_cs_placeholder ? 16u : 0u);

  adhoc_put_le32(&b[0], ADHOC_MH_MAGIC_64);
  adhoc_put_le32(&b[4], cputype);
  adhoc_put_le32(&b[8], 0);
  adhoc_put_le32(&b[12], filetype);
  adhoc_put_le32(&b[16], ncmds);
  adhoc_put_le32(&b[20], sizeofcmds);
  adhoc_put_le32(&b[24], 0);
  adhoc_put_le32(&b[28], 0);

  size_t off = 32;
  uint64_t text_vm = has_pagezero ? 0x100000000ULL : 0ULL;
  if (has_pagezero) {
    adhoc_put_le32(&b[off + 0], ADHOC_LC_SEGMENT_64);
    adhoc_put_le32(&b[off + 4], 72);
    memcpy(&b[off + 8], "__PAGEZERO", 10);
    adhoc_put_le64(&b[off + 24], 0);
    adhoc_put_le64(&b[off + 32], 0x100000000ULL);
    off += 72;
  }

  // __TEXT with 1 section (__text at 0x4000)
  adhoc_put_le32(&b[off + 0], ADHOC_LC_SEGMENT_64);
  adhoc_put_le32(&b[off + 4], 152);
  memcpy(&b[off + 8], "__TEXT", 6);
  adhoc_put_le64(&b[off + 24], text_vm);
  adhoc_put_le64(&b[off + 32], text_size);
  adhoc_put_le64(&b[off + 40], 0);
  adhoc_put_le64(&b[off + 48], text_size);
  adhoc_put_le32(&b[off + 56], 5);
  adhoc_put_le32(&b[off + 60], 5);
  adhoc_put_le32(&b[off + 64], 1);
  // section_64
  memcpy(&b[off + 72], "__text", 6);
  memcpy(&b[off + 88], "__TEXT", 6);
  adhoc_put_le64(&b[off + 104], text_vm + 0x4000);
  adhoc_put_le64(&b[off + 112], text_size - 0x4000);
  adhoc_put_le32(&b[off + 120], 0x4000);
  off += 152;

  // __LINKEDIT
  adhoc_put_le32(&b[off + 0], ADHOC_LC_SEGMENT_64);
  adhoc_put_le32(&b[off + 4], 72);
  memcpy(&b[off + 8], "__LINKEDIT", 10);
  adhoc_put_le64(&b[off + 24], text_vm + text_size);
  adhoc_put_le64(&b[off + 32], adhoc_align_up(le_size, 0x4000));
  adhoc_put_le64(&b[off + 40], text_size);
  adhoc_put_le64(&b[off + 48], le_size);
  adhoc_put_le32(&b[off + 56], 1);
  adhoc_put_le32(&b[off + 60], 1);
  off += 72;

  // LC_SYMTAB pointing inside __LINKEDIT
  adhoc_put_le32(&b[off + 0], ADHOC_LC_SYMTAB);
  adhoc_put_le32(&b[off + 4], 24);
  adhoc_put_le32(&b[off + 8], static_cast<uint32_t>(text_size));
  adhoc_put_le32(&b[off + 12], 1);
  adhoc_put_le32(&b[off + 16], static_cast<uint32_t>(text_size + 16));
  adhoc_put_le32(&b[off + 20], static_cast<uint32_t>(le_size - 16));
  off += 24;

  if (zero_cs_placeholder) {
    adhoc_put_le32(&b[off + 0], ADHOC_LC_CODE_SIGNATURE);
    adhoc_put_le32(&b[off + 4], 16);
    adhoc_put_le32(&b[off + 8], 0);
    adhoc_put_le32(&b[off + 12], 0);
    off += 16;
  }

  if (dirty_hdr_pad) b[off + 3] = 0xFF;
  return b;
}

static bool verify_signed_slice(const uint8_t* d, size_t len, const char* want_ident,
                                uint64_t want_exec_flags) {
  if (len < 32 || adhoc_le32(d) != ADHOC_MH_MAGIC_64) return false;
  uint32_t ncmds = adhoc_le32(d + 16), sizeofcmds = adhoc_le32(d + 20);
  if (32u + sizeofcmds > len) return false;

  bool found_cs = false, found_le = false;
  uint32_t cs_off = 0, cs_sz = 0;
  uint64_t le_vmsz = 0, le_foff = 0, le_fsz = 0;

  size_t off = 32;
  for (uint32_t i = 0; i < ncmds; ++i) {
    uint32_t cmd = adhoc_le32(d + off), csz = adhoc_le32(d + off + 4);
    if (cmd == ADHOC_LC_CODE_SIGNATURE) {
      found_cs = true;
      cs_off = adhoc_le32(d + off + 8);
      cs_sz = adhoc_le32(d + off + 12);
    } else if (cmd == ADHOC_LC_SEGMENT_64 && strncmp((const char*)(d + off + 8), "__LINKEDIT", 16) == 0) {
      found_le = true;
      le_vmsz = adhoc_le64(d + off + 32);
      le_foff = adhoc_le64(d + off + 40);
      le_fsz = adhoc_le64(d + off + 48);
    }
    off += csz;
  }
  if (!found_cs || !found_le || off != 32u + sizeofcmds) return false;
  if ((cs_off & 15u) != 0 || (uint64_t)cs_off + cs_sz != len) return false;
  if (le_foff + le_fsz != len || (le_vmsz & 0x3FFFu) != 0 || le_vmsz < le_fsz) return false;

  const uint8_t* sb = d + cs_off;
  if (adhoc_be32(sb) != ADHOC_CSMAGIC_EMBEDDED_SIGNATURE) return false;
  uint32_t sb_len = adhoc_be32(sb + 4), count = adhoc_be32(sb + 8);
  if (sb_len > cs_sz || count != 1) return false;
  uint32_t btype = adhoc_be32(sb + 12), boff = adhoc_be32(sb + 16);
  if (btype != 0 || boff + 88 > sb_len) return false;

  const uint8_t* cd = sb + boff;
  if (adhoc_be32(cd) != ADHOC_CSMAGIC_CODEDIRECTORY) return false;
  uint32_t cd_len = adhoc_be32(cd + 4);
  if (boff + cd_len > sb_len) return false;
  if (adhoc_be32(cd + 8) != ADHOC_CS_VERSION) return false;
  if (adhoc_be32(cd + 12) != ADHOC_CS_ADHOC) return false;
  uint32_t hash_off = adhoc_be32(cd + 16);
  uint32_t ident_off = adhoc_be32(cd + 20);
  uint32_t n_spec = adhoc_be32(cd + 24);
  uint32_t n_code = adhoc_be32(cd + 28);
  uint32_t code_limit = adhoc_be32(cd + 32);
  if (n_spec != 0 || code_limit != cs_off) return false;
  if (cd[36] != 32 || cd[37] != 2 || cd[39] != 14) return false;
  uint64_t exec_flags = ((uint64_t)adhoc_be32(cd + 80) << 32) | adhoc_be32(cd + 84);
  if (exec_flags != want_exec_flags) return false;
  if (strcmp((const char*)(cd + ident_off), want_ident) != 0) return false;

  uint32_t expect_slots = (code_limit + 16384u - 1u) / 16384u;
  if (n_code != expect_slots) return false;
  for (uint32_t i = 0; i < n_code; ++i) {
    size_t start = (size_t)i * 16384u;
    size_t chunk = (code_limit - start) < 16384u ? (code_limit - start) : 16384u;
    uint8_t expect[32];
    adhoc_sha256(d + start, chunk, expect);
    if (memcmp(cd + hash_off + (size_t)i * 32u, expect, 32) != 0) return false;
  }
  return true;
}

int main() {
  // 1. SHA-256 NIST test vectors
  {
    uint8_t h[32];
    adhoc_sha256(reinterpret_cast<const uint8_t*>(""), 0, h);
    check(to_hex(h, 32) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "sha256 empty string");
    adhoc_sha256(reinterpret_cast<const uint8_t*>("abc"), 3, h);
    check(to_hex(h, 32) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "sha256 abc");
    const char* s56 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    adhoc_sha256(reinterpret_cast<const uint8_t*>(s56), strlen(s56), h);
    check(to_hex(h, 32) == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
          "sha256 56-byte two-block padding");
  }

  const char* tmp = getenv("TMPDIR");
  if (!tmp || !*tmp) tmp = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
  char dir[256];
  snprintf(dir, sizeof dir, "%s/signtest.XXXXXX", tmp);
  if (!mkdtemp(dir)) {
    perror("mkdtemp");
    return 2;
  }

  // 2. Thin unsigned arm64 MH_EXECUTE (multi-page, unaligned __LINKEDIT end)
  {
    std::string p = std::string(dir) + "/Runner";
    auto raw = make_macho(ADHOC_CPU_TYPE_ARM64, ADHOC_MH_EXECUTE, 0x8000, 0x124);
    check(write_file(p, raw.data(), raw.size()), "write thin MH_EXECUTE");
    check(adhoc_sign_file(p.c_str(), "com.example.app") == ADHOC_SIGN_SIGNED, "sign thin MH_EXECUTE");
    std::vector<uint8_t> signed_bytes;
    check(read_file(p, &signed_bytes), "read signed MH_EXECUTE");
    check(verify_signed_slice(signed_bytes.data(), signed_bytes.size(), "com.example.app", 1),
          "verify signed MH_EXECUTE hashes & layout");
    check(adhoc_sign_file(p.c_str(), "com.example.app") == ADHOC_SIGN_SKIPPED,
          "idempotent re-sign skips already-signed MH_EXECUTE");
    std::vector<uint8_t> after;
    check(read_file(p, &after) && after == signed_bytes, "re-sign left bytes untouched");
    unlink(p.c_str());
  }

  // 2b. An app's entitlements, and a main executable signed with them and a team
  {
    uint8_t *xml = nullptr, *der = nullptr;
    size_t xml_len = 0, der_len = 0;
    check(adhoc_app_entitlements("IDROIDAPPS", "com.example.app", &xml, &xml_len, &der, &der_len),
          "build app entitlements");
    // What macOS codesign(1) writes as the DER entitlements for the same plist.
    check(to_hex(der, der_len) ==
              "7081a7020101b081a130340c166170706c69636174696f6e2d6964656e7469666965720c1a4944524f4944"
              "415050532e636f6d2e6578616d706c652e61707030310c23636f6d2e6170706c652e646576656c6f706572"
              "2e7465616d2d6964656e7469666965720c0a4944524f49444150505330360c166b6579636861696e2d6163"
              "636573732d67726f757073301c0c1a4944524f4944415050532e636f6d2e6578616d706c652e617070",
          "DER entitlements match codesign's");
    std::string x(reinterpret_cast<const char*>(xml), xml_len);
    check(x.find("<key>keychain-access-groups</key>\n\t<array>\n\t\t<string>IDROIDAPPS.com.example.app</string>") !=
                  std::string::npos &&
              x.find("<key>application-identifier</key>\n\t<string>IDROIDAPPS.com.example.app</string>") !=
                  std::string::npos,
          "XML entitlements name the access group and application identifier");
    uint8_t *x2 = nullptr, *d2 = nullptr;
    size_t x2_len = 0, d2_len = 0;
    check(adhoc_app_entitlements("T", "a<b&c", &x2, &x2_len, &d2, &d2_len) &&
              std::string(reinterpret_cast<const char*>(x2), x2_len).find("T.a&lt;b&amp;c") != std::string::npos,
          "XML entitlements escape markup");
    free(x2);
    free(d2);

    std::string p = std::string(dir) + "/Entitled";
    auto raw = make_macho(ADHOC_CPU_TYPE_ARM64, ADHOC_MH_EXECUTE, 0x8000, 0x124);
    check(write_file(p, raw.data(), raw.size()), "write entitled MH_EXECUTE");
    struct AdhocSignInfo info = {"com.example.app", "IDROIDAPPS", xml, xml_len, der, der_len};
    check(adhoc_sign_file_info(p.c_str(), &info) == ADHOC_SIGN_SIGNED, "sign MH_EXECUTE with entitlements");
    std::vector<uint8_t> b;
    check(read_file(p, &b), "read entitled MH_EXECUTE");
    // LC_CODE_SIGNATURE is the last load command added.
    uint32_t sizeofcmds = adhoc_le32(&b[20]);
    const uint8_t* lc = &b[32 + sizeofcmds - 16];
    bool ok = adhoc_le32(lc) == ADHOC_LC_CODE_SIGNATURE;
    uint32_t cs_off = adhoc_le32(lc + 8), cs_size = adhoc_le32(lc + 12);
    ok = ok && (uint64_t)cs_off + cs_size == b.size();
    const uint8_t* sb = ok ? &b[cs_off] : nullptr;
    ok = ok && adhoc_be32(sb) == ADHOC_CSMAGIC_EMBEDDED_SIGNATURE && adhoc_be32(sb + 8) == 4;
    static const uint32_t kTypes[4] = {0, 2, 5, 7};
    static const uint32_t kMagics[4] = {ADHOC_CSMAGIC_CODEDIRECTORY, ADHOC_CSMAGIC_REQUIREMENTS,
                                        ADHOC_CSMAGIC_EMBEDDED_ENTITLEMENTS,
                                        ADHOC_CSMAGIC_EMBEDDED_DER_ENTITLEMENTS};
    const uint8_t* blobs[4] = {};
    for (int i = 0; ok && i < 4; ++i) {
      ok = adhoc_be32(sb + 12 + i * 8) == kTypes[i];
      blobs[i] = sb + adhoc_be32(sb + 16 + i * 8);
      ok = ok && adhoc_be32(blobs[i]) == kMagics[i];
    }
    check(ok, "superblob holds CodeDirectory, requirements, XML and DER entitlements");
    if (ok) {
      const uint8_t* cd = blobs[0];
      uint32_t hash_off = adhoc_be32(cd + 16), n_spec = adhoc_be32(cd + 24), team_off = adhoc_be32(cd + 48);
      check(n_spec == 7, "CodeDirectory has 7 special slots");
      check(team_off && strcmp(reinterpret_cast<const char*>(cd + team_off), "IDROIDAPPS") == 0,
            "CodeDirectory names the team");
      check(strcmp(reinterpret_cast<const char*>(cd + adhoc_be32(cd + 20)), "com.example.app") == 0,
            "CodeDirectory keeps the identifier");
      check(adhoc_be32(blobs[2] + 4) == 8 + xml_len && memcmp(blobs[2] + 8, xml, xml_len) == 0 &&
                adhoc_be32(blobs[3] + 4) == 8 + der_len && memcmp(blobs[3] + 8, der, der_len) == 0,
            "entitlement blobs carry the payloads");
      bool slots = true;
      for (uint32_t slot = 1; slot <= 7; ++slot) {
        uint8_t want[32] = {};
        int i = slot == 2 ? 1 : slot == 5 ? 2 : slot == 7 ? 3 : -1;
        if (i > 0) adhoc_sha256(blobs[i], adhoc_be32(blobs[i] + 4), want);
        slots = slots && memcmp(cd + hash_off - slot * 32, want, 32) == 0;
      }
      check(slots, "special slots hash the blobs present, zero otherwise");
      uint8_t first[32];
      adhoc_sha256(b.data(), 16384, first);
      check(memcmp(cd + hash_off, first, 32) == 0, "code slot 0 follows the special slots");
    }
    free(xml);
    free(der);
    unlink(p.c_str());
  }

  // 3. Thin unsigned arm64 MH_DYLIB + zero-sized LC_CODE_SIGNATURE placeholder
  {
    std::string p = std::string(dir) + "/Lib.dylib";
    auto raw = make_macho(ADHOC_CPU_TYPE_ARM64, ADHOC_MH_DYLIB, 0x4000, 0x80, true);
    check(write_file(p, raw.data(), raw.size()), "write MH_DYLIB with empty CS slot");
    check(adhoc_sign_file(p.c_str(), "org.example.lib") == ADHOC_SIGN_SIGNED,
          "sign MH_DYLIB reusing empty CS slot");
    std::vector<uint8_t> signed_bytes;
    check(read_file(p, &signed_bytes), "read signed MH_DYLIB");
    check(adhoc_le32(signed_bytes.data() + 16) == 4, "empty CS slot reused (ncmds unchanged)");
    check(verify_signed_slice(signed_bytes.data(), signed_bytes.size(), "org.example.lib", 0),
          "verify signed MH_DYLIB hashes & layout");
    unlink(p.c_str());
  }

  // 4. Multi-slice FAT binary (x86_64 + unsigned arm64)
  {
    std::string p = std::string(dir) + "/Universal";
    auto x86 = make_macho(0x01000007u, ADHOC_MH_DYLIB, 0x4000, 0x40);
    auto arm = make_macho(ADHOC_CPU_TYPE_ARM64, ADHOC_MH_DYLIB, 0x8000, 0x94);
    uint32_t off0 = 0x4000;
    uint32_t off1 = static_cast<uint32_t>(adhoc_align_up(off0 + x86.size(), 0x4000));
    std::vector<uint8_t> fat(off1 + arm.size(), 0);
    adhoc_put_be32(&fat[0], ADHOC_FAT_MAGIC_BE);
    adhoc_put_be32(&fat[4], 2);
    // arch 0: x86_64
    adhoc_put_be32(&fat[8], 0x01000007u);
    adhoc_put_be32(&fat[12], 3);
    adhoc_put_be32(&fat[16], off0);
    adhoc_put_be32(&fat[20], static_cast<uint32_t>(x86.size()));
    adhoc_put_be32(&fat[24], 14);
    // arch 1: arm64
    adhoc_put_be32(&fat[28], ADHOC_CPU_TYPE_ARM64);
    adhoc_put_be32(&fat[32], 0);
    adhoc_put_be32(&fat[36], off1);
    adhoc_put_be32(&fat[40], static_cast<uint32_t>(arm.size()));
    adhoc_put_be32(&fat[44], 14);
    memcpy(&fat[off0], x86.data(), x86.size());
    memcpy(&fat[off1], arm.data(), arm.size());

    check(write_file(p, fat.data(), fat.size()), "write universal FAT binary");
    check(adhoc_sign_file(p.c_str(), "com.example.fat") == ADHOC_SIGN_SIGNED, "sign universal FAT");
    std::vector<uint8_t> out;
    check(read_file(p, &out), "read signed FAT");
    check(out.size() > fat.size() && adhoc_be32(&out[0]) == ADHOC_FAT_MAGIC_BE && adhoc_be32(&out[4]) == 2,
          "FAT header valid");
    uint32_t o0 = adhoc_be32(&out[16]), s0 = adhoc_be32(&out[20]);
    uint32_t o1 = adhoc_be32(&out[36]), s1 = adhoc_be32(&out[40]);
    check(s0 == x86.size() && memcmp(&out[o0], x86.data(), x86.size()) == 0,
          "FAT x86_64 slice preserved verbatim");
    check((o1 & 0x3FFFu) == 0 && o1 + s1 <= out.size() &&
              verify_signed_slice(&out[o1], s1, "com.example.fat", 0),
          "FAT arm64 slice signed and verified");
    check(adhoc_sign_file(p.c_str(), "com.example.fat") == ADHOC_SIGN_SKIPPED,
          "idempotent re-sign skips signed FAT");
    unlink(p.c_str());
  }

  // 5. Edge cases: non-Mach-O, Java .class (0xCAFEBABE), MH_OBJECT, symlink, dirty pad, missing
  {
    std::string txt = std::string(dir) + "/plain.txt";
    const char* msg = "hello world, this is longer than 32 bytes for magic test";
    check(write_file(txt, reinterpret_cast<const uint8_t*>(msg), strlen(msg)), "write plain text");
    check(adhoc_sign_file(txt.c_str(), "plain") == ADHOC_SIGN_SKIPPED, "skip plain text");
    unlink(txt.c_str());

    std::string cls = std::string(dir) + "/Foo.class";
    std::vector<uint8_t> javacls(64, 0);
    adhoc_put_be32(&javacls[0], 0xCAFEBABEu);
    adhoc_put_be32(&javacls[4], 0x0000003Du);  // Java 17 class version (nfat=61 > 32)
    check(write_file(cls, javacls.data(), javacls.size()), "write Java class header");
    check(adhoc_sign_file(cls.c_str(), "Foo") == ADHOC_SIGN_SKIPPED, "skip Java .class 0xCAFEBABE");
    unlink(cls.c_str());

    std::string obj = std::string(dir) + "/file.o";
    auto obj_raw = make_macho(ADHOC_CPU_TYPE_ARM64, 1 /* MH_OBJECT */, 0x4000, 0x40);
    check(write_file(obj, obj_raw.data(), obj_raw.size()), "write MH_OBJECT");
    check(adhoc_sign_file(obj.c_str(), "file.o") == ADHOC_SIGN_SKIPPED, "skip MH_OBJECT");
    unlink(obj.c_str());

    std::string target = std::string(dir) + "/target_bin";
    std::string lnk = std::string(dir) + "/sym_bin";
    auto raw = make_macho(ADHOC_CPU_TYPE_ARM64, ADHOC_MH_DYLIB, 0x4000, 0x40);
    check(write_file(target, raw.data(), raw.size()), "write symlink target");
    check(symlink("target_bin", lnk.c_str()) == 0, "create symlink");
    check(adhoc_sign_file(lnk.c_str(), "sym") == ADHOC_SIGN_SKIPPED, "skip symlink");
    std::vector<uint8_t> after_sym;
    check(read_file(target, &after_sym) && after_sym == raw, "symlink target left untouched");
    unlink(lnk.c_str());
    unlink(target.c_str());

    std::string dirty = std::string(dir) + "/dirty_pad";
    auto dirty_raw = make_macho(ADHOC_CPU_TYPE_ARM64, ADHOC_MH_DYLIB, 0x4000, 0x40, false, true);
    check(write_file(dirty, dirty_raw.data(), dirty_raw.size()), "write dirty-padding Mach-O");
    check(adhoc_sign_file(dirty.c_str(), "dirty") == ADHOC_SIGN_ERROR,
          "error on non-zero header padding");
    std::vector<uint8_t> after_dirty;
    check(read_file(dirty, &after_dirty) && after_dirty == dirty_raw,
          "failed sign preserves original file");
    check(!has_sign_temp_files(dir), "no temp file left after error");
    unlink(dirty.c_str());

    check(adhoc_sign_file((std::string(dir) + "/missing").c_str(), "x") == ADHOC_SIGN_ERROR,
          "error on missing path");
  }

  // 6. Temp-file safety: existing sibling files/symlinks, mode preservation, mkstemp failure
  {
    auto raw = make_macho(ADHOC_CPU_TYPE_ARM64, ADHOC_MH_DYLIB, 0x4000, 0x60);
    const std::string keep_str = "pre-existing sibling bundle entry must stay intact";
    const std::vector<uint8_t> keep_bytes(keep_str.begin(), keep_str.end());

    // 6a. Pre-existing regular file named <binary>.idroid-sign + mode preservation
    std::string bin = std::string(dir) + "/Collide";
    std::string sib = bin + ".idroid-sign";
    check(write_file(bin, raw.data(), raw.size()) && chmod(bin.c_str(), 0751) == 0,
          "write binary with custom mode");
    check(write_file(sib, keep_bytes.data(), keep_bytes.size()), "write colliding sibling file");
    check(adhoc_sign_file(bin.c_str(), "com.example.collide") == ADHOC_SIGN_SIGNED,
          "sign binary beside existing .idroid-sign file");
    std::vector<uint8_t> signed_bin, after_sib;
    struct stat st;
    check(read_file(bin, &signed_bin) &&
              verify_signed_slice(signed_bin.data(), signed_bin.size(), "com.example.collide", 0),
          "signed colliding binary valid");
    check(lstat(bin.c_str(), &st) == 0 && (st.st_mode & 0777u) == 0751u,
          "signed binary preserved file mode");
    check(read_file(sib, &after_sib) && after_sib == keep_bytes,
          "pre-existing sibling .idroid-sign file untouched");
    check(!has_sign_temp_files(dir), "no temp file left after sibling-file sign");
    unlink(sib.c_str());
    unlink(bin.c_str());

    // 6b. Pre-existing symlink named <binary>.idroid-sign -> victim
    std::string bin2 = std::string(dir) + "/CollideSym";
    std::string victim = std::string(dir) + "/victim";
    std::string sib_lnk = bin2 + ".idroid-sign";
    check(write_file(bin2, raw.data(), raw.size()), "write binary beside sibling symlink");
    check(write_file(victim, keep_bytes.data(), keep_bytes.size()), "write symlink victim");
    check(symlink("victim", sib_lnk.c_str()) == 0, "create colliding sibling symlink");
    check(adhoc_sign_file(bin2.c_str(), "com.example.collidesym") == ADHOC_SIGN_SIGNED,
          "sign binary beside existing .idroid-sign symlink");
    std::vector<uint8_t> signed_bin2, after_victim;
    check(read_file(bin2, &signed_bin2) &&
              verify_signed_slice(signed_bin2.data(), signed_bin2.size(), "com.example.collidesym", 0),
          "signed binary beside symlink valid");
    check(lstat(sib_lnk.c_str(), &st) == 0 && S_ISLNK(st.st_mode),
          "pre-existing sibling symlink preserved");
    check(read_file(victim, &after_victim) && after_victim == keep_bytes,
          "sibling symlink target untouched");
    check(!has_sign_temp_files(dir), "no temp file left after sibling-symlink sign");
    unlink(sib_lnk.c_str());
    unlink(victim.c_str());
    unlink(bin2.c_str());

    // 6c. Temp file creation failure (read-only directory) preserves original and siblings
    if (geteuid() != 0) {
      std::string ro_dir = std::string(dir) + "/ro";
      std::string ro_bin = ro_dir + "/Blocked";
      std::string ro_sib = ro_bin + ".idroid-sign";
      check(mkdir(ro_dir.c_str(), 0755) == 0, "create read-only test subdir");
      check(write_file(ro_bin, raw.data(), raw.size()), "write binary in subdir");
      check(write_file(ro_sib, keep_bytes.data(), keep_bytes.size()), "write sibling in subdir");
      check(chmod(ro_dir.c_str(), 0555) == 0, "make subdir read-only");
      check(adhoc_sign_file(ro_bin.c_str(), "com.example.blocked") == ADHOC_SIGN_ERROR,
            "error when temp file cannot be created in read-only dir");
      chmod(ro_dir.c_str(), 0755);
      std::vector<uint8_t> after_ro_bin, after_ro_sib;
      check(read_file(ro_bin, &after_ro_bin) && after_ro_bin == raw,
            "read-only dir failure preserves original binary");
      check(read_file(ro_sib, &after_ro_sib) && after_ro_sib == keep_bytes,
            "read-only dir failure preserves sibling file");
      check(!has_sign_temp_files(ro_dir), "no temp file left in read-only dir");
      unlink(ro_sib.c_str());
      unlink(ro_bin.c_str());
      rmdir(ro_dir.c_str());
    }
  }

  rmdir(dir);

  if (failures) {
    fprintf(stderr, "signtest: %d failed\n", failures);
    return 1;
  }
  printf("signtest: all ok\n");
  return 0;
}
