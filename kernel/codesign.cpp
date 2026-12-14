// SPDX-License-Identifier: GPL-3.0-or-later

// Code signatures of guest executables: the identifier, team ID and entitlements from the
// Mach-O's embedded signature (LC_CODE_SIGNATURE superblob), for csops. Nothing is
// verified; the firmware's binaries are all platform binaries.
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>

#include "darwin.h"
#include "log.h"
#include "path.h"
#include "pidfd.h"
#include "proc.h"
#include "trap.h"

namespace idroid::trap {
namespace {

namespace d = idroid::darwin;

uint32_t be32(const uint8_t* p) { return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3]; }
uint32_t le32(const uint8_t* p) { uint32_t v; memcpy(&v, p, 4); return v; }

// Minimal SHA-256 (FIPS 180-4) for computing CS_OPS_CDHASH from CodeDirectory blobs.
void sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
  static constexpr uint32_t kK[64] = {
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  };
  auto rotr = [](uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); };
  uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  auto compress = [&](const uint8_t blk[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) w[i] = be32(blk + i * 4);
    for (int i = 16; i < 64; ++i) {
      uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
      uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; ++i) {
      uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      uint32_t ch = (e & f) ^ ((~e) & g);
      uint32_t t1 = hh + S1 + ch + kK[i] + w[i];
      uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      uint32_t t2 = S0 + maj;
      hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  };
  size_t off = 0;
  for (; off + 64 <= len; off += 64) compress(data + off);
  uint8_t tail[128] = {};
  size_t rem = len - off;
  if (rem) memcpy(tail, data + off, rem);
  tail[rem] = 0x80;
  size_t total = (rem < 56) ? 64 : 128;
  uint64_t bits = static_cast<uint64_t>(len) * 8;
  for (int i = 0; i < 8; ++i) tail[total - 1 - i] = static_cast<uint8_t>(bits >> (i * 8));
  compress(tail);
  if (total == 128) compress(tail + 64);
  for (int i = 0; i < 8; ++i) {
    out[i * 4 + 0] = static_cast<uint8_t>(h[i] >> 24);
    out[i * 4 + 1] = static_cast<uint8_t>(h[i] >> 16);
    out[i * 4 + 2] = static_cast<uint8_t>(h[i] >> 8);
    out[i * 4 + 3] = static_cast<uint8_t>(h[i]);
  }
}

// Which file a signature was read from. A binary replaced at its path (an app reinstalled
// into its container) is another file, with a signature of its own; as on XNU, a process
// still running the old one keeps the old one's (proc::ExecImage).
struct FileId {
  uint64_t dev, ino, size;
  int64_t mtime_ns;
  bool operator==(const FileId& o) const {
    return dev == o.dev && ino == o.ino && size == o.size && mtime_ns == o.mtime_ns;
  }
};

FileId file_id(const struct stat& st) {
  return {static_cast<uint64_t>(st.st_dev), static_cast<uint64_t>(st.st_ino),
          static_cast<uint64_t>(st.st_size),
          static_cast<int64_t>(st.st_mtim.tv_sec) * 1000000000 + st.st_mtim.tv_nsec};
}

struct Sig {
  uint32_t hash;
  char path[512];
  FileId file;  // zero: nothing at the path
  char ident[256];
  char team[64];
  uint64_t slice_offset;
  uint8_t cdhash[20];
  bool has_cdhash;
  uint8_t* superblob;  // CS_SuperBlob (0xfade0cc0) for CS_OPS_BLOB
  uint32_t superblob_len;
  uint8_t* ents;       // XML entitlements blob, with its header
  uint32_t ents_len;
  uint8_t* der;        // DER entitlements blob, with its header
  uint32_t der_len;
};

constexpr int kCache = 512;
std::mutex g_sig_mu;
Sig g_cache[kCache];
int g_next;
int g_count;

uint32_t path_hash(const char* s) {
  uint32_t h = 2166136261u;
  for (const auto* p = reinterpret_cast<const unsigned char*>(s); *p; ++p)
    h = (h ^ *p) * 16777619u;
  return h;
}

// Reads the signature of a (thin or fat) arm64e Mach-O from `fd`.
bool load(int fd, Sig* s) {
  uint8_t h[32];
  uint64_t base = 0;
  bool ok = false;
  if (pread(fd, h, 32, 0) == 32 && be32(h) == 0xCAFEBABE) {  // fat: pick arm64
    uint32_t n = be32(h + 4);
    for (uint32_t i = 0; i < n && i < 8; ++i) {
      uint8_t a[20];
      if (pread(fd, a, 20, 8 + i * 20) != 20) break;
      if (be32(a) == 0x0100000C) { base = be32(a + 8); if ((be32(a + 4) & 0xff) == 2) break; }
    }
    pread(fd, h, 32, static_cast<off_t>(base));
  }
  if (le32(h) == 0xFEEDFACF) {
    s->slice_offset = base;
    uint32_t ncmds = le32(h + 16), sz = le32(h + 20);
    uint8_t* cmds = static_cast<uint8_t*>(malloc(sz));
    if (pread(fd, cmds, sz, static_cast<off_t>(base + 32)) == static_cast<ssize_t>(sz)) {
      for (uint32_t i = 0, off = 0; i < ncmds && off + 8 <= sz; ++i) {
        uint32_t cmd = le32(cmds + off), csz = le32(cmds + off + 4);
        if (cmd == 0x1d) {  // LC_CODE_SIGNATURE
          uint32_t dataoff = le32(cmds + off + 8), datasize = le32(cmds + off + 12);
          uint8_t* blob = static_cast<uint8_t*>(malloc(datasize));
          if (pread(fd, blob, datasize, static_cast<off_t>(base + dataoff)) == static_cast<ssize_t>(datasize) &&
              datasize >= 12 && be32(blob) == 0xfade0cc0) {
            uint32_t slen = be32(blob + 4);
            if (slen >= 12 && slen <= datasize) {
              s->superblob = static_cast<uint8_t*>(malloc(slen));
              memcpy(s->superblob, blob, slen);
              s->superblob_len = slen;
            }
            uint32_t count = be32(blob + 8);
            bool best_sha256 = false;
            for (uint32_t k = 0; k < count; ++k) {
              uint32_t type = be32(blob + 12 + k * 8), boff = be32(blob + 16 + k * 8);
              if (boff + 8 > datasize) continue;
              const uint8_t* b = blob + boff;
              uint32_t magic = be32(b), blen = be32(b + 4);
              if (boff + blen > datasize) continue;
              if (magic == 0xfade0c02 && (type == 0 || (type >= 0x1000 && type < 0x1005))) {
                uint8_t htype = blen > 37 ? b[37] : 0;
                if (type == 0) {
                  uint32_t version = be32(b + 8), ioff = be32(b + 20);
                  if (ioff < blen) snprintf(s->ident, sizeof s->ident, "%s", reinterpret_cast<const char*>(b + ioff));
                  if (version >= 0x20200) {
                    uint32_t toff = be32(b + 48);
                    if (toff && toff < blen) snprintf(s->team, sizeof s->team, "%s", reinterpret_cast<const char*>(b + toff));
                  }
                  ok = true;
                }
                if (htype == 2 && (!s->has_cdhash || !best_sha256)) {
                  uint8_t digest[32];
                  sha256(b, blen, digest);
                  memcpy(s->cdhash, digest, 20);
                  s->has_cdhash = true;
                  best_sha256 = true;
                }
              } else if (magic == 0xfade7171) {
                s->ents = static_cast<uint8_t*>(malloc(blen));
                memcpy(s->ents, b, blen);
                s->ents_len = blen;
              } else if (magic == 0xfade7172) {
                s->der = static_cast<uint8_t*>(malloc(blen));
                memcpy(s->der, b, blen);
                s->der_len = blen;
              }
            }
          }
          free(blob);
        }
        off += csz;
      }
    }
    free(cmds);
  }
  return ok;
}

// A descriptor on the file a process runs (img), now that its path names another: the one
// the process holds (proc.cpp: hold_image), taken over with pidfd_getfd or reopened through
// /proc. -1 when neither is allowed, or the process holds no such file.
int open_image(const proc::ExecImage& img, const FileId& want) {
  if (img.fd < 0 || img.host_pid <= 0) return -1;
  int fd = -1;
  if (img.host_pid == getpid()) {
    fd = fcntl(img.fd, F_DUPFD_CLOEXEC, 0);
  } else {
    fd = pidfd::duplicate(img.host_pid, img.fd);
    if (fd < 0) {
      char p[64];
      snprintf(p, sizeof p, "/proc/%d/fd/%d", img.host_pid, img.fd);
      fd = open(p, O_RDONLY | O_CLOEXEC);
    }
  }
  struct stat st;
  if (fd >= 0 && (fstat(fd, &st) != 0 || !(file_id(st) == want))) {
    close(fd);
    fd = -1;
  }
  return fd;
}

Sig* find(uint32_t h, const char* guest_path, const FileId& file) {
  for (int i = 0; i < g_count; ++i) {
    Sig& c = g_cache[i];
    if (c.hash == h && c.file == file && strcmp(c.path, guest_path) == 0) return &c;
  }
  return nullptr;
}

// The signature of the executable at guest_path, or, given img, of the file a process
// started from it runs (which may since have been replaced at that path).
const Sig* sig_of(const char* guest_path, const proc::ExecImage* img = nullptr) {
  const uint32_t h = path_hash(guest_path);
  const FileId ran = img ? FileId{img->dev, img->ino, img->size, img->mtime_ns} : FileId{};
  if (ran.ino)
    if (const Sig* c = find(h, guest_path, ran)) return c;
  char hp[path::kMax];
  const bool resolved = path::resolve(guest_path, true, hp) == 0;
  struct stat st;
  FileId now = {};
  if (resolved && stat(hp, &st) == 0) now = file_id(st);
  int fd = -1;
  if (ran.ino && !(ran == now)) {
    fd = open_image(*img, ran);
    if (fd >= 0) now = ran;
    else  // answered from the file now at the path, as before images were tracked
      ILOG(kMissing, "csops: %s was replaced, and the old file host pid %d runs cannot be read",
           guest_path, img->host_pid);
  }
  if (fd < 0) {
    if (const Sig* c = find(h, guest_path, now)) return c;
    if (resolved) fd = open(hp, O_RDONLY | O_CLOEXEC);
    if (fd >= 0 && fstat(fd, &st) == 0) now = file_id(st);
  }
  const int idx = g_next++ % kCache;
  if (g_count < kCache) ++g_count;
  Sig& s = g_cache[idx];
  free(s.superblob);
  free(s.ents);
  free(s.der);
  s = {};
  s.hash = h;
  snprintf(s.path, sizeof s.path, "%s", guest_path);
  s.file = now;
  if (fd >= 0) {
    load(fd, &s);
    close(fd);
  }
  return &s;
}

int copy_token(const void* start, uint32_t length, uint64_t usize, uint64_t uaddr) {
  uint8_t fake[8] = {};
  if (usize < 8) return d::ERANGE_;
  if (!start) {
    memcpy(reinterpret_cast<void*>(uaddr), fake, 8);
    return 0;
  }
  if (usize < length) {
    uint32_t l = __builtin_bswap32(length);
    memcpy(fake + 4, &l, 4);
    memcpy(reinterpret_cast<void*>(uaddr), fake, 8);
    return d::ERANGE_;
  }
  memcpy(reinterpret_cast<void*>(uaddr), start, length);
  return 0;
}

}  // namespace

// The value of an entitlement in a program's signature, read from the XML form
// (<key>NAME</key> followed by the value): "" when the entitlement is absent or false, the
// text of its first string when it is a string or a list of strings, "true" otherwise.
bool entitlement(const char* guest_path, const char* key, char* out, size_t cap) {
  out[0] = 0;
  // Asked of this process's own executable (its exec, its MIG calls): the file it runs.
  proc::ExecImage img;
  char own[512];
  const bool self = proc::image_of(proc::self_pid(), own, sizeof own, &img) && strcmp(own, guest_path) == 0;
  std::lock_guard<std::mutex> lock(g_sig_mu);
  const Sig* s = sig_of(guest_path, self ? &img : nullptr);
  if (!s->ents || s->ents_len <= 8) return false;
  char want[200];
  int n = snprintf(want, sizeof want, "<key>%s</key>", key);
  const char* p = static_cast<const char*>(memmem(s->ents + 8, s->ents_len - 8, want, static_cast<size_t>(n)));
  if (!p) return false;
  const char* end = reinterpret_cast<const char*>(s->ents) + s->ents_len;
  p += n;
  auto skip = [&](const char* tag) {
    while (p < end && (*p == ' ' || *p == '\n' || *p == '\t' || *p == '\r')) ++p;
    size_t len = strlen(tag);
    if (static_cast<size_t>(end - p) < len || memcmp(p, tag, len)) return false;
    p += len;
    return true;
  };
  if (skip("<false/>")) return false;
  skip("<array>");
  if (skip("<string>")) {
    const char* e = static_cast<const char*>(memmem(p, static_cast<size_t>(end - p), "</string>", 9));
    size_t len = e ? static_cast<size_t>(e - p) : 0;
    if (len >= cap) len = cap - 1;
    memcpy(out, p, len);
    out[len] = 0;
  } else {
    snprintf(out, cap, "true");
  }
  return true;
}

// csops(pid, ops, useraddr, usersize) / csops_audittoken(..., token)
Sys csops(Ctx&, const uint64_t* a) {
  int32_t pid = static_cast<int32_t>(a[0]);
  uint32_t ops = static_cast<uint32_t>(a[1]);
  uint64_t uaddr = a[2], usize = a[3];
  char gpath[512];
  proc::ExecImage img;
  if (!proc::image_of(pid ? pid : proc::self_pid(), gpath, sizeof gpath, &img)) return Sys::fail(d::ESRCH_);
  switch (ops) {
    case 0: {  // STATUS: as a hardened, validated platform binary: CS_VALID, HARD, KILL,
               // RESTRICT, ENFORCEMENT, REQUIRE_LV, ENTITLEMENTS_VALIDATED, DYLD_PLATFORM,
               // PLATFORM_BINARY, SIGNED (daemons trust entitlements only when validated)
      uint32_t flags = 0x1 | 0x100 | 0x200 | 0x800 | 0x1000 | 0x2000 | 0x4000 | 0x2000000 | 0x4000000 | 0x20000000;
      if (usize >= 4) memcpy(reinterpret_cast<void*>(uaddr), &flags, 4);
      return Sys::ok();
    }
    case 5: {  // CDHASH
      if (usize < 20) return Sys::fail(d::ERANGE_);
      std::lock_guard<std::mutex> lock(g_sig_mu);
      const Sig* s = sig_of(gpath, &img);
      if (s->has_cdhash) memcpy(reinterpret_cast<void*>(uaddr), s->cdhash, 20);
      else memset(reinterpret_cast<void*>(uaddr), 0, 20);
      return Sys::ok();
    }
    case 6: {  // PIDOFFSET: Mach-O slice offset inside a fat binary (off_t)
      if (usize < 8) return Sys::fail(d::ERANGE_);
      std::lock_guard<std::mutex> lock(g_sig_mu);
      const Sig* s = sig_of(gpath, &img);
      uint64_t off = s->slice_offset;
      memcpy(reinterpret_cast<void*>(uaddr), &off, 8);
      return Sys::ok();
    }
    case 10: {  // BLOB: embedded CS_SuperBlob (0xfade0cc0)
      std::lock_guard<std::mutex> lock(g_sig_mu);
      const Sig* s = sig_of(gpath, &img);
      if (!s->superblob) return Sys::fail(d::ENOENT_);
      int e = copy_token(s->superblob, s->superblob_len, usize, uaddr);
      return e ? Sys::fail(e) : Sys::ok();
    }
    case 7: case 16: {  // ENTITLEMENTS_BLOB, DER_ENTITLEMENTS_BLOB
      std::lock_guard<std::mutex> lock(g_sig_mu);
      const Sig* s = sig_of(gpath, &img);
      int e = ops == 7 ? copy_token(s->ents, s->ents_len, usize, uaddr) : copy_token(s->der, s->der_len, usize, uaddr);
      return e ? Sys::fail(e) : Sys::ok();
    }
    case 11: case 14: {  // IDENTITY, TEAMID
      std::lock_guard<std::mutex> lock(g_sig_mu);
      const Sig* s = sig_of(gpath, &img);
      const char* id = ops == 11 ? s->ident : s->team;
      if (!id[0]) return Sys::fail(d::ENOENT_);
      if (usize < 8) return Sys::fail(d::ERANGE_);
      uint32_t idlen = static_cast<uint32_t>(strlen(id)) + 1, len = idlen + 8;
      uint8_t fake[8] = {};
      uint32_t l = __builtin_bswap32(len);
      memcpy(fake + 4, &l, 4);
      memcpy(reinterpret_cast<void*>(uaddr), fake, 8);
      if (usize < len) return Sys::fail(d::ERANGE_);
      memcpy(reinterpret_cast<uint8_t*>(uaddr) + 8, id, idlen);
      return Sys::ok();
    }
    case 17: {  // VALIDATION_CATEGORY: platform
      uint32_t cat = 1;
      if (usize >= 4) memcpy(reinterpret_cast<void*>(uaddr), &cat, 4);
      return Sys::ok();
    }
    case 1: case 2: case 3: case 8: case 9: case 12: case 13: case 15:
      return Sys::ok();  // mark/clear operations
    default:
      ILOG(kMissing, "csops op %u", ops);
      return Sys::fail(d::EINVAL_);
  }
}

}  // namespace idroid::trap
