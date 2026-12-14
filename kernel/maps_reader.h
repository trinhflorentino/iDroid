// SPDX-License-Identifier: GPL-3.0-or-later

// Finds in the text of /proc/self/maps, taken in pieces, the first mapping that ends above an
// address, is not PROT_NONE and meets [guest_lo, guest_hi).
#pragma once
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace idroid::memobj {

inline uint64_t parse_hex(const char*& p, const char* e) {
  uint64_t v = 0;
  for (; p < e; ++p) {
    if (*p >= '0' && *p <= '9') v = v << 4 | static_cast<uint64_t>(*p - '0');
    else if (*p >= 'a' && *p <= 'f') v = v << 4 | static_cast<uint64_t>(*p - 'a' + 10);
    else if (*p >= 'A' && *p <= 'F') v = v << 4 | static_cast<uint64_t>(*p - 'A' + 10);
    else break;
  }
  return v;
}

// Finds needle inside [hay, hay_end) without requiring NUL termination.
inline const char* find_substr(const char* hay, const char* hay_end, const char* needle, size_t nlen) {
  if (nlen == 0) return hay;
  if (static_cast<size_t>(hay_end - hay) < nlen) return nullptr;
  const char* last = hay_end - nlen;
  for (const char* p = hay; p <= last; ++p) {
    if (*p == needle[0] && memcmp(p, needle, nlen) == 0) return p;
  }
  return nullptr;
}

// Extracts positive mem-<id> from a /proc/self/maps line tail, or 0 if not a live shm entry.
inline int32_t parse_shm_entry_id(const char* p, const char* e) {
  static constexpr char kPrefix[] = "/.ikernel-shm/mem-";
  static constexpr size_t kPrefixLen = sizeof(kPrefix) - 1;
  static constexpr char kDeleted[] = "(deleted)";
  static constexpr size_t kDeletedLen = sizeof(kDeleted) - 1;
  const char* m = find_substr(p, e, kPrefix, kPrefixLen);
  if (!m) return 0;
  if (find_substr(m + kPrefixLen, e, kDeleted, kDeletedLen)) return 0;
  const char* d = m + kPrefixLen;
  if (d >= e || *d < '0' || *d > '9') return 0;
  uint64_t id = 0;
  while (d < e && *d >= '0' && *d <= '9') {
    id = id * 10 + static_cast<uint64_t>(*d - '0');
    if (id > static_cast<uint64_t>(INT32_MAX)) return 0;
    ++d;
  }
  return id > 0 ? static_cast<int32_t>(id) : 0;
}

// Fast non-sscanf parser for one NUL-terminated /proc/self/maps line. Returns false if the
// line is malformed or ends at or below `min_hi` (short-circuiting before parsing perms/offset).
inline bool parse_maps_line(const char* s, size_t len, uint64_t min_hi, uint64_t* lo_out,
                            uint64_t* hi_out, uint64_t* off_out, int* prot_out, bool* shared_out,
                            const char** path_out) {
  const char* p = s;
  const char* e = s + len;
  const char* lo_start = p;
  const uint64_t lo = parse_hex(p, e);
  if (p == lo_start || p >= e || *p++ != '-') return false;
  const char* hi_start = p;
  const uint64_t hi = parse_hex(p, e);
  if (p == hi_start || hi <= min_hi) return false;
  while (p < e && (*p == ' ' || *p == '\t')) ++p;
  if (e - p < 4) return false;
  const char* perm = p;
  p += 4;
  while (p < e && (*p == ' ' || *p == '\t')) ++p;
  const char* off_start = p;
  const uint64_t off = parse_hex(p, e);
  if (p == off_start) return false;
  // Skip dev and inode fields to reach the path tail.
  for (int skip = 0; skip < 2; ++skip) {
    while (p < e && (*p == ' ' || *p == '\t')) ++p;
    if (p >= e) return false;
    while (p < e && *p != ' ' && *p != '\t') ++p;
  }
  *lo_out = lo;
  *hi_out = hi;
  *off_out = off;
  *prot_out = (perm[0] == 'r' ? 1 : 0) | (perm[1] == 'w' ? 2 : 0) | (perm[2] == 'x' ? 4 : 0);
  *shared_out = (perm[3] == 's');
  *path_out = p;
  return true;
}

class MapsReader {
 public:
  MapsReader(uint64_t at, uint64_t guest_lo, uint64_t guest_hi) : at_(at), glo_(guest_lo), ghi_(guest_hi) {}

  // The next `n` bytes of the text; true once the mapping is found (the fields below).
  bool take(const char* text, size_t n) {
    const char* end = text + n;
    // The line the last piece ended in.
    if (kept_) {
      const char* nl = static_cast<const char*>(memchr(text, '\n', n));
      const size_t more = nl ? static_cast<size_t>(nl - text) : n;
      keep(text, more);
      if (!nl) return false;
      const size_t len = kept_;
      const bool trunc = trunc_;
      kept_ = 0;
      trunc_ = false;
      if (line(line_, line_ + len, trunc)) return true;
      text = nl + 1;
    }
    while (text < end) {
      const char* nl = static_cast<const char*>(memchr(text, '\n', static_cast<size_t>(end - text)));
      if (!nl) {
        keep(text, static_cast<size_t>(end - text));
        return false;
      }
      if (line(text, nl, false)) return true;
      text = nl + 1;
    }
    return false;
  }

  // Streams every non-PROT_NONE mapping in [guest_lo, guest_hi) ending above `at` to `fn()`,
  // returning true once a line at or past `guest_hi` is reached so reading can stop early.
  template <typename Fn>
  bool take_all(const char* text, size_t n, Fn&& fn) {
    return take_all_with_shm(text, n, [&](uint64_t a, uint64_t b, uint64_t o, int pr, bool sh, int32_t) {
      fn(a, b, o, pr, sh);
    });
  }

  // Same as take_all(), also passing `shm_entry_id` (>0 for live shared /.ikernel-shm/mem-<id>,
  // 0 otherwise, -1 if a shared line was truncated and needs a fallback scan).
  template <typename Fn>
  bool take_all_with_shm(const char* text, size_t n, Fn&& fn) {
    const char* end = text + n;
    if (kept_) {
      const char* nl = static_cast<const char*>(memchr(text, '\n', n));
      const size_t more = nl ? static_cast<size_t>(nl - text) : n;
      keep(text, more);
      if (!nl) return false;
      const size_t len = kept_;
      const bool trunc = trunc_;
      kept_ = 0;
      trunc_ = false;
      if (past_hi(line_, line_ + len)) return true;
      if (line(line_, line_ + len, trunc)) fn(lo, hi, offset, prot, shared, shm_entry_id);
      text = nl + 1;
    }
    while (text < end) {
      const char* nl = static_cast<const char*>(memchr(text, '\n', static_cast<size_t>(end - text)));
      if (!nl) {
        keep(text, static_cast<size_t>(end - text));
        return false;
      }
      if (past_hi(text, nl)) return true;
      if (line(text, nl, false)) fn(lo, hi, offset, prot, shared, shm_entry_id);
      text = nl + 1;
    }
    return false;
  }

  uint64_t lo = 0, hi = 0, offset = 0;
  int prot = 0;  // as PROT_READ 1, PROT_WRITE 2, PROT_EXEC 4
  bool shared = false;
  int32_t shm_entry_id = 0;

 private:
  void keep(const char* p, size_t n) {
    const size_t room = sizeof line_ - kept_;
    if (n > room) {
      n = room;
      trunc_ = true;
    }
    memcpy(line_ + kept_, p, n);
    kept_ += n;
  }
  static uint64_t hex(const char*& p, const char* e) { return parse_hex(p, e); }
  bool past_hi(const char* p, const char* e) const {
    const uint64_t a = hex(p, e);
    return p < e && *p == '-' && a >= ghi_;
  }
  // "LO-HI PERM OFFSET ..."
  bool line(const char* p, const char* e, bool truncated) {
    const uint64_t a = hex(p, e);
    if (p == e || *p++ != '-') return false;
    const uint64_t b = hex(p, e);
    if (b <= at_ || b <= glo_ || a >= ghi_) return false;
    if (e - p < 7 || *p++ != ' ') return false;
    const char* perm = p;
    if (perm[0] == '-' && perm[1] == '-' && perm[2] == '-') return false;
    p += 5;
    lo = a < glo_ ? glo_ : a;
    hi = b;
    prot = (perm[0] == 'r' ? 1 : 0) | (perm[1] == 'w' ? 2 : 0) | (perm[2] == 'x' ? 4 : 0);
    shared = perm[3] == 's';
    offset = hex(p, e);
    if (shared) {
      shm_entry_id = truncated ? -1 : parse_shm_entry_id(p, e);
    } else {
      shm_entry_id = 0;
    }
    return true;
  }

  const uint64_t at_, glo_, ghi_;
  char line_[512];
  size_t kept_ = 0;
  bool trunc_ = false;
};

}  // namespace idroid::memobj
