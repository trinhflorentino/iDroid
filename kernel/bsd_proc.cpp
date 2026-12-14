// SPDX-License-Identifier: GPL-3.0-or-later

// proc_info: the queries about this process that libSystem, libdispatch and Foundation
// make about themselves.
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <ctime>

#include "commpage.h"
#include "darwin.h"
#include "identity.h"
#include "loader.h"
#include "log.h"
#include "trap.h"
#include "proc.h"

namespace idroid {
extern char g_exe_path[1024];
}

namespace idroid::trap {
namespace {

namespace d = idroid::darwin;

const char* exe_name(const char* path) {
  const char* s = strrchr(path, '/');
  return s ? s + 1 : path;
}

time_t g_start = time(nullptr);

// Darwin sys/proc_info.h, proc_taskinfo. Linux /proc/PID/stat fields 14,
// 15, 20 and 24 are CPU ticks, thread count and resident pages. Skip comm
// through its last ')' since executable names may contain spaces and ')'.
void task_counters(int pid, uint8_t* b) {
  int hp = proc::host_pid_of(pid);
  if (hp <= 0) return;
  static const long clk_tck = sysconf(_SC_CLK_TCK);
  static const long page_size = sysconf(_SC_PAGESIZE);
  if (clk_tck <= 0 || page_size <= 0) return;
  char path[64], line[1024];
  snprintf(path, sizeof path, "/proc/%d/stat", hp);
  FILE* file = fopen(path, "re");
  if (!file) return;
  const char* end = fgets(line, sizeof line, file) ? strrchr(line, ')') : nullptr;
  fclose(file);
  if (!end) return;
  unsigned long long user = 0, system = 0;
  long long pages = 0;
  int threads = 0;
  if (sscanf(end + 1, " %*c %*d %*d %*d %*d %*d %*u %*llu %*llu %*llu %*llu %llu %llu"
                      " %*lld %*lld %*ld %*ld %d %*ld %*llu %*llu %lld",
             &user, &system, &threads, &pages) != 4) return;
  if (pages < 0) pages = 0;
  if (threads < 0) threads = 0;
  const uint64_t hz = static_cast<uint64_t>(clk_tck);
  const uint64_t freq = commpage::frequency();
  uint64_t values[] = {static_cast<uint64_t>(pages) * static_cast<uint64_t>(page_size),
                       user * freq / hz, system * freq / hz};
  memcpy(b + 8, values, sizeof values);
  memcpy(b + 84, &threads, 4);
}

Sys copy_out(uint64_t buf, uint64_t cap, const void* src, size_t len) {
  if (cap < len) return Sys::fail(d::ENOMEM_);
  memcpy(reinterpret_cast<void*>(buf), src, len);
  return Sys::ok(len);
}

}  // namespace

// proc_info_extended_id(callnum, pid, flavor, flags, ext_id, arg, buffer, buffersize): the
// same queries, answered only if the pid still names the process the caller means
// (PIF_COMPARE_IDVERSION 1: ext_id is its idversion; PIF_COMPARE_UNIQUEID 2: its unique
// id). Here every process has idversion 1 and its pid as unique id.
Sys proc_info(Ctx&, const uint64_t* a);
Sys proc_info_extended_id(Ctx& c, const uint64_t* a) {
  uint32_t flags = static_cast<uint32_t>(a[3]);
  if ((flags & 3) == 3) return Sys::fail(d::EINVAL_);
  if (static_cast<int>(a[0]) == 2) {
    int32_t pid = static_cast<int32_t>(a[1]) ? static_cast<int32_t>(a[1]) : proc::self_pid();
    if (((flags & 1) && a[4] != 1) || ((flags & 2) && a[4] != static_cast<uint64_t>(pid))) return Sys::fail(d::ESRCH_);
  }
  const uint64_t b[6] = {a[0], a[1], a[2], a[5], a[6], a[7]};
  return proc_info(c, b);
}

// proc_info(callnum, pid, flavor, arg, buffer, buffersize)
Sys proc_info(Ctx&, const uint64_t* a) {
  int call = static_cast<int>(a[0]);
  int pid = static_cast<int>(a[1]);
  int flavor = static_cast<int>(a[2]);
  uint64_t buf = a[4], cap = a[5];
  int self = proc::self_pid();
  int32_t target_ppid = 0;
  char target_path[512] = {};
  if (call == 2) {
    // Any process in the table: answers are about it (`self` below means the target).
    int32_t t = pid ? pid : self;
    if (!proc::path_of(t, target_path, sizeof target_path)) return Sys::fail(d::ESRCH_);
    target_ppid = proc::ppid_of(t);
    self = t;
    pid = t;
  }
  switch (call) {
    case 1: {  // LISTPIDS
      // proc_listpids passes the selection type in the pid argument.
      // Keep non-root iOS callers restricted to themselves, matching iOS sandboxing.
      if (pid == 1 && (!identity::ios() || proc::cred().euid == 0)) {  // PROC_ALL_PIDS
        int32_t pids[proc::kMaxProcs];
        int count = proc::guest_pids(pids);
        if (!buf) return Sys::ok((count + 20) * sizeof(int32_t));
        int32_t bufsize = static_cast<int32_t>(cap);
        if (bufsize < static_cast<int32_t>(sizeof(int32_t))) return Sys::fail(d::ENOMEM_);
        uint32_t max_pids = static_cast<uint32_t>(bufsize) / sizeof(int32_t);
        if (max_pids < static_cast<uint32_t>(count)) count = static_cast<int>(max_pids);
        size_t bytes = static_cast<size_t>(count) * sizeof(int32_t);
        if (!idroid::trap::copy_out(buf, pids, bytes)) return Sys::fail(d::EFAULT_);
        return Sys::ok(bytes);
      }
      if (!buf) return Sys::ok(4 * 64);
      int32_t bufsize = static_cast<int32_t>(cap);
      if (bufsize < static_cast<int32_t>(sizeof(int32_t))) return Sys::fail(d::ENOMEM_);
      int32_t p = self;
      if (!idroid::trap::copy_out(buf, &p, sizeof p)) return Sys::fail(d::EFAULT_);
      return Sys::ok(sizeof p);
    }
    case 2: {  // PIDINFO
      if (pid != self && pid != 0) return Sys::fail(d::ESRCH_);
      proc::Cred cr{};
      proc::cred_of_pid(pid, &cr);  // the target's ids
      // struct proc_bsdinfo (136 bytes) and struct proc_taskinfo (96 bytes), as XNU lays them
      // out; PROC_PIDTASKALLINFO is the one followed by the other.
      auto bsdinfo = [&](uint8_t* b) {
        uint32_t v[12] = {0x10 /*LP64*/, 2 /*SRUN*/, 0, static_cast<uint32_t>(self),
                          static_cast<uint32_t>(target_ppid), cr.euid, cr.egid, cr.ruid, cr.rgid, cr.svuid,
                          cr.svgid};
        memcpy(b, v, 48);
        strncpy(reinterpret_cast<char*>(b + 48), exe_name(target_path), 16);
        strncpy(reinterpret_cast<char*>(b + 64), exe_name(target_path), 32);
        uint32_t pgid = static_cast<uint32_t>(self);
        memcpy(b + 100, &pgid, 4);
        uint64_t start = static_cast<uint64_t>(g_start);
        memcpy(b + 120, &start, 8);
      };
      auto taskinfo = [pid](uint8_t* b) {
        uint64_t vsz = 1ull << 32, rsz = 64ull << 20;
        memcpy(b, &vsz, 8);
        memcpy(b + 8, &rsz, 8);
        task_counters(pid, b);
      };
      switch (flavor) {
        case 2: {  // PROC_PIDTASKALLINFO: proc_bsdinfo, then proc_taskinfo
          uint8_t b[136 + 96] = {};
          bsdinfo(b);
          taskinfo(b + 136);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 3: {  // PROC_PIDTBSDINFO
          uint8_t b[136] = {};
          bsdinfo(b);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 13: {  // PROC_PIDT_SHORTBSDINFO
          uint8_t b[64] = {};
          uint32_t v[4] = {static_cast<uint32_t>(self), static_cast<uint32_t>(target_ppid),
                           static_cast<uint32_t>(self), 2};
          memcpy(b, v, 16);
          strncpy(reinterpret_cast<char*>(b + 16), exe_name(target_path), 16);
          uint32_t tail[7] = {0x10 /*LP64*/, cr.euid, cr.egid, cr.ruid, cr.rgid, cr.svuid, cr.svgid};
          memcpy(b + 32, tail, sizeof tail);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 11: {  // PROC_PIDPATHINFO: copies the NUL-terminated path and returns 0
          size_t len = strlen(target_path) + 1;
          if (cap < len) return Sys::fail(d::ENOMEM_);
          memcpy(reinterpret_cast<void*>(buf), target_path, len);
          return Sys::ok(0);
        }
        case 18: {  // PROC_PIDT_BSDINFOWITHUNIQID: proc_bsdinfo + proc_uniqidentifierinfo
          uint8_t b[192] = {};
          bsdinfo(b);
          uint64_t uniq = static_cast<uint64_t>(self);
          uint64_t parent = target_ppid > 0 ? static_cast<uint64_t>(target_ppid) : 0;
          int32_t version = 1;
          memcpy(b + 136 + 16, &uniq, 8);
          memcpy(b + 136 + 24, &parent, 8);
          memcpy(b + 136 + 32, &version, 4);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 17: {  // PROC_PIDUNIQIDENTIFIERINFO: uuid, uniqueid, puniqueid, idversion
          uint8_t b[56] = {};
          uint64_t uniq = static_cast<uint64_t>(self);
          uint64_t puniq = target_ppid > 0 ? static_cast<uint64_t>(target_ppid) : 0;
          memcpy(b + 16, &uniq, 8);
          memcpy(b + 24, &puniq, 8);
          int32_t idv = 1;
          memcpy(b + 32, &idv, 4);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 4: {  // PROC_PIDTASKINFO
          uint8_t b[96] = {};
          taskinfo(b);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 30: {  // PROC_PIDPLATFORMINFO: the platform the binary was built for
          uint32_t platform = loader::g_platform;
          return copy_out(buf, cap, &platform, 4);
        }
        case 20: {  // PROC_PIDCOALITIONINFO: resource and jetsam coalition ids, then reserved
          uint64_t b[5] = {1, 2, 0, 0, 0};
          return copy_out(buf, cap, b, sizeof b);
        }
        default:
          if (flavor == 24 || flavor == 25) return Sys::fail(d::ESRCH_);  // no exit reason yet
          ILOG(kMissing, "proc_info pidinfo flavor %d", flavor);
          return Sys::fail(d::ENOTSUP_);
      }
    }
    case 9: {  // PIDRUSAGE (proc_pid_rusage): rusage_info_v0..v6, all zero
      static const uint32_t kSizes[7] = {96, 144, 160, 248, 296, 304, 464};
      if (flavor < 0 || flavor > 6) return Sys::fail(d::EINVAL_);
      if (!proc::path_of(pid, nullptr, 0)) return Sys::fail(d::ESRCH_);
      memset(reinterpret_cast<void*>(buf), 0, kSizes[flavor]);
      return Sys::ok();
    }
    case 5:   // SETCONTROL
    case 8:   // DIRTYCONTROL
    case 0xf: // SET_DYLD_IMAGES
    case 0xe: // UDATA_INFO
      return Sys::ok();
    default:
      ILOG(kMissing, "proc_info call %d flavor %d", call, flavor);
      return Sys::fail(d::ENOTSUP_);
  }
}

}  // namespace idroid::trap
