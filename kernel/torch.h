// SPDX-License-Identifier: GPL-3.0-or-later

// The device's camera LED torch. Android's CameraManager owns the hardware flash and talks
// to the first ikernel process over the torch link (hostlink.h); the current hardware status
// and the latest guest request live in the shared arena so every guest process sees one torch.
// Guest processes open /dev/idroid-torch to read status updates (16-byte 'IDTS' records) and
// write on/off + brightness requests (12-byte 'IDTR' records).
#pragma once
#include <atomic>
#include <cstdint>

namespace idroid::torch {

inline constexpr char kDevice[] = "/dev/idroid-torch";
inline constexpr uint32_t kRequestMagic = 0x52544449;  // 'IDTR'
inline constexpr uint32_t kStatusMagic = 0x53544449;   // 'IDTS'

inline constexpr uint32_t kRequestOff = 0;      // explicit guest off
inline constexpr uint32_t kRequestOn = 1;       // turn on at level
inline constexpr uint32_t kRequestRelease = 2;  // host link only: turn off if iDroid still owns LED

inline constexpr uint32_t kFlagAvailable = 1u << 0;      // torch can be controlled right now
inline constexpr uint32_t kFlagOn = 1u << 1;             // hardware LED is currently lit
inline constexpr uint32_t kFlagHasFlash = 1u << 2;       // device physically has a flash unit
inline constexpr uint32_t kFlagKnown = 1u << 3;          // host has reported hardware flash capability
inline constexpr uint32_t kFlagBridgeEnabled = 1u << 4;  // host torch listener (--torch-socket) is active
inline constexpr uint32_t kFlagsMask =
    kFlagAvailable | kFlagOn | kFlagHasFlash | kFlagKnown | kFlagBridgeEnabled;
inline constexpr uint32_t kMaxStrengthBound = 1024;

// Guest -> kernel -> Android request (12 bytes, little-endian).
struct __attribute__((packed)) Request {
  uint32_t magic;  // kRequestMagic
  uint32_t on;     // kRequestOff (0), kRequestOn (1), or host-link-only kRequestRelease (2)
  float level;     // 0.0..1.0 (ignored when on != kRequestOn; <= 0 turns off)
};
static_assert(sizeof(Request) == 12);

// Android -> kernel -> guest status (16 bytes, little-endian).
struct __attribute__((packed)) Status {
  uint32_t magic;         // kStatusMagic
  uint32_t flags;         // kFlag* bitmask
  uint32_t max_strength;  // API 33+ FLASH_INFO_STRENGTH_MAXIMUM_LEVEL (1 if on/off only, 0 if no flash)
  float level;            // 0.0..1.0 current brightness (0.0 when off)
};
static_assert(sizeof(Status) == 16);

// Allocates the shared torch state in the shm arena: call once before the first fork.
void init();

// Validates wire records from the host link or guest device.
bool valid_status(const Status& s);
bool valid_request(const Request& r);

// Marks the host torch bridge listener (--torch-socket) as active so guests can distinguish
// startup awaiting the first Android report from boots with the torch bridge disabled.
void set_bridge_enabled();

// Records a status update from Android's TorchLink (marks hardware capability as known).
void report_status(const Status& s);

// Marks the torch unavailable and off when Android's TorchLink disconnects, while preserving
// the last reported hardware flash capability (kFlagKnown, kFlagHasFlash, max_strength).
void report_disconnect();

// Returns the latest status (and optionally its generation counter).
Status current_status(uint32_t* generation = nullptr);

// Records a guest request and wakes the host link to forward it to Android.
void request(bool on, float level);

// Marks this guest process as exiting so queued requests from its torch workers are
// rejected, and releases torch ownership if this process still owns an active ON request.
void on_process_exit();

// Releases torch ownership if the given host process still owns an active ON request
// (called when a killed child process is detected or reaped by its parent).
void release_process(int32_t host_pid);

// Reads the latest guest request (op is kRequestOff, kRequestOn, or kRequestRelease) and
// optionally the owning host PID when op == kRequestOn; returns false before any request.
bool desired(uint32_t* op, float* level, uint32_t* generation, int32_t* owner_pid = nullptr);

// Shared futex word incremented on every guest request (for hostlink's watcher thread).
std::atomic<uint32_t>* cmd_generation();

// Advances cmd_generation and wakes all waiters without changing the desired torch state
// (used when stopping hostlink's command watcher thread).
void wake_cmd_watchers();

// Opens /dev/idroid-torch honoring accmode (O_RDONLY, O_WRONLY, or O_RDWR): readable opens
// immediately deliver the current Status record, writable opens accept Request records from
// the opening process only, and disallowed I/O directions fail with EBADF. Returns -1 with
// errno on failure.
int open_device(int accmode, bool cloexec, bool nonblock);

// True if fd refers to a writable /dev/idroid-torch descriptor inherited across fork().
// Control is scoped to the opening process so inherited writes fail with EPERM.
bool is_inherited_writable(int fd);

// True if fd refers to any writable /dev/idroid-torch descriptor (owned or inherited) so
// SCM_RIGHTS cannot transfer opener-scoped torch write access to another process.
bool is_writable_fd(int fd);

void before_fork();
void after_fork(bool child);

}  // namespace idroid::torch
