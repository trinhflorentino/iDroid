// SPDX-License-Identifier: GPL-3.0-or-later

#include "torch.h"

#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstring>
#include <mutex>
#include <new>
#include <vector>

#include "log.h"
#include "shm.h"
#include "signals.h"

namespace idroid::torch {
namespace {

struct Shared {
  shm::Lock lock;
  std::atomic<uint32_t> status_generation{0};
  std::atomic<uint32_t> cmd_generation{0};
  Status status{kStatusMagic, 0, 0, 0.0f};
  bool bridge_enabled = false;
  uint64_t next_controller_id = 1;
  uint64_t owner_id = 0;
  int32_t owner_host_pid = 0;
  bool has_desired = false;
  uint32_t desired_op = kRequestOff;
  float desired_level = 0.0f;
};
Shared* g_shared = nullptr;

struct Device {
  uint64_t id;
  int sock;     // socketpair[0] for O_RDWR, pipe[1] for O_RDONLY, pipe[0] for O_WRONLY
  int wake_fd;  // eventfd for O_RDONLY/O_RDWR, -1 for O_WRONLY
  int accmode;  // O_RDONLY, O_WRONLY, or O_RDWR
  uint32_t sent_gen;
  bool status_pending;
  dev_t guest_dev;
  ino_t guest_ino;
  bool has_guest_stat;
};

struct InheritedId {
  dev_t dev;
  ino_t ino;
};

std::mutex g_devs_lock;
std::vector<Device*> g_devs;
std::vector<InheritedId> g_inherited_writable;
std::atomic<bool> g_has_writable_dev{false};
std::atomic<bool> g_has_inherited_writable{false};
bool g_watching = false;
bool g_exiting = false;

void refresh_has_writable_dev_locked() {
  const bool has = std::any_of(g_devs.begin(), g_devs.end(), [](const Device* d) {
    return d->accmode != O_RDONLY && d->has_guest_stat;
  });
  g_has_writable_dev.store(has, std::memory_order_release);
}

void request_from(uint64_t controller_id, int32_t host_pid, bool on, float level) {
  if (!g_shared) return;
  const float clamped = on && std::isfinite(level) ? std::clamp(level, 0.0f, 1.0f) : 0.0f;
  const bool want_on = on && clamped > 0.0f;
  {
    shm::Hold hold(g_shared->lock);
    g_shared->has_desired = true;
    g_shared->desired_op = want_on ? kRequestOn : kRequestOff;
    g_shared->desired_level = want_on ? clamped : 0.0f;
    g_shared->owner_id = want_on ? controller_id : 0;
    g_shared->owner_host_pid = want_on ? host_pid : 0;
    g_shared->cmd_generation.fetch_add(1, std::memory_order_release);
  }
  shm::futex_wake_all(&g_shared->cmd_generation);
}

void release_owner(uint64_t controller_id) {
  if (!g_shared || controller_id == 0) return;
  bool released = false;
  {
    shm::Hold hold(g_shared->lock);
    if (g_shared->desired_op == kRequestOn && g_shared->owner_id == controller_id) {
      g_shared->has_desired = true;
      g_shared->desired_op = kRequestRelease;
      g_shared->desired_level = 0.0f;
      g_shared->owner_id = 0;
      g_shared->owner_host_pid = 0;
      g_shared->cmd_generation.fetch_add(1, std::memory_order_release);
      released = true;
    }
  }
  if (released) shm::futex_wake_all(&g_shared->cmd_generation);
}

void* status_watch_main(void* arg) {
  uint32_t seen = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(arg));
  while (true) {
    shm::wait(&g_shared->status_generation, seen, -1);
    std::lock_guard<std::mutex> hold(g_devs_lock);
    const uint32_t now = g_shared->status_generation.load(std::memory_order_acquire);
    if (now == seen) continue;
    seen = now;
    const uint64_t one = 1;
    for (Device* d : g_devs) {
      if (d->wake_fd >= 0 && write(d->wake_fd, &one, sizeof one) < 0) {}
    }
  }
}

bool send_status_if_newer(Device* d) {
  uint32_t gen = 0;
  Status st = current_status(&gen);
  if (gen == d->sent_gen) {
    d->status_pending = false;
    return true;
  }
  ssize_t w = (d->accmode == O_RDWR)
                  ? send(d->sock, &st, sizeof st, MSG_DONTWAIT | MSG_NOSIGNAL)
                  : write(d->sock, &st, sizeof st);
  if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
    d->status_pending = true;
    return true;
  }
  if (w != static_cast<ssize_t>(sizeof st)) return false;
  d->sent_gen = gen;
  d->status_pending = false;
  return true;
}

void* device_main(void* arg) {
  Device* d = static_cast<Device*>(arg);
  // Pipe writes on O_RDONLY descriptors must report EPIPE rather than killing the process.
  sigset_t sp;
  sigemptyset(&sp);
  sigaddset(&sp, SIGPIPE);
  pthread_sigmask(SIG_BLOCK, &sp, nullptr);

  auto accept_request = [&](const Request& req) -> bool {
    if (!valid_request(req)) {
      logf("ikernel: torch: invalid request");
      return false;
    }
    std::lock_guard<std::mutex> hold(g_devs_lock);
    if (g_exiting) return false;
    request_from(d->id, static_cast<int32_t>(getpid()),
                 req.on == kRequestOn && req.level > 0.0f,
                 req.on == kRequestOn ? req.level : 0.0f);
    return true;
  };

  if (d->accmode != O_WRONLY && !send_status_if_newer(d)) goto done;

  if (d->accmode == O_WRONLY) {
    while (true) {
      pollfd pfd = {d->sock, POLLIN, 0};
      if (poll(&pfd, 1, -1) < 0) {
        if (errno == EINTR) continue;
        break;
      }
      if (pfd.revents & (POLLIN | POLLHUP | POLLERR)) {
        bool ok = true;
        while (true) {
          uint8_t buf[64];
          ssize_t r = read(d->sock, buf, sizeof buf);
          if (r == 0) {
            ok = false;
            break;
          }
          if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            ok = false;
            break;
          }
          if (r != static_cast<ssize_t>(sizeof(Request))) {
            logf("ikernel: torch: unexpected request size %zd", r);
            ok = false;
            break;
          }
          Request req{};
          memcpy(&req, buf, sizeof req);
          if (!accept_request(req)) {
            ok = false;
            break;
          }
        }
        if (!ok) break;
      }
    }
  } else if (d->accmode == O_RDONLY) {
    while (true) {
      const short sock_events = static_cast<short>(d->status_pending ? POLLOUT : 0);
      pollfd fds[2] = {{d->sock, sock_events, 0}, {d->wake_fd, POLLIN, 0}};
      if (poll(fds, 2, -1) < 0) {
        if (errno == EINTR) continue;
        break;
      }
      if (fds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) break;
      if (fds[1].revents & POLLIN) {
        uint64_t val = 0;
        while (read(d->wake_fd, &val, sizeof val) > 0) {}
        if (!send_status_if_newer(d)) break;
      }
      if (d->status_pending && (fds[0].revents & POLLOUT)) {
        if (!send_status_if_newer(d)) break;
      }
    }
  } else {
    while (true) {
      const short sock_events = static_cast<short>(POLLIN | (d->status_pending ? POLLOUT : 0));
      pollfd fds[2] = {{d->sock, sock_events, 0}, {d->wake_fd, POLLIN, 0}};
      if (poll(fds, 2, -1) < 0) {
        if (errno == EINTR) continue;
        break;
      }
      if (fds[1].revents & POLLIN) {
        uint64_t val = 0;
        while (read(d->wake_fd, &val, sizeof val) > 0) {}
        if (!send_status_if_newer(d)) break;
      }
      if (d->status_pending && (fds[0].revents & POLLOUT)) {
        if (!send_status_if_newer(d)) break;
      }
      if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
        uint8_t buf[64];
        iovec iov{buf, sizeof buf};
        union {
          cmsghdr hdr;
          uint8_t bytes[CMSG_SPACE(sizeof(ucred))];
        } cbuf{};
        msghdr msg{};
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.bytes;
        msg.msg_controllen = sizeof cbuf.bytes;
        ssize_t r = recvmsg(d->sock, &msg, MSG_DONTWAIT);
        if (r == 0) break;  // guest closed /dev/idroid-torch
        if (r < 0) {
          if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
          break;
        }
        bool have_cred = false;
        ucred cred{};
        for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
          if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_CREDENTIALS &&
              c->cmsg_len >= CMSG_LEN(sizeof(ucred))) {
            memcpy(&cred, CMSG_DATA(c), sizeof cred);
            have_cred = true;
            break;
          }
        }
        const pid_t self_pid = getpid();
        if (!have_cred || cred.pid != self_pid) {
          logf("ikernel: torch: rejecting inherited write from pid %d (owner %d)",
               have_cred ? static_cast<int>(cred.pid) : -1, static_cast<int>(self_pid));
          continue;
        }
        if (r != static_cast<ssize_t>(sizeof(Request))) {
          logf("ikernel: torch: unexpected request size %zd", r);
          break;
        }
        Request req{};
        memcpy(&req, buf, sizeof req);
        if (!accept_request(req)) break;
      }
    }
  }
done:
  release_owner(d->id);
  {
    std::lock_guard<std::mutex> hold(g_devs_lock);
    std::erase(g_devs, d);
    refresh_has_writable_dev_locked();
    close(d->sock);
    if (d->wake_fd >= 0) close(d->wake_fd);
  }
  delete d;
  return nullptr;
}

}  // namespace

void init() {
  g_shared = new (shm::alloc(sizeof(Shared))) Shared();
}

bool valid_status(const Status& s) {
  if (s.magic != kStatusMagic) return false;
  if ((s.flags & ~kFlagsMask) != 0) return false;
  if (s.max_strength > kMaxStrengthBound) return false;
  if (!std::isfinite(s.level) || s.level < 0.0f || s.level > 1.0f) return false;
  if (!(s.flags & kFlagHasFlash)) {
    if ((s.flags & (kFlagAvailable | kFlagOn)) != 0) return false;
    if (s.max_strength != 0 || s.level != 0.0f) return false;
  }
  if (!(s.flags & kFlagOn) && s.level != 0.0f) return false;
  return true;
}

bool valid_request(const Request& r) {
  if (r.magic != kRequestMagic) return false;
  if (r.on != kRequestOff && r.on != kRequestOn) return false;
  if (!std::isfinite(r.level) || r.level < 0.0f || r.level > 1.0f) return false;
  return true;
}

void set_bridge_enabled() {
  if (!g_shared) return;
  {
    shm::Hold hold(g_shared->lock);
    g_shared->bridge_enabled = true;
    g_shared->status.flags |= kFlagBridgeEnabled;
    g_shared->status_generation.fetch_add(1, std::memory_order_release);
  }
  shm::futex_wake_all(&g_shared->status_generation);
}

void report_status(const Status& s) {
  if (!g_shared || !valid_status(s)) return;
  Status normalized = s;
  normalized.flags = (normalized.flags & ~kFlagBridgeEnabled) | kFlagKnown;
  bool first;
  {
    shm::Hold hold(g_shared->lock);
    if (g_shared->bridge_enabled) normalized.flags |= kFlagBridgeEnabled;
    first = (g_shared->status.flags & kFlagKnown) == 0;
    g_shared->status = normalized;
    g_shared->status_generation.fetch_add(1, std::memory_order_release);
  }
  shm::futex_wake_all(&g_shared->status_generation);
  if (first) {
    logf("ikernel: torch: %s, available=%u, on=%u, max_strength=%u",
         (normalized.flags & kFlagHasFlash) ? "flash present" : "no flash",
         (normalized.flags & kFlagAvailable) ? 1u : 0u,
         (normalized.flags & kFlagOn) ? 1u : 0u,
         normalized.max_strength);
  }
}

void report_disconnect() {
  if (!g_shared) return;
  {
    shm::Hold hold(g_shared->lock);
    g_shared->status.flags &= ~(kFlagAvailable | kFlagOn);
    g_shared->status.level = 0.0f;
    g_shared->status_generation.fetch_add(1, std::memory_order_release);
  }
  shm::futex_wake_all(&g_shared->status_generation);
}

Status current_status(uint32_t* generation) {
  if (!g_shared) {
    if (generation) *generation = 0;
    return Status{kStatusMagic, 0, 0, 0.0f};
  }
  shm::Hold hold(g_shared->lock);
  if (generation) *generation = g_shared->status_generation.load(std::memory_order_acquire);
  return g_shared->status;
}

void request(bool on, float level) {
  request_from(0, 0, on, level);
}

void on_process_exit() {
  std::lock_guard<std::mutex> hold(g_devs_lock);
  g_exiting = true;
  release_process(static_cast<int32_t>(getpid()));
}

void release_process(int32_t host_pid) {
  if (!g_shared || host_pid <= 0) return;
  bool released = false;
  {
    shm::Hold hold(g_shared->lock);
    if (g_shared->desired_op == kRequestOn && g_shared->owner_host_pid == host_pid) {
      g_shared->has_desired = true;
      g_shared->desired_op = kRequestRelease;
      g_shared->desired_level = 0.0f;
      g_shared->owner_id = 0;
      g_shared->owner_host_pid = 0;
      g_shared->cmd_generation.fetch_add(1, std::memory_order_release);
      released = true;
    }
  }
  if (released) shm::futex_wake_all(&g_shared->cmd_generation);
}

bool desired(uint32_t* op, float* level, uint32_t* generation, int32_t* owner_pid) {
  if (!g_shared) {
    if (op) *op = kRequestOff;
    if (level) *level = 0.0f;
    if (generation) *generation = 0;
    if (owner_pid) *owner_pid = 0;
    return false;
  }
  shm::Hold hold(g_shared->lock);
  const uint32_t gen = g_shared->cmd_generation.load(std::memory_order_acquire);
  if (generation) *generation = gen;
  if (!g_shared->has_desired) {
    if (op) *op = kRequestOff;
    if (level) *level = 0.0f;
    if (owner_pid) *owner_pid = 0;
    return false;
  }
  if (op) *op = g_shared->desired_op;
  if (level) *level = g_shared->desired_level;
  if (owner_pid) *owner_pid = g_shared->owner_host_pid;
  return true;
}

std::atomic<uint32_t>* cmd_generation() {
  return g_shared ? &g_shared->cmd_generation : nullptr;
}

void wake_cmd_watchers() {
  if (!g_shared) return;
  g_shared->cmd_generation.fetch_add(1, std::memory_order_release);
  shm::futex_wake_all(&g_shared->cmd_generation);
}

int open_device(int accmode, bool cloexec, bool nonblock) {
  if (!g_shared) {
    errno = ENXIO;
    return -1;
  }
  if (accmode != O_RDONLY && accmode != O_WRONLY && accmode != O_RDWR) {
    errno = EINVAL;
    return -1;
  }
  // Hold the fork mutex from descriptor creation through registration (or rollback)
  // so a concurrent fork cannot inherit untracked torch descriptors into a child.
  std::lock_guard<std::mutex> hold(g_devs_lock);
  if (g_exiting) {
    errno = ENXIO;
    return -1;
  }
  int worker_fd = -1;
  int guest_fd = -1;
  int pair[2];
  if (accmode == O_RDWR) {
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) != 0) return -1;
    int one = 1;
    if (setsockopt(pair[0], SOL_SOCKET, SO_PASSCRED, &one, sizeof one) != 0) {
      const int err = errno;
      close(pair[0]);
      close(pair[1]);
      errno = err;
      return -1;
    }
    worker_fd = pair[0];
    guest_fd = pair[1];
  } else {
    // O_DIRECT packet-mode pipes preserve exact record framing on one-way opens.
    if (pipe2(pair, O_CLOEXEC | O_DIRECT) != 0) return -1;
    if (accmode == O_RDONLY) {
      guest_fd = pair[0];
      worker_fd = pair[1];
    } else {
      worker_fd = pair[0];
      guest_fd = pair[1];
    }
  }
  fcntl(worker_fd, F_SETFL, fcntl(worker_fd, F_GETFL) | O_NONBLOCK);
  if (nonblock) fcntl(guest_fd, F_SETFL, fcntl(guest_fd, F_GETFL) | O_NONBLOCK);
  if (!cloexec) fcntl(guest_fd, F_SETFD, 0);

  struct stat gst{};
  const bool have_stat = fstat(guest_fd, &gst) == 0;
  if (have_stat && !g_inherited_writable.empty()) {
    std::erase_if(g_inherited_writable, [&](const InheritedId& item) {
      return item.dev == gst.st_dev && item.ino == gst.st_ino;
    });
    if (g_inherited_writable.empty())
      g_has_inherited_writable.store(false, std::memory_order_release);
  }

  int wake = -1;
  uint32_t initial_gen = 0;
  if (accmode != O_WRONLY) {
    wake = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (wake < 0) {
      const int err = errno;
      close(worker_fd);
      close(guest_fd);
      errno = err;
      return -1;
    }
    // Deliver the initial status immediately so a nonblocking read right after open() succeeds.
    Status initial = current_status(&initial_gen);
    ssize_t w = (accmode == O_RDWR)
                    ? send(worker_fd, &initial, sizeof initial, MSG_DONTWAIT | MSG_NOSIGNAL)
                    : write(worker_fd, &initial, sizeof initial);
    if (w != static_cast<ssize_t>(sizeof initial)) {
      const int err = errno;
      close(wake);
      close(worker_fd);
      close(guest_fd);
      errno = err;
      return -1;
    }
  }

  uint64_t id = 0;
  {
    shm::Hold shold(g_shared->lock);
    id = g_shared->next_controller_id++;
  }
  Device* d = new (std::nothrow) Device{id, worker_fd, wake, accmode, initial_gen, false,
                                        have_stat ? gst.st_dev : 0, have_stat ? gst.st_ino : 0,
                                        have_stat};
  if (!d) {
    if (wake >= 0) close(wake);
    close(worker_fd);
    close(guest_fd);
    errno = ENOMEM;
    return -1;
  }

  int err = 0;
  if (accmode != O_WRONLY && !g_watching) {
    pthread_t wt;
    pthread_attr_t wattr;
    pthread_attr_init(&wattr);
    pthread_attr_setdetachstate(&wattr, PTHREAD_CREATE_DETACHED);
    err = create_host_thread(&wt, &wattr, status_watch_main,
                             reinterpret_cast<void*>(static_cast<uintptr_t>(initial_gen)));
    pthread_attr_destroy(&wattr);
    if (err == 0) g_watching = true;
  }
  if (err == 0) {
    g_devs.push_back(d);
    pthread_t dt;
    pthread_attr_t dattr;
    pthread_attr_init(&dattr);
    pthread_attr_setdetachstate(&dattr, PTHREAD_CREATE_DETACHED);
    err = create_host_thread(&dt, &dattr, device_main, d);
    pthread_attr_destroy(&dattr);
    if (err != 0)
      g_devs.pop_back();
    else
      refresh_has_writable_dev_locked();
  }
  if (err != 0) {
    if (wake >= 0) close(wake);
    close(worker_fd);
    close(guest_fd);
    delete d;
    errno = err;
    return -1;
  }
  return guest_fd;
}

bool is_inherited_writable(int fd) {
  if (fd < 0 || !g_has_inherited_writable.load(std::memory_order_acquire)) return false;
  struct stat st{};
  if (fstat(fd, &st) != 0) return false;
  std::lock_guard<std::mutex> hold(g_devs_lock);
  for (const InheritedId& item : g_inherited_writable) {
    if (item.dev == st.st_dev && item.ino == st.st_ino) return true;
  }
  return false;
}

bool is_writable_fd(int fd) {
  if (fd < 0 || (!g_has_writable_dev.load(std::memory_order_acquire) &&
                 !g_has_inherited_writable.load(std::memory_order_acquire))) {
    return false;
  }
  struct stat st{};
  if (fstat(fd, &st) != 0) return false;
  std::lock_guard<std::mutex> hold(g_devs_lock);
  for (const Device* d : g_devs) {
    if (d->accmode != O_RDONLY && d->has_guest_stat && d->guest_dev == st.st_dev &&
        d->guest_ino == st.st_ino) {
      return true;
    }
  }
  for (const InheritedId& item : g_inherited_writable) {
    if (item.dev == st.st_dev && item.ino == st.st_ino) return true;
  }
  return false;
}

void before_fork() { g_devs_lock.lock(); }

void after_fork(bool child) {
  if (child) {
    for (Device* d : g_devs) {
      if ((d->accmode == O_RDWR || d->accmode == O_WRONLY) && d->has_guest_stat) {
        const bool seen = std::any_of(g_inherited_writable.begin(), g_inherited_writable.end(),
                                      [&](const InheritedId& item) {
                                        return item.dev == d->guest_dev && item.ino == d->guest_ino;
                                      });
        if (!seen) g_inherited_writable.push_back(InheritedId{d->guest_dev, d->guest_ino});
      }
      close(d->sock);
      if (d->wake_fd >= 0) close(d->wake_fd);
      delete d;
    }
    g_devs.clear();
    g_has_writable_dev.store(false, std::memory_order_release);
    if (!g_inherited_writable.empty())
      g_has_inherited_writable.store(true, std::memory_order_release);
    g_watching = false;
    g_exiting = false;
  }
  g_devs_lock.unlock();
}

}  // namespace idroid::torch
