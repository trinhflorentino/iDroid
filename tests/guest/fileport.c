// SPDX-License-Identifier: GPL-3.0-or-later

// A fileport passed as a special port must preserve the open file description
// even if the original name is gone. Reopening a /proc path fails both tests.
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/fileport.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static void pass(int fd, int peer) {
  mach_port_t task = mach_task_self(), old = MACH_PORT_NULL;
  fileport_t port;
  assert(!fileport_makeport(fd, &port));
  assert(!task_get_special_port(task, TASK_BOOTSTRAP_PORT, &old));
  assert(!task_set_special_port(task, TASK_BOOTSTRAP_PORT, port));
  pid_t child = fork();
  assert(child >= 0);
  if (!child) {
    close(fd);
    if (peer >= 0) close(peer);
    fileport_t received;
    assert(!task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &received));
    int a = fileport_makefd(received), b = fileport_makefd(received);
    assert(a >= 0 && b >= 0 && a != b);
    if (peer < 0) {
      assert((fcntl(a, F_GETFL) & O_ACCMODE) == O_RDONLY);
      assert(lseek(a, 0, SEEK_CUR) == 137);
      assert(lseek(a, 42, SEEK_SET) == 42);
      assert(lseek(b, 0, SEEK_CUR) == 42);
    } else {
      assert(write(a, "a", 1) == 1 && write(b, "b", 1) == 1);
    }
    close(a);
    close(b);
    _exit(0);
  }
  assert(!task_set_special_port(task, TASK_BOOTSTRAP_PORT, old));
  if (old != MACH_PORT_NULL) mach_port_deallocate(task, old);
  int status;
  assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
  if (peer < 0) {
    assert(lseek(fd, 0, SEEK_CUR) == 42);
  } else {
    char bytes[2];
    assert(read(peer, bytes, 2) == 2 && bytes[0] == 'a' && bytes[1] == 'b');
  }
  assert(!mach_port_deallocate(task, port));
  assert(fileport_makefd(port) < 0);
}

static void record_lock(int fd) {
  struct flock lock = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
  assert(!fcntl(fd, F_SETLK, &lock));
  fileport_t port;
  assert(!fileport_makeport(fd, &port));
  assert(!mach_port_deallocate(mach_task_self(), port));
  pid_t child = fork();
  assert(child >= 0);
  if (!child) {
    assert(!fcntl(fd, F_GETLK, &lock));
    assert(lock.l_type == F_WRLCK && lock.l_pid == getppid());
    _exit(0);
  }
  int status;
  assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
}

int main(void) {
  char path[] = "/tmp/idroid-fileport-XXXXXX";
  int tmp = mkstemp(path);
  assert(tmp >= 0);
  // The first inherited queue occupies fd 2000 on a fresh ikernel.
  assert(dup2(tmp, 2000) == -1 && errno == EBADF);
  assert(close(2000) == -1 && errno == EBADF);
  record_lock(tmp);
  close(tmp);
  int file = open(path, O_RDONLY);
  assert(file >= 0 && !unlink(path) && lseek(file, 137, SEEK_SET) == 137);
  pass(file, -1);
  close(file);

  int pair[2];
  assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
  // Copyout failure must drop the right and its descriptor too.
  void* readonly = mmap(NULL, 16384, PROT_READ, MAP_PRIVATE | MAP_ANON, -1, 0);
  assert(readonly != MAP_FAILED && fileport_makeport(pair[0], readonly) != 0);
  assert(!munmap(readonly, 16384));
  pass(pair[0], pair[1]);
  close(pair[0]);
  struct pollfd p = {.fd = pair[1], .events = POLLIN};
  char byte;
  assert(poll(&p, 1, 3000) == 1 && read(pair[1], &byte, 1) == 0);
  close(pair[1]);
  puts("done");
}
