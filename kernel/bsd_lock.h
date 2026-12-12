// SPDX-License-Identifier: GPL-3.0-or-later

// fcntl's advisory record locks.
#pragma once
#include <cstdint>

#include "trap.h"

namespace idroid::trap {

// The fcntl commands that lock: F_GETLK, F_SETLK, F_SETLKW, F_SETLKWTIMEOUT and their
// F_OFD_* variants. arg is the guest address of Darwin's struct flock (struct
// flocktimeout for the timed ones).
Sys do_fcntl_lock(int fd, int cmd, uint64_t arg);

}  // namespace idroid::trap
