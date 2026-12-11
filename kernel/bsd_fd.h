// SPDX-License-Identifier: GPL-3.0-or-later

// File-descriptor BSD calls (kernel/bsd_fd.cpp), kept apart from the arm64 trap layer
// so tests/host can run them.
#pragma once
#include <cstddef>
#include <cstdint>

namespace idroid::bsd_fd {

// getdirentries64(2): reads fd's directory entries into out (cap bytes), each packed as
// Darwin's struct dirent (64-bit inode). base, when given, is set to the directory
// offset the block starts at - XNU's basep, which libc's telldir cookies are fixed up
// from. Returns the byte count, or -1 with *err a Darwin errno.
int64_t getdirentries64(int fd, uint8_t* out, size_t cap, int64_t* base, int* err);

}  // namespace idroid::bsd_fd
