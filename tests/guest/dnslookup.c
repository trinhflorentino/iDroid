// SPDX-License-Identifier: GPL-3.0-or-later

// Run as a launchd job on a booted system with idroid-dns, configd and
// mDNSResponder. No HTTP connection is made. See docs/architecture.md.
#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

// Check the bridge separately from the system resolver. AAAA has no records,
// and a label that cannot be forwarded verbatim must receive FORMERR.
static int query(int fd, uint8_t middle, int rcode) {
  uint8_t request[] = {0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
                       3, 'a', middle, 'b', 0, 0, rcode ? 1 : 28, 0, 1};
  struct sockaddr_in server = {.sin_len = sizeof server, .sin_family = AF_INET, .sin_port = htons(53),
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  if (sendto(fd, request, sizeof request, 0, (struct sockaddr*)&server, sizeof server) != sizeof request)
    return 0;
  struct pollfd ready = {.fd = fd, .events = POLLIN};
  if (poll(&ready, 1, 3000) != 1) return 0;
  uint8_t response[512];
  ssize_t n = recv(fd, response, sizeof response, 0);
  return n == (rcode ? 12 : (ssize_t)sizeof request) && !memcmp(request, response, 2) &&
         (response[2] & 0x80) && (response[3] & 15) == rcode &&
         response[5] == !rcode && !response[6] && !response[7];
}

int main(int argc, char** argv) {
  const char* name = argc > 1 ? argv[1] : "example.com.";
  setvbuf(stdout, NULL, _IONBF, 0);
  if (argc > 2) sleep((unsigned)atoi(argv[2]));  // allow configd to start after boot
  // Start with libc before any direct query can start the DNS daemon.
  struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM}, *list = NULL;
  int err = getaddrinfo(name, NULL, &hints, &list);
  if (err || !list) {
    printf("getaddrinfo(%s): %s\nFAILED\n", name, gai_strerror(err));
    return 1;
  }
  char ip[INET_ADDRSTRLEN];
  struct sockaddr_in* addr = (struct sockaddr_in*)list->ai_addr;
  int ok = list->ai_family == AF_INET && addr && addr->sin_addr.s_addr &&
           inet_ntop(AF_INET, &addr->sin_addr, ip, sizeof ip);
  if (ok) printf("getaddrinfo(%s): %s\n", name, ip);
  freeaddrinfo(list);
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  ok = ok && fd >= 0 && query(fd, 'z', 0) && query(fd, '.', 1) && query(fd, 0, 1) &&
       query(fd, '"', 1) && query(fd, '\\', 1) && query(fd, ' ', 1);
  if (fd >= 0) close(fd);
  puts(ok ? "done" : "FAILED");
  return !ok;
}
