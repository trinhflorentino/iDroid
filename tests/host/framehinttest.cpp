// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of the frame hint's timing, thread selection and fallback on service refusal.
//   scripts/test-host.sh
#include <cstdarg>
#include <cstdio>
#include <string>
#include <vector>

#include "../../gpu/host/frame_hint.hpp"

static int failures;

static void check(bool ok, const char* what) {
  printf("%s %s\n", ok ? "ok" : "FAIL", what);
  if (!ok) ++failures;
}

namespace {

// What the test's hint service is: its cap, the sessions it takes, and this process's threads.
struct Fake {
  std::vector<int32_t> threads;
  std::vector<int32_t> workers;  // the library's threads among them
  int32_t self = 0;
  int64_t now = 0;
  int cap = 0;                                        // 0: no advertised limit
  size_t refuse_above = static_cast<size_t>(-1);      // sessions over more threads are refused
  int creates = 0, sets = 0, closes = 0, scans = 0;
  std::vector<int64_t> targets, reports;
  std::vector<size_t> asked;                        // each session's threads, as asked for
  std::vector<std::vector<int32_t>> made;           // each create attempt
  std::vector<std::vector<int32_t>> set_to;         // each setThreads'
  std::vector<std::string> log;
};

Fake* g;

std::vector<int32_t> seam_threads() { ++g->scans; return g->threads; }
int64_t seam_now() { return g->now; }
int32_t seam_self() { return g->self; }
bool seam_library_thread(int32_t tid) {
  for (int32_t worker : g->workers)
    if (worker == tid) return true;
  return false;
}
void* seam_create(void*, const int32_t* tids, size_t size, int64_t) {
  ++g->creates;
  g->asked.push_back(size);
  g->made.emplace_back(tids, tids + size);
  return size > g->refuse_above ? nullptr : static_cast<void*>(g);
}
int seam_update_target(void*, int64_t target) { g->targets.push_back(target); return 0; }
int seam_report(void*, int64_t actual) { g->reports.push_back(actual); return 0; }
void seam_close(void*) { ++g->closes; }
int seam_set_threads(void*, const pid_t* tids, size_t size) {
  ++g->sets;
  g->set_to.emplace_back(tids, tids + size);
  return size > g->refuse_above ? -1 : 0;
}
int seam_max_threads(void*) { return g->cap; }

void seam_say(const char* fmt, ...) {
  char line[512];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(line, sizeof line, fmt, ap);
  va_end(ap);
  g->log.push_back(line);
}

FrameHint::Seams test_seams() {
  FrameHint::Seams seams;
  seams.threads = seam_threads;
  seams.now = seam_now;
  seams.self = seam_self;
  seams.library_thread = seam_library_thread;
  seams.create = seam_create;
  seams.update_target = seam_update_target;
  seams.report = seam_report;
  seams.close = seam_close;
  seams.set_threads = seam_set_threads;
  seams.max_threads = seam_max_threads;
  return seams;
}

size_t logged(const char* text) {
  size_t n = 0;
  for (const std::string& line : g->log)
    if (line.find(text) != std::string::npos) ++n;
  return n;
}

// A second of a frame stream: a 5 ms frame against 120 Hz's target.
void second(FrameHint& hint) {
  g->now += 1000000000;
  hint.report(5000000, 8333333);
}

void test_frame_policy() {
  Fake fake;
  g = &fake;
  fake.threads = {101, 102, 103};
  fake.cap = 1;
  FrameHint hint(seam_say, test_seams(), &fake);
  hint.report(5000000, 8000000);
  check(fake.asked == std::vector<size_t>({3}), "ordinary session takes all threads despite a smaller graphics cap");
  fake.now = 250000000;
  hint.report(4000000, 8000000);
  fake.now += 250000001;
  hint.report(3000000, 8000000);
  fake.now += 10000000;
  hint.report(3000000, 16000000);
  check(fake.targets == std::vector<int64_t>({6000000, 12000000}), "target follows 75% of the frame period");
  check(fake.reports == std::vector<int64_t>({5000000, 4000000, 12000000, 3000000}),
        "only the first frame after more than 250 ms idle gets a boost");
  fake.now = 1999999999;
  hint.report(5000000, 16000000);
  check(fake.scans == 1 && logged("longest 5.0") == 1, "scan immediately and log measured frame times");
  fake.now++;
  hint.report(5000000, 16000000);
  check(fake.scans == 2 && fake.sets == 0, "refresh at two seconds with no change to the session");
}

void test_cap_after_refusal() {
  Fake fake;
  g = &fake;
  fake.self = 130;
  fake.cap = 5;
  fake.refuse_above = 5;
  for (int32_t tid = 101; tid <= 146; ++tid) fake.threads.push_back(tid);
  FrameHint hint(seam_say, test_seams(), &fake);
  second(hint);
  check(fake.asked == std::vector<size_t>({46, 5}), "try the advertised five after all 46 were refused");
  check(fake.made.size() == 2 && fake.made[1].size() == 5 && fake.made[1][0] == 130,
        "and takes the thread reporting the frame first");
  check(logged("refused") == 0, "no final refusal");
}

void test_refused_then_smaller() {
  Fake fake;
  g = &fake;
  fake.refuse_above = 5;
  for (int32_t tid = 101; tid <= 110; ++tid) fake.threads.push_back(tid);
  auto seams = test_seams();
  seams.max_threads = nullptr;
  FrameHint hint(seam_say, seams, &fake);
  second(hint);
  check(fake.asked == std::vector<size_t>({10, 5}), "10 threads were refused and 5 taken");
  check(fake.made.size() == 2 && fake.made[1] == std::vector<int32_t>({101, 102, 103, 104, 105}),
        "the session's 5 are the first of the set");
  check(logged("was refused") == 0, "a refusal that was recovered from is not a line of its own");
  check(logged("takes 5 of the 10 threads") == 1, "one line for the session that was taken");
}

void test_no_retry_while_threads_stand() {
  Fake fake;
  g = &fake;
  fake.refuse_above = 5;
  for (int32_t tid = 101; tid <= 110; ++tid) fake.threads.push_back(tid);
  FrameHint hint(seam_say, test_seams(), &fake);
  second(hint);
  const int creates = fake.creates;
  for (int i = 0; i < 20; ++i) second(hint);
  check(fake.creates == creates && fake.sets == 0, "the session is not asked for again");
  check(logged("takes 5 of the 10 threads") == 1, "and no line is written again");
}

void test_all_refused_is_not_retried() {
  Fake fake;
  g = &fake;
  fake.refuse_above = 0;
  for (int32_t tid = 101; tid <= 110; ++tid) fake.threads.push_back(tid);
  FrameHint hint(seam_say, test_seams(), &fake);
  second(hint);
  check(fake.asked == std::vector<size_t>({10, 5, 3, 2, 1}), "down to one thread, then nothing");
  for (int i = 0; i < 20; ++i) second(hint);
  check(fake.creates == 5, "no session is asked for again while the threads stand");
  check(logged("was refused") == 1, "one refusal line");
  fake.threads.push_back(111);
  second(hint);
  check(fake.scans == 11 && fake.creates == 5, "a refusal also respects the two-second scan interval");
  second(hint);
  check(fake.creates == 10 && fake.asked.size() == 10 && fake.asked[5] == 11,
        "a changed set asks once more, from its size down");
  check(logged("was refused") == 1, "still one refusal line");
}

void test_growth_after_a_session() {
  Fake fake;
  g = &fake;
  fake.cap = 5;
  fake.refuse_above = 5;
  fake.workers = {201, 202, 203, 301};
  fake.threads = {101, 102, 103, 201, 202, 203, 301};
  FrameHint hint(seam_say, test_seams(), &fake);
  second(hint);
  check(fake.made.size() == 2 && fake.made[1] == std::vector<int32_t>({101, 102, 103, 201, 202}),
        "the host's threads come before the library's workers");
  fake.threads = {101, 102, 103, 104, 105, 201, 202, 203, 301};
  second(hint);
  second(hint);
  check(fake.creates == 2 && fake.closes == 0, "the session is changed in place");
  check(fake.sets == 2 && fake.set_to[0] == fake.threads &&
        fake.set_to[1] == std::vector<int32_t>({101, 102, 103, 104, 105}),
        "and takes the new threads ahead of the workers");
  fake.refuse_above = 10;
  fake.threads.push_back(302);
  second(hint);
  second(hint);
  check(fake.sets == 3 && fake.set_to.back() == fake.threads, "a changed set can grow past the old fallback");
}

void test_recreate_without_set_threads() {
  Fake fake;
  g = &fake;
  fake.threads = {101, 102, 103, 104, 105, 106};
  fake.cap = 4;
  fake.refuse_above = 2;
  auto seams = test_seams();
  seams.set_threads = nullptr;
  FrameHint hint(seam_say, seams, &fake);
  second(hint);
  check(fake.asked == std::vector<size_t>({6, 4, 2}), "keep shrinking if the advertised count also fails");
  fake.threads.push_back(107);
  fake.refuse_above = 7;
  second(hint);
  second(hint);
  check(fake.closes == 1 && fake.sets == 0 && fake.made.back() == fake.threads,
        "without setThreads, recreate with the new full set");
}

}  // namespace

int main() {
  test_frame_policy();
  test_cap_after_refusal();
  test_refused_then_smaller();
  test_no_retry_while_threads_stand();
  test_all_refused_is_not_retried();
  test_growth_after_a_session();
  test_recreate_without_set_threads();
  if (failures) {
    fprintf(stderr, "%d failed\n", failures);
    return 1;
  }
  printf("all passed\n");
  return 0;
}
