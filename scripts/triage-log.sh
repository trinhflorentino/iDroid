#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Sorts what ended or troubled guest processes in an ikernel.log by kind, most frequent first,
# so a boot's crashes are read as a table instead of a scroll:
#   scripts/triage-log.sh ikernel.log
# Kinds: guest crashes (a fault or a breakpoint: the guest's own code), aborts with a reason
# (the guest gave up and said why), library messages (uncaught exceptions, libc's abort text),
# host signal observations (the sender is unknown), and faults that were only reported (os_fault_with_payload: often the cause of a
# crash that follows).
set -e
L="${1:?usage: scripts/triage-log.sh ikernel.log}"
[ -f "$L" ] && [ -r "$L" ] || { echo "cannot read log: $L" >&2; exit 1; }
export LC_ALL=C
section() { printf '\n== %s\n' "$1"; }
count() { sort | uniq -c | sort -rn | head -n "${1:-30}"; }

section "guest crashes (program, signal, pc)"
grep -aE '^ikernel: guest .* pid [0-9]+\): signal .* pc ' "$L" |
  sed -E 's/^ikernel: guest (fault|breakpoint \(brk\)|illegal instruction) \((.*) pid [0-9]+\): (signal [0-9]+) code -?[0-9]+ pc (0x[0-9a-f]+|0).*/\2  \3  pc \4/' | count

section "aborts with a reason (program, reason)"
grep -aE '^ikernel: abort_with_payload' "$L" |
  sed -E 's/^ikernel: abort_with_payload \(pid [0-9]+ (.*)\) (namespace [0-9]+ code [^:]+: )/\1  \2/' | count

section "library messages (uncaught exceptions, abort text)"
grep -aE "^  [A-Za-z0-9_.+-]+'s message: " "$L" | sed -E 's/^  //' | count 20

section "host signal 9 (sender unknown)"
grep -aE 'ended without notice: host signal 9$' "$L" |
  sed -E 's/^ikernel: pid [0-9]+ \((.*), host [0-9]+\) ended without notice: (host signal [0-9]+)$/\1  \2/' | count

section "other host signal observations"
grep -aE 'ended without notice: host signal' "$L" | grep -avE 'host signal 9$' |
  sed -E 's/^ikernel: pid [0-9]+ \((.*), host [0-9]+\) ended without notice: (host signal [0-9]+)$/\1  \2/' | count

section "faults only reported (os_fault_with_payload)"
grep -aE '^ikernel: os_fault_with_payload' "$L" | sed -E 's/^ikernel: os_fault_with_payload //' | count 15

section "totals"
printf 'crashes %s  aborts %s  host SIGKILL reports %s  reported faults %s\n' \
  "$(grep -acE '^ikernel: guest [a-z]+ .*pc 0x' "$L" || true)" \
  "$(grep -acE '^ikernel: abort_with_payload' "$L" || true)" \
  "$(grep -acE 'ended without notice: host signal 9$' "$L" || true)" \
  "$(grep -acE '^ikernel: os_fault_with_payload' "$L" || true)"
