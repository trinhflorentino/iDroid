# ABI tests

`ikernel` stands in for XNU, so what it answers has to be what XNU answers. The tests here
check that against XNU itself instead of against what we believe of it: one program is run
on both kernels, and what it recorded has to be the same.

- A test (`NAME.c`) asserts nothing. It does something to the kernel and **records** what
  came back, one line per observation: `@ key: value` (`abi.h`).
- The source is built twice (`scripts/build-guest.sh`): for macOS, to run on the Mac's own
  kernel, which is XNU as the firmware's is, and for iOS (arm64e), to run under `ikernel`.
- XNU's records are kept in `expected/NAME.txt`. `ikernel`'s have to be the same, line for
  line, except where `deviations.txt` lists a difference and the reason for it.

```sh
scripts/build-guest.sh                 # both builds (needs a Mac with Xcode)
scripts/test-abi.sh record [test...]   # on a Mac: write expected/ from its XNU
scripts/test-abi.sh xnu [test...]      # on a Mac: do the kept records still hold?
scripts/test-abi.sh [test...]          # under ikernel (device, emulator or IDROID_TARGET=local)
```

CI runs the last two (`.github/workflows/test.yml`): the comparison with `ikernel` on every
pull request, beside the guest tests, and `xnu` on the Mac that builds the guest programs.
That build is kept, and the Mac is not taken again until a test, a kept record or a script
that builds or compares them changes: the kept records are checked against a real XNU each
time one of those does. A macOS that answers differently from the one they were written on
shows up there, at the next such change, not as a failure of `ikernel`.

## Writing a test

- **Record, do not assert.** Print what the kernel returned (`kr`, `errno`, sizes, flags),
  not whether it is what you expect. What is expected is whatever XNU records.
- **Only what repeats.** No port names, addresses, pids, times, or anything of the machine
  (free space, a volume's name). Record a relation instead: "the same name twice", "names
  it", "in core". `volattr.c` finds a layout without recording a single value.
- **Keys are unique** within a test, and hold no `": "`. The last record is `ABI_END()`.
- **No timing.** Where something happens later (a notification, an object released by
  another thread), wait for it; do not record what a race decides.
- **What ends in a signal goes into a child** (`abi_child`): the signal is the record.
- **Only what a Mac can answer.** What iOS alone has (jetsam, personas, the device's IOKit
  registry) has no XNU to be compared with here; it stays with the guest tests
  (`tests/guest`), which check themselves. So does what tests `ikernel`'s own machinery.
- Run it on the Mac twice (`record`, then `xnu`) before trusting its records.

## When the records differ

Either `ikernel` is wrong, and is fixed; or it differs for a reason, and the difference goes
into `deviations.txt` with that reason:

```
test | key | ikernel's value | why
```

The list is checked both ways: a listed record that is XNU's again, or that changed to a
third value, fails, so the list says what `ikernel` does today. It is no place for a
difference that is merely not fixed yet.

A Mac's XNU is not the firmware's build: where the two could differ (address space limits,
what a platform's policy allows), say so in the test, and prefer a record that does not
depend on it.
