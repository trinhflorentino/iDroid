# Known issues

Read this before reporting. Please don't open a new issue for what is listed here; if you have
something new about one, add it with your logs to the issue named.

## First boot stuck (v0.1)

On v0.1, a boot that stays on the Apple logo or "Starting iOS for the first time" has three known
causes, all fixed in [v0.2](https://github.com/tiann/iDroid/releases/tag/v0.2):

- on Adreno GPUs, backboardd aborted with `Metal failed to build render pipeline` (`luma_boost_lph`,
  which needs `VK_EXT_attachment_feedback_loop_layout`): #2;
- the first boot of a new system waited for a daemon v0.1 had removed: #43;
- iconservicesagent crashed, so the Home Screen had no icons: #6.

**Uninstall v0.1 first**, then install the latest release and let it download and prepare the
firmware again: a system v0.1 prepared does not get the fixes.

## Fixed after v0.3, not yet released

These are fixed on `main` but not in [v0.3](https://github.com/tiann/iDroid/releases/tag/v0.3);
they come with the next release, and need no new issue:

- **Settings freezes when opened** (no scrolling, no row answers, for 30 seconds to 2 minutes, then
  it recovers): #123, fixed by #131.
- **The Adreno 740 (Snapdragon 8 Gen 2) fails the GPU check**, so iOS draws on the processor: fixed
  by #125, which draws through Mesa's Turnip.
- **iOS shows no battery level**: #88, fixed by #107.
- **Black squares or speckle at rounded corners** on the Adreno 750 (Snapdragon 8 Gen 3): fixed by
  #85. Glitches still there on the next release go to #261.
- **A phone with a 5.10 kernel and pointer authentication is refused by the guide**: #237 probes
  the kernel's PAC key control instead of asking for Linux 5.13.

Still open in v0.3 and on `main`:

- **No network in some apps, or in all of iOS**: #210.
- **Android's navigation gestures or keys get in the way of iOS's** (Home, Back): #87.

## How long it takes

On the test phone (Adreno 840), preparing the firmware takes about two minutes after the download,
and the first boot reaches the Home Screen in about 40 seconds; later boots take under a minute. A
first boot still short of the Home Screen after several minutes is stuck, not loading: report it
with the logs.

## What a device needs

The first-run guide checks these; a device with a red item cannot run iDroid for now, and needs
no issue.

| Requirement | Notes |
| --- | --- |
| LSE atomics | Older cores such as Cortex-A73/A53 (the Snapdragon 685's) lack them and **will not be supported**: iOS has about a million of these instructions, and doing them in software would make it too slow (#17). |
| Linux 5.13 or later, or a 5.10 kernel with the PAC key-control prctl backported (e.g. Android 5.10 GKI); 5.10 where the processor has no PAuth | Only a system update from the maker can bring a newer kernel; an app cannot (#33). |
| 8 GB of memory | |
| 50 GB of free storage | |

Processors without `paca`/`pacg` (such as the Dimensity 9500): #68 removed that requirement in
[v0.3](https://github.com/tiann/iDroid/releases/tag/v0.3) (#20).

## GPU

| GPU | State |
| --- | --- |
| Adreno | Mostly supported: the test phone has an Adreno 840, and the first-boot problem on the 750, 825, 829 and 830 is fixed in v0.2. The Adreno 740 (Snapdragon 8 Gen 2), whose Qualcomm driver is below the floor, draws through Mesa's Turnip, which the package carries ([docs/gpu/adreno-740-turnip.md](docs/gpu/adreno-740-turnip.md)). Some models fail the GPU check (the Snapdragon 7 Gen 4's, #61). |
| Mali | Supported where the driver clears the runtime's floor (tested on Mali-G715 / Pixel 9a and Mali-G2 Ultra NX / Dimensity 9600 Pro, Vulkan 1.4). `gpu/patches/metal2vulkan.patch` also adds `shaderInt64` -> `uvec2` lowering, GPU-synchronized `!nullDescriptor` occupancy fallback, optional `logicOp`/`dualSrcBlend`/`shaderOutputLayer`/`shaderOutputViewportIndex`, and 512-thread compute workgroup floor limits targeting Mali-G68 `r38p1` (Samsung Galaxy M35 5G / Exynos 1380) and Mali GPUs without `VK_EXT_robustness2::nullDescriptor` (physical Galaxy M35 5G on-device testing pending; #28, #103). |
| PowerVR | Not yet, as above. Tracked in #16. |

That is the case when the guide's "Graphics" item says the GPU cannot draw for iOS. To ask for a
GPU, give its tracking issue a 👍 or write in
[Discussions](https://github.com/tiann/iDroid/discussions/categories/ideas), rather than opening
an issue.

## The signing key

The project's signing key stays private: any APK signed with it installs as an update over the
official app. Sign your own builds with your own key and package name
([TRADEMARKS.md](TRADEMARKS.md)); the official app's logs need no rebuild (#57).

## How to report

Long-press iDroid's icon → **Settings** → **Share logs**, after the problem and before opening the
app again (each boot overwrites the log), and attach the ZIP file to a
[bug report](https://github.com/tiann/iDroid/issues/new/choose). A report without logs is closed
after a week.
