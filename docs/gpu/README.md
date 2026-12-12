# GPU Documentation

Engineering notes, root-cause investigations, and driver workaround references for iDroid's
hardware rendering stack (`reims-vgpu`, `metal2vulkan`, `gpu-host`, and Android Vulkan
drivers). For build instructions, architecture overview, and test commands, see
[gpu/README.md](../../gpu/README.md).

## Documents

- [In-place attachment reads (`[[color(n)]]`) on Adreno](in-place-attachment-reads.md) —
  root-cause analysis of the App Library / Today View speckle on Adreno 840 (four stacked
  causes, including the Qualcomm FlexRender single-subpass bug), the four-part fix in
  `gpu/patches/metal2vulkan`, ruled-out alternatives (such as
  `VK_KHR_dynamic_rendering_local_read`), compatibility invariants, and performance notes.
- [The Adreno 740 through Mesa's Turnip](adreno-740-turnip.md) — why Qualcomm's driver for the
  Snapdragon 8 Gen 2 is below metal2vulkan's floor, how `gpu-host --driver` loads Turnip through
  libadrenotools, the optional calibrated timestamps, and the `TP_UBWC_FLAG_HINT` mismatch behind
  diamond-shaped black dots.
- [Frame rate on PowerVR C-Series (Pixel 11 Pro, Tensor G6)](powervr.md) — measuring without
  root, `gpu-host`'s performance hint session (83–93 frames a second on a Home Screen drag
  without it, 100–109 with it), and the fewer bytes synced and copied in per frame (announced
  host writes).
