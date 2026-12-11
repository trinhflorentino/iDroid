// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/**
 * The devices this app can be: an iPhone, as always, or an Apple Watch. Each has its own
 * firmware (one build, for one model; tools/fwprep/install.go has the same members) and its
 * own place under files/: the phone's is files/ itself, where it always was, the watch's
 * files/watch/. One runs at a time; the settings choose which (the file files/device names
 * it, absent for the phone).
 */
enum Device {
    PHONE("iPhone14,7", "iPhone 14", "iOS", "27.2.1", "24B156", null,
            "https://updates.cdn-apple.com/2026FallFCS/c88fcdd7-5c0b-4f57-81f3-42fc081327fc/"
                    + "iPhone14,7_27.2.1_24B156_Restore.ipsw",
            11435790353L,
            new String[] {"Firmware/all_flash/DeviceTree.d27ap.im4p", "141-09773-235.dmg.aea", "141-10327-223.dmg.aea"},
            new long[] {51588L, 2415919104L, 8388608000L},
            new long[] {14_487_942_246L, 7_641_786_443L, 1_500_000_000L, 10_000_000L, 300_000_000L},
            50_000_000_000L, 1170f / 2532f, 1170),
    /** Apple Watch Series 9, 41 mm. Its firmware has no OS cryptex: the shared cache is on the System volume. */
    WATCH("Watch7,1", "Apple Watch Series 9", "watchOS", "27.2", "24S118", "watch",
            "https://updates.cdn-apple.com/2026FallFCS/fullrestores/142-48899/8300757E-0764-4393-ACB8-F3B486BF7D19/"
                    + "Watch7,1_27.2_24S118_Restore.ipsw",
            5578255034L,
            new String[] {"Firmware/all_flash/DeviceTree.n207sap.im4p", "141-08453-168.dmg.aea"},
            new long[] {39628L, 5033164800L},
            new long[] {11_201_016_522L, 0L, 1_200_000_000L, 10_000_000L, 300_000_000L},
            24_000_000_000L, 352f / 430f, 352);

    /** The model, as fwprep's `-device` takes it, and what the guide calls the device and its system. */
    final String model, name, system, version, build;
    private final String subdirectory;  // of files/, or null for files/ itself
    final String ipswUrl;
    final long ipswSize;
    /** The IPSW's members the app downloads, the device tree first, with their sizes in the archive. */
    final String[] members;
    final long[] sizes;
    /** FirmwareInstall's weights of fwprep's steps: system, cryptex, cache, registry, data. */
    final long[] installWeights;
    /** Free storage the whole installation needs (Setup.storageNeededWhole). */
    final long storageNeeded;
    /** The panel's shape until the first frame says. */
    final float aspect;
    /** The panel's width in its own pixels, likewise. */
    final int panelWidth;

    Device(String model, String name, String system, String version, String build, String subdirectory, String ipswUrl,
           long ipswSize, String[] members, long[] sizes, long[] installWeights, long storageNeeded, float aspect, int panelWidth) {
        this.model = model;
        this.name = name;
        this.system = system;
        this.version = version;
        this.build = build;
        this.subdirectory = subdirectory;
        this.ipswUrl = ipswUrl;
        this.ipswSize = ipswSize;
        this.members = members;
        this.sizes = sizes;
        this.installWeights = installWeights;
        this.storageNeeded = storageNeeded;
        this.aspect = aspect;
        this.panelWidth = panelWidth;
    }

    /** What is downloaded, in all. */
    long downloadTotal() {
        long n = 0;
        for (long s : sizes) n += s;
        return n;
    }

    /** The device tree's file name (the download keeps the base name). */
    String deviceTree() {
        return members[0].substring(members[0].lastIndexOf('/') + 1);
    }

    /** Where this device's root, firmware and logs are. */
    File home(Context c) {
        if (subdirectory == null) return c.getFilesDir();
        File d = new File(c.getFilesDir(), subdirectory);
        d.mkdirs();
        return d;
    }

    /**
     * The guide's words are about iOS on an iPhone; for another device they name its system
     * and it instead (styles kept).
     */
    CharSequence words(CharSequence text) {
        if (this == PHONE || text == null) return text;
        android.text.SpannableStringBuilder b = new android.text.SpannableStringBuilder(text);
        String[][] swaps = {{PHONE.name, name}, {"iPhone", "Apple Watch"}, {PHONE.system, system}};
        for (String[] swap : swaps)
            for (int at = 0; (at = b.toString().indexOf(swap[0], at)) >= 0; at += swap[1].length())
                b.replace(at, at + swap[0].length(), swap[1]);
        return b;
    }

    private static volatile Device current;

    private static File choice(Context c) {
        return new File(c.getFilesDir(), "device");
    }

    /** The device the app is now. */
    static Device current(Context c) {
        Device d = current;
        if (d != null) return d;
        d = PHONE;
        try {
            String name = new String(Files.readAllBytes(choice(c).toPath()), StandardCharsets.UTF_8).trim();
            for (Device x : values()) if (x.model.equals(name)) d = x;
        } catch (IOException e) {
            // no choice made: the phone
        }
        current = d;
        return d;
    }

    /** Makes the app this device from now on; through Kernel.switchTo, which ends the one that runs. */
    static void select(Context c, Device d) {
        try {
            if (d == PHONE) Files.deleteIfExists(choice(c).toPath());
            else Files.write(choice(c).toPath(), d.model.getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            android.util.Log.w("iDroid", "cannot keep the choice of device", e);
            return;
        }
        current = d;
    }
}
