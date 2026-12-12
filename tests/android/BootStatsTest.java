// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

public class BootStatsTest {
    public static void main(String[] args) {
        if (!BootStats.requestsGpu(java.util.Arrays.asList("ikernel", "--root", "dir", "--gpu", "@host")))
            throw new AssertionError("GPU host");
        for (String[] command : new String[][]{
                {"ikernel", "--root", "dir", "/bin/example", "--gpu", "socket"},
                {"ikernel", "--only", "--gpu", "--refresh", "60"},
                {"ikernel", "--gpu-not", "camera", "--gpu-record", "file"},
                {"ikernel", "--gpu"},
                {"ikernel", "--gpu", ""}
        }) {
            if (BootStats.requestsGpu(java.util.Arrays.asList(command))) throw new AssertionError("CPU mode");
        }
        BootStats b = new BootStats(100, 500);
        if (b.ended()) throw new AssertionError();
        BootStats failure = new BootStats(100, 0);
        failure.failed = true;
        if (!failure.ended() || b.ended()) throw new AssertionError();
        b.sample(1100, 500);
        if (b.first != -1 || b.fps != 0) throw new AssertionError();
        b.connection(1200);
        b.home(1400);
        b.sample(2100, 560);
        if (b.first != 2100 || b.fps != 60) throw new AssertionError();
        b.sample(3100, 560);
        b.home(3200);
        b.connection(3300);
        if (b.last != 2100 || b.fps != 0 || b.ready != 1400 || b.connected != 1200)
            throw new AssertionError();
        b.resume(9000, 20);
        b.sample(11000, 60);
        if (b.fps != 20 || b.first != 2100) throw new AssertionError();
        System.out.println("BootStats OK");
    }
}
