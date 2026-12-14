// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

/** One byte per guest check, in order: en0, DNS, HTTPS. A failed lookup skips HTTPS. */
final class NetworkReport {
    static boolean complete(byte[] codes, int n) {
        return n == 3 || (n == 2 && codes[1] != '+') || (n == 1 && codes[0] == 'B');
    }

    // After the deadline only the unfinished stage timed out. Never infer a pass from Android.
    static String stages(String codes) {
        if (!codes.matches("[+-](?:[-T]|\\+[+HTS-]?)?")) return null;
        if (codes.length() == 1) return codes + "T?";
        if (codes.length() == 2) return codes + (codes.charAt(1) == '+' ? "T" : "?");
        return codes;
    }
}
