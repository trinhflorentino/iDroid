#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Downloads only the required IPSW members from Apple's CDN using HTTP Range requests.

Mirrors FirmwareDownload.java / Device.java so fwprep install can unpack the rootfs
inside a headless Linux Docker container without downloading unneeded IPSW payloads.
"""

import argparse
import os
import re
import struct
import sys
import time
import urllib.request
import zlib

CONTENT_RANGE_RE = re.compile(r"^bytes (\d+)-(\d+)/(\d+|\*)$")

DEVICES = {
    "iPhone14,7": {
        "name": "iPhone 14 (iOS 27.2.1 / 24B156)",
        "url": (
            "https://updates.cdn-apple.com/2026FallFCS/"
            "c88fcdd7-5c0b-4f57-81f3-42fc081327fc/"
            "iPhone14,7_27.2.1_24B156_Restore.ipsw"
        ),
        "members": {
            "Firmware/all_flash/DeviceTree.d27ap.im4p": 51588,
            "141-09773-235.dmg.aea": 2415919104,
            "141-10327-223.dmg.aea": 8388608000,
        },
    },
    "Watch7,1": {
        "name": "Apple Watch Series 9 (watchOS 27.2 / 24S118)",
        "url": (
            "https://updates.cdn-apple.com/2026FallFCS/fullrestores/142-48899/"
            "8300757E-0764-4393-ACB8-F3B486BF7D19/"
            "Watch7,1_27.2_24S118_Restore.ipsw"
        ),
        "members": {
            "Firmware/all_flash/DeviceTree.n207sap.im4p": 39628,
            "141-08453-168.dmg.aea": 5033164800,
        },
    },
}


def parse_content_range(resp) -> tuple[int, int, int | None]:
    if resp.status != 206:
        raise RuntimeError(f"server ignored Range request (HTTP {resp.status}, expected 206)")
    cr = resp.headers.get("Content-Range", "").strip()
    m = CONTENT_RANGE_RE.match(cr)
    if not m:
        raise RuntimeError(f"missing or invalid Content-Range header: {cr!r}")
    r_start, r_end = int(m.group(1)), int(m.group(2))
    r_total = None if m.group(3) == "*" else int(m.group(3))
    if r_end < r_start:
        raise RuntimeError(f"malformed Content-Range: {cr!r}")
    return r_start, r_end, r_total


def http_range(url: str, start: int, end: int | None = None, tail: int | None = None) -> bytes:
    if tail is not None:
        hdr = f"bytes=-{tail}"
        max_bytes = tail
    elif end is not None:
        if end < start:
            raise ValueError(f"invalid range {start}-{end}")
        hdr = f"bytes={start}-{end}"
        max_bytes = end - start + 1
    else:
        raise ValueError("either end or tail must be specified for bounded metadata range read")

    req = urllib.request.Request(url, headers={"Range": hdr, "User-Agent": "iDroid-docker/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        r_start, r_end, r_total = parse_content_range(resp)
        r_len = r_end - r_start + 1
        if tail is not None:
            if r_len > tail or (r_total is not None and r_end != r_total - 1):
                raise RuntimeError(
                    f"unexpected tail Content-Range bytes {r_start}-{r_end}/{r_total} for tail={tail}"
                )
        else:
            if r_start != start or r_end != end:
                raise RuntimeError(
                    f"unexpected Content-Range bytes {r_start}-{r_end}/{r_total} (wanted {start}-{end})"
                )
        buf = bytearray()
        while len(buf) < r_len:
            chunk = resp.read(min(65536, r_len - len(buf)))
            if not chunk:
                break
            buf += chunk
        if len(buf) != r_len or len(buf) > max_bytes:
            raise RuntimeError(f"short/unexpected range body: got {len(buf)} bytes, expected {r_len}")
        return bytes(buf)


def parse_zip_plan(url: str, expected_members: dict[str, int]) -> list[dict]:
    tail = http_range(url, 0, tail=65536)
    eocd = tail.rfind(b"PK\x05\x06")
    if eocd < 0 or eocd + 22 > len(tail):
        raise RuntimeError("not a zip archive (EOCD not found)")

    cd_size, cd_offset = struct.unpack_from("<II", tail, eocd + 12)
    if cd_offset == 0xFFFFFFFF or cd_size == 0xFFFFFFFF:
        loc = eocd - 20
        if loc < 0 or tail[loc : loc + 4] != b"PK\x06\x07":
            raise RuntimeError("ZIP64 locator not found")
        z64_off = struct.unpack_from("<Q", tail, loc + 8)[0]
        rec = http_range(url, z64_off, z64_off + 55)
        if rec[:4] != b"PK\x06\x06":
            raise RuntimeError("bad ZIP64 end record")
        cd_size, cd_offset = struct.unpack_from("<QQ", rec, 40)

    if cd_size > 16 << 20:
        raise RuntimeError(f"central directory too large: {cd_size}")
    cd = http_range(url, cd_offset, cd_offset + cd_size - 1)

    plan = []
    pos = 0
    while pos + 46 <= len(cd) and cd[pos : pos + 4] == b"PK\x01\x02":
        method = struct.unpack_from("<H", cd, pos + 10)[0]
        crc, csize, usize = struct.unpack_from("<III", cd, pos + 16)
        nlen, elen, clen = struct.unpack_from("<HHH", cd, pos + 28)
        hdr_off = struct.unpack_from("<I", cd, pos + 42)[0]
        name = cd[pos + 46 : pos + 46 + nlen].decode("utf-8", errors="replace")

        ep = pos + 46 + nlen
        eend = ep + elen
        while ep + 4 <= eend:
            eid, esz = struct.unpack_from("<HH", cd, ep)
            if eid == 1:
                fp = ep + 4
                if usize == 0xFFFFFFFF:
                    usize = struct.unpack_from("<Q", cd, fp)[0]
                    fp += 8
                if csize == 0xFFFFFFFF:
                    csize = struct.unpack_from("<Q", cd, fp)[0]
                    fp += 8
                if hdr_off == 0xFFFFFFFF:
                    hdr_off = struct.unpack_from("<Q", cd, fp)[0]
            ep += 4 + esz

        if name in expected_members:
            if csize != expected_members[name] or method not in (0, 8):
                raise RuntimeError(f"unexpected member metadata for {name}: csize={csize} method={method}")
            plan.append(
                {
                    "name": name,
                    "basename": os.path.basename(name),
                    "method": method,
                    "crc": crc,
                    "csize": csize,
                    "usize": usize,
                    "header": hdr_off,
                }
            )
        pos += 46 + nlen + elen + clen

    if len(plan) != len(expected_members):
        found = {m["name"] for m in plan}
        missing = set(expected_members) - found
        raise RuntimeError(f"archive missing expected members: {missing}")

    plan.sort(key=lambda m: m["csize"])
    for m in plan:
        lh = http_range(url, m["header"], m["header"] + 29)
        if lh[:4] != b"PK\x03\x04":
            raise RuntimeError(f"bad local header for {m['name']}")
        lnlen, lelen = struct.unpack_from("<HH", lh, 26)
        m["data"] = m["header"] + 30 + lnlen + lelen
    return plan


def file_crc32(path: str) -> int:
    crc = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(4 << 20)
            if not chunk:
                break
            crc = zlib.crc32(chunk, crc)
    return crc & 0xFFFFFFFF


def fetch_member(url: str, out_dir: str, m: dict) -> None:
    whole = os.path.join(out_dir, m["basename"])
    part = whole + ".part"
    if os.path.exists(whole):
        if os.path.getsize(whole) == m["usize"]:
            print(f"[fetch] already present: {m['basename']} ({m['usize']:,} bytes)", flush=True)
            return
        os.remove(whole)

    have = os.path.getsize(part) if os.path.exists(part) else 0
    if have > m["csize"]:
        os.remove(part)
        have = 0

    total = m["csize"]
    retries = 0
    while have < total:
        want_start = m["data"] + have
        want_end = m["data"] + total - 1
        req = urllib.request.Request(
            url,
            headers={
                "Range": f"bytes={want_start}-{want_end}",
                "User-Agent": "iDroid-docker/1.0",
            },
        )
        t0 = time.monotonic()
        last_log = t0
        last_bytes = have
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                r_start, r_end, _ = parse_content_range(resp)
                if r_start != want_start or r_end != want_end:
                    raise RuntimeError(
                        f"{m['basename']}: unexpected Content-Range {r_start}-{r_end} "
                        f"(wanted {want_start}-{want_end})"
                    )
                with open(part, "ab") as f:
                    while have < total:
                        buf = resp.read(min(1 << 20, total - have))
                        if not buf:
                            break
                        f.write(buf)
                        have += len(buf)
                        now = time.monotonic()
                        if now - last_log >= 5.0:
                            rate = (have - last_bytes) / (now - last_log) / (1024 * 1024)
                            pct = have * 100.0 / total
                            print(
                                f"[fetch] {m['basename']}: {pct:5.1f}% "
                                f"({have / (1024**2):.1f}/{total / (1024**2):.1f} MiB, {rate:.1f} MiB/s)",
                                flush=True,
                            )
                            last_log = now
                            last_bytes = have
            retries = 0
        except Exception as e:
            retries += 1
            if retries > 10:
                raise RuntimeError(f"failed downloading {m['basename']}: {e}") from e
            wait = min(30, 2 * retries)
            print(f"[fetch] {m['basename']}: interrupted ({e}), retrying in {wait}s...", flush=True)
            time.sleep(wait)

    print(f"[fetch] verifying CRC32 of {m['basename']}...", flush=True)
    if m["method"] == 8:
        with open(part, "rb") as f:
            raw = f.read()
        data = zlib.decompress(raw, -zlib.MAX_WBITS)
        if len(data) != m["usize"] or (zlib.crc32(data) & 0xFFFFFFFF) != m["crc"]:
            os.remove(part)
            raise RuntimeError(f"{m['basename']}: CRC/size mismatch after inflate")
        with open(part, "wb") as f:
            f.write(data)
    else:
        got_crc = file_crc32(part)
        if got_crc != m["crc"]:
            os.remove(part)
            raise RuntimeError(f"{m['basename']}: CRC mismatch (got {got_crc:#x}, want {m['crc']:#x})")

    os.replace(part, whole)
    print(f"[fetch] ready: {m['basename']}", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Fetch iDroid IPSW firmware members via HTTP Range.")
    ap.add_argument("--device", default="iPhone14,7", choices=sorted(DEVICES))
    ap.add_argument("--out", required=True, help="Destination directory for firmware files")
    args = ap.parse_args()

    dev = DEVICES[args.device]
    os.makedirs(args.out, exist_ok=True)
    print(f"[fetch] planning firmware download for {dev['name']}...", flush=True)
    plan = parse_zip_plan(dev["url"], dev["members"])
    for m in plan:
        fetch_member(dev["url"], args.out, m)
    print("[fetch] all firmware members ready.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
