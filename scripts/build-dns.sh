#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

set -eu
cd "$(dirname "$0")/.."
O=build/guest-dns
mkdir -p "$O"
xcrun -sdk iphoneos clang -arch arm64e -miphoneos-version-min=27.0 -O1 -Wall -fblocks \
  -framework CoreFoundation -framework SystemConfiguration \
  guest/dns/idroid-dns.c -o "$O/idroid-dns"
# Its entitlement lets it publish en0's service to configd as mobile (guest/dns/idroid-dns.c).
codesign -f -s - --entitlements guest/dns/idroid-dns.entitlements "$O/idroid-dns"

xcrun -sdk macosx clang -arch arm64e -mmacosx-version-min=27.0 -O1 -Wall -fblocks \
  -framework CoreFoundation -framework SystemConfiguration \
  guest/dns/idroid-dns.c -o "$O/idroid-dns-mac"
codesign -f -s - --entitlements guest/dns/idroid-dns.entitlements "$O/idroid-dns-mac"
