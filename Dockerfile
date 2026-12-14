# SPDX-License-Identifier: GPL-3.0-or-later
# Runs unmodified iOS (arm64e) natively on an arm64 Linux Docker host via ikernel
# (including Apple Silicon Macs via OrbStack, Docker Desktop, or Colima).
# Contains no Apple firmware: on first start, entrypoint.sh downloads the required
# IPSW members into /data (or uses a local *.ipsw placed in /data/firmware).
#
# Build locally:
#   docker build -t idroid .
#   # or: docker compose up --build
#
# Run (requires arm64 Linux >= 5.13 or Apple Silicon Docker VM, >= 8 GB RAM allocated to Docker, ~40 GB disk):
#   docker run --rm -it --platform linux/arm64 --security-opt seccomp=unconfined \
#     -p 127.0.0.1:8080:8080 -v idroid-data:/data ghcr.io/tiann/idroid:latest
# Then open http://127.0.0.1:8080 (set -p 127.0.0.1:27042:27042 for tools/panel.py).
#
# Optional macOS/Xcode-built guest components (mounted read-only under /opt/idroid/guest/):
#   -v ./build/guest-dns/idroid-dns:/opt/idroid/guest/idroid-dns:ro               (Network.framework DNS)
#   -v ./build/guest-audio/iDroidAudio.driver:/opt/idroid/guest/iDroidAudio.driver:ro  (PCM audio on :27043)
#   -v ./build/guest-installer/idroid-installd:/opt/idroid/guest/idroid-installd:ro    (.ipa installer)

FROM gcc:14 AS ikernel-builder
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends cmake ninja-build && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY CMakeLists.txt ./
COPY kernel ./kernel
RUN cmake -S . -B /build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
 && cmake --build /build \
 && strip /build/ikernel

FROM golang:1.26 AS fwprep-builder
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends patch zlib1g-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src/tools/fwprep
COPY tools/fwprep/go.mod tools/fwprep/go.sum ./
RUN go mod download
COPY tools/fwprep ./
RUN CGO_ENABLED=1 ./with-apfs.sh build -trimpath -ldflags="-s -w" -o /build/fwprep . \
 && MODS="$(go env GOMODCACHE)" \
 && { \
      echo "== Go $(go env GOVERSION)"; cat "$(go env GOROOT)/LICENSE"; echo; \
      if [ -f aea/LICENSE ]; then echo "== tools/fwprep/aea"; cat aea/LICENSE; echo; fi; \
      go version -m /build/fwprep | awk '$1 == "dep" { print $2, $3 }' | while read -r mod ver; do \
        dir="$MODS/$(echo "$mod" | sed 's/[A-Z]/!&/g' | tr 'A-Z' 'a-z')@$ver"; \
        lic="$(ls "$dir"/LICENSE* "$dir"/LICENCE* "$dir"/COPYING* "$dir"/UNLICENSE* 2>/dev/null | head -n 1)"; \
        echo "== $mod $ver"; \
        if [ -n "$lic" ]; then cat "$lic"; else echo "(no license file: https://pkg.go.dev/$mod@$ver)"; fi; \
        echo; \
      done; \
    } > /build/NOTICES.txt

FROM debian:bookworm-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
      ca-certificates \
      zlib1g \
      python3 \
      python3-pil \
      tini \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ikernel-builder /build/ikernel /usr/local/bin/ikernel
COPY --from=fwprep-builder /build/fwprep /usr/local/bin/fwprep
COPY --from=fwprep-builder /build/NOTICES.txt /usr/share/doc/idroid/NOTICES.txt
COPY LICENSE /usr/share/doc/idroid/LICENSE
COPY tools/panel.py /opt/idroid/tools/panel.py
COPY docker/ /opt/idroid/docker/
RUN chmod +x /opt/idroid/docker/entrypoint.sh /opt/idroid/docker/fetch-firmware.py /opt/idroid/docker/web-panel.py /opt/idroid/tools/panel.py

ENV IDROID_DATA=/data \
    IDROID_DEVICE=iPhone14,7 \
    IDROID_PANEL_BIND=0.0.0.0 \
    IDROID_PANEL_PORT=27042 \
    IDROID_WEB_PORT=8080 \
    IDROID_REFRESH=60

VOLUME ["/data"]
EXPOSE 8080 27042 27043

ENTRYPOINT ["/usr/bin/tini", "-g", "--", "/opt/idroid/docker/entrypoint.sh"]
