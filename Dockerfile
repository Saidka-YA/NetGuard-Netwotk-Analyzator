# Build and test: docker build -t netguard:local .
# The desktop application needs a display. Local checks see the container.
FROM debian:bookworm-slim AS base

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates fonts-dejavu-core iputils-ping libpcap0.8 \
        libqt6network6 libqt6widgets6 libxcb-cursor0 qt6-qpa-plugins qt6-wayland snmp \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 1000 --shell /usr/sbin/nologin netguard

FROM base AS build
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        g++ libgl-dev libpcap-dev make qt6-base-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
RUN mkdir build && chown netguard:netguard build
COPY Makefile ./
COPY include/ include/
COPY src/ src/
COPY data/ data/
USER netguard
ARG JOBS=4
RUN make -j"${JOBS}" all

COPY tests/ tests/
# The Makefile runs the Qt tests offscreen and the integration test on loopback.
RUN make -j"${JOBS}" test

FROM base AS runtime
COPY --from=build /src/build/bin/netguard /opt/netguard/bin/netguard
COPY --from=build /src/build/modules/ /opt/netguard/modules/
COPY --from=build /src/build/data/ /opt/netguard/data/
USER netguard
WORKDIR /home/netguard
ENTRYPOINT ["/opt/netguard/bin/netguard"]
