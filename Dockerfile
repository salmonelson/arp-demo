FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        arpwatch \
        bash \
        iproute2 \
        iputils-ping \
        nftables \
        tcpdump \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/lib/arpwatch /captures

WORKDIR /app
COPY server/entrypoint.sh /app/entrypoint.sh
RUN touch /var/lib/arpwatch/arp.dat \
    && chmod +x /app/entrypoint.sh

ENTRYPOINT ["/app/entrypoint.sh"]
