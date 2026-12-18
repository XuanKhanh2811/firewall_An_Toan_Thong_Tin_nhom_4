# Tác giả: Bùi Xuân Khánh (MSSV: 3120224073 - TV1: Nhóm trưởng) - Đề tài ĐT24
# Mô tả: Multi-stage Dockerfile dựng sẵn công cụ cho 5 node trong mạng mô phỏng 3 vùng

FROM ubuntu:22.04 AS fw-router
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    iptables ulogd2 conntrack iproute2 procps \
    && rm -rf /var/lib/apt/lists/*
CMD ["sleep", "infinity"]

FROM ubuntu:22.04 AS client
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    nmap curl netcat-openbsd iproute2 openssh-client dnsutils iputils-ping \
    && rm -rf /var/lib/apt/lists/*
CMD ["sleep", "infinity"]

FROM nginx:alpine AS dmz-web
RUN apk add --no-cache iproute2 nmap netcat-openbsd openssh-server \
    && mkdir -p /run/sshd \
    && printf '#!/bin/sh\n[ -f /etc/ssh/ssh_host_ed25519_key ] || ssh-keygen -A >/dev/null 2>&1\n/usr/sbin/sshd\n' > /docker-entrypoint.d/99-start-sshd.sh \
    && chmod +x /docker-entrypoint.d/99-start-sshd.sh

FROM alpine:latest AS lan-db
RUN apk add --no-cache iproute2 netcat-openbsd
CMD ["sh", "-c", "nc -lk -p 5432"]
