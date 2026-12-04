#!/bin/sh
set -eu

# In a privileged container, start a real Docker daemon so each VPS can run
# dockerd/containerd (Docker-in-Docker) when the host allows nested containers.
# Failure is non-fatal: chroot VPSes still start normally without it.
if [ -x "$(command -v dockerd 2>/dev/null || true)" ] && [ ! -S /var/run/docker.sock ]; then
  mkdir -p /var/lib/docker /var/run
  nohup dockerd --host=unix:///var/run/docker.sock \
    --data-root=/var/lib/docker \
    --storage-driver=vfs \
    --iptables=false --ip6tables=false --bridge=none \
    >/var/lib/deup-vps/dind.log 2>&1 || true
fi

exec "$@"
