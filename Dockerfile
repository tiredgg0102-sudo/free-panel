FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    VPS_CHROOT_ROOT=/var/lib/deup-vps \
    PANEL_PORT=5000

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 python3-venv python3-pip \
    iproute2 iptables openssh-client openssl curl ca-certificates \
    debootstrap rsync procps util-linux coreutils \
    docker.io \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN python3 -m venv /opt/panel-venv \
    && /opt/panel-venv/bin/pip install --upgrade pip \
    && /opt/panel-venv/bin/pip install -r /app/requirements.txt

COPY . /app

RUN mkdir -p /var/lib/deup-vps/meta /var/lib/deup-vps/logs

EXPOSE 5000
VOLUME ["/var/lib/deup-vps", "/app/panel.db"]

ENTRYPOINT ["/app/docker-entrypoint.sh"]
CMD ["/opt/panel-venv/bin/python", "app.py"]
