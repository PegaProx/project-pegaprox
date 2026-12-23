FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

LABEL org.label-schema.name="PegaProx"
LABEL org.label-schema.description="Modern Multi-Cluster Management for Proxmox VE"
LABEL org.label-schema.vendor="PegaProx"
LABEL org.label-schema.url="https://pegaprox.com"
LABEL org.label-schema.vcs-url="https://github.com/PegaProx/project-pegaprox"
LABEL maintainer="support@pegaprox.com"

# Install system dependencies
# MK 2026-06-10 — `apt-get upgrade -y` pulls the latest Debian security patches
# at build time (incl. the openssl ~deb13u2 fix for CVE-2026-45447/7383 et al
# that Aikido flagged). For that to actually take effect the release build runs
# with no cache (docker.yml: no-cache: true) — otherwise the GHA layer cache
# kept this step frozen and the stale openssl got republished. Build is
# tag-triggered so the full rebuild cost is fine.
# NS Oct 2026 - 32-bit ARM (arm/v7) has no wheels for gevent, greenlet, cffi, pynacl,
# pillow and a few more: they compile below, which wants a C++ compiler, make and the
# headers pillow builds against
# MK Oct 2026 - corosync-qnetd and the NSS tools for the QNetd sidecar (`qnetd run`,
# docs/qdevice.md). Its package makes a CA when it is installed: that one goes again in
# this same layer, or every container of the image would share one CA key. The sidecar
# makes its own on its volume at first start
# NS Dec 2026 - util-linux by name: its setpriv is the entrypoint of docker-compose.vip.yml,
# which hands the process to the pegaprox user with the two capabilities of the HA group's
# virtual IP (docs/ha-virtual-ip.md). The base image has it already; named, it stays
ARG TARGETARCH
ARG TARGETVARIANT
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends \
    gcc libffi-dev libssl-dev \
    openssh-client sshpass \
    corosync-qnetd libnss3-tools \
    util-linux \
    $(if [ "$TARGETARCH/$TARGETVARIANT" = "arm/v7" ]; then echo g++ make zlib1g-dev libjpeg62-turbo-dev; fi) \
    && rm -rf /etc/corosync/qnetd/nssdb \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user
RUN groupadd -r pegaprox && useradd -r -g pegaprox -d /app -s /bin/false pegaprox

WORKDIR /app

# Install Python dependencies first (better layer caching)
# MK Sep 2026 — upgrade pip before the install. The base image pins whatever pip shipped
# with that python:3.12-slim build, and `apt-get upgrade` above can't touch it (it isn't a
# dpkg package), so a pip advisory sat in the published image until the base digest moved.
# NS Dec 2026 - and SQLCipher on every platform of the image. requirements.txt brings it
# for amd64 and arm64; arm/v7 has no wheel, and the script builds the pinned sqlcipher3
# source there with the gcc and libssl-dev above (a few minutes more under emulation).
# On every platform it then opens a keyed database, or the build fails: no image goes
# out with a plain SQLite database. Not kept in the image
COPY requirements.txt .
COPY packaging/sqlcipher3/install.sh /tmp/sqlcipher3-install.sh
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt \
    && bash /tmp/sqlcipher3-install.sh "$(command -v python3)" \
    && rm -f /tmp/sqlcipher3-install.sh

# Copy application
COPY --chown=pegaprox:pegaprox pegaprox_multi_cluster.py .
COPY --chown=pegaprox:pegaprox pegaprox/ pegaprox/
COPY --chown=pegaprox:pegaprox web/ web/
COPY --chown=pegaprox:pegaprox static/ static/
COPY --chown=pegaprox:pegaprox images/ images/
COPY --chown=pegaprox:pegaprox plugins/ plugins/
COPY --chown=pegaprox:pegaprox version.json .
COPY --chown=pegaprox:pegaprox requirements.txt .
COPY --chown=pegaprox:pegaprox update.sh .
# the witness installer: "Add witness" checks the download against this copy's SHA-256,
# and serves it to a witness host without internet; the unit goes into the witness code
# bundle this instance serves (#625)
COPY --chown=pegaprox:pegaprox packaging/witness/install.sh packaging/witness/install.sh
COPY --chown=pegaprox:pegaprox systemd/pegaprox-witness.service systemd/pegaprox-witness.service
# the QNetd helper: the sidecar serves it on its socket, and PegaProx copies it to the
# QNetd hosts it reaches over SSH
COPY --chown=pegaprox:pegaprox packaging/qnetd/pegaprox-qnetd-helper packaging/qnetd/pegaprox-qnetd-helper
# the OCFS2 node scripts, units and installer: PegaProx sends them to the domain nodes
# over SSH, nothing of it runs in the container
COPY --chown=pegaprox:pegaprox packaging/ocfs2/ packaging/ocfs2/
# the cetrafs node scripts (highly experimental), sent to the nodes of a cetrafs datastore
COPY --chown=pegaprox:pegaprox packaging/cetrafs/ packaging/cetrafs/
# NS Oct 2026 (#1134): plugins/ above is what the image ships. The plugins are loaded from
# the config volume; PegaProx brings the shipped ones in from PEGAPROX_PLUGINS_SEED on
# every start and leaves each plugin's config.json alone - a new image used to reset it
# to the defaults. In the app and not in an entrypoint, so an overridden entrypoint
# (compose, Kubernetes) still gets them
COPY --chown=pegaprox:pegaprox packaging/plugins/sync_plugins.py packaging/plugins/sync_plugins.py
ENV PEGAPROX_PLUGINS_DIR=/app/config/plugins \
    PEGAPROX_PLUGINS_SEED=/app/plugins
# the branch this image is built from (docker-testing.yml passes Testing): "Add witness"
# names the image of that branch for the witness, and update.sh follows it (#625)
ARG PEGAPROX_BRANCH=main
ENV PEGAPROX_BRANCH=${PEGAPROX_BRANCH}

# Create runtime directories
# /app/witness: the state of the witness, for the command `witness` (#625)
# the QNetd sidecar runs corosync-qnetd as this image's user: its NSS database (a volume
# of the sidecar alone), its own IPC socket, and the helper socket in a volume shared
# with the PegaProx container only. A new named volume takes owner and mode from here
RUN mkdir -p /app/config /app/logs /app/backups /app/witness \
    && chown -R pegaprox:pegaprox /app \
    && mkdir -p /etc/corosync/qnetd /run/corosync-qnetd /run/pegaprox-qnetd \
    && chown pegaprox:pegaprox /etc/corosync/qnetd /run/corosync-qnetd /run/pegaprox-qnetd \
    && chmod 0750 /etc/corosync/qnetd \
    && chmod 0770 /run/corosync-qnetd /run/pegaprox-qnetd

# Persistent volumes for config and logs
VOLUME ["/app/config", "/app/logs"]

# Switch to non-root user
USER pegaprox

# the web UI, the API and the consoles; 5001/5002 answer consoles for older setups only
EXPOSE 5000 5001 5002
# the witness, when the container runs the command `witness`
EXPOSE 5005
# corosync-qnetd, when the container runs the command `qnetd run`
EXPOSE 5403

# MK May 2026 — start_period bumped from 15s to 120s and retries from 3 to 5
# to give the one-time plain→SQLCipher DB migration room to finish on first
# boot post-update. Empirical timing: ~0.5s per MB of DB. start_period covers
# DBs up to ~240MB cleanly; retries (5×30s = 150s extra) extend the tolerance
# to ~4.5 minutes total before the container gets marked unhealthy. After the
# initial migration, all subsequent boots short-circuit (state == 'encrypted')
# so the long start_period only costs operators on the upgrade boot.
# MK 2026-06-01 (#516 prueckls): probe /api/health; either protocol counts.
# MK 2026-07-10 (#614 wwwlde): pick the scheme from PEGAPROX_BEHIND_PROXY and
# always dial 127.0.0.1 — NEVER the hostname 'localhost'. In behind-proxy mode
# the built-in SSL is off (gevent serves plain HTTP), so the old HTTPS-first
# probe fired a TLS ClientHello (SNI=localhost) against the HTTP socket every
# interval — harmless to health (we fell back to HTTP) but it spammed
# "Invalid HTTP method '\x16\x03\x01...'" into the logs. Now the FIRST attempt
# matches the served protocol; the opposite scheme is only a misconfig fallback.
# MK Oct 2026 (#625): a container that runs the witness (its state file in /app/witness)
# has no app on 5000 - it is healthy when `witness health` says so, and only then.
# The QNetd sidecar likewise: its NSS database is only ever in its own volume.
HEALTHCHECK --interval=30s --timeout=5s --start-period=120s --retries=5 \
    CMD if [ -f /app/witness/ha_witness.json ]; then exec python3 pegaprox_multi_cluster.py witness health; fi; \
        if [ -f /etc/corosync/qnetd/nssdb/cert9.db ]; then exec python3 pegaprox_multi_cluster.py qnetd health; fi; \
        python3 -c "import os,urllib.request,ssl; s=('http' if os.environ.get('PEGAPROX_BEHIND_PROXY','').lower() in ('1','true','yes') else 'https'); urllib.request.urlopen(s+'://127.0.0.1:5000/api/health', context=(ssl._create_unverified_context() if s=='https' else None), timeout=4)" 2>/dev/null \
        || python3 -c "import os,urllib.request,ssl; s=('https' if os.environ.get('PEGAPROX_BEHIND_PROXY','').lower() in ('1','true','yes') else 'http'); urllib.request.urlopen(s+'://127.0.0.1:5000/api/health', context=(ssl._create_unverified_context() if s=='https' else None), timeout=4)" \
        || exit 1

ENTRYPOINT ["python3", "pegaprox_multi_cluster.py"]
