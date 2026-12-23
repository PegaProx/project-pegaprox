<p align="center">
  <picture>
    <!-- GitHub dark mode → swap to light variant so it stays readable -->
    <source media="(prefers-color-scheme: dark)" srcset="images/pegaprox-logo-light.png">
    <img src="images/pegaprox-logo-dark.png" alt="PegaProx Logo" width="220"/>
  </picture>
</p>

<h1 align="center">PegaProx</h1>

<p align="center">
  <strong>Modern Multi-Cluster Management for Proxmox VE & XCP-ng</strong>
</p>

<p align="center">
  <a href="https://pegaprox.com">Website</a> •
  <a href="https://docs.pegaprox.com">Documentation</a> •
  <a href="https://github.com/PegaProx/project-pegaprox/releases">Releases</a> •
  <a href="https://plugins.pegaprox.com/">Plugins</a> •
  <a href="https://opencollective.com/pegaprox">Sponsoring</a> •
  <a href="https://pegaprox.com/sponsors.html">Commercial Support</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-1.6.0-blue" alt="Version"/>
  <img src="https://img.shields.io/badge/python-3.10+-green" alt="Python"/>
  <img src="https://img.shields.io/badge/license-AGPL--3.0--License-orange" alt="License"/>
</p>

<p align="center">
  <a href="https://app.aikido.dev/audit-report/external/aklfeBsCvIheXnWMwFRveeH5/request" target="_blank">
    <img src="https://app.aikido.dev/assets/badges/full-light-theme.svg" alt="Aikido Security Audit Report" height="40" />
  </a>
</p>
---

## 🚀 What is PegaProx?

PegaProx is a powerful web-based management interface for Proxmox VE and XCP-ng clusters, and for Incus clusters as a Tech Preview. Manage multiple clusters from a single dashboard with features like live monitoring, VM management, automated tasks, and more.

<p align="center">
  <img src="https://pegaprox.com/pictures/pegaprox.png" alt="Dashboard Screenshot" width="800"/>
</p>

### 🪽 What's in the name?

The name **PegaProx** is inspired by *Pegasus*, the winged horse of Greek mythology, combined with *Prox* as a reference to Proxmox VE. Pegasus symbolises speed, freedom and elegant flight - qualities we aspire to bring to multi-cluster hypervisor management.

## ❤️ Sponsors

> PegaProx is a community-driven open source project that **lives entirely from sponsorships and donations**. Server costs, domains, code-signing certificates and the developer hours behind every release come straight out of our own pockets — and out of the contributions of the wonderful companies and individuals below. If PegaProx saves you time at work, please consider [becoming a sponsor](mailto:sponsor@pegaprox.com) or chipping in on [Open Collective](https://opencollective.com/pegaprox). Every euro keeps the lights on. 💛

### 💎 Platinum

<p align="center">
  <a href="https://www.netwolk.ch">
    <img src="images/sponsors/sponsor2.png" alt="netwolk GmbH" width="200"/>
  </a>
  &nbsp;&nbsp;&nbsp;
  <a href="https://expertize.nl/">
    <img src="images/sponsors/sponsor3.png" alt="Banner Oranje" width="200"/>
  </a>
  &nbsp;&nbsp;&nbsp;
  <a href="https://netzware.at/">
    <img src="images/sponsors/netzware.png" alt="Netzware" width="440"/>
  </a>
  &nbsp;&nbsp;&nbsp;
  <a href="https://www.occentus.net/">
    <img src="images/sponsors/occentus.png" alt="Occentus Network" width="500"/>
  </a>
  &nbsp;&nbsp;&nbsp;
  <a href="https://www.factorfx.com/">
    <img src="images/sponsors/factorfx.png" alt="FactorFX" width="440"/>
  </a>
</p>

### 🥇 Gold

<p align="center">
  <a href="https://socialfurr.com">
    <img src="images/sponsors/sponsor1.png" alt="SocialFurr" width="120"/>
  </a>
</p>

### 🥈 Silver

<p align="center">
  <a href="https://uvensys.de/">
    <img src="images/sponsors/uvensys.png" alt="uvensys GmbH" width="160"/>
  </a>
  &nbsp;&nbsp;
  <a href="https://www.datimo.ch/">
    <img src="images/sponsors/datimo.png" alt="Datimo" width="180"/>
  </a>
  &nbsp;&nbsp;
  <a href="https://www.technidata.de/">
    <img src="images/sponsors/technidata.png" alt="TechniData AG Limited" width="130"/>
  </a>
</p>

### 🥉 Bronze

<p align="center">
  <a href="https://idkmanager.com/">
    <img src="images/sponsors/idkmanager.png" alt="IDK Manager" width="120"/>
  </a>
  <a href="https://www.linet-services.de/">
    <img src="images/sponsors/linet.png" alt="LINET Services GmbH" width="120"/>
  </a>
</p>

<p align="center">
  <sub><b>Individual supporters:</b>&nbsp; Andreas Huemmer</sub>
</p>

<p align="center">
  <a href="mailto:sponsor@pegaprox.com">Become a Sponsor</a> •
  <a href="https://opencollective.com/pegaprox">Open Collective</a> •
  <a href="https://pegaprox.com/sponsors.html">Commercial Support</a>
</p>

## ✨ Features

### Multi-Cluster Management
- 🖥️ **Unified Dashboard** - Manage all your Proxmox clusters from one place
- 📊 **Live Metrics** - Real-time CPU, RAM, and storage monitoring via SSE
- 🔄 **Live Migration** - Migrate VMs between nodes with one click
- ⚖️ **Cross-Cluster Load Balancing** - Distribute workloads across clusters
- 🛣️ **Transfer Network** - A dedicated network per cluster for the disk data of cross-cluster migrations, replications and Site Recovery runs, off the management network ([docs](docs/transfer-network.md))
- 🔌 **Node Addresses and Ports** - Per-node address, SSH port and GUI port, for clusters reached through one port forward per node ([docs](docs/node-endpoints.md))
- ⏸️ **Pause a Cluster** - A cluster in maintenance stays configured while PegaProx makes no calls to it: no polling, balancing, HA monitoring, scheduled jobs or alerts until it is resumed ([docs](docs/clusters.md#pausing-a-cluster))
- 🪪 **Added Twice** - A Proxmox VE 9.3 cluster that is added a second time is told by its cluster id and refused ([docs](docs/clusters.md#a-cluster-added-twice))
- 🔄 **Cross-Hypervisor Migration** - Migrate VMs between ESXi, Proxmox VE, and XCP-ng 

### VM & Container Management
- ▶️ **Quick Actions** - Start, stop, restart VMs and containers
- ⚙️ **VM Configuration** - Edit CPU, RAM, disks, network, EFI, Secure Boot & more
- 📸 **Snapshots** - Standard and space-efficient LVM snapshots for shared storage
- 🔁 **Snapshot Replication** - Storage-agnostic replication for clusters without ZFS
- 💾 **Backups** - Schedule and manage backups
- ✅ **Backup Verification** *(Experimental)* - Automated restore → boot → health check → cleanup (ISO 27001, SOC 2, HIPAA compliance)
- 🖱️ **noVNC / xterm.js Console** - Browser-based console for QEMU and LXC
- ⚖️ **Load Balancing** - Automatic VM distribution across nodes
- 🔁 **High Availability** - Restart the guests of a failed node elsewhere, with fencing, a self-fence agent and only guests whose volumes are on shared storage
- 🗄️ **OCFS2 Shared Datastores (off by default)** - Shared datastores on whole iSCSI or Fibre Channel LUNs over dm-multipath for 3 to 8 Proxmox VE nodes per domain: planned, set up, grown, checked and removed from PegaProx, mounted at boot before HA and the guests, watched with runbooks for path, array and node failures, and with io_uring disks switched to aio=native ([docs](docs/ocfs2.md))
- 🧪 **cetrafs Datastores (highly experimental, not for production)** - cetrafs installed on the nodes from its signed repository with the pinned key, a COMPARE AND WRITE check of a LUN, PegaProx mounting the volume on the nodes with its own units so Proxmox VE sees a shared directory storage, and a status of what every node has of it; formatting stays by hand ([docs](docs/cetrafs.md))
- 📍 **Affinity Rules** - Keep VMs together or apart on hosts (QEMU + LXC)

### XCP-ng Integration (Tech Preview)
- 🟢 **XCP-ng Pool Support** - Connect XCP-ng / Xen hypervisor pools alongside Proxmox clusters
- ▶️ **VM Power Actions** - Start, stop, shutdown, reboot, suspend/resume
- 🖥️ **VNC Console** - Browser-based remote console via XAPI
- 💽 **Disk & Network Management** - Add, resize, remove disks and NICs
- 🔧 **Maintenance Mode** - Enter/exit with automatic VM evacuation

### Incus Integration (Tech Preview)
- 🧩 **Incus Clusters and Servers** - Add an Incus cluster or a standalone server with a trust token (`incus config trust add`), pinned to its certificate; restricted certificates and their projects are honoured ([docs](docs/incus.md))
- 📦 **VMs and Containers of every Project** - One list with a stable ID per instance, members as nodes, guest and member charts
- ▶️ **Power Actions** - Start, stop, shutdown, reboot, reset, suspend/resume, followed as tasks next to what was started with the Incus CLI

### ESXi Migration
- 🔀 **ESXi Import Wizard** - Migrate VMs from ESXi hosts to Proxmox
- ⚡ **Live Migration Modes** - Copy running VMs and switch over at the end: Snapshot-Iterative catches up with the guest's writes through ESXi change tracking, so the downtime follows what the guest writes; Live Clone compares every block at the switchover, so its downtime grows with the disk size
- 🔌 **Offline Migration** - Shut down and transfer for maximum reliability
- 🔑 **SSH Required** - ESXi host must have SSH enabled

### Security & Access Control
- 👥 **Multi-User Support** - Role-based access control (Admin, Operator, Viewer) + custom roles
- 🛠️ **API Token Management** - Create, list, and revoke Bearer tokens (scoped per role)
- 🔐 **2FA Authentication** - TOTP-based two-factor authentication (with force option)
- 🔑 **WebAuthn / FIDO2** - Hardware-key login (YubiKey, Nitrokey, Touch ID, Windows Hello) - passwordless or as 2FA factor
- 🏛️ **LDAP / OIDC** - Active Directory, OpenLDAP, Entra ID, Keycloak, Google Workspace, Authentik (with PKCE)
- 🛡️ **VM-Level ACLs** - Fine-grained permissions per VM
- 🏢 **Multi-Tenancy** - Isolate clusters for different customers
- 🚫 **IP Whitelisting / Blacklisting** - Restrict access by IP or CIDR range
- 🔒 **Full-DB Encryption** - SQLCipher (AES-256-CBC + HMAC-SHA512, format v4) wraps the entire database at rest wherever the `sqlcipher3` module is installed: pip and `deploy.sh` installs on Linux x86_64 and aarch64, macOS and Windows, the amd64 and arm64 Docker images and appliances, and the Debian package on amd64 (`python3-sqlcipher3`). On 32-bit ARM, where pip has no SQLCipher package, `deploy.sh` and the arm/v7 Docker image build `sqlcipher3` from source (`packaging/sqlcipher3/install.sh`). The Debian package on arm64 stays on plain SQLite: the `python3-sqlcipher3` of the Debian repository below holds the x86_64 module only. [`docs/SECURITY.md`](docs/SECURITY.md) has the state and the fix for every platform (Database encryption per platform). Sensitive fields are encrypted individually with AES-256-GCM on every install. Multi-tier master-key loader resolves from env / systemd LoadCredentialEncrypted / `/etc/pegaprox/secret.key`; `deploy.sh` and the Debian package put the key there, Docker keeps its key in the config directory unless you move it. Auto-migrates plain DBs on first boot post-update.
- 🔍 **CVE Scanner** - Per-node package vulnerability scanning via debsecan
- 🛡️ **CIS Hardening** - One-click security audit and hardening against CIS benchmarks
- 🧾 **HMAC-Signed Audit Log** - Tamper-evident integrity verification on every entry

### Automation & Monitoring
- ⏰ **Scheduled Tasks** - Automate VM actions (start, stop, snapshot, backup)
- 📸 **Snapshot Schedules** - Tag-based or VMID-list snapshot policies with retention pruning (hourly / daily / weekly + “keep last N” + “keep N days”)
- 🔄 **Rolling Node Updates** - Update cluster nodes one by one with automatic evacuation ([docs](docs/rolling-updates.md))
- 🚨 **Alerts** - Get notified on high CPU, memory, or disk usage
- 💾 **SMART History** - The SMART values of every disk stored as a history, kept 30 days by default, while an admin has switched the collector on, a pass 15 minutes after the last one ended by default, with a read API ([docs](docs/smart-history.md))
- 📜 **Audit Logging** - Track all user actions with IP addresses
- 🔎 **Audit Search** - Full-text + date-range + severity + IP filter, paginated, CSV export
- 🛰️ **SIEM Forwarder** - Stream audit events to Syslog (UDP/TCP RFC 5424), Splunk HEC, Elasticsearch, Loki, or generic webhooks. VAPID-style per-target TLS verification.
- 🔧 **Custom Scripts** - Run scripts across nodes
- 💿 **Ceph Management** - Monitor and manage Ceph storage pools, RBD mirroring
- 🔐 **ACME / Let's Encrypt** - Automatic SSL certificate renewal with HTTP-01 challenge (+ custom ACME CAs)
- 📋 **Integrated Syslog Server** - Receive and view syslog messages (UDP/TCP) with filtering, search, and severity-based coloring
- 🧬 **Config Drift Detection** - Snapshot of cluster config every 6 hours (VM configs, storage.cfg, network, datacenter options) - alerts on any unauthorized change vs the admin-set baseline. Pairs with the Compliance Dashboard.

### Reports & Analytics
- 💰 **Cost Dashboard / Chargeback** - €/VM/Month from real metrics (CPU-h × node tariff + RAM-GB-h + Storage-GB-month). Currency-configurable, per-cluster rates, top-spender table, by-node breakdown. CSV + PDF export.
- ⚡ **Power & Carbon Tracking** - Estimated kWh + €/Month + kg CO₂/Month per VM, based on metrics history × node-power profile × PUE × grid CO₂ intensity. Defaults for DE/EU; admin-tunable for any hardware/grid. CSV + PDF export.
- 🧠 **Insights** - Right-sizing recommendations (oversized / undersized CPU + RAM, idle VMs) and capacity forecasts (linear regression + ETA to threshold) over 30 days of history. PDF export.
- 🌐 **Network Topology Visualization** - Interactive SVG graph: Cluster → Nodes → Bridges/Bonds/SDN VNets → VMs. Click to highlight connections.
- 📊 **Compliance Dashboard** - Read-only BSI Grundschutz / ISO 27001 / NIS2 / SOC 2 mapping per cluster, hardening score, exportable PDF. Visible to ops/auditors without admin rights.
- 🛡️ **CVE Reporting** - Per-cluster severity counts + per-package detail + historical view of when each CVE first appeared.

### Operations & Deployment
- ☁️ **Cloud-Init Template Library** - Curated catalog of the supported Ubuntu LTS, Debian, AlmaLinux, Rocky Linux, Fedora and Alpine cloud images (a weekly CI job checks every image URL and flags releases past their end of life) plus admin-defined custom templates. One-click deploy to any cluster (download → import → cloudinit drive → convert to template). Blueprints on top: hardware, Cloud-Init and HA saved once, deployed to any cluster with what a deploy may change and who gets the VM ([docs](docs/blueprints.md)).
- 🚑 **Site Recovery** - Configure DR plans (boot order, dependencies, replication mappings) and execute controlled failover with audit trail.
- 📦 **Backup SLA Tracking** - SLA dashboard per cluster + datastore: last-backup age vs configured RPO, integrated with the Alert pipeline.
- 🔁 **ZFS / Cross-Cluster Replication** - Native PVE replication monitor + cross-cluster replication for clusters without shared storage.
- 🪽 **PegaProx High Availability** - Pair up to 4 PegaProx instances: standbys keep a copy of the configuration, show a live view and pass changes on to the leader; failover is a confirmed, manual promote, or (beta, switched on per group) automatic by majority vote, with an optional witness as the third vote, and an optional virtual IP that follows the leader ([docs](docs/ha-virtual-ip.md))
- 🛰️ **Federation (off by default)** - Pair up to 4 PegaProx instances at different sites: each site leads its own clusters, accounts are mirrored between the sites, and every site's clusters show in your own sidebar and open there, consoles, uploads, live updates and migrations between sites included, from any site you sign in at, with the site that leads a cluster deciding what you may do. A site that is down makes its clusters unreachable, nothing more ([docs](docs/federation.md))
- 🧩 **Automated PVE Installations** - Serve answer files for the Proxmox VE auto-installer from profiles (guided setup or editor) and follow every installation run
- 🛠️ **V2P / ESXi Migration** - Pyvmomi + SSHFS-based, with VirtIO driver pre-staging via MSI bulk-install (Windows guests).

### Notifications
- 📢 **Webhook Channels** - Slack, Discord, Microsoft Teams, ntfy, generic JSON webhooks (multi-channel, per-alert routing)
- 🔔 **Web Push Notifications** - Browser push via VAPID, “wake-up” pattern (no payload leaks to push provider). Inbox view in the topbar bell with unread badge.
- 📲 **PWA / Installable App** - Service Worker shell-cache, offline boot, install prompt, theme-color matching layout.

### Plugins
- 🌐 **Client Portal** - Self-service portal for hosting customers with VM power actions, noVNC console, snapshots, ISO mount, snapshot policies (read-only), 2FA, and password management; optionally customers create VMs from your templates and containers within their tenant quota ([docs](docs/client-portal.md))
- 📊 **Public Status Page** - Cluster health dashboard for monitoring screens with URL-based auth key (no login required)
- 🔔 **Notifications Plugin** - ntfy + Apprise integration for unified channel routing
- 🐳 **Docker Swarm Manager** *(Community)* - Manage Swarm services from the same UI
- 🗄️ **TrueNAS SCALE Manager** *(Community)* - Monitor and administer TrueNAS SCALE (pools, datasets, snapshots, SMB/NFS shares, replication, apps/VMs, services, data-protection posture, telemetry) over JSON-RPC 2.0
- 🔌 **Plugin Config Editor** - Edit plugin configuration directly from the UI

### Advanced Features
- 🌐 **Offline Mode** - Works without internet (local assets, air-gap mode disables external CVE/sponsor lookups for VS-NfD / classified networks)
- 🎨 **Themes** - 17 themes including Dark/Light, Proxmox, Corporate (light/dark), Dracula, Nord, Monokai, Solarized, Cyberpunk, etc.
- 🏢 **Corporate Redesigned** - Tree-based sidebar with dense tables. Classic Corporate is gone since 1.6: accounts that used it, and an interface lock that pinned it, moved to Corporate Redesigned
- 🌍 **Multi-Language** - English, German, French, Spanish, Portuguese, Polish, Korean, Italian, Simplified Chinese, Russian
- 📱 **Responsive + PWA** - Works on desktop and mobile, installable as native-feeling app
- 📦 **PBS Integration** - Proxmox Backup Server management with backup verification
- 🔭 **Prometheus Exporter** - Scrape `/api/metrics` with a bearer token (an admin's or one with `metrics.view`) for cluster, node, guest, storage, replication and backup-age metrics

## 📋 Requirements

- Python 3.10 to 3.13 (3.12 recommended)
- Proxmox VE 8.0+ or 9.0+ and/or XCP-ng 8.2+ and/or Incus 6.0+ (7.0 LTS recommended, Tech Preview)
- Modern web browser (Chrome, Firefox, Edge, Safari)

## ⚡ Quick Start / Installation

### Automated Installation
This installation method pulls the deployment script directly from the current HEAD of the main branch. This means you will always receive the latest available version, including the most recent features and improvements. However, because it is not tied to a specific release, it may also contain unreleased changes or bugs that have not yet been fully tested. If you prefer a stable and tested version, consider installing PegaProx from a tagged release instead.

```bash
curl -O https://raw.githubusercontent.com/PegaProx/project-pegaprox/refs/heads/main/deploy.sh
chmod +x deploy.sh
sudo ./deploy.sh
```

### Debian Repository
PegaProx releases come as Debian packages (Debian 13 trixie, amd64 and arm64) from two signed APT repositories. Unlike the automated installation script, which pulls the latest code directly from the repository branch, they distribute packaged and versioned releases. This generally provides a more stable and predictable installation, making it the recommended approach for production environments. Use one of the two.

**Primary: apt.pegaprox.com**, PegaProx's own repository, built and signed by this project's release pipeline (signing key `5E04 573B 4064 7A94 F0DE  28F8 493A F556 F30B 55C1`, see [packaging/apt](packaging/apt/README.md)). It also carries `python3-sqlcipher3`, so the database is encrypted as a whole.
```bash
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL https://apt.pegaprox.com/pegaprox-archive-keyring.asc -o /etc/apt/keyrings/pegaprox.asc
echo "deb [signed-by=/etc/apt/keyrings/pegaprox.asc] https://apt.pegaprox.com trixie main" | sudo tee /etc/apt/sources.list.d/pegaprox.list
sudo apt-get update

sudo apt-get -y install pegaprox
```

**Second mirror: packages.gyptazy.com**, hosted and maintained by <a href="https://github.com/gyptazy">gyptazy</a>, where PegaProx releases are built and published as Debian packages as well.
```bash
sudo curl -fsSL https://git.gyptazy.com/api/packages/gyptazy/debian/repository.key -o /etc/apt/keyrings/gyptazy.asc
echo "deb [signed-by=/etc/apt/keyrings/gyptazy.asc] https://packages.gyptazy.com/api/packages/gyptazy/debian trixie main" | sudo tee /etc/apt/sources.list.d/gyptazy.list
sudo apt-get update

sudo apt-get -y install pegaprox
```

## Installation from Source
This installation methods run PegaProx directly from the source code repository. It is primarily intended for development, testing, or advanced users who want full control over the codebase or want to modify and extend the project.

By default, cloning the repository will pull the latest state of the main branch, which contains the most recent changes and features. While this ensures you always have the newest code available, it may also include in-progress changes that are not part of an official release yet.
If you prefer a more stable version, you can optionally checkout a specific release tag from the repository before installing dependencies and starting the application. This allows you to run the exact code corresponding to an official release while still using the source-based installation method.

Running PegaProx from source can be useful for debugging, contributing to the project, or integrating custom functionality, since you have direct access to the entire codebase and can easily update it using standard Git workflows.

### Manual Installation
```bash
git clone https://github.com/PegaProx/project-pegaprox.git
cd project-pegaprox
python3 -m venv venv
. venv/bin/activate
pip install -r requirements.txt
python3 pegaprox_multi_cluster.py
```

Debian 12 and newer (and so Proxmox VE 8 and 9) refuse a `pip install` into the system Python (PEP 668), which is why the packages go into a virtual environment. If `python3 -m venv` is missing, install it with `apt install python3-venv`. Run `. venv/bin/activate` again in each new shell before you start PegaProx.

On 32-bit ARM (a Raspberry Pi with a 32-bit system) pip has no SQLCipher package, and the database would stay plain SQLite. Build it after the `pip install`: `sudo apt install gcc libc6-dev libssl-dev python3-dev`, then `bash packaging/sqlcipher3/install.sh venv/bin/python` (a few minutes). The next start of PegaProx encrypts the database.

### Docker
```bash
docker compose up -d
```

Or without Compose:
```bash
docker run -d --name pegaprox \
  -p 5000:5000 \
  -v pegaprox-config:/app/config \
  -v pegaprox-logs:/app/logs \
  --restart unless-stopped \
  ghcr.io/pegaprox/pegaprox:latest
```

The consoles (VNC, node shell, VM terminal) run on the same port as the web UI. Ports 5001 and 5002 still answer consoles for older setups that send them there, so an existing `-p 5001:5001 -p 5002:5002` does no harm, but a new install needs only 5000.

The same image is on Docker Hub as [`pegaprox/pegaprox`](https://hub.docker.com/r/pegaprox/pegaprox), with the identical digest, so `pegaprox/pegaprox:latest` works just as well. Other PegaProx images on Docker Hub are not ours and may be outdated.

From 1.4.1 on, the Docker images and the VM/LXC appliance images carry a signed build provenance attestation, so you can check that an image was built by our release workflow from this repository:
```bash
gh attestation verify oci://ghcr.io/pegaprox/pegaprox:<version> -R PegaProx/project-pegaprox
gh attestation verify oci://docker.io/pegaprox/pegaprox:<version> -R PegaProx/project-pegaprox
gh attestation verify pegaprox-v<version>-vm-amd64.qcow2 -R PegaProx/project-pegaprox
```

For local builds:
```bash
git clone https://github.com/PegaProx/project-pegaprox.git
cd project-pegaprox
docker build -t pegaprox .
docker run -d --name pegaprox \
  -p 5000:5000 \
  -v pegaprox-config:/app/config \
  -v pegaprox-logs:/app/logs \
  --restart unless-stopped \
  pegaprox
```

### Debian Package (.deb build)
```bash
git clone https://github.com/PegaProx/project-pegaprox.git
cd project-pegaprox

dpkg-buildpackage -us -uc
sudo apt-get install ../pegaprox_*.deb
```
The package depends on `python3-sqlcipher3`, which Debian does not carry: add apt.pegaprox.com (the first Debian repository above) first, apt takes it from there for your architecture.

## 🔄 Updating

**Option 1: Update Script (Recommended)**
```bash
cd /opt/PegaProx
curl -O https://raw.githubusercontent.com/PegaProx/project-pegaprox/refs/heads/main/update.sh
chmod +x update.sh
sudo ./update.sh
```

**Option 2: Web UI**

Go to Settings → Updates and click "Check for Updates".

## 🔧 Configuration

After starting PegaProx, open your browser and navigate to:

```
https://your-server-ip:5000
```

A fresh install has no default credentials:

1. **Setup wizard**: The first visit opens the setup wizard, where you create the first admin account
2. **Add Cluster**: Go to Settings → Clusters → Add your Proxmox credentials
3. **Done!** Start managing your VMs

## 📁 Directory Structure

```
/opt/PegaProx/
├── pegaprox_multi_cluster.py   # Entry point
├── pegaprox/                   # Application package
│   ├── app.py                  # Flask app factory
│   ├── constants.py            # Configuration constants
│   ├── globals.py              # Shared state
│   ├── api/                    # REST API blueprints
│   ├── core/                   # Business logic (manager, db, cache)
│   ├── background/             # Background tasks (scheduler, alerts)
│   ├── utils/                  # Utilities (auth, RBAC, LDAP, OIDC)
│   └── models/                 # Data models
├── web/
│   ├── index.html              # Compiled frontend
│   └── src/                    # Frontend source (JSX)
├── config/
│   └── pegaprox.db             # SQLite database - fully encrypted at rest via SQLCipher where sqlcipher3 is installed; plain SQLite + AES-256-GCM fields elsewhere
├── static/                     # JS/CSS libraries (offline mode)
├── logs/                       # Application logs
└── update.sh                   # Update script
```

## 🔒 Security

- **Database at rest** → SQLCipher (AES-256-CBC + HMAC-SHA512, SQLCipher format v4) wherever `sqlcipher3` is installed (pip on Linux x86_64 and aarch64, macOS, Windows; 32-bit ARM with `deploy.sh` or `packaging/sqlcipher3/install.sh`; the Docker images, amd64, arm64 and arm/v7, and the appliances; the Debian package on amd64). Plain SQLite + per-field AES-256-GCM on arm64 for the Debian package of the APT repository above. See [`docs/SECURITY.md`](docs/SECURITY.md) for the threat model and recovery story.
- **Master key custody** → Multi-tier loader: `PEGAPROX_DB_KEY` env / systemd `LoadCredentialEncrypted` (TPM2-bound) / `/etc/pegaprox/secret.key` / `~/.config/pegaprox/secret.key` / legacy `config/`. Default chmod 0600, files with loose permissions are skipped rather than used silently.
- **Sensitive fields** (Cluster PW, SSH keys, TOTP secrets, OIDC client secrets, LDAP bind) → AES-256-GCM with their own key file, works even when full-DB encryption isn't available.
- **API Tokens** → SHA-256 hash (constant-time compare).
- **Passwords** → Argon2id (3 iter, 64 MB memory cost).
- HTTPS required for production.
- Session tokens expire after inactivity; optional strict-IP binding.
- Per-IP rate limiting on login + every authenticated endpoint.
- Input sanitization, CSRF Origin matching, RBAC enforced server-side on every route.
- Auto-encryption on first boot - operators can opt out with `PEGAPROX_DISABLE_AUTO_ENCRYPT=1` if they want to take their own pre-encryption backup first; the database then stays plain SQLite and opens without the key. A conversion that fails (a full disk, it needs about twice the database size free) leaves the database plain and running, and the next start tries again.

## 📖 Documentation

Full documentation is available at **[docs.pegaprox.com](https://docs.pegaprox.com)**

## 📜 License

This project is licensed under the AGPL-3.0 License - see the [LICENSE](LICENSE) file for details.

**Attribution (AGPL §7b):** Under Section 7(b) of the AGPL, the **"Powered by PegaProx"** attribution shown in the client portal is a *required* author attribution and must be preserved in every copy and modified/derivative version — see the [NOTICE](NOTICE) file. Note also that AGPL §13 requires anyone hosting a **modified** version for network users to publish that version's complete source to those users. PegaProx is AGPL-3.0 only — the attribution applies to everyone, without exception.

## 💬 Support

- 💬 Discord: [Community Server](https://discord.gg/AJPf3H62QW)
- 📧 Email: support@pegaprox.com
- 🐛 Issues: [GitHub Issues](https://github.com/PegaProx/project-pegaprox/issues)

## 🤖 Development Tools

Like most modern dev teams, we use AI-assisted tooling (code completion, docs generation, review automation, security audits). All architecture decisions, implementation, and testing are handled by our three-person team. - see [IBM](https://www.ibm.com/solutions/ai-coding) , [IBM Case Studies](https://www.ibm.com/case-studies/ibm-software-team) , [MIT Tech Review](https://www.technologyreview.com/2025/12/15/1128352/rise-of-ai-coding-developers-2026/)

AI-driven security auditing is an industry-standard practice - see [Hacker News](https://thehackernews.com/2026/02/claude-opus-46-finds-500-high-severity.html), [IBM Research](https://www.ibm.com/think/insights/chatgpt-4-exploits-87-percent-one-day-vulnerabilities).

## ⭐ Star History

If you find PegaProx useful, please consider giving it a star! ⭐

---

<p align="center">
  Made with ❤️ by the PegaProx Team
</p>
