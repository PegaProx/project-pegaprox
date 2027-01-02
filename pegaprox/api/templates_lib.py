# -*- coding: utf-8 -*-
"""
Cloud-Init Template Library — NS May 2026.

Curated catalog of common cloud images. PegaProx automates the standard
"download → import → cloud-init drive → convert to template" workflow so
admins don't have to ssh into every node and run pvesm/qm by hand.

Workflow per deploy:
  1. SSH to a node
  2. wget the cloud .img into /var/lib/vz/template/iso/  (or /tmp)
  3. qm create <vmid> --name <tmpl-name> --memory 2048 --cores 2 \
        --net0 virtio,bridge=vmbr0 --ostype l26 --agent 1 --serial0 socket
  4. qm importdisk <vmid> /tmp/<img> <storage>
  5. qm set <vmid> --scsihw virtio-scsi-pci --scsi0 <storage>:vm-<vmid>-disk-0
  6. qm set <vmid> --ide2 <storage>:cloudinit
  7. qm set <vmid> --boot c --bootdisk scsi0
  8. qm template <vmid>

Catalog is a dict of presets — image_url, sha256 (optional), default_user,
recommended cores/memory. We don't bake heavy verification — Proxmox-side
qm template either succeeds or doesn't.
"""
import os
import re
import json
import uuid
import shlex
import struct
import logging
import threading
from datetime import datetime
from urllib.parse import urljoin, urlsplit, urlunsplit
from flask import Blueprint, g, jsonify, request

from pegaprox.globals import cluster_managers
from pegaprox.utils.auth import require_auth
from pegaprox.api.helpers import (check_cluster_access, scope_vm_rows, scope_job_rows, job_sender,
                                  job_sender_refusal)
from pegaprox.core.db import get_db
from pegaprox.utils.ssh import read_capped as _read_capped
from pegaprox.utils.audit import log_audit

bp = Blueprint('templates_lib', __name__)


# ──────────────────────────────────────────────────────────────────────────
# Catalog
# Curated list — kept small intentionally. Adding entries: image_url must
# be a direct .img / .qcow2 URL the node can wget.
# MK Oct 2026 - `eol` is the day security support ends (Debian/Ubuntu: end of
# LTS); `cpu` is set where the image won't start on the kvm64 qm create defaults
# to (EL9 needs x86-64-v2, EL10 v3). A weekly workflow runs
# scripts/check_image_catalog.py, which parses this literal and fails on a dead
# URL or a passed eol. Prefer latest/ or current/ paths where a distro has them.
# ──────────────────────────────────────────────────────────────────────────
CATALOG = [
    {
        'id': 'ubuntu-2604',
        'name': 'Ubuntu 26.04 LTS (Resolute)',
        'distro': 'ubuntu',
        'version': '26.04',
        'image_url': 'https://cloud-images.ubuntu.com/resolute/current/resolute-server-cloudimg-amd64.img',
        'default_user': 'ubuntu',
        'cores': 2, 'memory': 2048, 'disk_gb': 10,
        'description': 'Latest LTS - cloud-init ready.',
        'tags': ['lts', 'general', 'recommended'],
        'eol': '2031-05-29',
    },
    {
        'id': 'ubuntu-2404',
        'name': 'Ubuntu 24.04 LTS (Noble)',
        'distro': 'ubuntu',
        'version': '24.04',
        'image_url': 'https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img',
        'default_user': 'ubuntu',
        'cores': 2, 'memory': 2048, 'disk_gb': 10,
        'description': 'Previous LTS - broad compatibility.',
        'tags': ['lts', 'general'],
        'eol': '2029-05-31',
    },
    {
        'id': 'ubuntu-2204',
        'name': 'Ubuntu 22.04 LTS (Jammy)',
        'distro': 'ubuntu',
        'version': '22.04',
        'image_url': 'https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.img',
        'default_user': 'ubuntu',
        'cores': 2, 'memory': 2048, 'disk_gb': 10,
        'description': 'Older LTS, standard support until mid 2027.',
        'tags': ['lts'],
        'eol': '2027-06-01',
    },
    {
        'id': 'debian-13',
        'name': 'Debian 13 (Trixie)',
        'distro': 'debian',
        'version': '13',
        'image_url': 'https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2',
        'default_user': 'debian',
        'cores': 1, 'memory': 1024, 'disk_gb': 8,
        'description': 'Lean Debian generic-cloud image.',
        'tags': ['lean', 'recommended'],
        'eol': '2030-06-30',
    },
    {
        'id': 'debian-12',
        'name': 'Debian 12 (Bookworm)',
        'distro': 'debian',
        'version': '12',
        'image_url': 'https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2',
        'default_user': 'debian',
        'cores': 1, 'memory': 1024, 'disk_gb': 8,
        'description': 'Previous stable Debian, now in LTS.',
        'tags': ['lean'],
        'eol': '2028-06-30',
    },
    {
        'id': 'almalinux-10',
        'name': 'AlmaLinux 10',
        'distro': 'almalinux',
        'version': '10',
        'image_url': 'https://repo.almalinux.org/almalinux/10/cloud/x86_64/images/AlmaLinux-10-GenericCloud-latest.x86_64.qcow2',
        'default_user': 'almalinux',
        'cores': 2, 'memory': 2048, 'disk_gb': 10,
        'description': 'RHEL-compatible, needs a Haswell or newer host CPU.',
        'tags': ['rhel'],
        'eol': '2035-05-31',
        'cpu': 'x86-64-v3',
    },
    {
        'id': 'almalinux-9',
        'name': 'AlmaLinux 9',
        'distro': 'almalinux',
        'version': '9',
        'image_url': 'https://repo.almalinux.org/almalinux/9/cloud/x86_64/images/AlmaLinux-9-GenericCloud-latest.x86_64.qcow2',
        'default_user': 'almalinux',
        'cores': 2, 'memory': 2048, 'disk_gb': 10,
        'description': 'RHEL-compatible drop-in replacement.',
        'tags': ['rhel'],
        'eol': '2032-05-31',
        'cpu': 'x86-64-v2-AES',
    },
    {
        'id': 'rocky-10',
        'name': 'Rocky Linux 10',
        'distro': 'rocky',
        'version': '10',
        'image_url': 'https://download.rockylinux.org/pub/rocky/10/images/x86_64/Rocky-10-GenericCloud-Base.latest.x86_64.qcow2',
        'default_user': 'rocky',
        'cores': 2, 'memory': 2048, 'disk_gb': 10,
        'description': 'Community RHEL rebuild, needs a Haswell or newer host CPU.',
        'tags': ['rhel'],
        'eol': '2035-05-31',
        'cpu': 'x86-64-v3',
    },
    {
        'id': 'rocky-9',
        'name': 'Rocky Linux 9',
        'distro': 'rocky',
        'version': '9',
        'image_url': 'https://download.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-GenericCloud-Base.latest.x86_64.qcow2',
        'default_user': 'rocky',
        'cores': 2, 'memory': 2048, 'disk_gb': 10,
        'description': 'Community RHEL rebuild.',
        'tags': ['rhel'],
        'eol': '2032-05-31',
        'cpu': 'x86-64-v2-AES',
    },
    {
        # Fedora has no release-independent path: the GA image is fixed for a release and
        # leaves the mirrors when it reaches end of life. Bump to the next release then.
        'id': 'fedora-44',
        'name': 'Fedora 44 Cloud',
        'distro': 'fedora',
        'version': '44',
        'image_url': 'https://download.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2',
        'default_user': 'fedora',
        'cores': 2, 'memory': 2048, 'disk_gb': 10,
        'description': 'Cutting-edge Red Hat upstream.',
        'tags': ['cutting-edge'],
        'eol': '2027-06-02',
    },
    {
        # Alpine names its images by point release and keeps the old ones, so this stays
        # downloadable; `apk upgrade` brings a deployed guest current.
        'id': 'alpine-324',
        'name': 'Alpine Linux 3.24',
        'distro': 'alpine',
        'version': '3.24',
        'image_url': 'https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/cloud/generic_alpine-3.24.1-x86_64-bios-cloudinit-r0.qcow2',
        'default_user': 'alpine',
        'cores': 1, 'memory': 512, 'disk_gb': 4,
        'description': 'Tiny musl-based - perfect for k3s.',
        'tags': ['minimal', 'container-host'],
        'eol': '2028-06-01',
    },
]

CATALOG_BY_ID = {t['id']: t for t in CATALOG}


# ──────────────────────────────────────────────────────────────────────────
# Custom templates (user-managed, persisted in custom_cloud_templates)
# ──────────────────────────────────────────────────────────────────────────

def _row_to_template(r):
    """DB row -> catalog dict shape (matching the built-in CATALOG entries)."""
    tags = (r['tags'] or '').strip()
    tag_list = [t.strip() for t in tags.split(',') if t.strip()] if tags else []
    return {
        'id': r['id'],
        'name': r['name'],
        'distro': r['distro'] or 'custom',
        'version': r['version'] or '',
        'image_url': r['image_url'],
        'default_user': r['default_user'] or 'root',
        'cores': r['cores'] or 2,
        'memory': r['memory'] or 2048,
        'disk_gb': r['disk_gb'] or 10,
        'description': r['description'] or '',
        'tags': tag_list + ['custom'],
        'custom': True,
        'created_by': r['created_by'] or '',
        'sha256': (r['sha256'] if 'sha256' in r.keys() else '') or '',
    }


def _shown_url(url):
    """`url` with any user:password@ replaced, for every place it is shown.

    NS Oct 2026 - a mirror that wants a login gets it in the URL, which the node needs
    as typed. The catalog is one list for every account though, and the deploy log is
    read by the cluster's viewers, so neither gets the login.
    MK Jan 2027 - nor a token in the query (?private_token=..., a signed storage URL): what
    is shown is scheme, host and path, **** for a query and nothing of a fragment. The whole
    query goes, as a token needs no name."""
    try:
        from urllib.parse import urlsplit, urlunsplit
        p = urlsplit(url or '')
        if '@' not in p.netloc and not p.query and not p.fragment:
            return url
        netloc = '****@' + p.netloc.rpartition('@')[2] if '@' in p.netloc else p.netloc
        return urlunsplit(p._replace(netloc=netloc, query='****' if p.query else '', fragment=''))
    except Exception:
        return ''


def _public_template(tpl):
    return dict(tpl, image_url=_shown_url(tpl.get('image_url')))


def _load_custom_templates():
    try:
        c = get_db().conn.cursor()
        c.execute('SELECT * FROM custom_cloud_templates ORDER BY created_at DESC')
        return [_row_to_template(r) for r in c.fetchall()]
    except Exception as e:
        logging.warning(f"[templates_lib] custom load failed: {e}")
        return []


def _lookup_template(template_id):
    """Combined lookup: built-in first, then custom DB-backed."""
    if template_id in CATALOG_BY_ID:
        return CATALOG_BY_ID[template_id]
    try:
        c = get_db().conn.cursor()
        c.execute('SELECT * FROM custom_cloud_templates WHERE id = ?', (template_id,))
        r = c.fetchone()
        if r:
            return _row_to_template(r)
    except Exception:
        pass
    return None


def _current_user():
    """Return the logged-in username string. PegaProx stores the username
    directly in request.session['user'] (not a dict like default Flask)."""
    try:
        u = request.session.get('user') if hasattr(request, 'session') else ''
        if isinstance(u, dict):
            return u.get('username', '') or ''
        return u or ''
    except Exception:
        return ''


# ──────────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────────

def _now_iso():
    return datetime.now().isoformat()


def _update_dep(dep_id, **fields):
    """Patch one row in cloud_init_deployments. Caller passes any subset of
    status / progress / log (appended) / error / vmid / finished_at."""
    try:
        db = get_db()
        c = db.conn.cursor()
        sets = []
        vals = []
        if 'status' in fields:
            sets.append('status = ?'); vals.append(fields['status'])
        if 'progress' in fields:
            sets.append('progress = ?'); vals.append(fields['progress'])
        if 'log_append' in fields:
            sets.append("log = COALESCE(log,'') || ?")
            vals.append(f"[{_now_iso()}] {fields['log_append']}\n")
        if 'error' in fields:
            sets.append('error = ?'); vals.append(fields['error'])
        if 'vmid' in fields:
            sets.append('vmid = ?'); vals.append(fields['vmid'])
        if 'finished_at' in fields:
            sets.append('finished_at = ?'); vals.append(fields['finished_at'])
        if not sets:
            return
        vals.append(dep_id)
        c.execute(f"UPDATE cloud_init_deployments SET {', '.join(sets)} WHERE id = ?", vals)
        db.conn.commit()
    except Exception as e:
        logging.warning(f"[templates_lib] update_dep failed: {e}")


def _next_free_vmid(mgr):
    """Ask the cluster for the next free vmid."""
    try:
        resp = mgr._api_get('/cluster/nextid')
        if resp and 'data' in resp:
            return int(resp['data'])
    except Exception:
        pass
    # fallback: pick max+1 from resources
    try:
        used = set()
        for r in (mgr.get_vm_resources() or []):
            try: used.add(int(r.get('vmid') or 0))
            except: pass
        return (max(used) + 1) if used else 9000
    except Exception:
        return 9000


# MK Oct 2026 - wget follows up to 20 redirects on its own, to any host and to http, so
# the guard on the first URL said nothing about where the bytes came from. A public URL
# that answers 302 to the node's 127.0.0.1 got that service's reply imported as a disk.
# The deploy now walks the chain itself, one hop at a time on the node, checks every hop
# like the first URL, and downloads the end of it with redirects off.
_MAX_REDIRECTS = 10


def _wget_answer(out):
    """(status, Location) of the last response in `wget -S` output, (None, None) if none.

    The server's headers come indented, wget's own lines don't (its "Location: ...
    [following]" is one of those)."""
    status, location = None, None
    for line in (out or '').splitlines():
        if not line[:1].isspace():
            continue
        m = re.match(r'\s+HTTP/[\d.]+\s+(\d{3})\b', line)
        if m:
            status, location = int(m.group(1)), None
            continue
        m = re.match(r'\s+location:(.*)$', line, re.I)
        if m and status is not None:
            location = m.group(1).strip() or None
    return status, location


def _origin(parts):
    port = parts.port or {'http': 80, 'https': 443}.get(parts.scheme.lower())
    return parts.scheme.lower(), (parts.hostname or '').lower(), port


def _wget_target(url, vetted):
    """The end of a wget command line for one fetch of `url`: the Host header when there is
    one, then the URL, both quoted. vetted(url) gives (url to fetch, Host header or '').

    MK Dec 2026 - the guard resolved the name here and wget resolved it again on the node, so
    a name that answered a public address to the one and 127.0.0.1 to the other passed the
    check and was fetched from the node's loopback. Plain http now goes to the address the
    guard took, with the name in the Host header for the server's virtual hosts. https keeps
    the name: wget checks the certificate against it (--check-certificate, should a wgetrc
    have turned that off), and nothing on the node's loopback holds a certificate for a name
    somebody else registered."""
    target, host = vetted(url)
    head = f"--header {shlex.quote('Host: ' + host)} " if host else ''
    return head + shlex.quote(target)


def _final_image_url(url, probe, check):
    """Follow the redirects of `url` and return the URL they end at.

    probe(cmd) runs cmd on the node and returns its output, so each hop is asked with the
    node's proxy and network position. check(url) raises for a hop the first URL would not
    have been allowed to be, and returns what wget is handed for it (see _wget_target); the
    first URL goes through it too. A login in the URL only goes to its own origin.
    Empty output (nothing answered) counts as the end; the download then says why."""
    first = urlsplit(url)
    login = first.netloc.rpartition('@')[0]
    home = _origin(first)
    hop, hops = url, 0
    while True:
        q = _wget_target(hop, check)
        status, loc = _wget_answer(probe(
            f"LC_ALL=C wget --max-redirect=0 --check-certificate -S --spider -T 20 -t 1 {q} 2>&1"))
        if status is not None and status >= 400:
            # some servers refuse HEAD; the first byte of a GET answers the same question.
            # Asked for the address again: each lookup is checked on its own
            q = _wget_target(hop, check)
            status, loc = _wget_answer(probe(
                f"LC_ALL=C timeout 60 wget --max-redirect=0 --check-certificate -S -T 20 -t 1 "
                f"--header 'Range: bytes=0-0' -O /dev/null {q} 2>&1"))
        if status is None or not 300 <= status < 400 or not loc:
            return hop
        hops += 1
        if hops > _MAX_REDIRECTS:
            raise RuntimeError(f"image_url redirects more than {_MAX_REDIRECTS} times")
        nxt = urlsplit(urljoin(hop, loc))
        host = nxt.netloc.rpartition('@')[2]
        try:
            same = _origin(nxt) == home
        except ValueError:
            raise RuntimeError(f"bad redirect target: {_shown_url(urlunsplit(nxt))}")
        hop = urlunsplit(nxt._replace(netloc=f"{login}@{host}" if login and same else host))


def _imported_volume(out, storage, vmid):
    """The volume qm importdisk reports ("Successfully imported disk as 'unused0:<volid>'", or
    "unused0: successfully imported disk '<volid>'" from the newer qm). A directory storage
    names it <vmid>/vm-<vmid>-disk-0.<format>, LVM and ZFS vm-<vmid>-disk-0, so the name is the
    storage's to give. Only a disk of this VM on this storage is taken; without one the LVM/ZFS
    name stays, and qm set says so if it is not there."""
    for vol in re.findall(r"unused[0-9]+:\s*(?:(?i:successfully imported disk)\s+)?'?([^'\s]+)", out or ''):
        store, _, name = vol.partition(':')
        if store == storage and re.fullmatch(rf'(?:{vmid}/)?vm-{vmid}-disk-[0-9]+(?:\.(?:raw|qcow2|vmdk))?', name):
            return vol
    return f"{storage}:vm-{vmid}-disk-0"


# MK Jan 2027 - an image can name other files: a VMDK descriptor its extents, a qcow2 its
# backing file or an external data file, and qm importdisk opens each of them as the SSH
# login, root by default. vm.create is enough to add a template, so a descriptor with
# FLAT "/etc/pve/priv/authkey.key" had that file copied into a disk its author could boot
# and read. The ESXi imports refuse such descriptors already (_descriptor_extents_are_local);
# the deploy decides from the header itself, as qemu-img info opens what an image names too.
_QCOW2_MAGIC = b'QFI\xfb'
_QCOW2_DATA_FILE = 1 << 2   # incompatible feature bit 2: the data lives in another file


def _image_format(head):
    """'qcow2' or 'raw' for the first sector of a download, RuntimeError for anything else.

    A qcow2 of version 2 or 3 is taken when its header names no backing file (offset at
    byte 8 is zero) and, in version 3, no external data file (bit 2 of the incompatible
    features at byte 72). A raw disk has no magic; a bootable one ends sector 0 in 55 aa
    (an MBR or the protective MBR of a GPT), a descriptor, an archive or an error page
    does not."""
    if len(head) != 512:
        raise RuntimeError('the download is neither a qcow2 nor a raw disk image - refusing')
    if head[:4] == _QCOW2_MAGIC:
        version, backing_at = struct.unpack_from('>IQ', head, 4)
        if version not in (2, 3):
            raise RuntimeError(f'the image is a qcow2 of version {version}, not 2 or 3 - refusing')
        if backing_at:
            raise RuntimeError('the image names a backing file - refusing')
        if version == 3 and struct.unpack_from('>Q', head, 72)[0] & _QCOW2_DATA_FILE:
            raise RuntimeError('the image names an external data file - refusing')
        return 'qcow2'
    if head[510:] == b'\x55\xaa':
        return 'raw'
    raise RuntimeError('the download is neither a qcow2 nor a raw disk image - refusing')


def _image_gb(info):
    """The GB of the disk qm importdisk makes of an image, from what `qemu-img info
    --output=json` printed: the virtual size of its header, not the size of the file. None
    where the output gives no usable size."""
    from pegaprox.utils.rbac import GIB
    try:
        size = float(json.loads(info).get('virtual-size'))
    except (AttributeError, TypeError, ValueError, OverflowError):
        return None
    return size / GIB if 0 < size < float('inf') else None


def image_quota(user, what, uncounted, cluster='', hold=None):
    """The tenant quota question a deploy can only ask once its image is on the node: a
    check(img_gb) that answers None when the deploy goes on and else why the quota refuses,
    or None where the caller's tenant has no quota (nothing to measure then).

    MK Jan 2027 - the route's gate knew the disk_gb written into the image's entry, while
    qm importdisk makes a disk of the virtual size in the image's header. Whoever saves a
    custom image picks both, and a qcow2 of 256 KiB that says 500 GiB, saved with disk_gb 1,
    went through a blocking quota of 20 GB. uncounted(img_gb) is what the deploy makes of the
    image beyond what the gate counted; only that is asked, and held as `hold` says. A size
    the node cannot tell counts as an import-from of unknown size does, more than any quota
    has room for, and is not held."""
    from pegaprox.utils import rbac
    try:
        if not rbac.tenant_has_quota(rbac.quota_tenant(user)):
            return None
    except Exception as e:
        logging.debug(f"[quota] {what}: no image check: {e}")
        return None
    from flask import current_app
    app = current_app._get_current_object()

    def check(img_gb):
        from pegaprox.api.helpers import tenant_quota_gate
        more = rbac.QUOTA_UNKNOWN if img_gb is None else uncounted(img_gb)
        if more <= 0:
            return None
        # the worker runs outside any request, and the gate words its refusal with jsonify
        with app.app_context():
            qerr, _ = tenant_quota_gate(user, what, {'disk_gb': more}, cluster=cluster,
                                        hold=hold if img_gb is not None else None)
            if not qerr:
                return None
            why = (qerr[0].get_json(silent=True) or {}).get('error') or 'Tenant quota exceeded (disk)'
        size = f"{img_gb:.2f} GB" if img_gb is not None else 'a size the node could not tell'
        return f"the image is a disk of {size}: {why}"
    return check


def _run_deploy(dep_id, cluster_id, node, template_id, storage, vmid, vm_name, tpl=None, sender=None,
                holds=(), image_check=None):
    """Background worker: SSH into node, run the qm pipeline. tpl: the image as the route
    read it, whose cores, memory and disk the quota counted (MK Dec 2026: an image can be
    edited in place now, so the job does not read it again). sender: who asked for it
    (helpers.job_sender), asked again once the image is down. holds: the route's quota holds
    (rbac.quota_hold), which name the VMID once qm create made the VM. image_check: what
    image_quota gave, asked with the image's size before the VM is made; None asks nothing."""
    mgr = cluster_managers.get(cluster_id)
    tpl = tpl or _lookup_template(template_id)
    if not mgr or not tpl:
        _update_dep(dep_id, status='failed', error='cluster or template missing',
                    finished_at=_now_iso())
        return

    # the last segment of the path, as a query or a fragment may be a token and the name is
    # in the command lines the log keeps
    img_basename = re.split(r'[?#]', tpl['image_url'], maxsplit=1)[0].rsplit('/', 1)[-1] or 'image'
    # MK Sep 2026 - this used to be /tmp/pegaprox-ci-<template>-<image>, which any local
    # account on the node can work out from the template list and pre-create as a symlink.
    # `wget -O` follows one, so a root download landed wherever the symlink pointed. A random
    # name inside a 0700 directory of our own removes both halves of that.
    _img_dir = f"/tmp/pegaprox-ci-{uuid.uuid4().hex}"
    img_path = f"{_img_dir}/{img_basename}"

    # use management IP if we have one, otherwise cluster host
    try:
        node_ip = mgr._get_node_ip(node) if hasattr(mgr, '_get_node_ip') else None
    except Exception:
        node_ip = None
    target_host = node_ip or mgr.host or mgr.config.host

    _update_dep(dep_id, status='running', progress=5,
                log_append=f"deploying {tpl['name']} to {node} ({target_host}) as VMID {vmid}")

    # the log keeps the command lines, which carry the URL; not its login or query (see
    # _shown_url). The URL the redirects end at joins _logged below, a signed one is its query
    _url, _logged = tpl['image_url'], [tpl['image_url']]
    # a redirect on the same origin keeps the login, so the URL downloaded can differ from _url
    try:
        _login = urlsplit(_url).netloc.rpartition('@')[0]
    except ValueError:
        _login = ''

    def _scrub(text):
        # longest first: a redirect target may be the saved URL with more after it
        for u in sorted(_logged, key=len, reverse=True):
            shown = _shown_url(u)
            if u and u != shown:
                text = text.replace(shlex.quote(u), shlex.quote(shown)).replace(u, shown)
        return text.replace(f"{_login}@", '****@') if _login else text

    ssh = None
    try:
        # the node only with its own address: where the cluster host stands in, an entry
        # with a port and no address would take that port to whichever node answers there
        ssh = mgr._ssh_connect(target_host, node=node if node_ip else None)
        if not ssh:
            _update_dep(dep_id, status='failed', error='SSH connect failed',
                        finished_at=_now_iso())
            return

        def run(cmd, label, weight=10, probe=False):
            if not probe:
                _update_dep(dep_id, log_append=f"$ {_scrub(cmd)}")
            stdin, stdout, stderr = ssh.exec_command(cmd, get_pty=False, timeout=900)
            rc = stdout.channel.recv_exit_status()
            if probe:
                # the output is the answer; wget exits 8 on the redirect it was asked about
                return _read_capped(stdout)
            out = _scrub(_read_capped(stdout).strip())
            err = _scrub(_read_capped(stderr).strip())
            if out:
                _update_dep(dep_id, log_append=out[:1000])
            if err and rc != 0:
                _update_dep(dep_id, log_append=f"stderr: {err[:1000]}")
            if rc != 0:
                raise RuntimeError(f"{label} failed (rc={rc}): {err or out}")
            return out

        # NS May 2026 — every interpolated string goes through shlex.quote.
        # Even fields we think are safe (vmid is int-cast, storage matches a
        # narrow whitelist on PVE side) are quoted as defense-in-depth so
        # custom-template URLs / names can't break out of the qm command line.
        # NS Aug 2026 (Aikido #469089270) — re-assert the SSRF gate at the wget sink itself.
        # add_custom_template validates on entry, but built-in catalog entries and any image_url
        # loaded straight from the DB reach this wget without that check; gate here so the node
        # never fetches a URL that skipped it. allow_private=True keeps air-gapped mirrors working.
        from pegaprox.utils.url_security import sanitize_outbound_url, SsrfError
        try:
            # NS Sep 2026 — allow_loopback=False: an internal mirror lives on the LAN, never on
            # the fetching node's own 127.0.0.1, and the bytes wget pulls become a disk image the
            # requester can boot and read. That turns a blind SSRF into a read of whatever is
            # bound to the node's loopback, which no guest could otherwise reach.
            # MK Jan 2027 - for the same reason allow_loopback=False refuses all of link-local,
            # where the metadata services of most clouds answer (url_security._is_metadata)
            sanitize_outbound_url(tpl['image_url'], allowed_schemes=('https', 'http'),
                                  allow_private=True, allow_loopback=False)
        except SsrfError as _se:
            raise RuntimeError(f"image_url rejected by SSRF guard: {_se}")

        def _check_hop(url):
            # same rule as the first URL, for every hop of its redirect chain and every fetch:
            # the address wget is to use is the one checked here (see _wget_target)
            from pegaprox.utils.url_security import resolve_and_pin_url
            try:
                target = resolve_and_pin_url(url, allowed_schemes=('https', 'http'), allow_private=True,
                                             allow_loopback=False, tls_verified=True)
            except SsrfError as _se:
                what = 'image_url' if url == tpl['image_url'] else f"redirect to {_shown_url(url)}"
                raise RuntimeError(f"{what} rejected by SSRF guard: {_se}")
            if target != url and target not in _logged:
                # plain http goes to the address, the wget line then carries that spelling
                _logged.append(target)
            return target, ('' if target == url else urlsplit(url).netloc.rpartition('@')[2])

        # the download below follows no redirect, so it gets the end of the chain
        final_url = _final_image_url(tpl['image_url'],
                                     lambda c: run(c, 'redirect check', probe=True), _check_hop)
        if final_url != tpl['image_url']:
            _logged.append(final_url)
            _update_dep(dep_id, log_append=f"image_url redirects to {_scrub(final_url)}")

        vmid_i = int(vmid)
        q_img_path = shlex.quote(img_path)
        q_url = _wget_target(final_url, _check_hop)
        q_vm_name = shlex.quote(vm_name)
        q_storage = shlex.quote(storage)

        # 1. download
        # MK: -nc skip if exists, -q quiet output. show-progress would flood log
        run(f"mkdir -m 700 -p {shlex.quote(_img_dir)}", 'staging dir', weight=1)
        run(f"wget -q --max-redirect=0 --check-certificate -O {q_img_path} {q_url}", 'download')
        _update_dep(dep_id, progress=35, log_append='download done')
        # MK Dec 2026 - a custom image with a checksum: the download has to have it
        want_sum = (tpl.get('sha256') or '').strip().lower()
        if want_sum:
            got_sum = (run(f"sha256sum -- {q_img_path}", 'checksum', weight=2).split() or [''])[0].lower()
            if got_sum != want_sum:
                run(f"rm -rf {shlex.quote(_img_dir)}", 'cleanup', weight=2)
                raise RuntimeError(f"the download has SHA-256 {got_sum or '(none read)'}, the library "
                                   f"expects {want_sum}")
            _update_dep(dep_id, log_append='SHA-256 checksum matches')

        # the first sector says what came down, read before qm or qemu-img open the file.
        # qm importdisk takes no source format: it goes by the name, else by what qemu-img
        # probes, and a probe that finds a descriptor opens its extents. So qm is always
        # handed a qcow2 under a .qcow2 name; a raw disk is converted with raw stated, as
        # whoever serves it writes its sector 0 and can make that read as a descriptor
        try:
            head = bytes.fromhex(run(f"od -An -v -tx1 -N 512 -- {q_img_path}", 'image check', probe=True))
        except ValueError:
            head = b''
        try:
            img_format = _image_format(head)
        except RuntimeError:
            run(f"rm -rf {shlex.quote(_img_dir)}", 'cleanup', weight=2)
            raise
        q_import_path = shlex.quote(f"{img_path}.qcow2")
        if img_format == 'qcow2':
            run(f"mv -- {q_img_path} {q_import_path}", 'image check', weight=1)
        else:
            run(f"qemu-img convert -f raw -O qcow2 {q_img_path} {q_import_path}", 'qemu-img convert')
        _update_dep(dep_id, progress=40, log_append=f'image checked ({img_format})')
        # MK Jan 2027 - up to here the quota knows the disk_gb of the image's entry, and the
        # disk importdisk makes is as large as the header says: measured and asked now, with
        # the format named so nothing is probed, before a VM is made
        if image_check is not None:
            img_gb = _image_gb(run(f"timeout 60 qemu-img info -f qcow2 --output=json -- {q_import_path}",
                                   'image size', probe=True))
            refusal = image_check(img_gb)
            if refusal:
                run(f"rm -rf {shlex.quote(_img_dir)}", 'cleanup', weight=2)
                raise RuntimeError(refusal)
            if img_gb is not None:
                _update_dep(dep_id, log_append=f"the image is a disk of {img_gb:.1f} GB")

        # 2. MK Dec 2026 - the datastore may have locked while the image came down, and a
        # library blueprint without a template of its own comes here without the deploy route's
        # check: asked again before the VM shell and the import put anything on it
        from pegaprox.core import ocfs2_fill
        _fill = ocfs2_fill.refusal(mgr, cluster_id, [storage], 'template deploy')
        if _fill:
            run(f"rm -rf {shlex.quote(_img_dir)}", 'cleanup', weight=2)
            raise RuntimeError(_fill)
        # MK Jan 2027 - and the account that asked for it, as the route would weigh it now: the
        # download can take an hour, and the VM is made with the node's root login
        _why = sender is not None and job_sender_refusal(sender, cluster_id, ('vm.create',))
        if _why:
            run(f"rm -rf {shlex.quote(_img_dir)}", 'cleanup', weight=2)
            raise RuntimeError(f"no VM made: {_why}")

        # qm create skeleton
        cores = int(tpl.get('cores', 2))
        memory = int(tpl.get('memory', 2048))
        create_cmd = (
            f"qm create {vmid_i} --name {q_vm_name} "
            f"--memory {memory} --cores {cores} "
            f"--net0 virtio,bridge=vmbr0 --ostype l26 --agent 1 --serial0 socket --vga serial0"
        )
        if tpl.get('cpu'):
            create_cmd += f" --cpu {shlex.quote(str(tpl['cpu']))}"
        run(create_cmd, 'qm create')
        # NS Jan 2027 - qm create went through, so the VMID is this VM's now and the hold names it
        if holds:
            from pegaprox.utils.rbac import quota_hold_update
            for tok in holds:
                quota_hold_update(tok, vmids=[vmid_i])
        if image_check is not None:
            # and the hold of the image check, which the deploy route keyed by its deploy
            from pegaprox.utils.rbac import quota_hold_as_guests
            quota_hold_as_guests(('template-image', dep_id), [vmid_i])
        _update_dep(dep_id, progress=50, log_append='VM shell created')

        # 3. import disk
        imported = run(f"qm importdisk {vmid_i} {q_import_path} {q_storage}", 'qm importdisk')
        _update_dep(dep_id, progress=70, log_append='disk imported')

        # 4. attach as scsi0 + cloudinit + boot order
        # the volid passed to qm set is built from the (now-quoted) storage
        # plus the vmid integer; quote the whole arg as a unit so a hostile
        # storage value can't escape.
        # aio is a fixed ',aio=native' when the storage is on an OCFS2 datastore, '' elsewhere,
        # with the datastore's discard and error policy; the volume carries no option of its own
        from pegaprox.background import ocfs2_aio
        scsi_vol = _imported_volume(imported, storage, vmid_i)
        scsi_arg = shlex.quote(scsi_vol + ocfs2_aio.attach_suffix(cluster_id, scsi_vol, options=''))
        ide_arg = shlex.quote(f"{storage}:cloudinit")
        run(
            f"qm set {vmid_i} --scsihw virtio-scsi-pci "
            f"--scsi0 {scsi_arg} "
            f"--ide2 {ide_arg} "
            f"--boot c --bootdisk scsi0",
            'qm set'
        )
        _update_dep(dep_id, progress=85, log_append='cloud-init drive attached')

        # 5. convert to template
        run(f"qm template {vmid_i}", 'qm template')
        _update_dep(dep_id, progress=95, log_append='converted to template')

        # 6. cleanup downloaded img
        run(f"rm -rf {shlex.quote(_img_dir)}", 'cleanup', weight=2)

        _update_dep(dep_id, status='completed', progress=100,
                    log_append=f"template {vm_name} (vmid {vmid}) ready",
                    finished_at=_now_iso())
    except Exception as e:
        logging.exception(f"[templates_lib] deploy {dep_id} failed")
        _update_dep(dep_id, status='failed',
                    error=_scrub(str(e))[:500],
                    log_append=f"FAILED: {_scrub(str(e))}",
                    finished_at=_now_iso())
    finally:
        try:
            if ssh: ssh.close()
        except: pass


# ──────────────────────────────────────────────────────────────────────────
# Endpoints
# ──────────────────────────────────────────────────────────────────────────

@bp.route('/api/templates/catalog', methods=['GET'])
@require_auth()
def catalog():
    """Curated catalog + user-defined custom templates."""
    return jsonify({'templates': list(CATALOG) + [_public_template(t) for t in _load_custom_templates()]})


_SHA256 = re.compile(r'^[0-9A-Fa-f]{64}$')
# the text fields of a custom image, with what an empty or missing one stands for
_CUSTOM_TEXT = {'name': '', 'image_url': '', 'description': '', 'distro': 'custom', 'version': '',
                'default_user': 'root', 'sha256': ''}


def _custom_fields(body):
    """The fields of a custom image from a request body, checked as add and edit take them:
    (fields, None) or (None, the 400 to answer with)."""
    # MK Dec 2026 - a number or a list where text goes was a 500 from .strip(), and a false or 0
    # checksum read as none at all: the download went unchecked without a word (#1220)
    text = {}
    for key, empty in _CUSTOM_TEXT.items():
        value = body.get(key)
        if value is not None and not isinstance(value, str):
            return None, (jsonify({'error': f'{key} is text', 'field': key}), 400)
        text[key] = (value or empty).strip()
    name, image_url = text['name'], text['image_url']

    if not name or not image_url:
        return None, (jsonify({'error': 'name and image_url required'}), 400)
    # NS May 2026 — parse the URL properly and reject anything that's not a
    # plain http(s) host[:port]/path. Earlier we only checked the prefix, which
    # let strings like "https://x; reboot ;" through and they ended up in a
    # shell command via wget. Now: scheme + netloc + ascii-only chars.
    import urllib.parse
    try:
        u = urllib.parse.urlparse(image_url)
    except Exception:
        u = None
    if (not u or u.scheme not in ('http', 'https') or not u.netloc
            or any(ord(c) < 0x20 or c in (' ', ';', '|', '&', '`', '$', '\n', '\t', '"', "'", '\\') for c in image_url)):
        return None, (jsonify({'error': 'image_url must be a clean http(s) URL', 'field': 'image_url'}), 400)

    # NS Jul 2026 (CodeAnt SSRF) — the char check above blocks shell metachars but NOT SSRF;
    # this URL is wget'd on the PVE node. Gate it (allow_private=True keeps internal/air-gapped
    # image mirrors working while cloud-metadata endpoints stay blocked). MK Jan 2027 - those of
    # every listed cloud and all of link-local, as allow_loopback=False asks it
    from pegaprox.utils.url_security import sanitize_outbound_url, SsrfError
    try:
        sanitize_outbound_url(image_url, allowed_schemes=('https', 'http'),
                              allow_private=True, allow_loopback=False)
    except SsrfError as _se:
        return None, (jsonify({'error': f'image_url rejected by SSRF guard: {_se}', 'field': 'image_url'}), 400)

    try:
        cores = int(body.get('cores') or 2)
        memory = int(body.get('memory') or 2048)
        disk_gb = int(body.get('disk_gb') or 10)
    except Exception:
        return None, (jsonify({'error': 'cores/memory/disk_gb must be integers'}), 400)
    # MK Oct 2026 - the tenant quota counts a deploy by these: none of them may be zero or less
    if cores < 1 or memory < 1 or disk_gb < 1:
        return None, (jsonify({'error': 'cores, memory and disk_gb must be at least 1'}), 400)

    # MK Dec 2026 - the SHA-256 a download has to have, '' for none
    sha256 = text['sha256']
    if sha256 and not _SHA256.match(sha256):
        return None, (jsonify({'error': 'the checksum is the 64 hex digits of a SHA-256', 'field': 'sha256'}), 400)

    tags = body.get('tags', [])
    if isinstance(tags, list):
        tags = ','.join(str(t) for t in tags)
    elif not isinstance(tags, str):
        tags = ''
    return {
        'name': name,
        'description': text['description'],
        'distro': text['distro'].lower(),
        'version': text['version'],
        'image_url': image_url,
        'default_user': text['default_user'],
        'cores': cores, 'memory': memory, 'disk_gb': disk_gb, 'tags': tags,
        'sha256': sha256.lower(),
    }, None


@bp.route('/api/templates/custom', methods=['POST'])
@require_auth(perms=['vm.create'])
def add_custom_template():
    """Persist a user-defined cloud-init template. Body shape mirrors the
    built-in catalog entries: name, image_url required; the rest gets sane
    defaults if omitted. sha256: the checksum a download is held against."""
    body = request.get_json(silent=True) or {}
    # an array or a bare value has no fields to read: a 400 as for the edit, not a 500
    if not isinstance(body, dict):
        return jsonify({'error': 'the body is a JSON object'}), 400
    f, bad = _custom_fields(body)
    if bad:
        return bad

    # MK: keep IDs predictable + URL-safe so frontend keys don't break
    import secrets
    base = re.sub(r'[^a-z0-9-]+', '-', f['name'].lower()).strip('-')[:40] or 'tpl'
    tpl_id = f"custom-{base}-{secrets.token_hex(3)}"

    try:
        c = get_db().conn.cursor()
        c.execute('''
            INSERT INTO custom_cloud_templates
                (id, name, description, distro, version, image_url, default_user,
                 cores, memory, disk_gb, tags, created_by, created_at, sha256)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            tpl_id, f['name'], f['description'], f['distro'], f['version'], f['image_url'],
            f['default_user'], f['cores'], f['memory'], f['disk_gb'], f['tags'],
            _current_user(),
            datetime.now().isoformat(),
            f['sha256'],
        ))
        get_db().conn.commit()
    except Exception as e:
        return jsonify({'error': f'db insert failed: {e}'}), 500
    log_audit(_current_user(), 'template.custom_added', f"Custom image '{f['name']}' ({tpl_id}) added")

    # Return the newly-created entry in catalog shape so the UI can splice
    # it into the list without a full reload
    c = get_db().conn.cursor()
    c.execute('SELECT * FROM custom_cloud_templates WHERE id = ?', (tpl_id,))
    row = c.fetchone()
    return jsonify({'template': _public_template(_row_to_template(row)) if row else {'id': tpl_id}})


def _custom_owned(tpl_id):
    """(row, admin, None) for a custom image the caller may change, else (None, False, the
    answer): the catalog is world-readable, so only its creator or an admin changes or removes one"""
    if tpl_id in CATALOG_BY_ID:
        return None, False, (jsonify({'error': 'cannot change a built-in template'}), 400)
    row = get_db().conn.execute('SELECT * FROM custom_cloud_templates WHERE id = ?', (tpl_id,)).fetchone()
    if row is None:
        return None, False, (jsonify({'error': 'not found'}), 404)
    from pegaprox.utils.rbac import acts_as_admin, acts_as_account
    from pegaprox.utils.auth import build_authz_user
    caller = build_authz_user(_current_user(), request.session)
    admin = acts_as_admin(caller)
    # MK Jan 2027 - the creator's name on a token minted on a narrower role is not the creator
    if ((row['created_by'] or '') != _current_user() or not acts_as_account(caller)) and not admin:
        return None, False, (jsonify({'error': 'Access denied'}), 403)
    return row, admin, None


def _listed_templates(mgr):
    """The VMIDs of the QEMU templates in the guest list the manager read last, None where it
    keeps none. No read of its own: the poll keeps that list fresh for the clusters in use"""
    cached = getattr(mgr, '_vm_resources_cache', None) if mgr is not None else None
    if not (isinstance(cached, tuple) and len(cached) == 2 and isinstance(cached[1], list)):
        return None
    out = set()
    for g in cached[1]:
        if isinstance(g, dict) and g.get('type') == 'qemu' and g.get('template') == 1:
            try:
                out.add(int(g.get('vmid')))
            except (TypeError, ValueError):
                continue
    return out


# the builds of an image whose VMID no later build of another image took on that cluster: a
# deleted template's VMID can go to the next build, which is that image's template then
_BUILT_FROM = '''
    SELECT DISTINCT d.cluster_id, d.vmid FROM cloud_init_deployments d
    WHERE d.template_id = ? AND d.status = 'completed' AND d.vmid IS NOT NULL
      AND NOT EXISTS (SELECT 1 FROM cloud_init_deployments n
                      WHERE n.cluster_id = d.cluster_id AND n.vmid = d.vmid AND n.status = 'completed'
                        AND n.template_id != d.template_id
                        AND COALESCE(n.finished_at, n.started_at, '') > COALESCE(d.finished_at, d.started_at, ''))
'''


def _in_use(tpl_id):
    """{blueprints, templates, templates_unread}: the blueprints the caller sees that name the
    image; the templates built from it that the caller may see and that the cluster's last
    guest list still has, each cluster and VMID once however often it was built there; and
    the built ones on clusters with no guest list read yet, which cannot be told apart."""
    from pegaprox.api import blueprints
    seen = blueprints._seen_by(blueprints._caller())
    conn = get_db().conn
    bps = sum(1 for r in conn.execute('SELECT * FROM vm_blueprints WHERE template_id = ?', (tpl_id,)).fetchall()
              if seen(r))
    # MK Dec 2026 - a build row stays when its template is deleted, and a rebuild under the
    # same VMID is a row of its own: counting rows said more templates than there are (#1220)
    per_cluster = {}
    for r in conn.execute(_BUILT_FROM, (tpl_id,)).fetchall():
        try:
            per_cluster.setdefault(r['cluster_id'], set()).add(int(r['vmid']))
        except (TypeError, ValueError):
            continue
    there = unread = 0
    for cluster_id, vmids in per_cluster.items():
        if not check_cluster_access(cluster_id)[0]:
            continue
        # MK Dec 2026 - reaching the cluster is not seeing its templates: one VM or pool
        # grant there lets an account in, the count takes the guests it may view (#1220)
        vmids = {int(g['vmid']) for g in scope_vm_rows(cluster_id, [{'vmid': v, 'type': 'qemu'} for v in vmids])}
        listed = _listed_templates(cluster_managers.get(cluster_id))
        if listed is None:
            unread += len(vmids)
        else:
            there += len(vmids & listed)
    return {'blueprints': bps, 'templates': there, 'templates_unread': unread}


def _in_use_refusal(tpl_id, me):
    """The 403 IMAGE_IN_USE when blueprints of accounts other than `me` name the image, else
    None. Its number counts the ones the caller sees: how many another tenant keeps is not
    the caller's to learn"""
    from pegaprox.api import blueprints
    rows = [r for r in get_db().conn.execute('SELECT id, created_by FROM vm_blueprints WHERE template_id = ?',
                                             (tpl_id,)).fetchall() if (r['created_by'] or '') != me]
    if not rows:
        return None
    seen = blueprints._seen_by(blueprints._caller())
    shown = sum(1 for r in rows if seen(r))
    return jsonify({'error': 'blueprints of other accounts deploy this image'
                             + (f' ({shown} of them you can see)' if shown else '')
                             + ': only an admin changes its image URL or checksum',
                    'code': 'IMAGE_IN_USE', 'blueprints': shown}), 403


def _masked_login(url):
    """Whether `url` carries the login or the query as the catalog hides them (****@, ?****)"""
    try:
        p = urlsplit(url.strip())
        return p.netloc.rpartition('@')[0] == '****' or p.query == '****'
    except ValueError:
        return False


# an image's edit, written only over the URL and checksum the request weighed; the second one
# also only while no blueprint of another account names the image
_UPDATE_IMAGE = '''
    UPDATE custom_cloud_templates SET name = ?, description = ?, distro = ?, version = ?, image_url = ?,
        default_user = ?, cores = ?, memory = ?, disk_gb = ?, tags = ?, sha256 = ?, updated_at = ?
    WHERE id = ? AND image_url = ? AND COALESCE(sha256, '') = ?
'''
_UPDATE_IMAGE_UNSHARED = '''
    UPDATE custom_cloud_templates SET name = ?, description = ?, distro = ?, version = ?, image_url = ?,
        default_user = ?, cores = ?, memory = ?, disk_gb = ?, tags = ?, sha256 = ?, updated_at = ?
    WHERE id = ? AND image_url = ? AND COALESCE(sha256, '') = ?
      AND NOT EXISTS (SELECT 1 FROM vm_blueprints WHERE template_id = ? AND COALESCE(created_by, '') != ?)
'''

# the blueprints an audit entry names one by one
_AUDIT_NAMES = 20


@bp.route('/api/templates/custom/<tpl_id>', methods=['PUT'])
@require_auth(perms=['vm.create'])
def update_custom_template(tpl_id):
    """Change a custom image: the whole object, as POST takes it (name, image_url, sha256,
    description, distro, version, default_user, cores, memory, disk_gb, tags). MK Dec 2026 (#1220)

    The id stays, so the blueprints that name the image keep it. A template a cluster built
    from it stays what it is: blueprint deploys there go on cloning it until it is deleted,
    the next build takes the new URL. An image_url sent back as the catalog shows it now (a
    login or query in it as ****) keeps the stored one; any other URL with those stars is
    a 400 code IMAGE_URL_MASKED, the stars are no login. Only its creator or an admin changes
    it, and a new image_url or sha256 of an image that blueprints of other accounts name only
    an admin (403 code IMAGE_IN_USE with blueprints, the number of them the caller sees); the
    audit entry names those blueprints. A URL or checksum changed by someone else since this
    request read the image is not written over (409 code IMAGE_CHANGED), nor, with was:
    {image_url, sha256} as the catalog showed them to the editor, one changed since the
    editor read them. Answers {template, url_changed, in_use: {blueprints, templates,
    templates_unread}}: templates counts those built from the image that the caller may see
    and the last guest list of their cluster still has, templates_unread those on clusters
    not read yet."""
    row, admin, err = _custom_owned(tpl_id)
    if err:
        return err
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({'error': 'the body is a JSON object'}), 400
    body = dict(body)
    had_url = row['image_url']
    had_sum = (row['sha256'] if 'sha256' in row.keys() else '') or ''
    # MK Dec 2026 - a dialog opened before someone else saved a new URL or checksum would put
    # its old ones back, a checksum added meanwhile among them: was is what the editor read (#1220)
    was = body.get('was')
    if was is not None:
        if not isinstance(was, dict) or not all(isinstance(was.get(k, ''), str) for k in ('image_url', 'sha256')):
            return jsonify({'error': 'was is {image_url, sha256} as the image was read', 'field': 'was'}), 400
        if (was.get('image_url', '').strip(), was.get('sha256', '').strip().lower()) != (_shown_url(had_url), had_sum):
            return jsonify({'error': 'the image URL or checksum was changed meanwhile: open the image again',
                            'code': 'IMAGE_CHANGED'}), 409
    sent = body.get('image_url')
    if isinstance(sent, str) and sent.strip() == _shown_url(had_url):
        body['image_url'] = had_url
    elif isinstance(sent, str) and _masked_login(sent):
        # MK Dec 2026 - the stars stood for a login only as long as the rest of the URL was
        # the stored one: a path edited in the dialog, or a dialog opened before someone else
        # changed the URL, would store **** as the login (#1220)
        return jsonify({'error': 'the login or query of this image URL is hidden as ****: send the URL as the '
                                 'catalog shows it now to keep the stored one, or the whole URL with its login '
                                 'and query',
                        'code': 'IMAGE_URL_MASKED', 'field': 'image_url'}), 400
    f, bad = _custom_fields(body)
    if bad:
        return bad
    url_changed = f['image_url'] != had_url or f['sha256'] != had_sum
    db = get_db()
    me = _current_user()
    # MK Dec 2026 - the catalog is everyone's: once other accounts deploy an image, new
    # content under its id reaches their VMs unseen, which is an admin's call (#1220)
    shared_guard = url_changed and not admin
    if shared_guard:
        refused = _in_use_refusal(tpl_id, me)
        if refused:
            return refused
    values = (f['name'], f['description'], f['distro'], f['version'], f['image_url'], f['default_user'],
              f['cores'], f['memory'], f['disk_gb'], f['tags'], f['sha256'], datetime.now().isoformat(),
              tpl_id, had_url, had_sum)
    # the URL and checksum weighed above, in the same statement that writes: an admin's change,
    # or a blueprint of another account saved, since this request read them is not written over
    if shared_guard:
        cur = db.conn.execute(_UPDATE_IMAGE_UNSHARED, values + (tpl_id, me))
    else:
        cur = db.conn.execute(_UPDATE_IMAGE, values)
    db.conn.commit()
    if cur.rowcount != 1:
        now = db.conn.execute('SELECT image_url, sha256 FROM custom_cloud_templates WHERE id = ?', (tpl_id,)).fetchone()
        if now is None:
            return jsonify({'error': 'not found'}), 404
        if (now['image_url'], now['sha256'] or '') == (had_url, had_sum):
            refused = _in_use_refusal(tpl_id, me)
            if refused:
                return refused
        return jsonify({'error': 'the image URL or checksum was changed meanwhile: open the image again',
                        'code': 'IMAGE_CHANGED'}), 409
    what = ''
    if url_changed:
        what = '; new image URL or checksum'
        named = db.conn.execute('SELECT id, name FROM vm_blueprints WHERE template_id = ? ORDER BY name, id',
                                (tpl_id,)).fetchall()
        if named:
            shown = ', '.join(f"'{r['name']}' ({r['id']})" for r in named[:_AUDIT_NAMES])
            more = len(named) - _AUDIT_NAMES
            what += f"; blueprints on it: {shown}" + (f" and {more} more" if more > 0 else '')
    log_audit(_current_user(), 'template.custom_updated', f"Custom image '{f['name']}' ({tpl_id}) changed{what}")
    new = db.conn.execute('SELECT * FROM custom_cloud_templates WHERE id = ?', (tpl_id,)).fetchone()
    return jsonify({'template': _public_template(_row_to_template(new)), 'url_changed': url_changed,
                    'in_use': _in_use(tpl_id)})


@bp.route('/api/templates/custom/<tpl_id>', methods=['DELETE'])
@require_auth(perms=['vm.create'])
def delete_custom_template(tpl_id):
    """Remove a user-defined template. Built-in catalog IDs are not touched."""
    if tpl_id in CATALOG_BY_ID:
        return jsonify({'error': 'cannot delete built-in template'}), 400
    try:
        c = get_db().conn.cursor()
        # NS Aug 2026 (AI-pentest) — object-level authz: the catalog is world-readable, so without an
        # owner check any vm.create holder could enumerate ids and wipe other users'/tenants' custom
        # templates. Only the creator (or an admin) may delete.
        c.execute('SELECT created_by FROM custom_cloud_templates WHERE id = ?', (tpl_id,))
        _row = c.fetchone()
        if _row is None:
            return jsonify({'error': 'not found'}), 404
        _owner = (_row['created_by'] if hasattr(_row, 'keys') else _row[0]) or ''
        from pegaprox.utils.rbac import acts_as_admin, acts_as_account
        # sec (audit): resolve the role live rather than reading the value cached when the session
        # was minted — same drift the role-template path in users.py had, and build_authz_user also
        # applies an API token's floor here.
        from pegaprox.utils.auth import build_authz_user
        _caller = build_authz_user(_current_user(), request.session)
        # MK Jan 2027 - as _custom_owned: the name of a token on a narrower role is not enough
        if (_owner != _current_user() or not acts_as_account(_caller)) and not acts_as_admin(_caller):
            return jsonify({'error': 'Access denied'}), 403
        c.execute('DELETE FROM custom_cloud_templates WHERE id = ?', (tpl_id,))
        get_db().conn.commit()
        if c.rowcount == 0:
            return jsonify({'error': 'not found'}), 404
        log_audit(_current_user(), 'template.custom_deleted', f"Custom image {tpl_id} removed")
        return jsonify({'ok': True})
    except Exception as e:
        logging.exception('handler error in templates_lib.py'); return jsonify({'error': 'internal error'}), 500


@bp.route('/api/clusters/<cluster_id>/templates/deploy', methods=['POST'])
@require_auth(perms=['vm.create'])
def deploy(cluster_id):
    """Kick off async deployment. Body: {template_id, node, storage, vmid?, name?}."""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'cluster not found'}), 404
    mgr = cluster_managers[cluster_id]

    body = request.get_json(silent=True) or {}
    template_id = body.get('template_id')
    node = body.get('node')
    storage = body.get('storage')
    vmid = body.get('vmid')
    name = body.get('name')

    tpl = _lookup_template(template_id)
    if not tpl:
        return jsonify({'error': 'unknown template_id'}), 400
    if not node or not storage:
        return jsonify({'error': 'node and storage required'}), 400

    # NS May 2026 — defense-in-depth: shlex.quote in _run_deploy is the seatbelt,
    # this is the airbag. Reject anything that isn't [a-zA-Z0-9_.-] in node/
    # storage/name before it ever touches the worker thread. Proxmox itself
    # already enforces these patterns so we're not breaking real users.
    import re
    _SAFE = re.compile(r'^[A-Za-z0-9._-]+$')
    if not _SAFE.match(str(node)):
        return jsonify({'error': 'invalid node name'}), 400
    if not _SAFE.match(str(storage)):
        return jsonify({'error': 'invalid storage name'}), 400
    if name and not _SAFE.match(str(name)):
        return jsonify({'error': 'invalid VM name (allowed: [A-Za-z0-9._-])'}), 400

    if not vmid:
        vmid = _next_free_vmid(mgr)
    try:
        vmid = int(vmid)
    except Exception:
        return jsonify({'error': 'vmid must be integer'}), 400

    if not name:
        name = f"tpl-{tpl['distro']}-{tpl['version']}".replace('.', '')

    # MK Sep 2026 - deploying a template CREATES a guest, on a node and under a VMID the
    # caller picks, and this route asked neither of the two questions vms.py asks on
    # create. A caller confined to their own VMs by an ACL or a pool grant has no
    # cluster-level standing to place a new guest at all, and a tenant with a configured
    # VMID range must not land outside it - a collision there surfaces at restore time,
    # long after anyone can tell which guest was meant. The PBS restore-into-a-new-VMID
    # path was closed the same way earlier this month.
    from pegaprox.utils.auth import build_authz_user as _bau
    from pegaprox.api.helpers import require_unconfined as _runc
    from pegaprox.utils.rbac import acts_as_admin
    _caller = _bau(request.session.get('user', ''), request.session)
    if not acts_as_admin(_caller):
        _cerr = _runc(cluster_id)
        if _cerr:
            return _cerr
        # CodeAnt, same day: erring open here would undo the paragraph above. The range is
        # the boundary that stops two tenants colliding on an id, and a check that could not
        # run has not cleared anything - refuse and say why, rather than deploy and find out
        # at restore time.
        try:
            from pegaprox.utils.rbac import check_tenant_vmid, quota_tenant
            _rok, _rmsg = check_tenant_vmid(quota_tenant(_caller), vmid)
        except Exception as _re:
            logging.error(f"[vmid-range] template deploy: range check failed, refusing: {_re}")
            _rok, _rmsg = False, ('Cannot verify the tenant VMID range right now - '
                                  'check the server logs')
        if not _rok:
            return jsonify({'error': _rmsg}), 403

    # MK Oct 2026 - the deployed guest takes the template's cores, memory and disk; the tenant
    # quota counts it as a create does. A custom template from before the check at creation
    # can still say 0 or less, which would count as nothing
    try:
        _t_cores, _t_mem, _t_disk = (int(tpl.get('cores', 2)), int(tpl.get('memory', 2048)),
                                     float(tpl.get('disk_gb', 10)))
    except (TypeError, ValueError):
        return jsonify({'error': 'the template has no valid cores, memory or disk size'}), 400
    if _t_cores < 1 or _t_mem < 1 or _t_disk < 1:
        return jsonify({'error': 'the template has no valid cores, memory or disk size'}), 400
    # MK Dec 2026 - qm importdisk copies the image onto the storage: not onto an OCFS2
    # datastore at its fill limit, or one whose level cannot be read
    from pegaprox.core import ocfs2_fill
    _fill = ocfs2_fill.refusal(mgr, cluster_id, [storage], 'template deploy')
    if _fill:
        return jsonify({'error': _fill, 'code': ocfs2_fill.LOCK_CODE}), 409
    dep_id = uuid.uuid4().hex[:12]

    def _deploy_alive():
        # the hold goes once the deploy failed (the guest shows on the cluster when it worked)
        try:
            r = get_db().conn.execute('SELECT status FROM cloud_init_deployments WHERE id = ?',
                                      (dep_id,)).fetchone()
            return r is None or r['status'] != 'failed'
        except Exception:
            return True
    # NS Jan 2027 - the VM is made after the download, minutes from now, and until then a guest
    # may sit on the VMID or take it and go again. A hold naming it was dropped for that guest
    # at the next check, so it names none and counts in full until _run_deploy's qm create
    from pegaprox.api.helpers import tenant_quota_gate
    _qerr, _qwarn = tenant_quota_gate(
        _caller, f"template deploy of {tpl['name']}",
        {'vms': 1, 'cores': _t_cores, 'memory_gb': _t_mem / 1024.0, 'disk_gb': _t_disk},
        cluster=getattr(getattr(mgr, 'config', None), 'name', '') or cluster_id,
        hold={'cluster_id': cluster_id, 'alive': _deploy_alive})
    if _qerr:
        return _qerr
    _holds = tuple(getattr(g, 'quota_holds', ()))
    # what the image really is shows on the node after the download: the worker asks the
    # quota there for what it is beyond disk_gb. Its hold names no VMID either, qm create names
    # it under the key (_run_deploy)
    _img_check = image_quota(
        _caller, f"template deploy of {tpl['name']} (the size of its image)", lambda gb: gb - _t_disk,
        cluster=getattr(getattr(mgr, 'config', None), 'name', '') or cluster_id,
        hold={'cluster_id': cluster_id, 'alive': _deploy_alive, 'key': ('template-image', dep_id)})

    user = _current_user()

    try:
        c = get_db().conn.cursor()
        c.execute('''
            INSERT INTO cloud_init_deployments
                (id, cluster_id, node, template_id, template_name, vmid, storage,
                 status, progress, log, error, started_by, started_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'queued', 0, '', '', ?, ?)
        ''', (dep_id, cluster_id, node, template_id, tpl['name'], vmid, storage,
              user, _now_iso()))
        get_db().conn.commit()
    except Exception as e:
        return jsonify({'error': f'db insert failed: {e}'}), 500

    # a user job: in an automatic group each call it sends asks for the lease (#625)
    from pegaprox.core import ha
    t = threading.Thread(
        target=ha.as_job(_run_deploy, f'template deploy {dep_id}'),
        args=(dep_id, cluster_id, node, template_id, storage, vmid, name, tpl),
        kwargs={'sender': job_sender(request.session, _caller), 'holds': _holds, 'image_check': _img_check},
        daemon=True, name=f"ci-deploy-{dep_id}"
    )
    t.start()
    # MK Dec 2026 - asked for, not done: the deployment row says how it ends
    log_audit(user, 'template.deploy',
              f"Template deploy {dep_id} of {tpl['name']} as {name} (VMID {vmid}) onto {node}, "
              f"storage {storage}",
              cluster=getattr(getattr(mgr, 'config', None), 'name', '') or cluster_id)

    return jsonify({
        'deployment_id': dep_id,
        'vmid': vmid,
        'name': name,
        'status': 'queued',
        **({'quota_warning': _qwarn} if _qwarn else {}),
    })


@bp.route('/api/clusters/<cluster_id>/templates/deployments', methods=['GET'])
@require_auth(perms=['cluster.view'])
def deployments(cluster_id):
    """List recent deployments for a cluster (newest first)."""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    try:
        c = get_db().conn.cursor()
        c.execute('''
            SELECT id, cluster_id, node, template_id, template_name, vmid, storage,
                   status, progress, error, started_by, started_at, finished_at
            FROM cloud_init_deployments
            WHERE cluster_id = ?
            ORDER BY started_at DESC LIMIT 50
        ''', (cluster_id,))
        rows = [dict(r) for r in c.fetchall()]
        # sec (audit): deployment rows carry vmid + started_by — scope per-VM like templates/existing
        return jsonify({'deployments': scope_job_rows(cluster_id, rows)})
    except Exception as e:
        logging.exception('handler error in templates_lib.py'); return jsonify({'error': 'internal error'}), 500


@bp.route('/api/templates/deployments/<dep_id>', methods=['GET'])
@require_auth(perms=['cluster.view'])
def deployment_status(dep_id):
    """Detailed view including log tail."""
    try:
        c = get_db().conn.cursor()
        c.execute('SELECT * FROM cloud_init_deployments WHERE id = ?', (dep_id,))
        r = c.fetchone()
        if not r:
            return jsonify({'error': 'not found'}), 404
        d = dict(r)
        # NS May 2026: tenant ACL — dep_id is opaque to clients but a holder of
        # cluster.view on cluster A could enumerate deployments belonging to B.
        # gate the response on the requester's actual access to the originating cluster.
        ok, err = check_cluster_access(d.get('cluster_id'))
        if not ok: return err
        # MK Dec 2026 - and the guest, as the list above and the blueprint deployments: the
        # cluster gate admits a guest ACL or a pool grant
        if not scope_job_rows(d.get('cluster_id'), [d]):
            return jsonify({'error': 'not found'}), 404
        return jsonify(d)
    except Exception as e:
        logging.exception('handler error in templates_lib.py'); return jsonify({'error': 'internal error'}), 500


@bp.route('/api/clusters/<cluster_id>/templates/existing', methods=['GET'])
@require_auth(perms=['cluster.view'])
def existing_templates(cluster_id):
    """All existing VM templates on the cluster (template=1) so the UI
    can show 'already deployed' status."""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'cluster not found'}), 404
    mgr = cluster_managers[cluster_id]
    out = []
    try:
        # sec (private disclosure Sep 2026 — audit M4): scope templates to the caller's grant so a
        # pool-/ACL-scoped user can't enumerate every template VM on the cluster.
        _templates = [r for r in (mgr.get_vm_resources() or [])
                      if r.get('type') == 'qemu' and r.get('template') == 1]
        for r in scope_vm_rows(cluster_id, _templates):
            out.append({
                'vmid': r.get('vmid'),
                'name': r.get('name'),
                'node': r.get('node'),
                'maxdisk': r.get('maxdisk'),
                'maxmem': r.get('maxmem'),
            })
    except Exception as e:
        logging.debug(f"[templates_lib] existing list failed: {e}")
    return jsonify({'templates': out})
