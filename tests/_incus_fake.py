"""A protocol fake of the Incus REST API for the Incus tests.

    from _incus_fake import IncusFake

    with IncusFake() as fake:                         # TLS on 127.0.0.1, ephemeral port
        fake.add_member('incus2')
        fake.add_project('tenant-a')
        web = fake.add_instance('web1', project='tenant-a')
        fp = fake.trust(identity.cert_pem)             # or: token = fake.issue_token('pegaprox')
        client = IncusClient(fake.host, fake.port, identity.cert_pem, identity.key_pem,
                             fake.cert_pem)
        fake.fail('/1.0/instances', status=500)         # the next matching call fails
        fake.calls                                     # every request, see Call

Seeding (all return the live dict, change it and the next answer shows it):
  add_member(name, status='Online', ...)       a cluster member; the first one is the member
                                               this server answers as (server_name)
  add_project(name, config=None)               'default' is there from the start
  add_instance(name, project, itype, status, location, config, devices, profiles, load)
                                               itype 'container' or 'virtual-machine';
                                               config['volatile.uuid'] is set when missing;
                                               load = per-second rates the counters of state
                                               and metrics grow with (cpu in cores, memory
                                               in bytes, rx, tx, read, write in bytes/s)
  rename_instance, move_instance, copy_instance, delete_instance
                                               what a CLI user does behind PegaProx's back
  add_pool, add_network, add_profile
  trust(cert_pem, name, restricted, projects)  a client certificate in the trust store
  issue_token(name, restricted, projects, expires_at=None, expired=False)
                                               a trust token as `incus config trust add`
                                               prints it (also a running token operation)
  seed_scale(members, instances, projects)     many members and instances, fast
  clock                                        callable for "now" in seconds (counters,
                                               operation durations, linger); default
                                               time.monotonic, tests may set their own

Operations: every async call makes one. plan_operation(outcome, err, duration, may_cancel,
hold, metadata) decides the next one(s) (FIFO), else it succeeds after `op_duration`.
hold=True keeps it running until finish_operation(id, ...) or a DELETE (may_cancel).
What the call does (a state change, a rename) happens when it succeeds; an effect that
fails (start of a running instance) makes the operation fail with Incus' text. A finished
operation is listed for `op_linger` seconds, then it is gone (404), as in Incus.

Failure injection: fail(path, kind=..., method=None, times=1, project=None, exact=False):
  'status'    error envelope with `status` (401, 403, 500, ...) and `message`
  'reset'     the TCP connection is reset instead of an answer
  'timeout'   no answer for `delay` seconds, then the connection closes
  'slow'      the body comes in `chunk` bytes every `interval` seconds
  'cut'       half the body, then the connection closes
  'redirect'  HTTP `status` (302 default) with a Location to `location`
  'huge'      a sync answer of `size` bytes, `chunked=True` leaves Content-Length out
  'garbage'   HTTP 200 with a body that is no JSON
  'raw'       (status, headers, body) exactly
deny_project(project, fingerprint=None): 403 for every project-scoped call of that project.

What it speaks, checked against lxc/incus main and stable-6.0 (MK Dec 2026):
  * envelope: sync {type, status, status_code, operation, error_code, error, metadata},
    async 202 with Location and the operation as metadata, error {type:'error',
    error_code, error}; ETag quoted on GET of an instance, If-Match on PUT/PATCH (412)
  * GET /1.0 untrusted: auth 'untrusted' and nothing about the server; trusted: auth,
    api_extensions, environment (server_name, server_version, server_clustered, ...)
  * POST /1.0/certificates with trust_token: the whole token, the client certificate
    from TLS (main also takes `certificate` from the body, stable-6.0 does not:
    ignore_body_certificate=True), name/restricted/projects from the token, 201;
    unknown or used token 403 "No matching certificate add operation found", expired
    500 "...Token has expired". A holder may PATCH its own certificate; an unrestricted one
    may DELETE it, a restricted one gets 403 "Certificate is restricted" (Incus 7.0.2 in the
    lab, 23.12.2026: the source read before suggested it may).
  * restricted certificates: all-projects 403 "Certificate is restricted", another
    project 403 'User does not have permission for project "x"'. Lab (Incus 7.0.2,
    24.12.2026): a list (images, instances, operations) of another project answers 200 with
    nothing in it and all-projects instances only the certificate's own, a single object 403
    (instance, profile) or 404 (image) and a POST 403; the fake answers the images of another
    project so, the other lists keep the 403
  * instances: recursion 0 (URLs, ?project= for non-default), 1 (objects), 2 (+ state,
    snapshots, backups); all-projects; location "none" on a standalone server; one
    instance with recursion=1 carries its state; an instance on an offline member is
    listed as status Error without config (instances_get.go resultErrListAppend)
  * PUT /instances/{n}/state is async, a wrong state fails the operation
  * operations: list grouped by lower-case status, /wait?timeout= answers the state at
    the timeout, DELETE cancels when may_cancel; updated_at moves with the metadata only, an
    operation that ends keeps the one it had (lab, 7.0.2: a snapshot or a restart ends with
    updated_at = created_at)
  * /1.0/metrics: Prometheus text of the running instances of one member (?target=),
    labels name, project, type
  * cluster member state: sysinfo (uptime, load_averages, total_ram, free_ram,
    shared_ram, buffered_ram, total_swap, free_swap, processes) and storage_pools
Not verified against Incus, so kept as a knob: the answer of /1.0/cluster/members on a
standalone server (standalone_members_error). The state of a member that is down (Offline, or
Evacuated by the healing while still down) is 503 "Cluster member "<m>" is offline" (Incus
7.0.2, 25.12.2026).

Phase 2 (MK Dec 2026, against lxc/incus main and stable-7.0 and probed on the lab, Incus
7.0.2, 23.12.2026). Images, pools, volumes, the ISO import and networks are in
_incus_fake_store.py, console, exec and events in _incus_fake_ws.py.
  * members: add_member(..., internet=True, evacuated=False); self_member is the member that
    got the request (default server_name): an evacuated one refuses POST /1.0/instances with
    403 "Cluster member is evacuated", one without internet cannot pull
  * the ETag of an instance hashes architecture, ephemeral, profiles, the local devices and
    the local config with volatile (driver_common.go ETag); it changes on start
    (volatile.last_state.power); a 412 says "ETag doesn't match: <current> vs <sent>"
  * PATCH is a sync merge; a key set to "" is gone afterwards (Incus does not store empty
    values, lab); a null device is 400 "type <nil> is not supported in *api.DevicesMap", so
    a device goes by PUT only; PATCH with restore 400 "Can't call PATCH in restore mode"
  * PUT is an async replace "Updating instance", volatile keys included: a VM that gets a
    PUT without them loses them, a container fails "Volatile idmap keys can't be deleted by
    the user" (lab); {restore} is async "Restoring snapshot". A new root size of a running VM
    waits for its next start in volatile.<device>.apply_quota (lab, Incus 7.0.2); a VM with
    migration.stateful=true takes no volume of a local pool, 400 'Failed add validation for
    device "x": Only additional disks coming from a shared storage pool are supported with
    migration.stateful=true' (lab, Incus 7.0.2)
  * devices: an ISO or block volume on a container 500 'Failed add validation for device
    "x": Custom ISO volumes cannot be used on containers' (block: "Custom block volumes ...");
    an ISO or block volume with a path, a filesystem volume without one; a missing volume 404;
    a second NIC on the same managed network 409 'Instance DNS name "n" conflict between ...'
    (lab); a device without type 500 "Invalid devices: Device validation failed for ..."
  * POST /1.0/instances: JSON (octet-stream is the backup import, _incus_fake_ops.py), 1 MiB
    at most; no name gets a petname; profiles None = ["default"] (or the image's, the
    source's), [] = none; a duplicate 500 'Instance "x" already exists', a target on a
    standalone server 400 "Target only allowed when clustered", an unknown one 404 'Cluster
    member "x" not found', copy without source 400 "Must specify a source instance", an
    unknown alias 500 "No fingerprint prefix specified for the image" (all lab); the
    instance is there from the POST on; "Creating instance" may not be cancelled, its
    metadata has create_instance_from_image_unpack_progress and progress {stage, percent,
    speed}; a server source pulls on the member it lands on (no internet: the operation
    fails); a local image the member lacks comes from an online member that holds it
  * snapshots: snap%d from the highest index on; a duplicate fails the operation 'Failed
    creating instance snapshot record "snap0": Add snapshot info to the database: This
    "Instance_snapshot" entry already exists'; stateful without migration.stateful fails it
    (container and VM texts differ), on a stopped one "Unable to create a stateful snapshot.
    The instance isn't running"; restricted.snapshots=block 500 'Project "p" doesn't allow
    for snapshot creation' (lab); expires_at from the body or snapshots.expiry(.manual); a
    stateful one of a VM fails "Stateful stop and snapshots require the instance limits.memory
    be less than or equal to the root disk size.state property" when size.state (500MiB when
    unset) is below limits.memory (1GiB when unset) (lab, Incus 7.0.2)
  * rename of a running instance: the 202 comes, the operation fails "Renaming of running
    instance not allowed"
  * lifecycle events for what the API and the CLI helpers do, operation events on create
    and end (see _incus_fake_ws.py)
Knobs: fail_next_create(err), the fault kind 'lost' (the call happens, its answer is a
reset), without_extensions=(...) on the constructor.

Phase 3a (MK Dec 2026, read in lxc/incus v7.0.2): moves, the member state (evacuate and
restore) and the backups (list, create, delete, export, import) are in _incus_fake_ops.py,
the SSH side of a member in _incus_ssh_fake.py. Here: a member that is Evacuating or
Restoring refuses a create as an Evacuated one does (LocalNodeIsEvacuated), an operation
without project ("" - the member state) shows in every project's list, recursion=2 carries
the backups, a member's uptime counts from its last boot once member_up set one, and
listen_as(member) gives a member a port of its own (its url): what comes in there is
answered as that member, as at the member's own address.

Phase 3b (MK Dec 2026, read in lxc/incus v7.0.2: internal/server/auth/driver_tls.go,
internal/server/project/permissions.go and state.go, cmd/incusd/api_1.0.go,
api_cluster_evacuation.go, api_cluster_rebalance.go, internal/server/cluster/config):
  * restricted certificates (driver_tls.go): a list (instances, operations, images, profiles,
    volumes) goes through GetPermissionChecker: of another project it answers 200 with
    nothing in it, all-projects the certificate's own projects only (and default for what a
    project inherits: images, profiles, volumes), an operation without project never; one
    object or a write of another project is CheckPermission: 403 'User does not have
    permission for project "x"' (all-projects on one 403 "Certificate is restricted").
    deny_project stays the knob for a 403 on every call of a project
  * projects: GET /1.0/projects/<p>/state {resources: {cpu, disk, memory, networks,
    processes, instances, containers, virtual-machines, disk.<pool>}: {Limit, Usage}} (limit
    -1 when unset; usage of what has the key set, state.go GetCurrentAllocations). 7.0.2
    sends ProjectStateResource untagged, so its keys are Limit and Usage; later releases tag
    them limit and usage (project_state_tagged). project_state(name) is the same for a test,
    as {limit, usage}. used_by carries the instances, images, profiles and custom volumes of
    the project
  * limits.* (AllowInstanceCreation, allowInstanceUpdate, AllowVolumeCreation): checked on
    create, copy and import, on PATCH and PUT of an instance, on the create of a custom
    volume, all a 500 before any operation. limits.instances, limits.containers and
    limits.virtual-machines count: 'Reached maximum number of instances in project "p"',
    'Reached maximum number of instances of type "container" in project "p"'. The aggregate
    ones (limits.cpu, limits.memory, limits.processes, limits.disk, limits.disk.pool.<pool>)
    sum the expanded config of every instance (a VM's root counts size + size.state, 500MiB
    unset) and the size of the custom volumes of the project itself: 'Failed checking if
    instance creation allowed: Reached maximum aggregate value "2GiB" for "limits.memory" in
    project "p"' (update, volume creation alike); an instance without the key fails 'Failed
    checking if instance creation allowed: Failed getting usage of project entities:
    Instance "x" in project "p" has no "limits.memory" config, either directly or via a
    profile', a volume without size 'Custom volume "v" in project "p" has no "size" config
    set'
  * restricted.cluster.target (block unless the project says allow, once restricted=true): a
    ?target of a restricted certificate on a create or a move is 403 "This project doesn't
    allow cluster member targeting"; an unrestricted one may (lab, 3a)
  * GET /1.0 config = the cluster keys (server_config, only what is set) and the member
    keys of the member asked (core.https_address, cluster.https_address); its ETag (clustered,
    no target) is the sha256 of the JSON of server_config, with ?target of the whole render;
    a restricted certificate gets no config and no ETag. PUT replaces (a key left out is
    unset; cluster.https_address left out or changed 500 "Changing cluster.https_address is
    currently not supported"), PATCH merges; If-Match 412; a bad value 400 "cannot set
    'cluster.offline_threshold' to '5': Value must be greater than '10'", an unknown key
    "...: unknown key", more than one " (and N more errors)"; restricted 403 "Certificate is
    restricted"; config-updated follows
  * healing (autoHealClusterTask): every heal_every seconds (60) the leader looks for members
    down for cluster.healing_threshold (at least cluster.offline_threshold; 0 = off) that are
    not Evacuated and do not answer a ping (member_down(name, pingable=False)); an operation
    "Healing cluster" (project "") sets them Evacuating, moves each guest that would migrate
    (live counts as migrate, stop ones stay) and whose root is on a remote pool, cold, to the
    member with the fewest guests, starts what autostarts; guests on a local pool stay where
    they are (volatile.evacuate.origin is set on them all the same). The member ends Evacuated (shown so while
    still down, its guests listed as Error), cluster-member-healed follows; a failure sets it
    back. plan_heal(...) is plan_operation for that operation
  * rebalance (autoRebalanceClusterTask): with cluster.rebalance.interval > 0, at each whole
    multiple of it in minutes, members are scored ((memory used / total + load1 / cpus) / 2
    in percent, (fake) from the member state), and when the busiest is cluster.rebalance.
    threshold percent above the least busy, up to cluster.rebalance.batch running guests that
    would move live and are not within cluster.rebalance.cooldown of
    volatile.rebalance.last_move move live to the least busy (the target choice is (fake))

Phase 4a (MK Dec 2026, read in lxc/incus v7.0.2 and probed on the lab, Incus 7.0.2,
26.12.2026): the pull between two fakes, the pool move, the custom volume move, real backup
tarballs and the place an import spools to are in _incus_fake_xhm.py (the tarballs and
index.yaml in _incus_fake_tar.py). Here: POST /1.0/instances/<n> with a pool, or with
migration and no target, and POST /1.0/instances with source.type migration go there;
backups.compression_algorithm is a server key. Every fake is a peer for another one's pull:
a target dials the source's operation with the secrets and the certificate it was given.
"""
import base64
import datetime
import hashlib
import io
import json
import random
import re
import secrets as _secrets
import socket
import struct
import threading
import time
import uuid
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional
from urllib.parse import parse_qs, quote, unquote, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from OpenSSL import SSL

from _incus_fake_ops import MAINTENANCE, OpsMixin, is_true
from _incus_fake_store import REMOTE_DRIVERS, StoreMixin
from _incus_fake_ws import (GIB, WsMixin, _async, _body, _byte_size, _bytes, _error, _inst_url, _int,
                            _public, _recursion, _Reply, _rfc3339, _sync, is_upgrade)
from _incus_fake_xhm import XhmMixin

API_EXTENSIONS = [
    'storage_zfs_remove_snapshots', 'container_host_shutdown_timeout', 'certificate_update',
    'clustering', 'clustering_roles', 'clustering_evacuation', 'metrics', 'instances',
    'instance_all_projects', 'console_vga_type', 'migration_stateful', 'warnings',
    'instance_pool_move', 'projects_restricted_cluster_target', 'certificate_token',
    # phase 2
    'operation_wait', 'instance_create_start', 'custom_volume_iso', 'cloud_init', 'instance_get_full',
    'images_all_projects', 'storage_volumes_all_projects', 'agent_config_drive',
    # phase 3a (v7.0.2 internal/version/api.go)
    'migration_progress', 'container_backup', 'backup_compression', 'backup_override_name',
    'projects_restricted_backups_and_snapshots', 'clustering_evacuation_live', 'clustering_evacuation_mode',
    'migration_vm_live', 'clustering_evacuation_stop_options', 'direct_backup', 'cluster_evacuating_restoring',
    # phase 4a (the lab, 7.0.2)
    'backup_compression_algorithm', 'storage_api_local_volume_handling', 'storage_live_migration',
]
STATUS_CODES = {'Running': 103, 'Stopped': 102, 'Frozen': 110, 'Error': 112, 'Ready': 113}
BODY_MAX = 8 << 20
CREATE_BODY_MAX = 1 << 20
IDMAP_KEYS = ('volatile.idmap.base', 'volatile.idmap.current', 'volatile.idmap.next', 'volatile.last_state.idmap')
AGGREGATE_LIMITS = ('limits.cpu', 'limits.disk', 'limits.memory', 'limits.processes')
LIMIT_DISK_POOL = 'limits.disk.pool.'
VM_STATE_DEFAULT = '500MiB'     # deviceconfig.DefaultVMBlockFilesystemSize
BOOLEANS = ('true', 'false', '1', '0', 'yes', 'no', 'on', 'off')


def _v_offline(value):
    return "Value must be greater than '10'" if int(value) <= 10 else None


def _v_replica(value):
    return 'Invalid value for image replica count' if int(value) < 1 and int(value) != -1 else None


def _v_rebalance_threshold(value):
    return 'Value must be between 10 and 100' if not 10 <= int(value) <= 100 else None


def _v_expiry(value):
    # instance.GetExpiry: "<n><S|M|H|d|w|m|y>" fields, each unit once
    seen = set()
    for part in value.strip().split(' '):
        mt = re.match(r'^(\d+)([SMHdwmy])$', part)
        if not mt or mt.group(2) in seen:
            return 'Invalid expiry expression'
        seen.add(mt.group(2))
    return None


# the keys of PUT /1.0 the fake knows (cluster/config/config.go, v7.0.2): (type, check)
SERVER_KEYS = {
    'cluster.offline_threshold': ('int', _v_offline), 'cluster.healing_threshold': ('int', None),
    'cluster.images_minimal_replica': ('int', _v_replica), 'cluster.join_token_expiry': ('string', _v_expiry),
    'cluster.rebalance.batch': ('int', None), 'cluster.rebalance.cooldown': ('string', _v_expiry),
    'cluster.rebalance.interval': ('int', None), 'cluster.rebalance.threshold': ('int', _v_rebalance_threshold),
    'core.metrics_authentication': ('bool', None), 'core.proxy_http': ('string', None),
    'core.proxy_https': ('string', None), 'core.proxy_ignore_hosts': ('string', None),
    'images.auto_update_cached': ('bool', None), 'images.auto_update_interval': ('int', None),
    'images.compression_algorithm': ('string', None), 'images.remote_cache_expiry': ('int', None),
    'backups.compression_algorithm': ('string', None),
}
SERVER_DEFAULTS = {'cluster.offline_threshold': '20', 'cluster.healing_threshold': '0',
                   'cluster.rebalance.batch': '1', 'cluster.rebalance.cooldown': '6H',
                   'cluster.rebalance.interval': '0', 'cluster.rebalance.threshold': '20'}
# the member keys (node/config.go): PUT /1.0 hands them to the member's own config
NODE_KEYS = ('core.https_address', 'cluster.https_address', 'core.bgp_address', 'core.debug_address',
             'core.dns_address', 'core.metrics_address', 'core.storage_buckets_address', 'core.syslog_socket',
             'storage.backups_volume', 'storage.images_volume', 'storage.logs_volume')
_IDMAP = '[{"Isuid":true,"Isgid":false,"Hostid":1000000,"Nsid":0,"Maprange":1000000000},' \
         '{"Isuid":false,"Isgid":true,"Hostid":1000000,"Nsid":0,"Maprange":1000000000}]'


def make_server_cert(name='incus1', hosts=('127.0.0.1', 'localhost'), days=3650, expired=False):
    """(cert_pem, key_pem) shaped like the certificate Incus makes for itself:
    EC P-384, self-signed, CA:FALSE, digitalSignature|keyEncipherment, serverAuth."""
    key = ec.generate_private_key(ec.SECP384R1())
    subject = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Linux Containers'),
                         x509.NameAttribute(NameOID.COMMON_NAME, f'root@{name}')])
    now = datetime.datetime.now(datetime.timezone.utc)
    if expired:
        start, end = now - datetime.timedelta(days=20), now - datetime.timedelta(days=10)
    else:
        start, end = now - datetime.timedelta(minutes=5), now + datetime.timedelta(days=days)
    alt = []
    for h in hosts:
        try:
            import ipaddress
            alt.append(x509.IPAddress(ipaddress.ip_address(h)))
        except ValueError:
            alt.append(x509.DNSName(h))
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(start).not_valid_after(end)
            .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=True,
                                         content_commitment=False, data_encipherment=False,
                                         key_agreement=False, key_cert_sign=False, crl_sign=False,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName(alt), critical=False)
            .sign(key, hashes.SHA384()))
    return (cert.public_bytes(serialization.Encoding.PEM).decode(),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                              serialization.NoEncryption()).decode())


def fingerprint_of(cert_pem):
    return hashlib.sha256(x509.load_pem_x509_certificate(cert_pem.encode()).public_bytes(
        serialization.Encoding.DER)).hexdigest()


# ---------------------------------------------------------------------------
# TLS through pyOpenSSL memory BIOs: Python's ssl cannot ask for a client certificate
# without checking it against a CA, Incus asks for any (tls.RequestClientCert) and looks
# at it per request. All socket I/O stays plain Python, so gevent and timeouts work.
# ---------------------------------------------------------------------------

class _Closed(Exception):
    pass


class _TLSStream:
    # MK Dec 2026 - a websocket reads in one thread while others write: the SSL object is
    # used under _ssl only, records leave in order under _wlock, the socket read is outside both
    def __init__(self, sock, ctx):
        self.sock = sock
        self.conn = SSL.Connection(ctx, None)
        self.conn.set_accept_state()
        self._ssl = threading.Lock()
        self._wlock = threading.Lock()

    def _drain(self):
        out = []
        while True:
            try:
                chunk = self.conn.bio_read(65536)
            except SSL.WantReadError:
                break
            if not chunk:
                break
            out.append(chunk)
        return b''.join(out)

    def _flush(self, wait=True):
        # a reader that finds a writer at work leaves the pending records to it: the writer
        # drains the BIO after its own record, in order
        if not self._wlock.acquire(blocking=wait):
            return
        try:
            with self._ssl:
                out = self._drain()
            if out:
                self.sock.sendall(out)
        finally:
            self._wlock.release()

    def _fill(self):
        data = self.sock.recv(65536)
        with self._ssl:
            if not data:
                self.conn.bio_shutdown()
                raise _Closed()
            self.conn.bio_write(data)

    def handshake(self):
        while True:
            try:
                with self._ssl:
                    self.conn.do_handshake()
                break
            except SSL.WantReadError:
                self._flush()
                self._fill()
        self._flush()

    def peer_cert(self):
        return self.conn.get_peer_certificate(as_cryptography=True)

    def recv_into(self, buf):
        while True:
            try:
                with self._ssl:
                    data = self.conn.recv(len(buf))
                buf[:len(data)] = data
                return len(data)
            except SSL.WantReadError:
                self._flush(wait=False)
                try:
                    self._fill()
                except (_Closed, OSError):
                    return 0
            except (SSL.ZeroReturnError, SSL.SysCallError):
                return 0

    def sendall(self, data):
        view = memoryview(bytes(data))
        while view:
            with self._wlock:
                with self._ssl:
                    n = self.conn.send(bytes(view[:16384]))
                    out = self._drain()
                self.sock.sendall(out)
            view = view[n:]


class _RawTLS(io.RawIOBase):
    def __init__(self, stream):
        self.stream = stream

    def readable(self):
        return True

    def readinto(self, buf):
        return self.stream.recv_into(buf)


class _TLSWriter:
    closed = False

    def __init__(self, stream):
        self.stream = stream

    def write(self, data):
        self.stream.sendall(data)
        return len(data)

    def flush(self):
        pass


# ---------------------------------------------------------------------------
# records
# ---------------------------------------------------------------------------

@dataclass
class Call:
    method: str
    path: str                    # decoded
    raw_path: str
    query: dict                  # first value of each parameter
    body: bytes
    json: Any
    fingerprint: Optional[str]   # the client certificate, None without one
    headers: dict
    peer_pem: Optional[str] = None


@dataclass
class Fault:
    path: Any
    kind: str = 'status'
    method: Optional[str] = None
    times: Optional[int] = 1
    project: Optional[str] = None
    exact: bool = False
    status: int = 500
    message: str = 'Internal server error'
    delay: float = 3.0
    chunk: int = 1
    interval: float = 0.2
    location: str = 'http://127.0.0.1:9/elsewhere'
    size: int = 1 << 20
    chunked: bool = False
    raw: Any = None
    hits: int = 0

    def matches(self, call):
        if self.method and self.method.upper() != call.method:
            return False
        if self.project is not None and (call.query.get('project') or 'default') != self.project:
            return False
        if isinstance(self.path, re.Pattern):
            return bool(self.path.search(call.path))
        p = str(self.path)
        if self.exact:
            return call.path == p
        return call.path == p or call.path.startswith(p.rstrip('/') + '/')


@dataclass
class OpPlan:
    outcome: str = 'success'      # success, failure, cancelled
    err: str = ''
    duration: Optional[float] = None
    may_cancel: bool = False
    hold: bool = False
    metadata: Optional[dict] = None


class _Op:
    def __init__(self, fake, project, description, resources, location, plan, effect, cls='task',
                 metadata=None, rollback=None, progress=None, requestor=None):
        self.id = str(uuid.uuid4())
        self.fake = fake
        self.project = project
        self.cls = cls
        self.description = description
        self.resources = resources or {}
        self.location = location or 'none'
        self.plan = plan
        self.effect = effect
        self.rollback = rollback        # runs when the operation does not succeed
        self.progress = progress        # (op, fraction done) -> metadata while it runs
        self.requestor = requestor      # the client certificate that made it
        self.ws = None                  # the OpSession of a websocket operation
        self.metadata = dict(metadata or plan.metadata or {})
        self.may_cancel = plan.may_cancel
        self.created = _rfc3339()
        self.updated = self.created
        self.status = 'Running'
        self.status_code = 103
        self.err = ''
        self.started = fake.now()
        self.due = None if plan.hold else fake.now() + (fake.op_duration if plan.duration is None
                                                         else plan.duration)
        self.ended = None

    def finish(self, outcome, err=''):
        if self.status_code >= 200:
            return
        if outcome == 'success' and self.effect is not None:
            try:
                self.effect()
            except Exception as e:  # what Incus answers in err
                outcome, err = 'failure', str(e)
        if outcome != 'success' and self.rollback is not None:
            try:
                self.rollback()
            except Exception:
                pass
        if outcome == 'success':
            self.status, self.status_code = 'Success', 200
        elif outcome == 'cancelled':
            self.status, self.status_code = 'Cancelled', 401
            self.err = err
        else:
            self.status, self.status_code = 'Failure', 400
            self.err = err or 'Operation failed'
        # lab (7.0.2): the end leaves updated_at alone, only a change of the metadata moves it
        self.ended = self.fake.now()
        self.fake._op_event(self)

    def render(self, secrets=False):
        md = dict(self.metadata) if self.metadata else {}
        if self.progress is not None and self.status_code < 200 and self.due is not None:
            span = max(1e-9, self.due - self.started)
            md.update(self.progress(self, min(0.99, max(0.0, (self.fake.now() - self.started) / span))))
            self.updated = _rfc3339()
        if self.cls == 'websocket' and not secrets and not self.fake.leak_op_secrets:
            # operations.go: the secrets of the fds are in the create answer only
            for k in ('control', 'fs', 'criu', 'fds'):
                md.pop(k, None)
        return {'id': self.id, 'class': self.cls, 'description': self.description,
                'created_at': self.created, 'updated_at': self.updated, 'status': self.status,
                'status_code': self.status_code, 'resources': self.resources,
                'metadata': md,
                'may_cancel': self.may_cancel and self.status_code < 200, 'err': self.err,
                'location': self.location}


# ---------------------------------------------------------------------------
# HTTP side
# ---------------------------------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'incus-fake'
    sys_version = ''

    def log_message(self, *a):
        pass

    def setup(self):
        self.connection = self.request
        fake = self.server.fake
        fake._track(self.connection, True)
        self.connection.settimeout(fake.idle_timeout)
        self.tls = _TLSStream(self.connection, fake._tls_ctx)
        self.peer_fp = self.peer_pem = None
        try:
            self.tls.handshake()
            cert = self.tls.peer_cert()
            if cert is not None:
                self.peer_fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
                self.peer_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        except Exception:
            self.tls = None
        self.rfile = io.BufferedReader(_RawTLS(self.tls), 65536) if self.tls else io.BytesIO()
        self.wfile = _TLSWriter(self.tls)

    def handle(self):
        if self.tls is None:
            return
        try:
            super().handle()
        except (OSError, SSL.Error, _Closed, ValueError):
            pass

    def finish(self):
        self.server.fake._track(self.connection, False)
        try:
            self.connection.close()
        except OSError:
            pass

    def _serve(self):
        fake = self.server.fake
        # a port of listen_as answers as its member (the handler thread is this request's)
        fake._here.member = getattr(self.server, 'as_member', None)
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        path = unquote(url.path)
        if self.command == 'GET' and fake.is_ws_path(url.path) and is_upgrade(self.headers):
            call = Call('GET', path, url.path, query, b'', None, self.peer_fp, dict(self.headers.items()),
                        self.peer_pem)
            fake._log(call)
            fault = fake._fault_for(call)
            if fault is not None:
                return fake._apply_fault(self, fault)
            return fake.ws_serve(self, call)
        if fake.is_volume_import(self.command, url.path, self.headers):
            call = Call('POST', path, url.path, query, b'', None, self.peer_fp, dict(self.headers.items()),
                        self.peer_pem)
            fake._log(call)
            return fake.iso_import(self, call)
        if fake.is_backup_import(self.command, url.path, self.headers):
            call = Call('POST', path, url.path, query, b'', None, self.peer_fp, dict(self.headers.items()),
                        self.peer_pem)
            fake._log(call)
            return fake.backup_import(self, call)
        n = int(self.headers.get('Content-Length') or 0)
        if n > BODY_MAX:
            self.close_connection = True
        body = self.rfile.read(min(n, BODY_MAX)) if n else b''
        try:
            doc = json.loads(body) if body else None
        except ValueError:
            doc = None
        call = Call(self.command, unquote(url.path), url.path,
                    {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()},
                    body, doc, self.peer_fp, dict(self.headers.items()), self.peer_pem)
        fake._log(call)
        fault = fake._fault_for(call)
        if fault is not None and fault.kind == 'lost':
            if not fake.is_stream(call):
                fake._answer(call)      # it happens, the answer never comes
            return self._reset()
        if fault is not None:
            return fake._apply_fault(self, fault)
        if fake.is_stream(call):
            # a backup export or a direct backup: written as it is made, never held whole
            fake._tick()
            return fake.stream(self, call)
        status, headers, out = fake._answer(call)
        self._write(status, headers, out)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _serve

    def _write(self, status, headers, out):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header('Content-Length', str(len(out)))
        self.end_headers()
        if out:
            self.wfile.write(out)

    def _reset(self):
        try:
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
            self.connection.close()
        except OSError:
            pass
        self.close_connection = True


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def server_bind(self):
        # HTTPServer.server_bind asks DNS for the name of 127.0.0.1, which nobody needs
        import socketserver
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


# ---------------------------------------------------------------------------
# the fake
# ---------------------------------------------------------------------------

class IncusFake(XhmMixin, StoreMixin, WsMixin, OpsMixin):
    def __init__(self, server_name='incus1', clustered=True, version='7.0.1', cert=None,
                 api_extensions=None, expired_cert=False, without_extensions=()):
        self.server_name = server_name
        self.clustered = clustered
        self.version = version
        self.api_extensions = [e for e in (API_EXTENSIONS if api_extensions is None else api_extensions)
                               if e not in set(without_extensions)]
        self.cert_pem, self.key_pem = cert or make_server_cert(server_name, expired=expired_cert)
        self.fingerprint = fingerprint_of(self.cert_pem)
        self.host = '127.0.0.1'
        self.port = None
        self.clock = time.monotonic
        self.op_duration = 0.05
        self.op_linger = 5.0
        self.idle_timeout = 30.0
        self.ignore_body_certificate = False
        self.project_state_tagged = False       # True: the {limit, usage} of a release after 7.0.2
        self.standalone_members_error = (500, 'Node is not clustered')
        self.lock = threading.RLock()
        self.calls = []
        self.faults = []
        self.denied = {}            # project -> set of fingerprints (None = everybody)
        self.trusted = {}           # fp -> entry
        self.tokens = {}            # secret -> (op, request, expires_at)
        self.members = {}
        self.projects = {}
        self.profiles = {}          # (project, name) -> profile
        self.instances = {}         # (project, name) -> instance dict
        self.pools = {}
        self.networks = {}
        self.operations = {}
        self.op_plans = []
        self._create_plans = []
        self.server_config = {}     # the cluster keys of GET /1.0 that are set (incus config set)
        self._standalone_node = None
        self._self_member = None
        self._here = threading.local()      # the member a listen_as port answers as, per request
        self._member_servers = []
        self._t0 = self.clock()
        self._store_init()
        self._ws_init()
        self._ops_init()
        self._xhm_init()
        self._stop = threading.Event()
        self._conns = set()
        self._server = None
        self._thread = None
        self._tls_ctx = self._make_tls_ctx()
        self.add_project('default')
        self.add_pool('local')
        self.add_network('incusbr0')
        self.add_network('eth0', type='physical', managed=False)
        if clustered:
            self.add_member(server_name)

    # -- lifecycle -----------------------------------------------------------

    def _make_tls_ctx(self):
        ctx = SSL.Context(SSL.TLS_SERVER_METHOD)
        ctx.set_min_proto_version(SSL.TLS1_2_VERSION)
        ctx.use_certificate(x509.load_pem_x509_certificate(self.cert_pem.encode()))
        ctx.use_privatekey(serialization.load_pem_private_key(self.key_pem.encode(), None))
        ctx.set_verify(SSL.VERIFY_PEER, lambda *a: True)
        ctx.set_session_id(b'incus-fake')
        return ctx

    def start(self):
        self._server = _Server((self.host, 0), _Handler)
        self._server.fake = self
        self.port = self._server.server_address[1]
        for m in self.members.values():
            if not m.get('_url_set'):
                m['url'] = f'https://{self.host}:{self.port}'
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={'poll_interval': 0.05},
                                        daemon=True)
        self._thread.start()
        return self

    def listen_as(self, member):
        """A port of its own for `member` (MK Dec 2026, phase 3a): a request there is answered
        as that member (self_member), as a request to that member's own address is. The
        member's url names the port from now on. Returns the port."""
        srv = _Server((self.host, 0), _Handler)
        srv.fake, srv.as_member = self, member
        port = srv.server_address[1]
        with self.lock:
            self.members[member].update(url=f'https://{self.host}:{port}', _url_set=True)
            self._member_servers.append(srv)
        threading.Thread(target=srv.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True).start()
        return port

    def stop(self):
        self._stop.set()
        self._ws_stop()
        self._xhm_stop()
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        for srv in list(self._member_servers):
            srv.shutdown()
            srv.server_close()
        with self.lock:
            conns = list(self._conns)
        for c in conns:
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                c.close()
            except OSError:
                pass

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    @property
    def url(self):
        return f'https://{self.host}:{self.port}'

    def now(self):
        return self.clock()

    @property
    def self_member(self):
        """The member this server answers as: the one that gets a request (no forwarding). On
        a port of listen_as it is that member."""
        if not self.clustered:
            return 'none'
        return getattr(self._here, 'member', None) or self._self_member or self.server_name

    @self_member.setter
    def self_member(self, name):
        self._self_member = name

    def drop_extensions(self, *names):
        self.api_extensions = [e for e in self.api_extensions if e not in names]

    def replace_server_cert(self, cert=None):
        """A new server certificate from the next connection on (ACME, `incus cluster
        update-certificate`). Returns the new fingerprint."""
        self.cert_pem, self.key_pem = cert or make_server_cert(self.server_name)
        self.fingerprint = fingerprint_of(self.cert_pem)
        self._tls_ctx = self._make_tls_ctx()
        return self.fingerprint

    def _track(self, conn, add):
        with self.lock:
            (self._conns.add if add else self._conns.discard)(conn)

    # -- call log and faults -------------------------------------------------

    def _log(self, call):
        with self.lock:
            self.calls.append(call)

    def calls_to(self, path=None, method=None):
        with self.lock:
            return [c for c in self.calls if (path is None or c.path == path)
                    and (method is None or c.method == method.upper())]

    def clear_calls(self):
        with self.lock:
            self.calls.clear()

    def fail(self, path, kind='status', **kw):
        f = Fault(path=path, kind=kind, **kw)
        if kind == 'redirect' and 'status' not in kw:
            f.status = 302
        with self.lock:
            self.faults.append(f)
        return f

    def clear_faults(self):
        with self.lock:
            self.faults.clear()

    def deny_project(self, project, fingerprint=None):
        with self.lock:
            self.denied.setdefault(project, set()).add(fingerprint)

    def _fault_for(self, call):
        with self.lock:
            for f in self.faults:
                if f.matches(call) and (f.times is None or f.hits < f.times):
                    f.hits += 1
                    return f
        return None

    def _apply_fault(self, h, f):
        if f.kind == 'reset':
            return h._reset()
        if f.kind == 'timeout':
            self._stop.wait(f.delay)
            return h._reset()
        if f.kind == 'redirect':
            return h._write(f.status, {'Location': f.location, 'Content-Type': 'text/html'}, b'')
        if f.kind == 'garbage':
            return h._write(200, {'Content-Type': 'text/html'}, b'<html><body>gateway</body></html>')
        if f.kind == 'raw':
            status, headers, out = f.raw
            return h._write(status, headers, out)
        if f.kind == 'status':
            status, headers, out = _error(f.status, f.message)
            return h._write(status, headers, out)
        if f.kind == 'huge':
            head = b'{"type":"sync","status":"Success","status_code":200,"metadata":"'
            tail = b'"}'
            fill = max(0, f.size - len(head) - len(tail))
            h.send_response(200)
            h.send_header('Content-Type', 'application/json')
            if f.chunked:
                h.send_header('Transfer-Encoding', 'chunked')
            else:
                h.send_header('Content-Length', str(len(head) + fill + len(tail)))
            h.end_headers()
            try:
                parts = [head] + [b'x' * min(65536, fill - i) for i in range(0, fill, 65536)] + [tail]
                for p in parts:
                    if self._stop.is_set():
                        break
                    if f.chunked:
                        h.wfile.write(b'%x\r\n%s\r\n' % (len(p), p))
                    else:
                        h.wfile.write(p)
                if f.chunked:
                    h.wfile.write(b'0\r\n\r\n')
            except (OSError, SSL.Error):
                h.close_connection = True
            return
        if f.kind in ('slow', 'cut'):
            status, headers, out = _sync({'slow': 'y' * 64})
            h.send_response(status)
            for k, v in headers.items():
                h.send_header(k, v)
            h.send_header('Content-Length', str(len(out)))
            h.end_headers()
            if f.kind == 'cut':
                # a FIN, not a reset: a reset would drop what the client has not read yet
                h.wfile.write(out[:len(out) // 2])
                try:
                    h.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                h.close_connection = True
                return
            try:
                for i in range(0, len(out), max(1, f.chunk)):
                    if self._stop.wait(f.interval):
                        break
                    h.wfile.write(out[i:i + max(1, f.chunk)])
            except (OSError, SSL.Error):
                h.close_connection = True
            return
        raise ValueError(f'unknown fault kind {f.kind}')

    # -- seeding -------------------------------------------------------------

    def add_member(self, name, status='Online', message=None, url=None, roles=None, database=True,
                   architecture='x86_64', cpus=8, memory=32 * GIB, uptime=86400, load=(0.1, 0.2, 0.3),
                   failure_domain='default', groups=('default',), pools=None, internet=True, evacuated=False):
        status = 'Evacuated' if evacuated else status
        m = {'server_name': name, 'url': url or (f'https://{self.host}:{self.port}' if self.port else ''),
             'database': database, 'status': status,
             'message': message or {'Online': 'Fully operational', 'Evacuated': 'Unavailable due to maintenance'}.get(
                 status, 'No heartbeat'),
             'roles': list(roles if roles is not None else (['database-leader', 'database'] if not self.members
                                                           else ['database'])),
             'architecture': architecture, 'failure_domain': failure_domain, 'description': '',
             'config': {}, 'groups': list(groups), '_url_set': bool(url),
             '_cpus': cpus, '_memory': memory, '_uptime': uptime, '_load': list(load),
             '_pools': pools or {'local': (20 * GIB, 100 * GIB)}, '_internet': bool(internet)}
        with self.lock:
            self.members[name] = m
        return m

    def set_member(self, name, **fields):
        with self.lock:
            self.members[name].update(fields)
            return self.members[name]

    def add_project(self, name, config=None, description=''):
        p = {'name': name, 'description': description,
             'config': dict(config if config is not None else {
                 'features.images': 'true', 'features.profiles': 'true',
                 'features.storage.volumes': 'true', 'features.storage.buckets': 'true',
                 'features.networks': 'false', 'features.networks.zones': 'false'})}
        with self.lock:
            self.projects[name] = p
            self.add_profile('default', project=name)
        return p

    def add_profile(self, name, project='default', config=None, devices=None, description=''):
        prof = {'name': name, 'project': project, 'description': description or 'Default Incus profile',
                'config': dict(config or {}),
                'devices': dict(devices if devices is not None else {
                    'root': {'path': '/', 'pool': 'local', 'type': 'disk'},
                    'eth0': {'name': 'eth0', 'network': 'incusbr0', 'type': 'nic'}})}
        with self.lock:
            self.profiles[(project, name)] = prof
        return prof

    def add_instance(self, name, project='default', itype='container', status='Running', location=None,
                     config=None, devices=None, profiles=('default',), description='', load=None,
                     uuid_=None, os_info=True, agent=None):
        """agent: a VM's incus-agent runs (exec works); defaults to os_info."""
        if project not in self.projects:
            self.add_project(project)
        cfg = {'image.os': 'Debian', 'image.release': 'trixie', 'image.architecture': 'amd64',
               'volatile.base_image': hashlib.sha256(name.encode()).hexdigest(),
               'volatile.uuid': uuid_ or str(uuid.uuid4()),
               'volatile.last_state.power': 'RUNNING' if status == 'Running' else 'STOPPED'}
        cfg['volatile.uuid.generation'] = cfg['volatile.uuid']
        if itype == 'container':
            # an unprivileged container: its idmap keys may not be dropped by a PUT
            cfg.update({'volatile.idmap.base': '0', 'volatile.idmap.current': _IDMAP,
                        'volatile.idmap.next': _IDMAP, 'volatile.last_state.idmap': '[]'})
        cfg.update(config or {})
        if location is None:
            location = next(iter(self.members), 'none') if self.clustered else 'none'
        n = len(self.instances)
        inst = {'name': name, 'project': project, 'type': itype, 'status': status,
                'status_code': STATUS_CODES.get(status, 0), 'location': location,
                'architecture': 'x86_64', 'ephemeral': False, 'stateful': False,
                'profiles': list(profiles), 'config': cfg, 'devices': dict(devices or {}),
                'description': description, 'created_at': _rfc3339(), 'last_used_at': _rfc3339(),
                '_load': dict({'cpu': 0.25, 'memory': 256 << 20, 'rx': 1000.0, 'tx': 500.0,
                               'read': 2000.0, 'write': 1000.0, 'disk': 2 * GIB}, **(load or {})),
                '_t0': self.now(), '_ip': f'10.10.{(n // 250) % 250}.{n % 250 + 2}',
                '_os_info': os_info, '_actions': [], '_snapshots': {}, '_backups': {},
                '_agent': os_info if agent is None else bool(agent)}
        with self.lock:
            self.instances[(project, name)] = inst
        return inst

    def instance(self, name, project='default'):
        return self.instances[(project, name)]

    def rename_instance(self, name, new, project='default'):
        with self.lock:
            inst = self.instances.pop((project, name))
            inst['name'] = new
            self.instances[(project, new)] = inst
        self.lifecycle('instance-renamed', _inst_url(inst), project, new, context={'old_name': name},
                       caller_fp='cli', location=inst['location'])
        return inst

    def move_instance(self, name, new_project, project='default'):
        with self.lock:
            inst = self.instances.pop((project, name))
            inst['project'] = new_project
            self.instances[(new_project, name)] = inst
        return inst

    def copy_instance(self, name, new, project='default', new_project=None):
        src = self.instance(name, project)
        cfg = {k: v for k, v in src['config'].items() if not k.startswith('volatile.')}
        return self.add_instance(new, project=new_project or project, itype=src['type'], status='Stopped',
                                 location=src['location'], config=cfg, devices=src['devices'],
                                 profiles=src['profiles'], agent=src['_agent'])

    def add_snapshot(self, name, snap, project='default', stateful=False, expires_at=None):
        """A snapshot as `incus snapshot create` makes it behind PegaProx's back."""
        inst = self.instance(name, project)
        with self.lock:
            inst['_snapshots'][snap] = self._snapshot_of(inst, snap, stateful, expires_at)
        self.lifecycle('instance-snapshot-created', _inst_url(inst, 'snapshots', snap), project, f'{name}/{snap}',
                       caller_fp='cli', location=inst['location'])
        return inst['_snapshots'][snap]

    def delete_instance(self, name, project='default'):
        with self.lock:
            inst = self.instances.pop((project, name))
        self.lifecycle('instance-deleted', _inst_url(inst), project, name, caller_fp='cli', location=inst['location'])
        return inst

    def seed_scale(self, members=200, instances=10000, projects=('default', 'tenant-a'), dup_every=10):
        """`members` members and `instances` instances spread over them and `projects`;
        every dup_every-th name exists in the second project as well."""
        for p in projects:
            if p not in self.projects:
                self.add_project(p)
        names = [self.server_name] + [f'node{i:03d}' for i in range(1, members)]
        for n in names:
            if n not in self.members:
                self.add_member(n)
        i = 0
        k = 0
        while i < instances:
            name = f'ct{k:05d}'
            loc = names[k % len(names)]
            self.add_instance(name, project=projects[0], itype='container' if k % 3 else 'virtual-machine',
                              status='Running' if k % 4 else 'Stopped', location=loc)
            i += 1
            if len(projects) > 1 and dup_every and k % dup_every == 0 and i < instances:
                self.add_instance(name, project=projects[1], location=names[(k + 1) % len(names)])
                i += 1
            k += 1

    # -- trust ---------------------------------------------------------------

    def trust(self, cert_pem, name='pegaprox', restricted=False, projects=(), type='client'):
        cert_pem = _norm_pem(cert_pem)
        fp = fingerprint_of(cert_pem)
        with self.lock:
            self.trusted[fp] = {'name': name, 'type': type, 'restricted': bool(restricted),
                                'projects': list(projects), 'certificate': cert_pem,
                                'fingerprint': fp, 'description': ''}
        return fp

    def untrust(self, fp):
        with self.lock:
            self.trusted.pop(fp, None)

    def issue_token(self, name='pegaprox', restricted=False, projects=(), expires_at=None, expired=False,
                    addresses=None):
        secret = _secrets.token_hex(32)
        if expired:
            expires_at = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=1)
        request = {'name': name, 'type': 'client', 'restricted': bool(restricted), 'projects': list(projects),
                   'certificate': '', 'description': '', 'trust_token': '', 'token': True}
        addrs = list(addresses or [f'{self.host}:{self.port}'])
        meta = {'secret': secret, 'fingerprint': self.fingerprint, 'addresses': addrs, 'request': request}
        if expires_at is not None:
            meta['expiresAt'] = _rfc3339(expires_at)
        op = _Op(self, 'default', 'Generating a certificate add token', {}, self.server_name,
                 OpPlan(hold=True, may_cancel=True), None, cls='token', metadata=meta)
        with self.lock:
            self.operations[op.id] = op
            self.tokens[secret] = (op, request, expires_at)
        self.issued_secrets.append(secret)
        token = {'client_name': name, 'fingerprint': self.fingerprint, 'addresses': addrs, 'secret': secret,
                 'expires_at': _rfc3339(expires_at) if expires_at else '0001-01-01T00:00:00Z'}
        return base64.b64encode(json.dumps(token).encode()).decode()

    # -- operations ----------------------------------------------------------

    def plan_operation(self, outcome='success', err='', duration=None, may_cancel=False, hold=False,
                       metadata=None):
        plan = OpPlan(outcome, err, duration, may_cancel, hold, metadata)
        with self.lock:
            self.op_plans.append(plan)
        return plan

    def _new_op(self, project, description, resources, location, effect, may_cancel=False, cls='task',
                hold=False, requestor=None, emit=True, progress=None, duration=None, rollback=None,
                plans=None):
        with self.lock:
            queue = self.op_plans if plans is None else plans
            if cls == 'task' and queue:
                plan = queue.pop(0)
                if plan.duration is None and duration is not None:
                    plan.duration = duration
            else:
                plan = OpPlan(may_cancel=may_cancel, hold=hold, duration=duration)
            op = _Op(self, project, description, resources, location, plan, effect, cls=cls, rollback=rollback,
                     progress=progress, requestor=requestor)
            self.operations[op.id] = op
        if emit:
            self._op_event(op, ('Pending', 105))
            self._op_event(op)
        self._tick()
        return op

    def finish_operation(self, op_id, outcome='success', err=''):
        with self.lock:
            op = self.operations[op_id]
        if op.ws is not None:
            return op.ws.end(outcome, err)
        with self.lock:
            op.finish(outcome, err)

    def fail_next_create(self, err='Failed creating instance from image: the fake was told to fail'):
        """The next POST /1.0/instances gets its 202, its operation fails with err and the
        instance goes again (Incus reverts the record)."""
        with self.lock:
            self._create_plans.append(OpPlan(outcome='failure', err=err))

    def settle(self, timeout=5.0):
        """Wait until no operation that is not held runs any more."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            self._tick()
            with self.lock:
                busy = [o for o in self.operations.values() if o.status_code < 200 and o.due is not None]
            if not busy:
                return True
            time.sleep(0.01)
        return False

    def _tick(self):
        now = self.now()
        with self.lock:
            for op in list(self.operations.values()):
                if op.status_code < 200 and op.due is not None and now >= op.due:
                    op.finish(op.plan.outcome, op.plan.err)
                if op.ended is not None and now - op.ended > self.op_linger:
                    self.operations.pop(op.id, None)
        self._cluster_tasks()       # healing and rebalance, when due (phase 3b)

    # -- answers -------------------------------------------------------------

    def _answer(self, call):
        self._tick()
        try:
            return self._route(call)
        except _Reply as r:
            return _error(r.status, r.message)
        except Exception as e:
            # a slip of the fake is a 500 that says so, not a connection that hangs
            return _error(500, f'the fake failed: {e!r}')

    def _caller(self, call):
        with self.lock:
            return self.trusted.get(call.fingerprint) if call.fingerprint else None

    def _need_trust(self, call):
        c = self._caller(call)
        if c is None:
            raise _Reply(403, 'not authorized')
        return c

    def _project(self, call, caller):
        if call.query.get('all-projects') in ('true', '1'):
            if caller['restricted']:
                raise _Reply(403, 'Certificate is restricted')
            return None
        p = call.query.get('project') or 'default'
        self._check_project(p, caller)
        return p

    def _check_project(self, p, caller):
        if p not in self.projects:
            raise _Reply(404, 'Project not found')
        denied = self.denied.get(p, set())
        if None in denied or caller['fingerprint'] in denied or (caller['restricted']
                                                                  and p not in caller['projects']):
            raise _Reply(403, f'User does not have permission for project "{p}"')

    def _list_scope(self, call, caller, inherit=False):
        """(asked, seen) of a list, as GetPermissionChecker filters it (MK Dec 2026, phase 3b):
        asked is the project of ?project= (None for all-projects), seen the projects whose
        objects the caller gets. A restricted certificate gets nothing of a project not its
        own (200, no 403: the lab, 24.12.2026) and of all-projects its own only, with default
        for what a project inherits (inherit: images, profiles, volumes)."""
        if call.query.get('all-projects') in ('true', '1'):
            if not caller['restricted']:
                return None, set(self.projects)
            own = set(caller['projects']) | ({'default'} if inherit else set())
            return None, {p for p in self.projects if p in own}
        p = call.query.get('project') or 'default'
        if p not in self.projects:
            raise _Reply(404, 'Project not found')
        denied = self.denied.get(p, set())
        if None in denied or caller['fingerprint'] in denied:
            raise _Reply(403, f'User does not have permission for project "{p}"')
        if caller['restricted'] and p not in caller['projects']:
            return p, set()
        return p, {p}

    def _route(self, call):
        m, path = call.method, call.raw_path
        segs = [unquote(s) for s in path.split('/')[1:]] if path != '/' else []
        if path == '/':
            if m != 'GET':
                raise _Reply(405, 'method not allowed')
            return _sync(['/1.0'])
        if not segs or segs[0] != '1.0':
            raise _Reply(404, 'not found')
        rest = segs[1:]
        if not rest:
            if m == 'GET':
                return self._server_info(call)
            if m in ('PUT', 'PATCH'):
                return self._server_put(call)
            raise _Reply(405, 'method not allowed')
        head = rest[0]
        if head == 'certificates':
            return self._certificates(call, rest[1:])
        caller = self._need_trust(call)
        if head == 'events' and len(rest) == 1:
            # gorilla answers a GET without upgrade itself, in plain text
            return 400, {'Content-Type': 'text/plain; charset=utf-8'}, b'Bad Request\n'
        handler = {'projects': self._projects, 'cluster': self._cluster, 'instances': self._instances,
                   'operations': self._operations, 'metrics': self._metrics, 'resources': self._resources,
                   'storage-pools': self._pools, 'networks': self._networks,
                   'profiles': self._profiles, 'images': self._images}.get(head)
        if handler is None:
            raise _Reply(404, 'not found')
        return handler(call, caller, rest[1:])

    # -- the server config (GET/PUT/PATCH /1.0, MK Dec 2026 - phase 3b) -----------------------

    def _node_config(self, member=None):
        """The member keys of `member` (the one asked): its address, as Incus has it."""
        m = self.members.get(member or self.self_member) if self.clustered else None
        if m is None:
            return dict(self._standalone_node or {'core.https_address': f'{self.host}:{self.port}'})
        if '_node' not in m:
            addr = (m.get('url') or '').split('://', 1)[-1] or f'{self.host}:{self.port}'
            m['_node'] = {'core.https_address': addr, 'cluster.https_address': addr}
        return dict(m['_node'])

    def server_value(self, key):
        """A cluster key as Incus reads it: what is set, else its default."""
        with self.lock:
            return self.server_config.get(key, SERVER_DEFAULTS.get(key, ''))

    def server_etag(self, target=None):
        """daemonConfigETag: the cluster keys (clustered, no target), else the whole render."""
        with self.lock:
            doc = dict(self.server_config) if self.clustered and not target else dict(
                self.server_config, **self._node_config(target))
        return hashlib.sha256((_go_json(doc) + '\n').encode()).hexdigest()

    def _server_put(self, call):
        """PUT (replace) and PATCH (merge) of /1.0: api10Put, doAPI10Update."""
        caller = self._need_trust(call)
        if caller['restricted']:
            raise _Reply(403, 'Certificate is restricted')
        target = call.query.get('target') or None
        if target and target not in self.members:
            raise _Reply(404, 'Cluster member not found')
        if call.body and not isinstance(call.json, dict):
            raise _Reply(400, 'invalid character in the JSON body')
        body = _body(call)
        patch = call.method == 'PATCH'
        match = (call.headers.get('If-Match') or '').strip('"')
        current = self.server_etag(target)
        if match and match != current:
            raise _Reply(412, f'ETag doesn\'t match: {current} vs {match}')
        if not isinstance(body.get('config'), dict):
            if patch:
                return _sync({})
            body['config'] = {}
        sent = {str(k): v for k, v in body['config'].items()}
        with self.lock:
            node_now = self._node_config(target)
            node_new = dict(node_now) if patch else {}
            for k in NODE_KEYS:
                if k in sent:
                    value = sent.pop(k)
                    if value in ('', None):
                        node_new.pop(k, None)
                    else:
                        node_new[k] = str(value)
            if self.clustered and node_new.get('cluster.https_address', '') != node_now.get('cluster.https_address', ''):
                raise _Reply(500, 'Changing cluster.https_address is currently not supported')
            new, problems = (dict(self.server_config) if patch else {}), []
            for k, value in sorted(sent.items()):
                if not isinstance(value, str):
                    problems.append((k, None, f'invalid type {type(value).__name__}'))
                    continue
                spec = ('string', None) if k.startswith('user.') else SERVER_KEYS.get(k)
                if spec is None:
                    problems.append((k, value, 'unknown key'))
                    continue
                if value == '':
                    new.pop(k, None)        # unset: the default takes over
                    continue
                problem = _value_problem(spec, value)
                if problem:
                    problems.append((k, value, problem))
                    continue
                new[k] = value
            if problems:
                k, value, why = problems[0]
                text = f"cannot set '{k}'" + (f" to '{value}'" if value is not None else '') + f': {why}'
                if len(problems) > 1:
                    text += f' (and {len(problems) - 1} more errors)'
                raise _Reply(400, text)
            self.server_config = new
            if self.clustered:
                self.members[target or self.self_member]['_node'] = node_new
            else:
                self._standalone_node = node_new
        self.lifecycle('config-updated', '/1.0', caller_fp=call.fingerprint)
        return _sync({})

    def _server_info(self, call):
        caller = self._caller(call)
        if caller is None:
            return _sync({'api_extensions': None, 'api_status': 'stable', 'api_version': '1.0',
                          'auth': 'untrusted', 'public': False, 'auth_methods': ['tls'], 'config': {}})
        target = call.query.get('target') or None
        if target and self.clustered and target not in self.members:
            raise _Reply(404, 'Cluster member not found')
        headers = None
        if caller['restricted']:
            config = {}         # CanViewSensitive: no config and no ETag
        else:
            with self.lock:
                config = dict(self.server_config, **self._node_config(target))
            headers = {'ETag': f'"{self.server_etag(target)}"'}
        return _sync({
            'api_extensions': list(self.api_extensions), 'api_status': 'stable', 'api_version': '1.0',
            'auth': 'trusted', 'public': False, 'auth_methods': ['tls'],
            'auth_user_name': call.fingerprint, 'auth_user_method': 'tls',
            'config': config,
            'environment': {
                'addresses': [f'{self.host}:{self.port}'], 'architectures': ['x86_64', 'i686'],
                'certificate': self.cert_pem, 'certificate_fingerprint': self.fingerprint,
                'driver': 'lxc | qemu', 'driver_version': '6.0.5 | 10.0.2', 'firewall': 'nftables',
                'kernel': 'Linux', 'kernel_architecture': 'x86_64', 'kernel_version': '6.12.41',
                'os_name': 'Debian GNU/Linux', 'os_version': '13', 'project': 'default',
                'server': 'incus', 'server_clustered': self.clustered, 'server_event_mode': 'full-mesh',
                'server_name': self.server_name, 'server_pid': 4242, 'server_version': self.version,
                'server_lts': True, 'storage': 'btrfs', 'storage_version': '6.14',
                'storage_supported_drivers': [{'Name': 'btrfs', 'Version': '6.14', 'Remote': False},
                                              {'Name': 'dir', 'Version': '1', 'Remote': False}]}},
            headers=headers)

    # certificates ------------------------------------------------------------

    def _certificates(self, call, rest):
        caller = self._caller(call)
        if not rest:
            if call.method == 'GET':
                self._need_trust(call)
                with self.lock:
                    entries = [dict(e) for e in self.trusted.values()]
                if _recursion(call) == 0:
                    return _sync([f'/1.0/certificates/{e["fingerprint"]}' for e in entries])
                return _sync(entries)
            if call.method == 'POST':
                return self._cert_add(call, caller)
            raise _Reply(405, 'method not allowed')
        fp = self._cert_lookup(rest[0], caller)
        if call.method == 'GET':
            self._need_trust(call)
            with self.lock:
                return _sync(dict(self.trusted[fp]))
        if call.method in ('PUT', 'PATCH'):
            self._need_trust(call)
            return self._cert_update(call, caller, fp)
        if call.method == 'DELETE':
            self._need_trust(call)
            if caller['restricted']:
                raise _Reply(403, 'Certificate is restricted')
            self.untrust(fp)
            return _sync(None)
        raise _Reply(405, 'method not allowed')

    def _cert_lookup(self, prefix, caller):
        if caller is None:
            raise _Reply(403, 'not authorized')
        with self.lock:
            hits = [fp for fp in self.trusted if fp.startswith(prefix.lower())]
        if not hits or not prefix:
            raise _Reply(404, 'Certificate not found')
        if len(hits) > 1:
            raise _Reply(400, 'More than one certificate matches')
        return hits[0]

    def _cert_from(self, text):
        text = str(text or '')
        try:
            if '-----BEGIN CERTIFICATE-----' in text:
                cert = x509.load_pem_x509_certificate(text.encode())
            else:
                cert = x509.load_der_x509_certificate(base64.b64decode(text))
        except Exception as e:
            raise _Reply(400, f'Invalid certificate material: {e}')
        now = datetime.datetime.now(datetime.timezone.utc)
        start = getattr(cert, 'not_valid_before_utc', None) or cert.not_valid_before.replace(
            tzinfo=datetime.timezone.utc)
        end = getattr(cert, 'not_valid_after_utc', None) or cert.not_valid_after.replace(
            tzinfo=datetime.timezone.utc)
        if now < start:
            raise _Reply(400, "The provided certificate isn't valid yet")
        if now > end:
            raise _Reply(400, 'The provided certificate is expired')
        return cert.public_bytes(serialization.Encoding.PEM).decode()

    def _cert_add(self, call, caller):
        body = call.json if isinstance(call.json, dict) else {}
        if caller is not None and not caller['restricted']:
            if body.get('token'):
                token = self.issue_token(body.get('name') or 'client', bool(body.get('restricted')),
                                         body.get('projects') or ())
                secret = json.loads(base64.b64decode(token))['secret']
                return _async(self.tokens[secret][0])
            pem = self._cert_from(body['certificate']) if body.get('certificate') else call.peer_pem
            if not pem:
                raise _Reply(400, 'No client certificate provided')
            return self._cert_store(pem, body.get('name'), bool(body.get('restricted')),
                                    body.get('projects') or [])
        if body.get('token'):
            raise _Reply(403, 'not authorized')
        raw = body.get('trust_token') or ''
        if not raw:
            raise _Reply(403, 'not authorized')
        try:
            tok = json.loads(base64.b64decode(raw))
            secret = tok['secret']
        except Exception:
            raise _Reply(403, 'not authorized')
        with self.lock:
            found = self.tokens.get(secret)
            if found is None or found[0].status_code != 103:
                raise _Reply(403, 'No matching certificate add operation found')
            op, request, expires_at = found
            op.finish('cancelled')
        if expires_at is not None and datetime.datetime.now(datetime.timezone.utc) >= expires_at:
            raise _Reply(500, 'Failed during search for certificate add token operation: Token has expired')
        if body.get('certificate') and not self.ignore_body_certificate:
            pem = self._cert_from(body['certificate'])
        else:
            pem = call.peer_pem
        if not pem:
            raise _Reply(400, 'No client certificate provided')
        return self._cert_store(pem, request['name'], request['restricted'], request['projects'])

    def _cert_store(self, pem, name, restricted, projects):
        self._cert_from(pem)
        fp = fingerprint_of(pem)
        with self.lock:
            if fp in self.trusted:
                raise _Reply(409, 'Certificate already in trust store')
        if not name:
            cn = x509.load_pem_x509_certificate(pem.encode()).subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            name = cn[0].value if cn else '127.0.0.1'
        self.trust(pem, name=name, restricted=restricted, projects=projects)
        return _sync(None, status=201, headers={'Location': f'/1.0/certificates/{fp}'})

    def _cert_update(self, call, caller, fp):
        body = call.json if isinstance(call.json, dict) else {}
        with self.lock:
            cur = dict(self.trusted[fp])
        new = dict(cur) if call.method == 'PATCH' else {'name': '', 'type': 'client', 'restricted': False,
                                                         'projects': [], 'certificate': '',
                                                         'description': ''}
        new.update({k: v for k, v in body.items() if k in ('name', 'type', 'restricted', 'projects',
                                                           'certificate', 'description')})
        if caller['restricted']:
            if call.fingerprint != fp:
                raise _Reply(403, 'Certificate cannot be changed')
            if (new['name'] != cur['name'] or bool(new['restricted']) != cur['restricted']
                    or list(new['projects'] or []) != cur['projects']):
                raise _Reply(403, 'Only the certificate can be changed')
        pem = cur['certificate']
        if new.get('certificate') and _norm_pem(new['certificate']) != cur['certificate']:
            if '-----BEGIN CERTIFICATE-----' not in str(new['certificate']):
                raise _Reply(400, 'Invalid PEM encoded certificate')
            pem = self._cert_from(new['certificate'])
        with self.lock:
            self.trusted.pop(fp, None)
        self.trust(pem, name=new['name'], restricted=new['restricted'], projects=new['projects'] or [],
                   type=new.get('type') or 'client')
        return _sync(None)

    # projects, cluster ---------------------------------------------------------

    def _projects(self, call, caller, rest):
        if call.method != 'GET':
            if caller['restricted']:
                raise _Reply(403, 'Certificate is restricted')
            raise _Reply(405, 'the fake does not speak project writes (phase 4)')
        with self.lock:
            names = [p for p in self.projects if not caller['restricted'] or p in caller['projects']]
            if rest:
                if rest[0] not in names:
                    raise _Reply(404 if rest[0] not in self.projects else 403,
                                 'Project not found' if rest[0] not in self.projects
                                 else f'User does not have permission for project "{rest[0]}"')
                if rest[1:] == ['state']:
                    try:
                        state = self.project_state(rest[0])
                        if not self.project_state_tagged:
                            state = {k: {'Limit': v['limit'], 'Usage': v['usage']} for k, v in state.items()}
                        return _sync({'resources': state})
                    except ValueError as e:
                        raise _Reply(500, str(e))
                if len(rest) > 1:
                    raise _Reply(404, 'not found')
                return _sync(self._project_json(rest[0]))
            if _recursion(call) == 0:
                return _sync([f'/1.0/projects/{quote(p, safe="")}' for p in names])
            return _sync([self._project_json(p) for p in names])

    def _project_json(self, name):
        p = dict(self.projects[name])
        q = '' if name == 'default' else f'?project={quote(name, safe="")}'
        used = [_inst_url(i) for i in self.instances.values() if i['project'] == name]
        used += [f'/1.0/images/{fp}{q}' for (proj, fp) in self.images if proj == name]
        used += [f'/1.0/storage-pools/{v["_pool"]}/volumes/custom/{quote(v["name"], safe="")}{q}'
                 for v in self.volumes.values() if v['project'] == name]
        used += [f'/1.0/profiles/{quote(pn, safe="")}{q}' for (proj, pn) in self.profiles if proj == name]
        p['used_by'] = used
        return p

    # -- project limits (MK Dec 2026 - phase 3b; project/permissions.go and state.go) ---------

    def _instance_limit(self, inst, key, cfg, devs, skip_unset):
        """getInstanceLimits for one key: the value, None when skipped; ValueError with
        Incus' text when the key is missing and not skipped."""
        name, project = inst['name'], inst['project']
        if key == 'limits.disk' or key.startswith(LIMIT_DISK_POOL):
            pool = key[len(LIMIT_DISK_POOL):] if key.startswith(LIMIT_DISK_POOL) else ''
            root = next((d for d in devs.values() if d.get('type') == 'disk' and d.get('path') == '/'), None)
            if root is None:
                raise ValueError(f'Failed getting root disk device for instance "{name}" in project "{project}": '
                                 f'No root device could be found')
            if pool and root.get('pool') != pool:
                return None
            if not root.get('size'):
                if skip_unset:
                    return None
                raise ValueError(f'Instance "{name}" in project "{project}" has no "size" config set on the root '
                                 f'device either directly or via a profile')
            total = _bytes(root['size'])
            if inst['type'] == 'virtual-machine':
                total += _bytes(root.get('size.state') or VM_STATE_DEFAULT)
            return total
        if key == 'limits.processes' and inst['type'] == 'virtual-machine':
            return None
        value = cfg.get(key) or ''
        if not value:
            if skip_unset:
                return None
            raise ValueError(f'Instance "{name}" in project "{project}" has no "{key}" config, either directly or '
                             f'via a profile')
        try:
            return _limit_value(key, value, strict=True)
        except ValueError:
            if skip_unset:
                return None
            raise ValueError(f'Failed parsing "{key}" for instance "{name}" in project "{project}"')

    def target_refusal(self, caller, project, target):
        """CheckClusterTargetRestriction: (403, text) for a ?target a restricted certificate
        sends into a project that blocks it, None otherwise."""
        cfg = (self.projects.get(project) or {}).get('config') or {}
        if target and caller is not None and caller['restricted'] and is_true(cfg.get('restricted')) \
                and cfg.get('restricted.cluster.target', 'block') == 'block':
            return 403, "This project doesn't allow cluster member targeting"
        return None

    def _project_totals(self, project, keys, instances, volumes, skip_unset):
        totals = {k: 0 for k in keys}
        for k in keys:
            if k == 'limits.disk' or k.startswith(LIMIT_DISK_POOL):
                pool = k[len(LIMIT_DISK_POOL):] if k.startswith(LIMIT_DISK_POOL) else ''
                for v in volumes:
                    if pool and v['_pool'] != pool:
                        continue
                    if not (v.get('config') or {}).get('size'):
                        if skip_unset:
                            continue
                        raise ValueError(f'Custom volume "{v["name"]}" in project "{project}" has no "size" config set')
                    totals[k] += _bytes(v['config']['size'])
        for inst in instances:
            cfg, devs = self._expanded(inst)
            for k in keys:
                got = self._instance_limit(inst, k, cfg, devs, skip_unset)
                if got is not None:
                    totals[k] += got
        return totals

    def _limit_problem(self, project, what='instance creation', new=None, update=None, volume=None):
        """The text Incus refuses a write with for the limits of `project`, None when it
        passes. new: the instance being created (counted first); update: the instance as it
        would be; volume: a custom volume being created."""
        cfg = self.projects[project]['config']
        if not any(k.startswith('limits.') for k in cfg) and not is_true(cfg.get('restricted')):
            return None
        instances = [i for i in self.instances.values() if i['project'] == project
                     and not (update is not None and i is update.get('_of'))]
        volumes = [v for v in self.volumes.values() if v['project'] == project]
        if new is not None:
            key = 'limits.containers' if new['type'] == 'container' else 'limits.virtual-machines'
            if key in cfg:
                if not re.match(r'^\d+$', cfg[key]):
                    return f'Unexpected "{key}" value: "{cfg[key]}"'
                if sum(1 for i in instances if i['type'] == new['type']) >= int(cfg[key]):
                    return f'Reached maximum number of instances of type "{new["type"]}" in project "{project}"'
            if 'limits.instances' in cfg and len(instances) >= _int(cfg['limits.instances'], 0):
                return f'Reached maximum number of instances in project "{project}"'
            instances.append(new)
        if update is not None:
            instances.append(update)
        if volume is not None:
            volumes.append(volume)
        keys = [k for k in cfg if k in AGGREGATE_LIMITS or k.startswith(LIMIT_DISK_POOL)]
        if not keys:
            return None
        try:
            totals = self._project_totals(project, keys, instances, volumes, skip_unset=False)
        except ValueError as e:
            return f'Failed checking if {what} allowed: Failed getting usage of project entities: {e}'
        for k in sorted(keys):
            if totals[k] > _limit_value('limits.disk' if k.startswith(LIMIT_DISK_POOL) else k, cfg[k]):
                return f'Failed checking if {what} allowed: Reached maximum aggregate value "{cfg[k]}" for "{k}" ' \
                       f'in project "{project}"'
        return None

    def project_state(self, name):
        """GET /1.0/projects/<name>/state resources (GetCurrentAllocations)."""
        with self.lock:
            cfg = self.projects[name]['config']
            instances = [i for i in self.instances.values() if i['project'] == name]
            volumes = [v for v in self.volumes.values() if v['project'] == name]
            pools = [k for k in cfg if k.startswith(LIMIT_DISK_POOL)]
            keys = list(AGGREGATE_LIMITS) + pools
            totals = self._project_totals(name, keys, instances, volumes, skip_unset=True)

            def limit(key, parse_as=None):
                return _limit_value(parse_as or key, cfg[key]) if cfg.get(key) else -1
            out = {k.split('.', 1)[1]: {'limit': limit(k), 'usage': totals[k]} for k in AGGREGATE_LIMITS}
            for k in pools:
                if limit(k, 'limits.disk') > 0:
                    out['disk.' + k[len(LIMIT_DISK_POOL):]] = {'limit': limit(k, 'limits.disk'), 'usage': totals[k]}
            out['instances'] = {'limit': _int(cfg.get('limits.instances'), -1), 'usage': len(instances)}
            for itype, key in (('container', 'limits.containers'), ('virtual-machine', 'limits.virtual-machines')):
                out[key.split('.', 1)[1]] = {'limit': _int(cfg.get(key), -1),
                                             'usage': sum(1 for i in instances if i['type'] == itype)}
            nets = [n for n in self.networks.values() if n['managed'] and n['status'] == 'Created'] \
                if name == 'default' else []
            out['networks'] = {'limit': _int(cfg.get('limits.networks'), -1), 'usage': len(nets)}
            return out

    def _cluster(self, call, caller, rest):
        if call.method == 'POST' and len(rest) == 3 and rest[0] == 'members' and rest[2] == 'state':
            return self._member_state_post(call, caller, rest[1])
        if call.method != 'GET':
            raise _Reply(405, 'method not allowed')
        if not rest:
            return _sync({'server_name': self.server_name if self.clustered else '',
                          'enabled': self.clustered, 'member_config': []})
        if rest[0] != 'members':
            raise _Reply(404, 'not found')
        if not self.clustered and not (len(rest) == 3 and rest[2] == 'state' and rest[1] == 'none'):
            raise _Reply(*self.standalone_members_error)
        with self.lock:
            if len(rest) == 1:
                if _recursion(call) == 0:
                    return _sync([f'/1.0/cluster/members/{quote(n, safe="")}' for n in self.members])
                return _sync([_public(m) for m in self.members.values()])
            if not self.clustered:
                return _sync(self._member_state(None))
            m = self.members.get(rest[1])
            if m is None:
                raise _Reply(404, 'Cluster member not found')
            if len(rest) == 2:
                return _sync(_public(m))
            if rest[2] == 'state' and len(rest) == 3:
                if self._is_down(m):
                    # MK Dec 2026 - seen on Incus 7.0.2: a member without heartbeat, Offline or healed
                    # (Evacuated) while it is still down
                    raise _Reply(503, f'Cluster member "{m["server_name"]}" is offline')
                return _sync(self._member_state(m))
        raise _Reply(404, 'not found')

    def _member_state(self, m):
        m = m or {'_cpus': 8, '_memory': 32 * GIB, '_uptime': 86400, '_load': [0.1, 0.2, 0.3],
                  '_pools': {'local': (20 * GIB, 100 * GIB)}}
        name = m.get('server_name', 'none')
        used = sum(i['_load']['memory'] for i in self.instances.values()
                   if i['status'] == 'Running' and i['location'] in (name, 'none'))
        total = m['_memory']
        uptime = int(self.now() - m['_boot_at']) if m.get('_boot_at') is not None else m['_uptime']
        return {'sysinfo': {'uptime': uptime, 'load_averages': list(m['_load']), 'total_ram': total,
                            'free_ram': max(0, total - used - GIB), 'shared_ram': 64 << 20,
                            'buffered_ram': 256 << 20, 'total_swap': 2 * GIB, 'free_swap': 2 * GIB,
                            'processes': 300 + len(self.instances)},
                'storage_pools': {p: {'space': {'used': u, 'total': t}, 'inodes': {'used': 1000, 'total': 0}}
                                  for p, (u, t) in m['_pools'].items()}}

    # instances -----------------------------------------------------------------

    def _instances(self, call, caller, rest):
        if not rest:
            if call.method == 'POST':
                project = self._project(call, caller)
                if project is None:
                    raise _Reply(400, 'all-projects is only for listing')
                return self._create(call, caller, project)
            if call.method != 'GET':
                raise _Reply(405, 'method not allowed')
            _, seen = self._list_scope(call, caller)
            with self.lock:
                rows = [i for i in self.instances.values() if i['project'] in seen]
                rec = _recursion(call)
                if rec == 0:
                    return _sync([_inst_url(i) for i in rows])
                return _sync([self._inst_json(i, rec) if not self._on_offline_member(i) else _unavailable(i)
                              for i in rows])
        project = self._project(call, caller)
        if project is None:
            raise _Reply(400, 'all-projects is only for listing')
        name = rest[0]
        with self.lock:
            inst = self.instances.get((project, name))
        if inst is None:
            raise _Reply(404, 'Instance not found')
        sub = rest[1:]
        if not sub:
            return self._instance(call, inst)
        if sub == ['state']:
            if call.method == 'GET':
                with self.lock:
                    return _sync(self._state(inst))
            if call.method == 'PUT':
                return self._state_put(call, inst)
        if sub[0] == 'snapshots':
            self._reachable(inst, call)
            return self._snapshots(call, caller, inst, sub[1:])
        if sub[0] == 'backups':
            self._reachable(inst, call)
            return self._backups(call, caller, inst, sub[1:])
        if sub == ['console'] and call.method == 'POST':
            self._reachable(inst, call)
            return self._console_post(call, caller, inst)
        if sub == ['exec'] and call.method == 'POST':
            self._reachable(inst, call)
            return self._exec_post(call, caller, inst)
        raise _Reply(404, 'not found')

    def _reachable(self, inst, call=None):
        # a write goes to the member of the instance
        if self._on_offline_member(inst):
            raise _Reply(500, f'Failed to connect to cluster member "{inst["location"]}"')

    def _on_offline_member(self, inst):
        m = self.members.get(inst['location'])
        return self.clustered and self._is_down(m)

    def _instance(self, call, inst):
        if call.method == 'GET':
            # recursion=1 is the instance with its state (RenderFull in Incus)
            with self.lock:
                return _sync(self._inst_json(inst, 2 if _recursion(call) else 1),
                             headers={'ETag': f'"{_etag(inst)}"'})
        body = call.json if isinstance(call.json, dict) else {}
        if call.method in ('PUT', 'PATCH'):
            self._reachable(inst, call)
            if call.json is not None and not isinstance(call.json, dict):
                raise _Reply(400, 'json: cannot unmarshal into Go value of type api.InstancePut')
            if any(v is None for v in (body.get('devices') or {}).values()):
                raise _Reply(400, 'type <nil> is not supported in *api.DevicesMap')
            if call.method == 'PATCH' and body.get('restore'):
                raise _Reply(400, "Can't call PATCH in restore mode")
            match = (call.headers.get('If-Match') or '').strip('"')
            if match and match != _etag(inst):
                raise _Reply(412, f'ETag doesn\'t match: {_etag(inst)} vs {match}')
            if call.method == 'PATCH':
                with self.lock:
                    new = _patched(inst, body)
                    problem = self._update_problem(inst, new)
                    if problem:
                        raise _Reply(*problem)
                    limit = self._limit_problem(inst['project'], 'instance update', update=dict(inst, **new, _of=inst))
                    if limit:
                        raise _Reply(500, limit)
                    _defer_root_quota(inst, new, self._root_total(inst))
                    _apply(inst, new)
                self.lifecycle('instance-updated', _inst_url(inst), inst['project'], inst['name'],
                               caller_fp=call.fingerprint, location=inst['location'])
                return _sync({})
            if body.get('restore'):
                return self._restore(call, inst, str(body['restore']))
            with self.lock:
                limit = self._limit_problem(inst['project'], 'instance update',
                                            update=dict(inst, **_replaced(inst, body), _of=inst))
            if limit:
                raise _Reply(500, limit)

            def put():
                with self.lock:
                    new = _replaced(inst, body)
                    problem = self._update_problem(inst, new)
                    if problem:
                        raise ValueError(problem[1])
                    _defer_root_quota(inst, new, self._root_total(inst))
                    _apply(inst, new)
                self.lifecycle('instance-updated', _inst_url(inst), inst['project'], inst['name'],
                               caller_fp=call.fingerprint, location=inst['location'])
            return _async(self._new_op(inst['project'], 'Updating instance', _resources(inst),
                                       inst['location'], put))
        if call.method == 'DELETE':
            self._reachable(inst, call)
            if inst['status'] != 'Stopped':
                raise _Reply(400, 'Instance is running')

            def gone():
                with self.lock:
                    self.instances.pop((inst['project'], inst['name']), None)
                self.lifecycle('instance-deleted', _inst_url(inst), inst['project'], inst['name'],
                               caller_fp=call.fingerprint, location=inst['location'])
            return _async(self._new_op(inst['project'], 'Deleting instance', _resources(inst),
                                       inst['location'], gone))
        if call.method == 'POST':
            # phase 4a: a pool move and the source half of a pull (_incus_fake_xhm)
            answer = self.xhm_instance_post(call, inst, body)
            if answer is not None:
                return answer
            if body.get('migration') or body.get('pool') or body.get('project'):
                return self._move(call, inst, body)
            new = body.get('name')
            if not new:
                raise _Reply(400, 'Only a rename is supported by the fake')
            if (inst['project'], new) in self.instances:
                raise _Reply(409, f'Name "{new}" already in use')
            old = inst['name']

            def rename():
                if inst['status'] != 'Stopped':
                    raise ValueError('Renaming of running instance not allowed')
                with self.lock:
                    self.instances.pop((inst['project'], old))
                    inst['name'] = new
                    self.instances[(inst['project'], new)] = inst
                self.lifecycle('instance-renamed', _inst_url(inst), inst['project'], new,
                               context={'old_name': old}, caller_fp=call.fingerprint, location=inst['location'])
            return _async(self._new_op(inst['project'], 'Renaming instance', _resources(inst),
                                       inst['location'], rename))
        raise _Reply(405, 'method not allowed')

    _ACTIONS = {'start': 'Starting instance', 'stop': 'Stopping instance', 'restart': 'Restarting instance',
                'freeze': 'Freezing instance', 'unfreeze': 'Unfreezing instance'}

    def _state_put(self, call, inst):
        body = call.json if isinstance(call.json, dict) else {}
        action = body.get('action')
        if action not in self._ACTIONS:
            raise _Reply(400, f"Unknown action: '{action}'")
        inst['_actions'].append(dict(body))

        def effect():
            with self.lock:
                st = inst['status']
                if action == 'start':
                    if st in ('Running', 'Frozen'):
                        raise ValueError('The instance is already running')
                    problem = self._start_problem(inst)
                    if problem:
                        raise ValueError(problem)
                    _set_status(inst, 'Running', self.now())
                elif action == 'stop':
                    if st == 'Stopped':
                        raise ValueError('The instance is already stopped')
                    _set_status(inst, 'Stopped', self.now())
                elif action == 'restart':
                    if st != 'Running':
                        raise ValueError("The instance isn't running")
                    _set_status(inst, 'Running', self.now())
                elif action == 'freeze':
                    if st != 'Running':
                        raise ValueError("The instance isn't running")
                    _set_status(inst, 'Frozen', self.now())
                elif action == 'unfreeze':
                    if st != 'Frozen':
                        raise ValueError('The instance is not frozen')
                    _set_status(inst, 'Running', self.now())
            event = {'start': 'instance-started', 'restart': 'instance-restarted', 'freeze': 'instance-paused',
                     'unfreeze': 'instance-resumed',
                     'stop': 'instance-stopped' if body.get('force') else 'instance-shutdown'}[action]
            self.lifecycle(event, _inst_url(inst), inst['project'], inst['name'], caller_fp=call.fingerprint,
                           location=inst['location'])
        return _async(self._new_op(inst['project'], self._ACTIONS[action], _resources(inst),
                                   inst['location'], effect))

    # create and copy (MK Dec 2026 - phase 2) -------------------------------------------

    _PET_A = ('able', 'brave', 'calm', 'clever', 'eager', 'fair', 'gentle', 'glad', 'keen', 'lively', 'mild',
              'neat', 'proud', 'quick', 'sharp', 'smart', 'sound', 'steady', 'vital', 'warm', 'wise')
    _PET_B = ('badger', 'beetle', 'bison', 'crane', 'dingo', 'eagle', 'ferret', 'gecko', 'heron', 'ibis',
              'jackal', 'koala', 'lemur', 'marten', 'newt', 'otter', 'panda', 'quail', 'raven', 'stoat')

    def _petname(self, project):
        rng = random.Random(len(self.instances) * 7919 + len(project))
        for _ in range(101):
            name = f'{rng.choice(self._PET_A)}-{rng.choice(self._PET_B)}'
            if (project, name) not in self.instances:
                return name
        raise _Reply(500, "Couldn't generate a new unique name after 100 tries")

    def _place(self, itype):
        """The member a new instance lands on without target: the online one with the fewest
        instances (GetCandidateMembers), None when there is none."""
        if not self.clustered:
            return 'none'
        load = {n: 0 for n, m in self.members.items() if m['status'] == 'Online'}
        for i in self.instances.values():
            if i['location'] in load:
                load[i['location']] += 1
        return min(load, key=lambda n: load[n]) if load else None

    def _local_image(self, project, src, itype):
        store = self._image_project(project)
        ref = src.get('fingerprint') or ''
        if not ref and src.get('alias'):
            a = self.image_aliases.get((store, src['alias']))
            ref = a['target'] if a else ''
        if not ref:
            raise _Reply(500, 'No fingerprint prefix specified for the image')
        hits = [i for (p, fp), i in self.images.items() if p == store and fp.startswith(ref)]
        if not hits:
            raise _Reply(404, 'Image not found')
        if len(hits) > 1:
            raise _Reply(500, 'More than one image matches')
        return hits[0]

    def _image_config(self, img):
        cfg = {f'image.{k}': str(v) for k, v in (img.get('properties') or {}).items()}
        cfg['volatile.base_image'] = img['fingerprint']
        return cfg

    def _create(self, call, caller, project):
        # octet-stream (the backup import) never comes here: _serve hands it to backup_import
        if len(call.body) > CREATE_BODY_MAX:
            raise _Reply(400, 'http: request body too large')
        if call.body and not isinstance(call.json, dict):
            raise _Reply(400, 'invalid character in the JSON body')
        body = _body(call)
        if self.clustered and (self.members.get(self.self_member) or {}).get('status') in MAINTENANCE:
            raise _Reply(403, 'Cluster member is evacuated')
        target = call.query.get('target') or ''
        if target and not self.clustered:
            raise _Reply(400, 'Target only allowed when clustered')
        refused = self.target_refusal(caller, project, target)
        if refused:
            raise _Reply(*refused)
        if target and target not in self.members:
            raise _Reply(404, f'Cluster member "{target}" not found')
        src = body.get('source') if isinstance(body.get('source'), dict) else {}
        stype = src.get('type') or ''
        if stype == 'migration':
            return self._migration_create(call, caller, project, body, target)
        itype = body.get('type') or 'container'
        profiles = body.get('profiles')
        image = source = snap = None
        with self.lock:
            if stype == 'copy':
                if not src.get('source'):
                    raise _Reply(400, 'Must specify a source instance')
                sproj = src.get('project') or project
                self._check_project(sproj, caller)
                sname, _, snap = str(src['source']).partition('/')
                source = self.instances.get((sproj, sname))
                if source is None or (snap and snap not in source['_snapshots']):
                    raise _Reply(404, 'Instance not found')
                if body.get('type') and body['type'] != source['type']:
                    raise _Reply(400, 'Instance type should not be specified or should match source type')
                itype = source['type']
                if profiles is None:
                    profiles = list(source['profiles'])
            elif stype == 'image':
                if not src.get('server'):
                    image = self._local_image(project, src, itype)
                    if profiles is None:
                        profiles = list(image['profiles'])
                    itype = body.get('type') or image['type']
            elif stype != 'none':
                raise _Reply(400, f'Unknown source type {stype}')
            if itype not in ('container', 'virtual-machine'):
                raise _Reply(400, f'Instance type not supported "{itype}"')
            profiles = ['default'] if profiles is None else list(profiles)
            seen = set()
            for p in profiles:
                if (self._profile_project(project), p) not in self.profiles:
                    raise _Reply(500, f'Requested profile "{p}" doesn\'t exist')
                if p in seen:
                    raise _Reply(400, 'Duplicate profile found in request')
                seen.add(p)
            name = str(body.get('name') or '')
            if not name:
                name = self._petname(project)
            elif (project, name) in self.instances:
                raise _Reply(500, f'Instance "{name}" already exists')
            member = target or self._place(itype)
            if member is None:
                raise _Reply(500, 'No cluster member available')
            m = self.members.get(member) if self.clustered else None
            if m is not None and m['status'] in MAINTENANCE:
                raise _Reply(403, 'Cluster member is evacuated')
            if self._is_down(m):
                raise _Reply(500, f'Failed to connect to cluster member "{member}"')
            if any(v is None for v in (body.get('devices') or {}).values()):
                raise _Reply(400, 'type <nil> is not supported in *api.DevicesMap')
            config = {str(k): str(v) for k, v in (body.get('config') or {}).items() if v not in ('', None)}
            devices = {str(k): {str(a): str(b) for a, b in v.items()} for k, v in (body.get('devices') or {}).items()}
            if source is not None:
                base = source['_snapshots'][snap] if snap else source
                config = dict({k: v for k, v in base['config'].items() if not k.startswith('volatile.')
                               or k == 'volatile.base_image'}, **config)
                devices = dict({k: dict(v) for k, v in base['devices'].items()}, **devices)
            elif image is not None:
                config = dict(self._image_config(image), **config)
            limit = self._limit_problem(project, new={'name': name, 'project': project, 'type': itype,
                                                      'config': config, 'devices': devices, 'profiles': profiles})
            if limit:
                raise _Reply(500, limit)
            inst = self.add_instance(name, project=project, itype=itype, status='Stopped', location=member,
                                     config=config, devices=devices, profiles=profiles,
                                     description=str(body.get('description') or ''),
                                     agent=source['_agent'] if source is not None else stype == 'image')
            for k in [k for k in inst['config'] if (k.startswith('image.') or k == 'volatile.base_image')
                      and k not in config]:
                inst['config'].pop(k)       # the defaults of add_instance, not what this source gives
            inst['ephemeral'] = bool(body.get('ephemeral'))
            inst['_creating'] = True
        url = _inst_url(inst)
        pool = (self._expanded(inst)[1].get('root') or {}).get('pool', '')
        server, protocol = str(src.get('server') or ''), str(src.get('protocol') or 'incus')
        alias = src.get('fingerprint') or src.get('alias') or ''
        start = bool(body.get('start'))
        copied = {sn: dict(v) for sn, v in source['_snapshots'].items()} if (
            source is not None and not snap and not src.get('instance_only')) else {}

        def progress(op, frac):
            speed = 25_000_000
            if server and frac < 0.5:
                return {'download_progress': f'{int(frac * 200)}% ({_byte_size(speed)}/s)'}
            pct = int(((frac - 0.5) * 2 if server else frac) * 100)
            if source is not None:
                return {'create_instance_from_copy_progress': f'Copying instance: {pct}%'}
            return {'create_instance_from_image_unpack_progress': f'Unpacking image: {pct}% ({_byte_size(speed)}/s)',
                    'progress': {'stage': 'create_instance_from_image_unpack', 'percent': str(pct),
                                 'speed': str(speed)}}

        def created():
            img = image
            if server:
                spec = self._remote_lookup(server, alias, body.get('type') or itype, member)
                img = self._pulled(spec, self._image_project(project), server, protocol, member, cached=True,
                                   auto_update=True)
            if img is not None and self.clustered and img['_members'] is not None and member not in img['_members']:
                holders = [h for h in img['_members'] if (self.members.get(h) or {}).get('status') == 'Online']
                if not holders:
                    addr = (self.members.get(img['_members'][0]) or {}).get('url', '').split('://', 1)[-1] \
                        if img['_members'] else ''
                    raise ValueError(f'Failed creating instance from image: Failed transferring image '
                                     f'"{img["fingerprint"]}" from "{addr}": the member "{img["_members"][0]}" '
                                     f'is offline' if img['_members'] else 'Image not found')
                img['_members'].append(member)
            with self.lock:
                problem = self._device_problem(inst, inst['devices'], 'create')
                if problem:
                    raise ValueError(problem[1])
                if img is not None and image is None:
                    inst['config'].update(self._image_config(img))
                inst['_snapshots'].update(copied)
                inst.pop('_creating', None)
            if source is None:
                op.metadata = {'create_instance_from_image_unpack_progress': 'Unpacking image',
                               'progress': {'speed': '0', 'stage': 'create_instance_from_image_unpack'}}
            self.lifecycle('instance-created', url, project, inst['name'], caller_fp=call.fingerprint,
                           context={'location': member, 'storage-pool': pool, 'type': itype}, location=member)
            if start:
                with self.lock:
                    problem = self._start_problem(inst)
                    if problem:
                        raise ValueError(problem)
                    _set_status(inst, 'Running', self.now())
                self.lifecycle('instance-started', url, project, inst['name'], caller_fp=call.fingerprint,
                               location=member)

        def undo():
            with self.lock:
                if inst.get('_creating') and self.instances.get((project, inst['name'])) is inst:
                    self.instances.pop((project, inst['name']), None)

        op = self._new_op(project, 'Creating instance', {'instances': [url]}, member, created,
                          progress=progress, rollback=undo,
                          plans=self._create_plans if self._create_plans else None)
        return _async(op)

    def _profile_project(self, project):
        p = self.projects.get(project) or {}
        return project if (p.get('config') or {}).get('features.profiles', 'true') == 'true' else 'default'

    # devices ----------------------------------------------------------------------

    def _nic_conflict(self, inst, devices, only=None):
        """(device, text) of a NIC that shares a managed network with another NIC of the
        same instance (nicBridged.checkAddressConflict); only: check this device alone."""
        nics = sorted((k, d) for k, d in devices.items() if d.get('type') == 'nic' and (d.get('network') or d.get('parent')))
        for k, d in nics:
            if only is not None and k != only:
                continue
            net_name = d.get('network') or d.get('parent')
            net = self.networks.get(net_name)
            if net is None or not net['managed'] or net['config'].get('dns.mode') == 'none':
                continue
            for other, od in nics:
                if other != k and (od.get('network') or od.get('parent')) == net_name:
                    return k, (f'Instance DNS name "{inst["name"].lower()}" conflict between "{k}" and "{other}" '
                               f'because both are connected to same network')
        return None

    def _dns_name_taken(self, inst, devices):
        """(device, text) of a NIC on a managed network that a running instance of the same
        name (any case, any project) on the same member is on too (checkAddressConflict, seen
        on Incus 7.0.2: a stopped one, or one on another member, does not count)."""
        for k, d in sorted(devices.items()):
            net_name = d.get('network') or d.get('parent') if d.get('type') == 'nic' else None
            net = self.networks.get(net_name) if net_name else None
            if net is None or not net['managed'] or net['config'].get('dns.mode') == 'none':
                continue
            for other in self.instances.values():
                if other is inst or other['location'] != inst['location'] or \
                        other['status'] not in ('Running', 'Frozen') or other['name'].lower() != inst['name'].lower():
                    continue
                if any(od.get('type') == 'nic' and (od.get('network') or od.get('parent')) == net_name
                       for od in self._expanded(other)[1].values()):
                    return k, f'Instance DNS name "{inst["name"].lower()}" already used on network'
        return None

    def _start_problem(self, inst):
        """The text the start of inst fails its validation with, None when it passes."""
        devices = self._expanded(inst)[1]
        conflict = self._nic_conflict(inst, devices) or self._dns_name_taken(inst, devices)
        if conflict:
            return f'Failed start validation for device "{conflict[0]}": {conflict[1]}'
        stranded = self._stranded_disk(inst)
        if stranded:
            return (f'Failed start validation for device "{stranded}": Failed loading custom volume: Storage '
                    f'volume not found')
        return None

    def _device_problem(self, inst, devices, phase, changed=None):
        """(status, text) Incus answers for the devices of inst, None when they pass.
        changed: the names that are new or different (an update checks those)."""
        for k, d in sorted(devices.items()):
            if not d.get('type'):
                return 500, (f'Invalid devices: Device validation failed for "{k}": Failed loading device "{k}": '
                             f'Missing device type in config')
        prefix = 'Failed add validation for device' if phase == 'update' else 'Invalid devices: Device validation failed for'
        names = sorted(devices) if changed is None else sorted(changed)
        _, expanded = self._expanded(dict(inst, devices=devices))
        for k in names:
            d = devices.get(k)
            if d is None:
                continue
            if d['type'] == 'disk' and d.get('pool') and d.get('source') and d.get('path') != '/':
                pool = self.pools.get(d['pool'])
                if pool is None:
                    return 404, f'{prefix} "{k}": Failed to get storage pool "{d["pool"]}": Storage pool not found'
                store = self._volume_project(inst['project'])
                vol = next((v for (p, proj, n, loc), v in self.volumes.items()
                            if p == d['pool'] and proj == store and n == d['source'].split('/')[0]
                            and loc in (inst['location'], '', 'none')), None)
                if vol is None:
                    return 404, f'{prefix} "{k}": Failed loading custom volume: Storage volume not found'
                ct = inst['type'] == 'container'
                if vol['content_type'] == 'block':
                    if ct:
                        return 500, f'{prefix} "{k}": Custom block volumes cannot be used on containers'
                    if d.get('path'):
                        return 500, f'{prefix} "{k}": Custom block volumes cannot have a path defined'
                elif vol['content_type'] == 'iso':
                    if ct:
                        return 500, f'{prefix} "{k}": Custom ISO volumes cannot be used on containers'
                    if d.get('path'):
                        return 500, f'{prefix} "{k}": Custom ISO volumes cannot have a path defined'
                elif not d.get('path'):
                    return 500, f'{prefix} "{k}": Custom filesystem volumes require a path to be defined'
                if not ct and pool.get('driver') not in REMOTE_DRIVERS and \
                        str(self._expanded(inst)[0].get('migration.stateful', '')).lower() == 'true':
                    # lab, Incus 7.0.2: a 400 for a volume of a local pool on such a VM
                    return 400, (f'{prefix} "{k}": Only additional disks coming from a shared storage pool are '
                                 f'supported with migration.stateful=true')
            if d['type'] == 'nic' and phase == 'update':
                conflict = self._nic_conflict(inst, expanded, only=k)
                if conflict:
                    return 409, f'{prefix} "{k}": {conflict[1]}'
        return None

    def _update_problem(self, inst, new):
        """What an update to `new` (config, devices, profiles, ...) is refused with."""
        for p in new['profiles']:
            if (self._profile_project(inst['project']), p) not in self.profiles:
                return 500, f"Requested profile '{p}' doesn't exist"
        if len(set(new['profiles'])) != len(new['profiles']):
            return 500, 'Duplicate profile found in request'
        changed = [k for k, d in new['devices'].items() if inst['devices'].get(k) != d]
        problem = self._device_problem(inst, new['devices'], 'update', changed)
        if problem:
            return problem
        if inst['type'] == 'container':
            for k in IDMAP_KEYS:
                if k in inst['config'] and k not in new['config']:
                    return 500, "Volatile idmap keys can't be deleted by the user"
        old_root = next((d for d in inst['devices'].values() if d.get('type') == 'disk' and d.get('path') == '/'), {})
        new_root = next((d for d in new['devices'].values() if d.get('type') == 'disk' and d.get('path') == '/'), {})
        if inst['type'] == 'virtual-machine' and _bytes(new_root.get('size')) and \
                _bytes(new_root.get('size')) < _bytes(old_root.get('size')):
            return 500, 'Failed to update device "root": Block volumes cannot be shrunk: Cannot be shrunk'
        return None

    # snapshots ----------------------------------------------------------------------

    def _snapshot_of(self, inst, snap, stateful=False, expires_at=None):
        return {'name': snap, 'created_at': _rfc3339(), 'last_used_at': '0001-01-01T00:00:00Z',
                'expires_at': expires_at or '0001-01-01T00:00:00Z', 'stateful': bool(stateful),
                'architecture': inst['architecture'], 'ephemeral': inst['ephemeral'],
                'profiles': list(inst['profiles']), 'config': dict(inst['config']),
                'devices': {k: dict(v) for k, v in inst['devices'].items()}, 'description': '',
                'size': 1 << 20}

    def _snapshot_json(self, inst, sn):
        d = dict(sn)
        d['config'] = dict(sn['config'])
        d['devices'] = {k: dict(v) for k, v in sn['devices'].items()}
        d['expanded_config'], d['expanded_devices'] = self._expanded(dict(inst, config=sn['config'],
                                                                          devices=sn['devices'],
                                                                          profiles=sn['profiles']))
        return d

    def _next_snapshot_name(self, inst):
        pattern = self._expanded(inst)[0].get('snapshots.pattern') or 'snap%d'
        if pattern.count('%d') > 1:
            raise _Reply(500, "Snapshot pattern may contain '%d' only once")
        if '%d' not in pattern:
            if pattern not in inst['_snapshots']:
                return pattern
            pattern += '-%d'
        head, tail = pattern.split('%d', 1)
        rx = re.compile('^' + re.escape(head) + r'(\d+)' + re.escape(tail))
        nxt = 0
        for name in inst['_snapshots']:
            mt = rx.match(name)
            if mt and int(mt.group(1)) >= nxt:
                nxt = int(mt.group(1)) + 1
        return pattern.replace('%d', str(nxt), 1)

    def _snapshots(self, call, caller, inst, rest):
        project = inst['project']
        p = self.projects[project]['config']
        if not rest:
            if call.method == 'GET':
                with self.lock:
                    rows = list(inst['_snapshots'].values())
                    if _recursion(call) == 0:
                        return _sync([_inst_url(inst, 'snapshots', sn['name']) for sn in rows])
                    return _sync([self._snapshot_json(inst, sn) for sn in rows])
            if call.method != 'POST':
                raise _Reply(405, 'method not allowed')
            if p.get('restricted') == 'true' and p.get('restricted.snapshots') == 'block':
                raise _Reply(500, f'Project "{project}" doesn\'t allow for snapshot creation')
            body = _body(call)
            with self.lock:
                name = str(body.get('name') or '') or self._next_snapshot_name(inst)
            if '/' in name or not re.match(r'^[A-Za-z0-9][A-Za-z0-9_.-]*$', name):
                raise _Reply(400, 'Invalid snapshot name: Name can only contain alphanumeric, dash, underscore '
                                  'and dot characters')
            expires = body.get('expires_at')
            if not expires:
                cfg = self._expanded(inst)[0]
                expires = _expiry(cfg.get('snapshots.expiry.manual') or cfg.get('snapshots.expiry') or '')
            stateful = bool(body.get('stateful'))

            def snapshot():
                with self.lock:
                    if stateful:
                        cfg = self._expanded(inst)[0]
                        if cfg.get('migration.stateful') != 'true':
                            raise ValueError('Stateful snapshots require that the instance has migration.stateful '
                                             'be set to true' if inst['type'] == 'container' else
                                             'Stateful snapshot requires migration.stateful to be set to true')
                        if inst['status'] != 'Running':
                            raise ValueError("Unable to create a stateful snapshot. The instance isn't running")
                        if inst['type'] == 'virtual-machine':
                            # lab (7.0.2): the RAM goes to the root disk, size.state (500MiB unset)
                            # has to hold limits.memory (1GiB unset)
                            root = next((d for d in self._expanded(inst)[1].values()
                                         if d.get('type') == 'disk' and d.get('path') == '/'), {})
                            if _bytes(root.get('size.state') or '500MiB') < _bytes(cfg.get('limits.memory') or '1GiB'):
                                raise ValueError('Stateful stop and snapshots require the instance limits.memory be '
                                                 'less than or equal to the root disk size.state property')
                    if name in inst['_snapshots']:
                        raise ValueError(f'Failed creating instance snapshot record "{name}": Add snapshot info '
                                         f'to the database: This "Instance_snapshot" entry already exists')
                    inst['_snapshots'][name] = self._snapshot_of(inst, name, stateful, expires)
                self.lifecycle('instance-snapshot-created', _inst_url(inst, 'snapshots', name), project,
                               f'{inst["name"]}/{name}', caller_fp=call.fingerprint, location=inst['location'])
            return _async(self._new_op(project, 'Snapshotting instance',
                                       {'instances': [_inst_url(inst)],
                                        'instances_snapshots': [_inst_url(inst, 'snapshots', name)]},
                                       inst['location'], snapshot))
        snap = rest[0]
        with self.lock:
            sn = inst['_snapshots'].get(snap)
        if sn is None or len(rest) > 1:
            raise _Reply(404, 'Instance snapshot not found')
        res = {'instances': [_inst_url(inst)], 'instances_snapshots': [_inst_url(inst, 'snapshots', snap)]}
        if call.method == 'GET':
            with self.lock:
                return _sync(self._snapshot_json(inst, sn),
                             headers={'ETag': '"%s"' % hashlib.sha256(json.dumps([sn['expires_at']]).encode()).hexdigest()})
        if call.method == 'DELETE':
            def gone():
                with self.lock:
                    inst['_snapshots'].pop(snap, None)
                self.lifecycle('instance-snapshot-deleted', _inst_url(inst, 'snapshots', snap), project,
                               f'{inst["name"]}/{snap}', caller_fp=call.fingerprint, location=inst['location'])
            return _async(self._new_op(project, 'Deleting snapshot', res, inst['location'], gone))
        if call.method in ('PUT', 'PATCH'):
            body = _body(call)

            def updated():
                with self.lock:
                    if 'expires_at' in body:
                        sn['expires_at'] = body.get('expires_at') or '0001-01-01T00:00:00Z'
            return _async(self._new_op(project, 'Updating snapshot', res, inst['location'], updated))
        if call.method == 'POST':
            new = str(_body(call).get('name') or '')
            if not new or '/' in new:
                raise _Reply(400, 'Invalid snapshot name')
            if new in inst['_snapshots']:
                raise _Reply(409, f'Name "{new}" already in use')

            def renamed():
                with self.lock:
                    sn['name'] = new
                    inst['_snapshots'] = {(new if k == snap else k): v for k, v in inst['_snapshots'].items()}
            return _async(self._new_op(project, 'Renaming snapshot', res, inst['location'], renamed))
        raise _Reply(405, 'method not allowed')

    def _restore(self, call, inst, snap):
        def restore():
            with self.lock:
                sn = inst['_snapshots'].get(snap.split('/')[-1])
                if sn is None:
                    raise ValueError(f'Snapshot {inst["name"]}/{snap} does not exist')
                cfg = dict(sn['config'])
                cfg['volatile.uuid.generation'] = str(uuid.uuid4())
                cfg['volatile.last_state.power'] = inst['config'].get('volatile.last_state.power', 'STOPPED')
                inst['config'] = cfg
                inst['devices'] = {k: dict(v) for k, v in sn['devices'].items()}
                inst['profiles'] = list(sn['profiles'])
            self.lifecycle('instance-restored', _inst_url(inst), inst['project'], inst['name'],
                           context={'snapshot': snap}, caller_fp=call.fingerprint, location=inst['location'])
        return _async(self._new_op(inst['project'], 'Restoring snapshot', _resources(inst), inst['location'],
                                   restore))

    def _expanded(self, inst):
        cfg, devs = {}, {}
        for pname in inst['profiles']:
            prof = self.profiles.get((inst['project'], pname)) or self.profiles.get(('default', pname))
            if prof:
                cfg.update(prof['config'])
                devs.update(prof['devices'])
        cfg.update(inst['config'])
        devs.update(inst['devices'])
        return cfg, devs

    def _inst_json(self, inst, rec):
        d = _public(inst)
        d['config'] = dict(inst['config'])
        d['devices'] = {k: dict(v) for k, v in inst['devices'].items()}
        d['expanded_config'], d['expanded_devices'] = self._expanded(inst)
        if rec >= 2:
            d['state'] = self._state(inst)
            d['snapshots'] = [self._snapshot_json(inst, sn) for sn in inst['_snapshots'].values()]
            d['backups'] = [self._backup_json(b) for b in inst['_backups'].values()]
        return d

    def _elapsed(self, inst):
        return max(0.0, self.now() - inst['_t0'])

    def _root_total(self, inst):
        """The capacity of the root disk the guest has: the size of its root device, the one
        it had before while a new one waits for the next start (lab: it kept 10 GiB)."""
        if '_root_applied' in inst and any(k.startswith('volatile.') and k.endswith('.apply_quota')
                                           for k in inst['config']):
            return inst['_root_applied']
        root = next((d for d in self._expanded(inst)[1].values() if d.get('type') == 'disk' and d.get('path') == '/'),
                    {})
        return _bytes(root.get('size')) or 10 * GIB

    def _state(self, inst):
        load = inst['_load']
        running = inst['status'] in ('Running', 'Frozen')
        t = self._elapsed(inst)
        cfg, _ = self._expanded(inst)
        mem_total = _bytes(cfg.get('limits.memory')) or GIB
        st = {'status': inst['status'], 'status_code': inst['status_code'],
              'disk': {'root': {'usage': int(load['disk']), 'total': self._root_total(inst)}},
              'memory': {'usage': int(load['memory']) if running else 0,
                         'usage_peak': int(load['memory'] * 1.2) if running else 0,
                         'total': mem_total, 'swap_usage': 0, 'swap_usage_peak': 0},
              'network': None, 'pid': 1000 + (abs(hash(inst['name'])) % 30000) if running else 0,
              'processes': 25 if running else 0,
              'cpu': {'usage': int(load['cpu'] * t * 1e9) if running else 0,
                      'allocated_time': int(_int(cfg.get('limits.cpu'), 1) * t * 1e9)},
              'started_at': _rfc3339() if running else '0001-01-01T00:00:00Z', 'os_info': None}
        if running and (inst['type'] == 'container' or inst['_os_info']):
            st['network'] = {
                'eth0': {'addresses': [{'family': 'inet', 'address': inst['_ip'], 'netmask': '24',
                                        'scope': 'global'}],
                         'counters': {'bytes_received': int(load['rx'] * t), 'bytes_sent': int(load['tx'] * t),
                                      'packets_received': int(load['rx'] * t / 1000),
                                      'packets_sent': int(load['tx'] * t / 1000), 'errors_received': 0,
                                      'errors_sent': 0, 'packets_dropped_outbound': 0,
                                      'packets_dropped_inbound': 0},
                         'hwaddr': '10:66:6a:' + hashlib.md5(inst['name'].encode()).hexdigest()[:6],
                         'host_name': 'veth' + hashlib.md5(inst['name'].encode()).hexdigest()[:8], 'mtu': 1500,
                         'state': 'up', 'type': 'broadcast'}}
            st['os_info'] = {'os': 'Debian GNU/Linux', 'os_version': '13', 'kernel_version': '6.12.41',
                             'hostname': inst['name'], 'fqdn': inst['name']}
        return st

    # operations ----------------------------------------------------------------

    def _operations(self, call, caller, rest):
        if not rest:
            if call.method != 'GET':
                raise _Reply(405, 'method not allowed')
            _, seen = self._list_scope(call, caller)
            # an operation without project (the member state) is in every project's list; not
            # for a restricted certificate: "" is none of its projects (operationsGet)
            bare = not caller['restricted']
            with self.lock:
                ops = [o for o in self.operations.values() if o.project in seen or (o.project == '' and bare)]
                out = {}
                for o in ops:
                    out.setdefault(o.status.lower(), []).append(
                        f'/1.0/operations/{o.id}' if _recursion(call) == 0 else o.render())
            return _sync(out)
        with self.lock:
            op = self.operations.get(rest[0])
        if op is None:
            raise _Reply(404, 'Operation not found')
        self._check_project(op.project or 'default', caller)
        if len(rest) == 1:
            if call.method == 'GET':
                return _sync(op.render())
            if call.method == 'DELETE':
                with self.lock:
                    if op.status_code >= 200:
                        raise _Reply(400, 'Only running operations can be cancelled')
                    if not op.may_cancel:
                        raise _Reply(400, "This operation can't be cancelled")
                if op.ws is not None:
                    op.ws.deleted()
                else:
                    with self.lock:
                        op.finish('cancelled')
                self.lifecycle('operation-cancelled', f'/1.0/operations/{op.id}', project=op.project,
                               caller_fp=call.fingerprint, location=op.location)
                return _sync({})
            raise _Reply(405, 'method not allowed')
        if rest[1:] == ['wait'] and call.method == 'GET':
            try:
                timeout = float(call.query.get('timeout', '-1'))
            except ValueError:
                raise _Reply(400, 'Invalid timeout')
            end = time.monotonic() + (timeout if timeout >= 0 else 3600)
            while op.status_code < 200 and time.monotonic() < end and not self._stop.is_set():
                self._tick()
                time.sleep(0.005)
            with self.lock:
                return _sync(op.render())
        raise _Reply(404, 'not found')

    # metrics, resources, pools, networks, profiles --------------------------------

    def _metrics(self, call, caller, rest):
        if rest or call.method != 'GET':
            raise _Reply(404, 'not found')
        project = call.query.get('project') or None
        if project:
            self._check_project(project, caller)
        target = call.query.get('target') or (self.server_name if self.clustered else 'none')
        if self.clustered:
            m = self.members.get(target)
            if m is None:
                raise _Reply(404, 'Cluster member not found')
            if self._is_down(m):
                raise _Reply(500, f'Failed to connect to cluster member "{target}"')
        with self.lock:
            rows = [i for i in self.instances.values()
                    if i['status'] == 'Running' and (i['location'] == target or not self.clustered)
                    and (project is None or i['project'] == project)
                    and (not caller['restricted'] or i['project'] in caller['projects'])]
            text = self._metrics_text(rows)
        return 200, {'Content-Type': 'text/plain; version=0.0.4'}, text.encode()

    def _metrics_text(self, rows):
        out = {}

        def add(metric, labels, value):
            out.setdefault(metric, []).append((labels, value))
        for i in rows:
            cfg, _ = self._expanded(i)
            base = {'name': i['name'], 'project': i['project'], 'type': i['type']}
            t = self._elapsed(i)
            ld = i['_load']
            cpus = _int(cfg.get('limits.cpu'), 1)
            for c in range(cpus):
                add('incus_cpu_seconds_total', dict(base, cpu=str(c), mode='user'), ld['cpu'] * t * 0.7 / cpus)
                add('incus_cpu_seconds_total', dict(base, cpu=str(c), mode='system'), ld['cpu'] * t * 0.3 / cpus)
            add('incus_cpu_effective_total', base, cpus)
            total = _bytes(cfg.get('limits.memory')) or GIB
            add('incus_memory_MemTotal_bytes', base, total)
            add('incus_memory_MemFree_bytes', base, max(0, total - ld['memory'] - (32 << 20)))
            add('incus_memory_MemAvailable_bytes', base, max(0, total - ld['memory']))
            add('incus_memory_RSS_bytes', base, ld['memory'])
            dev = 'root' if i['type'] == 'container' else 'sda'
            add('incus_disk_read_bytes_total', dict(base, device=dev), ld['read'] * t)
            add('incus_disk_written_bytes_total', dict(base, device=dev), ld['write'] * t)
            add('incus_network_receive_bytes_total', dict(base, device='eth0'), ld['rx'] * t)
            add('incus_network_transmit_bytes_total', dict(base, device='eth0'), ld['tx'] * t)
            if i['type'] == 'container':
                add('incus_procs_total', base, 25)
        lines = []
        help_ = {'incus_cpu_seconds_total': ('The total number of CPU time used in seconds.', 'counter'),
                 'incus_cpu_effective_total': ('The total number of effective CPUs.', 'gauge'),
                 'incus_procs_total': ('The number of running processes.', 'gauge')}
        for metric in sorted(out):
            text, kind = help_.get(metric, (metric.replace('_', ' '), 'counter' if metric.endswith('_total')
                                            else 'gauge'))
            lines.append(f'# HELP {metric} {text}')
            lines.append(f'# TYPE {metric} {kind}')
            for labels, value in out[metric]:
                lab = ','.join(f'{k}="{_esc(v)}"' for k, v in sorted(labels.items()))
                lines.append(f'{metric}{{{lab}}} {_num(value)}')
        lines += ['# HELP incus_go_goroutines Number of goroutines that currently exist.',
                  '# TYPE incus_go_goroutines gauge', 'incus_go_goroutines 137',
                  '# HELP incus_warnings_total The number of active warnings.',
                  '# TYPE incus_warnings_total counter', 'incus_warnings_total 0']
        return '\n'.join(lines) + '\n'

    def _profiles(self, call, caller, rest):
        if call.method != 'GET':
            raise _Reply(405, 'method not allowed')
        if not rest:
            asked, seen = self._list_scope(call, caller, inherit=True)
            if not seen:
                return _sync([])
            project = None if asked is None and caller['restricted'] else (asked or 'default')
        else:
            project = self._project(call, caller) or 'default'
        with self.lock:
            rows = [p for (pr, _), p in self.profiles.items() if (pr == project if project else pr in seen)]
            if not rest:
                if _recursion(call) == 0:
                    return _sync([f'/1.0/profiles/{quote(p["name"], safe="")}' for p in rows])
                return _sync([dict(p) for p in rows])
            for p in rows:
                if p['name'] == rest[0] and len(rest) == 1:
                    return _sync(dict(p))
        raise _Reply(404, 'Profile not found')


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _unavailable(inst):
    # how Incus lists an instance whose member does not answer: no config, status Error
    return {'name': inst['name'], 'status': 'Error', 'status_code': 112, 'location': inst['location'],
            'project': inst['project'], 'type': inst['type']}


def _resources(inst):
    return {'instances': [_inst_url(inst)]}


def _etag(inst):
    # driver_common.go ETag: architecture, ephemeral, profiles, the sorted local devices and
    # 'k=v' of the local config, volatile keys included (the description is not part of it)
    doc = [inst['architecture'], inst['ephemeral'], list(inst['profiles']),
           [[k, sorted(v.items())] for k, v in sorted(inst['devices'].items())]]
    doc += [f'{k}={v}' for k, v in sorted(inst['config'].items())]
    return hashlib.sha256(json.dumps(doc).encode()).hexdigest()


def _set_status(inst, status, now):
    if status == 'Running' and inst['status'] == 'Stopped':
        inst['_t0'] = now
        # a size that waited for the start is applied now
        for k in [k for k in inst['config'] if k.startswith('volatile.') and k.endswith('.apply_quota')]:
            del inst['config'][k]
        inst.pop('_root_applied', None)
    inst['status'] = status
    inst['status_code'] = STATUS_CODES.get(status, 0)
    inst['config']['volatile.last_state.power'] = 'STOPPED' if status == 'Stopped' else 'RUNNING'


def _patched(inst, body):
    """instance_patch.go: what the body leaves out stays; a key set to "" is not stored."""
    cfg = dict(inst['config'])
    cfg.update({str(k): '' if v is None else str(v) for k, v in (body.get('config') or {}).items()})
    devs = {k: dict(v) for k, v in inst['devices'].items()}
    devs.update({str(k): {str(a): str(b) for a, b in v.items()} for k, v in (body.get('devices') or {}).items()})
    new = {'config': {k: v for k, v in cfg.items() if v != ''}, 'devices': devs,
           'profiles': list(inst['profiles'] if body.get('profiles') is None else body['profiles'])}
    for k in ('description', 'ephemeral', 'architecture'):
        new[k] = body[k] if k in body else inst[k]
    return new


def _replaced(inst, body):
    """instance_put.go: the body is the whole instance, volatile keys included."""
    return {'config': {str(k): str(v) for k, v in (body.get('config') or {}).items() if v not in ('', None)},
            'devices': {str(k): {str(a): str(b) for a, b in v.items()} for k, v in (body.get('devices') or {}).items()},
            'profiles': list(body.get('profiles') or []), 'description': str(body.get('description') or ''),
            'ephemeral': bool(body.get('ephemeral')), 'architecture': body.get('architecture') or inst['architecture']}


def _defer_root_quota(inst, new, applied):
    """device disk Update: the root disk of a running VM is in use, so its new size waits for
    the next start in volatile.<device>.apply_quota (lab, Incus 7.0.2); until then the guest
    has `applied`, the capacity it had."""
    if inst['type'] != 'virtual-machine' or inst['status'] not in ('Running', 'Frozen'):
        return
    for k, d in new['devices'].items():
        old = inst['devices'].get(k) or {}
        if d.get('type') == 'disk' and d.get('path') == '/' and d.get('size') and d.get('size') != old.get('size'):
            new['config'][f'volatile.{k}.apply_quota'] = 'true'
            inst.setdefault('_root_applied', applied)


def _apply(inst, new):
    inst['config'] = new['config']
    inst['devices'] = new['devices']
    for k in ('profiles', 'description', 'ephemeral', 'architecture'):
        inst[k] = new[k]


_EXPIRY_UNITS = {'M': 60, 'H': 3600, 'd': 86400, 'w': 7 * 86400, 'm': 30 * 86400, 'y': 365 * 86400}


def _expiry(text):
    """internalInstance.GetExpiry for '1d', '2w 3H' and so on; None without one."""
    text = str(text or '').strip()
    if not text:
        return None
    total = 0
    for part in text.split():
        mt = re.match(r'^(\d+)([MHdwmy])$', part)
        if not mt:
            raise _Reply(400, f'Invalid expiry: {text}')
        total += int(mt.group(1)) * _EXPIRY_UNITS[mt.group(2)]
    return _rfc3339(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=total))


def _limit_value(key, value, strict=False):
    """aggregateLimitConfigValueParsers: the number a limit value stands for; ValueError
    with Incus' text otherwise. strict (the value of an instance): a size that does not
    parse is a ValueError (units.ParseByteSizeString), not 0. A project's own limits are
    checked where they are written."""
    value = str(value)
    size = _strict_bytes if strict else _bytes
    if key == 'limits.memory':
        if value.endswith('%'):
            raise ValueError("Value can't be a percentage")
        return size(value)
    if key == 'limits.cpu':
        if ',' in value or '-' in value:
            raise ValueError("CPUs can't be pinned if project limits are used")
        return int(value)
    if key == 'limits.processes':
        return int(value)
    return size(value)


def _strict_bytes(value):
    if not re.match(r'^\s*\d+(?:\.\d+)?\s*([KMGTP]i?B|B)?\s*$', str(value)):
        raise ValueError(f'Invalid value: {value}')
    return _bytes(value)


def _value_problem(spec, value):
    kind, check = spec
    if kind == 'int':
        try:
            int(value, 10)
        except ValueError:
            return 'invalid integer'
    if kind == 'bool' and value.lower() not in BOOLEANS:
        return 'invalid boolean'
    return check(value) if check else None


def _go_json(doc):
    # encoding/json of a map[string]string: sorted keys, no spaces, <>& escaped
    text = json.dumps(doc, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    return text.replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026') \
        .replace('\u2028', '\\u2028').replace('\u2029', '\\u2029')


def _norm_pem(pem):
    return x509.load_pem_x509_certificate(str(pem).encode()).public_bytes(serialization.Encoding.PEM).decode()


def _esc(v):
    return str(v).replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n')


def _num(v):
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return repr(float(v)) if isinstance(v, float) else str(v)
