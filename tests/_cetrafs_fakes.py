"""Made-up cetrafs nodes for the cetrafs tests.

  answer()      a status answer as the status script prints it, for a node of the datastore
                san1 with everything in place; keyword arguments change single keys (a dot
                is written __, a dash _dash_) or replace a list of repeating keys
  FakeNode      a node root under a temp dir with stub commands, to run cetrafs-mount, the
                node script and the bundle writer through a real bash. The stubs write each
                call into calls/<name>; what they answer comes from files under state/:
                  mounts          "<mountpoint> <fstype> <source>" per line (findmnt; mount
                                  adds, umount and a unit stop take away)
                  busy            present: umount and a unit stop leave the mount, fuser lists
                                  a process
                  mount-fail      present: mount fails
                  modprobe-fail   present: modprobe fails
                  start-fail      present: a unit start fails without mounting
                  udev-props      what udevadm info prints
                  udev-names      a UUID: a udevadm trigger makes its by-uuid link
                  units/<unit>.active, .enabled   what systemctl says of a unit
  FakeCluster   a Proxmox VE cluster for the datastore flows: its API (storages, guests,
                configs) through a fake manager, and nodes that answer the status script and
                the node script from their own state

The device is the LUN of the lab's shape: a by-id link to sdo, the volume's by-uuid link
to the same; sdp is a copy of the LUN with the same volume on it.

MK Dec 2026
"""
import os
import shutil
import subprocess
import textwrap
from unittest.mock import MagicMock

from pegaprox.core import cetrafs

KERNEL = '7.0.14-30-pve'
MODVER = '0.11.1+src.00eee494af0d'
UUID = '42a939d3-7a86-4e3f-aad4-03e8130999b7'
DEV = '/dev/disk/by-id/wwn-0x6589cfc000000380d72d5fec9e217399'
SID = 'san1'
SHIP = cetrafs.shipped()
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MOUNT_SCRIPT = os.path.join(ROOT_DIR, 'packaging', 'cetrafs', 'cetrafs-mount')

STORAGE = {'storage': SID, 'type': 'dir', 'path': f'/mnt/pve/{SID}', 'content': 'images', 'shared': 1,
           'is_mountpoint': 'yes', 'format': 'qcow2', 'preallocation': 'metadata'}
PLUGIN_STORAGE = {'storage': 'old1', 'type': 'cetrafs', 'cetrafs-device': DEV, 'path': '/mnt/pve/old1',
                  'content': 'images', 'shared': 1}


def conf_line(sid=SID, storage=None, device=DEV, uuid=UUID, mountpoint=None):
    return f"{sid} {storage or sid} {device} {uuid} {mountpoint or '/mnt/pve/' + sid}"


def answer(drop=(), extra=(), **over):
    """A status answer as the script prints it for a node with everything in place."""
    single = {
        'pve': '9', 'kernel': KERNEL, 'pkg.cetrafs-dkms': '0.11.1', 'pkg.cetrafs-tools': '0.11.1',
        'pkg.pve-storage-cetrafs': '-', 'pkg.pve-storage-cetrafs-ui': '-', 'source': 'pegaprox',
        'keyring': 'yes', 'plugin': 'no', 'dkms_rc': '0', 'module': 'yes', 'module_version': MODVER,
        'module_file': MODVER, 'param.stale_secs': '120', 'param.hb_interval_secs': '15', 'mounts_rc': '0',
        'cfg_rc': '0', 'boot_rc': '0', 'bundle': f"{SHIP['version']} {SHIP['sha256']}", 'confs_rc': '0',
        'units_rc': '0', 'watching': 'no',
    }
    multi = {
        'dkms': [f'cetrafs/0.11.1, {KERNEL}, x86_64: installed'],
        'mount': [f'dm-3 /mnt/pve/{SID}'],
        'info_rc': ['dm-3 0'],
        'info': ['dm-3 fenced no', 'dm-3 stopped none', 'dm-3 corruptions 0'],
        'cfg': [],
        'boot': [f'running {KERNEL}', 'nextpin -', f'pin {KERNEL}', 'grubdefault 0', 'grubenv - -',
                 f'kernel {KERNEL} 1 -', 'done'],
        'bundle_file': [f'{p} yes' for _s, p, _m in cetrafs.BUNDLE_FILES],
        'conf': [conf_line()],
        'unit': [f'pegaprox-cetrafs@{SID}.service active enabled'],
    }
    for k, v in over.items():
        k = k.replace('__', '.').replace('_dash_', '-')
        (multi if isinstance(v, list) else single)[k] = v
    lines = [cetrafs.HEADER]
    lines += [f'{k}={v}' for k, v in single.items() if k not in drop]
    for k, vals in multi.items():
        if k not in drop:
            lines += [f'{k}={v}' for v in vals]
    lines += list(extra)
    lines.append(cetrafs.SENTINEL)
    return '\n'.join(lines) + '\n'


def facts(out=None, node='n1', **over):
    return cetrafs.node_facts(node, answer(**over) if out is None else out)


# ---------------------------------------------------------------------------
# a node root for the shell scripts
# ---------------------------------------------------------------------------

_STUBS = {
    # only the device question is made up; any other use of stat is the real one
    'stat': '''
        echo "$*" >> "$CALLS/stat"
        case " $* " in *' %F '*) ;; *) exec /usr/bin/stat "$@" ;; esac
        p=${!#}
        [ -e "$p" ] || exit 1
        p=$(readlink -f -- "$p")
        case $p in "$ROOT"/dev/*) [ -f "$p" ] && { echo 'block special file'; exit 0; } ;; esac
        if [ -d "$p" ]; then echo directory; else echo 'regular file'; fi''',
    'findmnt': '''
        echo "$*" >> "$CALLS/findmnt"
        mp=; src=; cols=
        while [ $# -gt 0 ]; do
          case $1 in --mountpoint) mp=$2; shift ;; -S) src=$2; shift ;; -o) cols=$2; shift ;; esac
          shift
        done
        [ -f "$STATE/mounts" ] || exit 1
        rc=1
        while read -r m t s; do
          [ -n "$m" ] || continue
          if [ -z "$mp" ] && [ -z "$src" ] && [ "$cols" = SOURCE,TARGET ]; then
            echo "$s $m"; rc=0
          elif [ -n "$mp" ] && [ "$m" = "$mp" ]; then
            case $cols in FSTYPE,SOURCE) echo "$t $s" ;; FSTYPE) echo "$t" ;; *) echo "$m" ;; esac
            rc=0
          elif [ -n "$src" ] && [ "$(readlink -f -- "$ROOT$s")" = "$(readlink -f -- "$ROOT$src")" ]; then
            echo "$m"; rc=0
          fi
        done < "$STATE/mounts"
        exit $rc''',
    'mount': '''
        echo "$*" >> "$CALLS/mount"
        [ -e "$STATE/mount-fail" ] && { echo 'mount: wrong fs type, bad superblock' >&2; exit 32; }
        args=("$@")
        echo "${args[-1]} cetrafs ${args[-2]}" >> "$STATE/mounts"''',
    'umount': '''
        echo "$*" >> "$CALLS/umount"
        mp=${!#}
        [ -e "$STATE/busy" ] && { echo "umount: $mp: target is busy." >&2; exit 32; }
        grep -v "^$mp " "$STATE/mounts" > "$STATE/mounts.new" || true
        mv "$STATE/mounts.new" "$STATE/mounts"''',
    'fuser': '''
        echo "$*" >> "$CALLS/fuser"
        echo "                     USER        PID ACCESS COMMAND" >&2
        echo "${!#}:  root       4242 F.c.. qemu-system-x86" >&2''',
    'udevadm': '''
        echo "$*" >> "$CALLS/udevadm"
        case $1 in
          info) [ -f "$STATE/udev-props" ] && cat "$STATE/udev-props"; exit 0 ;;
          trigger)
            if [ -f "$STATE/udev-names" ]; then
              u=$(cat "$STATE/udev-names")
              mkdir -p "$ROOT/dev/disk/by-uuid"
              ln -sfn ../../sdo "$ROOT/dev/disk/by-uuid/$u"
              printf 'ID_FS_TYPE=cetrafs\\nID_FS_UUID=%s\\n' "$u" > "$STATE/udev-props"
            fi
            exit 0 ;;
          *) exit 0 ;;
        esac''',
    'modprobe': '''
        echo "$*" >> "$CALLS/modprobe"
        [ -e "$STATE/modprobe-fail" ] && { echo 'modprobe: FATAL: Module cetrafs not found' >&2; exit 1; }
        mkdir -p "$ROOT/sys/module/cetrafs"''',
    'uname': 'echo "$FAKE_KERNEL"',
    'systemctl': '''
        echo "$*" >> "$CALLS/systemctl"
        cmd=$1; u=${2:-}
        st=$STATE/units/$u
        mkdir -p "$STATE/units"
        sid=${u#pegaprox-cetrafs@}; sid=${sid%.service}
        case $cmd in
          daemon-reload) [ -e "$STATE/reload-fail" ] && exit 1; exit 0 ;;
          reset-failed) [ "$(cat "$st.active" 2>/dev/null)" = failed ] && echo inactive > "$st.active"; exit 0 ;;
          enable) [ -e "$STATE/enable-fail" ] && exit 1; : > "$st.enabled" ;;
          disable) rm -f "$st.enabled" ;;
          is-enabled) if [ -e "$st.enabled" ]; then echo enabled; else echo disabled; exit 1; fi ;;
          is-active) a=$(cat "$st.active" 2>/dev/null || echo inactive); echo "$a"; [ "$a" = active ] ;;
          start)
            if [ -e "$STATE/start-fail" ]; then echo failed > "$st.active"; exit 1; fi
            grep -q "^/mnt/pve/$sid " "$STATE/mounts" 2>/dev/null || echo "/mnt/pve/$sid cetrafs /dev/sdo" >> "$STATE/mounts"
            echo active > "$st.active" ;;
          stop)
            # as systemd: a failed unit is not stopped again, its ExecStop does not run
            [ "$(cat "$st.active" 2>/dev/null)" = failed ] && exit 0
            if [ -e "$STATE/busy" ]; then echo failed > "$st.active"; exit 1; fi
            grep -v "^/mnt/pve/$sid " "$STATE/mounts" > "$STATE/mounts.new" 2>/dev/null || true
            mv "$STATE/mounts.new" "$STATE/mounts"
            echo inactive > "$st.active" ;;
        esac''',
    'journalctl': '''
        echo "$*" >> "$CALLS/journalctl"
        echo "pegaprox-cetrafs@san1: the cetrafs volume is on /dev/sdp, not on the device of the conf; not mounted"''',
}


class FakeNode:
    def __init__(self, base):
        self.base = str(base)
        self.root = os.path.join(self.base, 'root')
        self.bin = os.path.join(self.base, 'bin')
        self.state = os.path.join(self.base, 'state')
        self.calls = os.path.join(self.base, 'calls')
        for d in (self.root, self.bin, self.state, self.calls):
            os.makedirs(d, exist_ok=True)
        for name, body in _STUBS.items():
            p = os.path.join(self.bin, name)
            with open(p, 'w') as fh:
                fh.write('#!/bin/bash\n' + textwrap.dedent(body).strip('\n') + '\n')
            os.chmod(p, 0o755)
        for dev in ('sdo', 'sdp'):
            self.write(f'dev/{dev}', '')
        self.link(DEV, '../../sdo')
        self.link(f'/dev/disk/by-uuid/{UUID}', '../../sdo')
        self.write(f'etc/pegaprox/cetrafs/{SID}.conf', cetrafs.datastore_conf(SID, DEV, UUID))
        self.set('udev-props', f'ID_FS_TYPE=cetrafs\nID_FS_UUID={UUID}\n')
        self.set('mounts', '')

    def path(self, rel):
        return os.path.join(self.root, rel.lstrip('/'))

    def write(self, rel, text, mode=0o644):
        p = self.path(rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'w') as fh:
            fh.write(text)
        os.chmod(p, mode)

    def read(self, rel):
        with open(self.path(rel)) as fh:
            return fh.read()

    def link(self, rel, target):
        p = self.path(rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        if os.path.lexists(p):
            os.unlink(p)
        os.symlink(target, p)

    def set(self, name, text):
        p = os.path.join(self.state, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'w') as fh:
            fh.write(text)

    def flag(self, name, on=True):
        p = os.path.join(self.state, name)
        if on:
            open(p, 'w').close()
        elif os.path.exists(p):
            os.unlink(p)

    def mounts(self):
        with open(os.path.join(self.state, 'mounts')) as fh:
            return [ln.split() for ln in fh.read().splitlines() if ln.strip()]

    def called(self, name):
        p = os.path.join(self.calls, name)
        if not os.path.exists(p):
            return []
        with open(p) as fh:
            return fh.read().splitlines()

    def env(self, **extra):
        env = dict(os.environ, PEGAPROX_CETRAFS_ROOT=self.root, PEGAPROX_CETRAFS_PATH=f'{self.bin}:/usr/bin:/bin',
                   PEGAPROX_CETRAFS_WAIT='0', ROOT=self.root, STATE=self.state, CALLS=self.calls,
                   FAKE_KERNEL=KERNEL, PATH=f'{self.bin}:/usr/bin:/bin')
        env.update(extra)
        return env

    def mount_script(self, action, sid=SID, **extra):
        return subprocess.run(['bash', MOUNT_SCRIPT, action, sid], capture_output=True, text=True,
                              env=self.env(**extra), timeout=60)

    def script(self, text, stdin='', **extra):
        return subprocess.run(['bash', '-c', text], input=stdin, capture_output=True, text=True,
                              env=self.env(**extra), timeout=60)


def have_bash():
    return shutil.which('bash') is not None


# ---------------------------------------------------------------------------
# a cluster for the datastore flows
# ---------------------------------------------------------------------------

def _resp(status, data=None, text=''):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = {'data': data}
    r.text = text or '{"data":null}'
    return r


class FakeCluster:
    """nodes {name: online}; each node holds the confs PegaProx wrote there and which of them
    are mounted. answers[(node, action)] = (rc, text) puts another answer of the node script
    in place, over[node] = {status answer keys} another status answer."""

    def __init__(self, nodes=('n1', 'n2'), storages=None, offline=()):
        self.known = {n: n not in offline for n in nodes}
        self.storages = [dict(s) for s in (storages if storages is not None else
                                           [{'storage': 'local', 'type': 'dir', 'path': '/var/lib/vz'}])]
        self.confs = {n: {} for n in nodes}
        self.mounted = {n: set() for n in nodes}
        self.answers, self.over, self.busy = {}, {}, set()
        self.check_facts = {}
        self.guests, self.configs, self.content = [], {}, {}
        self.calls = []
        self.write_fails = {}
        # writes that are done but whose answer gets lost (the call raises afterwards)
        self.lost = set()
        self.ship = SHIP
        m = MagicMock()
        m.host, m.api_port = '192.0.2.10', 8006
        m._api_get.side_effect = self._get
        m._api_post.side_effect = lambda url, **kw: self._write('POST', url, kw)
        m._api_put.side_effect = lambda url, **kw: self._write('PUT', url, kw)
        m._api_delete.side_effect = lambda url, **kw: self._write('DELETE', url, kw)
        self.mgr = m

    def with_datastore(self, sid=SID, nodes=None, **entry):
        nodes = list(nodes or self.known)
        e = dict(STORAGE, storage=sid, path=f'/mnt/pve/{sid}', nodes=','.join(nodes), **entry)
        self.storages.append(e)
        for n in nodes:
            self.confs[n][sid] = cetrafs.datastore_conf(sid, DEV, UUID)
            self.mounted[n].add(sid)
        return e

    # --- the API ------------------------------------------------------------------------

    def _path(self, url):
        return url.split('/api2/json', 1)[1]

    def _get(self, url, **kw):
        path = self._path(url)
        if path == '/nodes':
            return _resp(200, [{'node': n, 'status': 'online' if on else 'offline'} for n, on in self.known.items()])
        if path == '/storage':
            return _resp(200, [dict(e) for e in self.storages])
        if path.startswith('/storage/'):
            sid = path.split('/')[2]
            e = next((s for s in self.storages if s['storage'] == sid), None)
            return _resp(200, dict(e)) if e else _resp(500, None)
        if path == '/cluster/resources?type=vm':
            return _resp(200, self.guests)
        if path in ('/cluster/backup', '/cluster/ha/resources'):
            return _resp(200, [])
        if path.endswith('/content'):
            sid = path.split('/')[4]
            return _resp(200, self.content.get(sid, []))
        if path.endswith('/config'):
            vmid = int(path.split('/')[4])
            return _resp(200, self.configs.get(vmid, {}))
        if path.endswith('/snapshot'):
            return _resp(200, [{'name': 'current'}])
        return _resp(404, None)

    def _write(self, method, url, kw):
        path = self._path(url)
        data = kw.get('data')
        self.calls.append(('pve', method, path, dict(data) if isinstance(data, dict) else data))
        if (method, path) in self.write_fails:
            return _resp(500, None, '{"data":null,"message":"%s"}' % self.write_fails[(method, path)])
        if method == 'POST' and path == '/storage':
            e = {k: str(v) if k in ('shared', 'snapshot-as-volume-chain') else v for k, v in data.items()}
            self.storages.append(e)
        elif path.startswith('/storage/'):
            sid = path.split('/')[2]
            e = next((s for s in self.storages if s['storage'] == sid), None)
            if e is None:
                return _resp(500, None)
            if method == 'DELETE':
                self.storages.remove(e)
            elif data.get('delete') == 'disable':
                e.pop('disable', None)
            else:
                e.update({k: str(v) for k, v in data.items()})
        if (method, path) in self.lost:
            raise ConnectionError('the answer got lost')
        return _resp(200, None)

    def pve(self, method=None):
        return [c for c in self.calls if c[0] == 'pve' and (method is None or c[1] == method)]

    def steps(self, action=None):
        return [(c[1], c[2]) for c in self.calls if c[0] == 'node' and (action is None or c[2] == action)]

    # --- the nodes ----------------------------------------------------------------------

    def status_text(self, node):
        confs = self.confs[node]
        over = dict(conf=[conf_line(s) for s in sorted(confs)],
                    unit=[f'pegaprox-cetrafs@{s}.service {"active" if s in self.mounted[node] else "inactive"} '
                          f'enabled' for s in sorted(confs)],
                    mount=[f'dm-{i + 3} /mnt/pve/{s}' for i, s in enumerate(sorted(self.mounted[node]))],
                    info_rc=[f'dm-{i + 3} 0' for i, _s in enumerate(sorted(self.mounted[node]))],
                    info=[f'dm-{i + 3} {k} {v}' for i, _s in enumerate(sorted(self.mounted[node]))
                          for k, v in (('fenced', 'no'), ('stopped', 'none'), ('corruptions', '0'))])
        over.update(self.over.get(node, {}))
        return answer(**over)

    def node_answer(self, node, action, sid, data):
        if (node, action) in self.answers:
            return self.answers[(node, action)]
        if action == 'check':
            f = dict(device='yes', kname='sdo', fstype='cetrafs', uuid=UUID, link='same', used_at='-',
                     mp='cetrafs' if sid in self.mounted[node] else '-',
                     conf='yes' if sid in self.confs[node] else 'no', unit='inactive')
            f.update(self.check_facts.get(node, {}))
            return 0, ''.join(f'{k}={v}\n' for k, v in f.items()) + 'PP_OK check\n'
        if action == 'up':
            self.confs[node][sid] = data.split('\n', 1)[1]
            self.mounted[node].add(sid)
            return 0, 'PP_OK mounted\n'
        if action == 'start':
            self.mounted[node].add(sid)
            return 0, 'PP_OK mounted\n'
        if action == 'stop':
            if node in self.busy:
                return 5, 'holder: /mnt/pve/san1:  root  4242 F.c.. qemu-system-x86\nPP_ERR still-mounted\n'
            self.mounted[node].discard(sid)
            return 0, 'PP_OK stopped\n'
        if action == 'drop':
            if sid in self.mounted[node]:
                return 5, 'PP_ERR mounted\n'
            self.confs[node].pop(sid, None)
            return 0, 'PP_OK dropped\n'
        return 3, 'PP_ERR no-request\n'

    def run(self, node, steps):
        got = []
        for script, data, _timeout in steps:
            if script == cetrafs.STATUS_SCRIPT:
                self.calls.append(('node', node, 'status'))
                got.append((0, self.status_text(node)))
            elif script == cetrafs.NODE_SCRIPT:
                action, sid = data.split('\n', 1)[0].split(' ')
                self.calls.append(('node', node, action))
                got.append(self.node_answer(node, action, sid, data))
            else:
                raise AssertionError('a script the flows do not send')
        return got, None

    def fan(self, nodes, fn, each):
        return {n: fn(n) for n in nodes}
