"""node1 of the made-up domain of _ocfs2_node, set up for the shipped OCFS2 node scripts, the
node installer and the steps, which all take their root from PEGAPROX_OCFS2_ROOT and their
commands from PEGAPROX_OCFS2_PATH.

On top of NodeRoot's /sys, /proc and configfs: /dev/disk/by-id links to /dev/dm-N, the dm
nodes themselves as sparse files of the LUN's size (a stub stat calls them block devices
with the numbers sysfs gives them), the files PegaProx renders for the domain and the
datastore 'ocfsdata', and stub commands that write each call they get into calls/<name>.
What the stubs answer comes from small state files a test changes:

  state/mounts         "<mountpoint> <fstype> [<maj:min>]" per line, what findmnt sees; mount adds
                       (with the numbers of the device its fstab entry names), umount takes
  state/busy           present: umount says the target is busy, fuser lists a process
  state/units/<u>      "<enabled> <active>" of a unit for systemctl
  state/gone-<u>       present: systemd has no file for the unit (LoadState not-found)
  state/sb/<wwid>      the row mounted.ocfs2 -d prints for that LUN ("-" for none)
  state/quorate        present: pvecm status says Quorate: Yes
  state/apt-sim        what apt-get -s prints
"""
import functools
import os
import subprocess

from _ocfs2_node import CLUSTER, DATA, DATA_UUID, HB, LUNS, NODES, PATHS, PORTALS, REGIONS, SIZES, TARGET, \
    NodeRoot, dm_of, stub
from pegaprox.core import ocfs2_files as F

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = os.path.join(ROOT_DIR, 'packaging', 'ocfs2')
STOREID = 'ocfsdata'
EXTRA_TOOLS = ('cmp', 'base64', 'mktemp', 'mv', 'rm', 'chmod', 'cp', 'sync', 'sort', 'date', 'rmdir', 'ln',
               'setsid', 'dirname', 'basename', 'true', 'false', 'ls', 'id', 'chown', 'truncate')

DOMAIN_ROW = {'name': CLUSTER, 'threshold': 61,
              'hb_luns': [{'wwid': w, 'array': 'array-a', 'region': r} for w, r in zip(HB, REGIONS)],
              'nodes': [{'node': n, 'number': num, 'ip': ip} for n, (ip, num) in NODES.items()]}
DATASTORE_ROW = {'storeid': STOREID, 'wwid': DATA, 'fs_uuid': DATA_UUID, 'size_bytes': SIZES[DATA],
                 'localalloc_mb': 4096}


@functools.lru_cache(maxsize=None)
def tool_path(name):
    """Where this machine has `name`, looked up once per test run."""
    return subprocess.run(['bash', '-c', f'command -v {name}'], capture_output=True, text=True).stdout.strip()


def link_tools(real):
    for t in EXTRA_TOOLS:
        src = tool_path(t)
        if src and not os.path.exists(os.path.join(real, t)):
            os.symlink(src, os.path.join(real, t))


def sb_row(dev, stack='o2cb', cluster=CLUSTER, flag='G', uuid=DATA_UUID, label=STOREID):
    """Header and row of `mounted.ocfs2 -d <dev>`, in its column layout."""
    w = max(len(dev), len('Device')) + 2
    head = f"{'Device':<{w}}{'Stack':<7}{'Cluster':<14}{'F':<3}{'UUID':<34}Label"
    return head + '\n' + f'{dev:<{w}}{stack:<7}{cluster:<14}{flag:<3}{uuid:<34}{label}'


class ScriptNode(NodeRoot):
    def __init__(self, base, i=1):
        super().__init__(base, i)
        self.state = os.path.join(self.base, 'state')
        self.calls = os.path.join(self.base, 'calls')
        for d in (self.state, self.calls, os.path.join(self.state, 'units'), os.path.join(self.state, 'sb')):
            os.makedirs(d, exist_ok=True)
        link_tools(self.real)
        self._devices()
        self._confs()
        self._script_stubs()

    # --- the node --------------------------------------------------------------------------

    def path(self, rel):
        return os.path.join(self.root, rel.lstrip('/'))

    def read(self, rel):
        with open(self.path(rel)) as fh:
            return fh.read()

    def _devices(self):
        for w in LUNS:
            dm = dm_of(self.i, w)
            dev = self.path(f'dev/{dm}')
            os.makedirs(os.path.dirname(dev), exist_ok=True)
            with open(dev, 'wb') as fh:
                fh.truncate(SIZES[w])
            for d, target in (('dev/disk/by-id', f'../../{dm}'), ('dev/mapper', f'../{dm}')):
                os.makedirs(self.path(d), exist_ok=True)
                name = f'dm-uuid-mpath-{w}' if 'by-id' in d else w
                os.symlink(target, self.path(f'{d}/{name}'))
            self.set_sb(w, *(('o2cb', CLUSTER, 'G', REGIONS[HB.index(w)], f'{CLUSTER}-hb{HB.index(w) + 1}')
                             if w in HB else ('o2cb', CLUSTER, 'G', DATA_UUID, STOREID) if w == DATA else ()))

    def set_sb(self, wwid, *row):
        with open(os.path.join(self.state, 'sb', wwid), 'w') as fh:
            fh.write(sb_row(F.device_path(wwid), *row) + '\n' if row else '-\n')

    def _confs(self):
        files = F.domain_files(DOMAIN_ROW, [(TARGET, f'{PORTALS[0]}:3260'), (TARGET, f'{PORTALS[1]}:3260')],
                               held=['libc6', 'libglib2.0-0t64'])
        conf, line = F.datastore_files(CLUSTER, DATASTORE_ROW)
        files.update(conf)
        for p, text in files.items():
            self.f(p.lstrip('/'), text)
        self.f('etc/fstab', '# <file system> <mount point> <type> <options> <dump> <pass>\n'
                            '/dev/pve/root / ext4 errors=remount-ro 0 1\n'
                            f'# pegaprox-ocfs2 {STOREID}: managed by PegaProx, it goes with the datastore\n'
                            f'{line}\n')
        self.f('etc/pve/ha/resources.cfg', 'vm: 100\n\tstate started\n')
        self.f('etc/pve/ha/manager_status', '{"master_node":"node2","node_status":{"node1":"online",'
                                            '"node2":"online","node3":"online"}}\n')
        self.f('proc/uptime', '120.50 300.00\n')
        self.set_mounts([(f'/mnt/pve/{STOREID}', 'ocfs2', self.devnum(DATA)), ('/etc/pve', 'fuse'),
                         ('/dlm', 'ocfs2_dlmfs')])
        for u in ('o2cb.service', 'pegaprox-ocfs2-san.service', 'pegaprox-ocfs2-gate.service',
                  f'pegaprox-ocfs2@{STOREID}.service', 'pegaprox-ocfs2-retry.timer'):
            self.set_unit(u, 'enabled', 'active')
        self.set_unit('ocfs2.service', 'masked', 'inactive')

    def devnum(self, wwid):
        """major:minor of the dm node of that LUN, as sysfs has it on this node"""
        return f"252:{dm_of(self.i, wwid).split('-')[1]}"

    def set_mounts(self, rows):
        """rows of (mountpoint, fstype) or (mountpoint, fstype, major:minor)"""
        with open(os.path.join(self.state, 'mounts'), 'w') as fh:
            fh.write(''.join(' '.join(row) + '\n' for row in rows))

    def mounts(self):
        with open(os.path.join(self.state, 'mounts')) as fh:
            return [tuple(ln.split()[:2]) for ln in fh.read().splitlines() if ln.strip()]

    def set_unit(self, unit, enabled, active):
        with open(os.path.join(self.state, 'units', unit), 'w') as fh:
            fh.write(f'{enabled} {active}\n')

    def flag(self, name, on=True):
        p = os.path.join(self.state, name)
        if on:
            open(p, 'w').close()
        elif os.path.exists(p):
            os.unlink(p)

    # --- the stubs -------------------------------------------------------------------------

    def rec(self, name, body=''):
        """A stub that notes each call (its arguments, and where its stdin came from), then
        runs `body`."""
        stub(self.bin, name, f'printf "%s | stdin=%s\\n" "$*" "$(readlink /proc/$$/fd/0 2>/dev/null)" '
                             f'>> "{self.calls}/{name}"\n' + body)

    def called(self, name):
        p = os.path.join(self.calls, name)
        if not os.path.exists(p):
            return []
        with open(p) as fh:
            return [ln.split(' | stdin=')[0] for ln in fh.read().splitlines()]

    def stdin_of(self, name):
        with open(os.path.join(self.calls, name)) as fh:
            return [ln.split(' | stdin=')[1] for ln in fh.read().splitlines()]

    def _script_stubs(self):
        st, root, real = self.state, self.root, self.real
        # a dm node under the root is a block device with the numbers sysfs has for it
        stub(self.bin, 'stat', f'''\
            for a; do p=$a; done
            case $p in
              "{root}"/dev/dm-*)
                n=${{p##*/}}
                [ -e "{st}/notblock-$n" ] && {{ echo "regular file 0:0"; exit 0; }}
                IFS=: read -r ma mi < "{root}/sys/block/$n/dev" || exit 1
                [ -f "$p" ] || exit 1
                printf 'block special file %x:%x\\n' "$ma" "$mi" ;;
              *) exec "{real}/stat" "$@" ;;
            esac
        ''')
        # tmpfs knows no O_DIRECT
        stub(self.bin, 'dd', f'''\
            set --  $(printf '%s\\n' "$@" | sed -e 's/^\\(iflag\\|oflag\\)=direct,*/\\1=/' -e 's/,direct//' -e '/^[io]flag=$/d')
            exec "{real}/dd" "$@"
        ''')
        # the device numbers of what the fstab entry for a mountpoint names; not on PATH
        devnum = os.path.join(self.base, 'devnum')
        stub(self.base, 'devnum', f'''\
            dev=$(awk -v m="$1" '$1 !~ /^#/ && $2 == m {{ print $1; exit }}' "{root}/etc/fstab")
            n=$(readlink -f "{root}$dev" 2>/dev/null) || exit 0
            cat "{root}/sys/block/${{n##*/}}/dev" 2>/dev/null || true
        ''')
        self.rec('findmnt', f'''\
            mp=; cols=FSTYPE
            while [ $# -gt 0 ]; do
              case $1 in --mountpoint) mp=$2; shift ;; -o) cols=$2; shift ;; esac
              shift
            done
            while read -r m t d; do
              [ "$m" = "$mp" ] || continue
              out=
              for c in $(echo "$cols" | tr , ' '); do
                case $c in FSTYPE) v=$t ;; MAJ:MIN) v=${{d:-0:0}} ;; TARGET) v=$m ;; *) exit 1 ;; esac
                out="$out${{out:+ }}$v"
              done
              echo "$out"
              exit 0
            done < "{st}/mounts"
            exit 1
        ''')
        self.rec('mount', f'''\
            for a; do mp=$a; done
            echo "$mp ocfs2 $("{devnum}" "$mp")" >> "{st}/mounts"
        ''')
        self.rec('umount', f'''\
            for a; do mp=$a; done
            [ -e "{st}/busy" ] && {{ echo "umount: $mp: target is busy." >&2; exit 32; }}
            grep -v "^$mp " "{st}/mounts" > "{st}/mounts.new"; mv "{st}/mounts.new" "{st}/mounts"
        ''')
        self.rec('fuser', f'''\
            for a; do mp=$a; done
            echo "                     USER        PID ACCESS COMMAND" >&2
            echo "$mp:          root     kernel mount $mp" >&2
            [ -e "{st}/busy" ] || exit 1
            echo "                     root       4711 ..c.. qemu-system-x86" >&2
        ''')
        self.rec('systemctl', f'''\
            v=$1; shift
            if [ "$v" = show ]; then
              for u; do :; done
              if [ -e "{st}/gone-$u" ]; then echo not-found; else echo loaded; fi
              exit 0
            fi
            now=; q=; units=
            for a; do case $a in --) ;; --now) now=1 ;; --quiet) q=1 ;; *) units="$units $a" ;; esac; done
            rc=0
            for u in $units; do
              f="{st}/units/$u"; e=disabled; a=inactive
              [ -f "$f" ] && read -r e a < "$f"
              # what systemctl answers for a unit it has no file of and does not run
              if [ -e "{st}/gone-$u" ] && [ "$a" != active ]; then
                case $v in stop|start|restart) rc=5; continue ;; enable|disable) rc=1; continue ;; esac
              fi
              case $v in
                is-enabled) echo "$e"; [ "$e" = enabled ] || rc=1 ;;
                is-active) [ -n "$q" ] || echo "$a"; [ "$a" = active ] || rc=3 ;;
                enable) [ -n "$now" ] && a=active; echo "enabled $a" > "$f" ;;
                disable) echo "disabled $a" > "$f" ;;
                start|restart)
                  if [ -e "{st}/fail-$u" ]; then rc=1; continue; fi
                  echo "$e active" > "$f"
                  case $u in pegaprox-ocfs2@*.service)
                    i=${{u#pegaprox-ocfs2@}}; m=/mnt/pve/${{i%.service}}
                    echo "$m ocfs2 $("{devnum}" "$m")" >> "{st}/mounts" ;;
                  esac ;;
                stop) if [ -e "{st}/fail-$u" ]; then rc=1; continue; fi; echo "$e inactive" > "$f" ;;
                mask) echo "masked $a" > "$f" ;;
                unmask) echo "disabled $a" > "$f" ;;
              esac
            done
            exit $rc
        ''')

        self.rec('mounted.ocfs2', f'''\
            for a; do d=$a; done
            w=${{d##*/dm-uuid-mpath-}}
            if [ "$1" = -f ]; then
              awk -v d="$d" 'BEGIN {{ f = "%-" (length(d) + 2) "s%-7s%-14s%-3s%s\\n"
                printf f, "Device", "Stack", "Cluster", "F", "Nodes"
                printf f, d, "o2cb", "{CLUSTER}", "G", "node1, node2, node3" }}'
              exit 0
            fi
            [ -f "{st}/sb/$w" ] || exit 1
            grep -v '^-$' "{st}/sb/$w" || true
        ''')
        self.rec('hostname', 'echo node1\n')
        self.rec('iscsiadm', f'''\
            case "$*" in
              *"-m session"*) [ -f "{st}/sessions" ] && cat "{st}/sessions" || exit 21 ;;
              *--login*) exit 0 ;;
            esac
        ''')
        self.rec('ha-manager', f'''\
            case "$*" in
              *enable*) sed -i 's/"node1":"online"/"node1":"maintenance"/' "{root}/etc/pve/ha/manager_status" ;;
              *disable*) sed -i 's/"node1":"maintenance"/"node1":"online"/' "{root}/etc/pve/ha/manager_status" ;;
            esac
        ''')
        self.rec('pvecm', f'''\
            if [ -e "{st}/quorate" ]; then echo "Quorate:          Yes"; else echo "Quorate:          No"; fi
        ''')
        self.flag('quorate')
        for t in ('wipefs', 'pvs', 'mkfs.ocfs2', 'o2cb', 'sysctl', 'journalctl', 'qemu-img', 'qemu-io', 'apt-get',
                  'apt-mark', 'apt-cache', 'debugfs.ocfs2'):
            self.rec(t)
        self.rec('blkid', 'exit 2\n')
        self.rec('dpkg-query', 'printf "install ok installed 1.0-1"\n')

    # --- running ---------------------------------------------------------------------------

    def env(self, **extra):
        env = {'PATH': f'{self.bin}:{self.real}', 'HOME': self.base, 'LANG': 'C',
               'PEGAPROX_OCFS2_ROOT': self.root, 'PEGAPROX_OCFS2_PATH': f'{self.bin}:{self.real}'}
        env.update(extra)
        return env

    def run_file(self, name, *args, data=None, wait=None, timeout=60, env=None):
        extra = dict(env or {})
        if wait is not None:
            extra['PEGAPROX_OCFS2_WAIT'] = str(wait)
        return subprocess.run([os.path.join(self.real, 'bash'), os.path.join(PKG, name), *args], input=data,
                              capture_output=True, text=True, env=self.env(**extra), timeout=timeout)

    def run_text(self, script, data=None, timeout=60, env=None):
        return subprocess.run([os.path.join(self.real, 'bash'), '-c', script], input=data, capture_output=True,
                              text=True, env=self.env(**(env or {})), timeout=timeout)
