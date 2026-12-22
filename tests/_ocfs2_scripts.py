"""node1 of the made-up domain of _ocfs2_node, set up for the shipped OCFS2 node scripts, the
node installer and the steps, which all take their root from PEGAPROX_OCFS2_ROOT and their
commands from PEGAPROX_OCFS2_PATH.

On top of NodeRoot's /sys, /proc and configfs: /dev/disk/by-id links to /dev/dm-N, the dm
nodes themselves as sparse files of the LUN's size (a stub stat calls them block devices
with the numbers sysfs gives them), the files PegaProx renders for the domain and the
datastore 'ocfsdata', and stub commands that write each call they get into calls/<name>.
What the stubs answer comes from small state files a test changes:

  state/mounts         "<mountpoint> <fstype> [<maj:min> [<options>]]" per line, what findmnt sees;
                       mount adds (with the numbers of the device its fstab entry names), umount
                       takes, mount -o remount,barrier=N sets barrier=1 in the options or takes it out
  state/remount-noop   present: a remount answers 0 and changes nothing
  state/remount-sleep  the seconds a remount takes before it does anything
  state/busy           present: umount says the target is busy, fuser lists a process
  state/units/<u>      "<enabled> <active>" of a unit for systemctl
  state/gone-<u>       present: systemd has no file for the unit (LoadState not-found)
  state/sb/<wwid>      the row mounted.ocfs2 -d prints for that LUN ("-" for none); without a
                       device it lists every map as /dev/mapper/<wwid> and each of its paths
  state/sb-extra       rows that list appends (a copy of a LUN on another device)
  state/fnodes         the Nodes column of mounted.ocfs2 -f (default: the three nodes)
  state/hb/<wwid>[.k]  the slot rows of debugfs.ocfs2 -R hb, per call k when there is one
  state/hbfail-<wwid>  present: that read fails
  state/fsck-rc        the exit of fsck.ocfs2 (0 without)
  state/fstrim-fail    present: fstrim fails
  state/quorate        present: pvecm status says Quorate: Yes
  state/apt-sim        what apt-get -s prints
  state/sessions       what iscsiadm -m session lists (none: exit 21); a login adds its line
  state/loginfail-<p>  how many logins to portal p fail (exit 8) before one works

domain_conf_v2() and store_conf_v2() write the format 2 files as literal text, key by key in
the layout PegaProx renders them.
"""
import functools
import os
import subprocess

from _ocfs2_node import CLUSTER, DATA, DATA_UUID, HB, LUNS, NODES, PATHS, PORTALS, REGIONS, SIZES, TARGET, \
    NodeRoot, dirs, dm_of, stub
from pegaprox.core import ocfs2_files as F

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = os.path.join(ROOT_DIR, 'packaging', 'ocfs2')
STOREID = 'ocfsdata'
EXTRA_TOOLS = ('cmp', 'base64', 'mktemp', 'mv', 'rm', 'chmod', 'cp', 'sync', 'sort', 'date', 'rmdir', 'ln',
               'setsid', 'dirname', 'basename', 'true', 'false', 'ls', 'id', 'chown', 'truncate', 'flock')

DOMAIN_ROW = {'name': CLUSTER, 'threshold': 61,
              'regions': [{'wwid': w, 'uuid': r, 'role': 'heartbeat', 'position': i}
                          for i, (w, r) in enumerate(zip(HB, REGIONS), 1)],
              'nodes': [{'node': n, 'number': num, 'ip': ip} for n, (ip, num) in NODES.items()]}
DATASTORE_ROW = {'storeid': STOREID, 'wwid': DATA, 'fs_uuid': DATA_UUID, 'size_bytes': SIZES[DATA],
                 'localalloc_mb': 4096}


def domain_conf_v2(wwids, uuids, conf_sha256, configfs_sha256, *, cluster=CLUSTER, targets='', ha=1, held=''):
    """domain.conf in format 2 as text. The hashes are one value or a list of two."""
    def joined(v):
        return v if isinstance(v, str) else ','.join(v)
    return '\n'.join([F.HEADER, 'FORMAT=2', f'CLUSTER={cluster}', f'HB_WWIDS={joined(wwids)}',
                      f'REGION_UUIDS={joined(uuids)}', f'TARGETS={joined(targets)}', f'HA_MAINTENANCE={ha}',
                      f'CONF_SHA256={joined(conf_sha256)}', f'CONFIGFS_SHA256={joined(configfs_sha256)}',
                      f'HELD={joined(held)}']) + '\n'


def store_conf_v2(storeid=STOREID, wwid=DATA, uuid=DATA_UUID, *, offline='fsck', oid='0123456789abcdef',
                  since=1764547200, mode='check', node='node1', remount=1, reenable=STOREID, size=SIZES[DATA]):
    """<storeid>.conf in format 2: the datastore with its offline hold"""
    lines = [F.HEADER, 'FORMAT=2', f'STOREID={storeid}', f'WWID={wwid}', f'UUID={uuid}', f'CLUSTER={CLUSTER}',
             f'MOUNTPOINT=/mnt/pve/{storeid}', f'MIN_SIZE={size}']
    for k, v in (('OFFLINE', offline), ('OFFLINE_ID', oid), ('OFFLINE_SINCE', since), ('FSCK_MODE', mode),
                 ('FSCK_NODE', node), ('REMOUNT', remount), ('REENABLE', reenable)):
        if v is not None:
            lines.append(f'{k}={v}')
    return '\n'.join(lines) + '\n'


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
            dirs(os.path.dirname(dev))
            with open(dev, 'wb') as fh:
                fh.truncate(SIZES[w])
            self.f(f'sys/block/{dm}/queue/logical_block_size', '512\n')
            for d, target in (('dev/disk/by-id', f'../../{dm}'), ('dev/mapper', f'../{dm}')):
                dirs(self.path(d))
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
            # the size of a filesystem, as the trim reads it: state/fs-size or 10 GiB
            if [ "$1" = -f ] && [ "$3" = '%b %S' ]; then
                if [ -f "{st}/fs-size" ]; then cat "{st}/fs-size"; else echo "2621440 4096"; fi
                exit 0
            fi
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
            while read -r m t d o; do
              [ "$m" = "$mp" ] || continue
              out=
              for c in $(echo "$cols" | tr , ' '); do
                case $c in FSTYPE) v=$t ;; MAJ:MIN) v=${{d:-0:0}} ;; TARGET) v=$m ;; OPTIONS) v=${{o:-rw,noatime}} ;; *) exit 1 ;; esac
                out="$out${{out:+ }}$v"
              done
              echo "$out"
              exit 0
            done < "{st}/mounts"
            exit 1
        ''')
        self.rec('mount', f'''\
            for a; do mp=$a; done
            case "$1 $2" in
              "-o remount,barrier="[01])
                [ -e "{st}/remount-sleep" ] && sleep "$(cat "{st}/remount-sleep")"
                [ -e "{st}/remount-noop" ] && exit 0
                b=${{2#remount,barrier=}}
                awk -v m="$mp" -v b="$b" '$1 == m {{ o = ($4 == "" ? "rw,noatime" : $4); gsub(/,?barrier=1/, "", o)
                  if (b == "1") o = o ",barrier=1"; $4 = o }} {{ print }}' "{st}/mounts" > "{st}/mounts.new"
                mv "{st}/mounts.new" "{st}/mounts" ;;
              *) echo "$mp ocfs2 $("{devnum}" "$mp")" >> "{st}/mounts" ;;
            esac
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
            for a; do case $a in --|--no-block) ;; --now) now=1 ;; --quiet) q=1 ;; *) units="$units $a" ;; esac; done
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
                  # o2cb brings its cluster online when it really starts; systemd starts
                  # nothing for a unit it holds active
                  if [ "$u" = o2cb.service ] && {{ [ "$a" != active ] || [ "$v" = restart ]; }}; then
                    mkdir -p -- "{self.root}/sys/kernel/config/cluster/{CLUSTER}"
                  fi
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
            if [ "$1" = -d ] && [ $# -eq 1 ]; then
              [ ! -e "{st}/sbscan-fail" ] || exit 1
              printf '%-48s%-7s%-14s%-3s%-34s%s\\n' Device Stack Cluster F UUID Label
              for f in "{st}"/sb/*; do
                w=${{f##*/}}
                row=$(sed -n 2p "$f")
                [ -n "$row" ] || continue
                rest=$(printf '%s\\n' "$row" | sed 's/^[^ ]* *//')
                dm=$(readlink "{root}/dev/disk/by-id/dm-uuid-mpath-$w" 2>/dev/null) || continue
                dm=${{dm##*/}}
                printf '%-48s%s\\n' "/dev/mapper/$w" "$rest"
                for sl in "{root}/sys/block/$dm/slaves"/*; do
                  [ -e "$sl" ] || continue
                  printf '%-48s%s\\n' "/dev/${{sl##*/}}" "$rest"
                done
              done
              [ ! -f "{st}/sb-extra" ] || cat "{st}/sb-extra"
              exit 0
            fi
            for a; do d=$a; done
            w=${{d##*/dm-uuid-mpath-}}
            if [ "$1" = -f ]; then
              nodes="node1, node2, node3"
              [ ! -f "{st}/fnodes" ] || nodes=$(cat "{st}/fnodes")
              awk -v d="$d" -v n="$nodes" 'BEGIN {{ f = "%-" (length(d) + 2) "s%-7s%-14s%-3s%s\\n"
                printf f, "Device", "Stack", "Cluster", "F", "Nodes"
                printf f, d, "o2cb", "{CLUSTER}", "G", n }}'
              exit 0
            fi
            [ -f "{st}/sb/$w" ] || exit 1
            grep -v '^-$' "{st}/sb/$w" || true
        ''')
        self.rec('hostname', 'echo node1\n')
        # a login adds its session, unless state/loginfail-<portal> still counts failures
        self.rec('iscsiadm', f'''\
            case "$*" in
              *"-m session"*) [ -f "{st}/sessions" ] && cat "{st}/sessions" || exit 21 ;;
              *--login*)
                t=; p=
                while [ $# -gt 0 ]; do case $1 in -T) t=$2; shift ;; -p) p=$2; shift ;; esac; shift; done
                n=0
                [ ! -f "{st}/loginfail-$p" ] || n=$(cat "{st}/loginfail-$p")
                if [ "$n" -gt 0 ]; then echo $((n - 1)) > "{st}/loginfail-$p"; exit 8; fi
                echo "tcp: [9] $p,1 $t (non-flash)" >> "{st}/sessions" ;;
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
                  'apt-mark', 'apt-cache'):
            self.rec(t)
        # the slot rows of a heartbeat region; the other commands of debugfs answer nothing
        self.rec('debugfs.ocfs2', f'''\
            [ "$1 $2" = "-R hb" ] || exit 0
            for a; do d=$a; done
            w=${{d##*/dm-uuid-mpath-}}
            [ ! -e "{st}/hbfail-$w" ] || exit 1
            n=0
            [ ! -f "{st}/hbn-$w" ] || n=$(cat "{st}/hbn-$w")
            echo $((n + 1)) > "{st}/hbn-$w"
            printf '\\t%4s: %4s %16s %16s %8s\\n' node node seq generation checksum
            if [ -f "{st}/hb/$w.$n" ]; then cat "{st}/hb/$w.$n"; elif [ -f "{st}/hb/$w" ]; then cat "{st}/hb/$w"; fi
        ''')
        self.rec('fsck.ocfs2', f'''\
            for a; do d=$a; done
            echo "Checking OCFS2 filesystem in $d"
            rc=0
            [ ! -f "{st}/fsck-rc" ] || rc=$(cat "{st}/fsck-rc")
            exit "$rc"
        ''')
        self.rec('fstrim', f'''\
            for a; do mp=$a; done
            if [ -e "{st}/fstrim-fail" ]; then echo "fstrim: $mp: the discard operation is not supported" >&2; exit 1; fi
            # a part of a run takes state/fstrim-sleep seconds when that is there
            [ ! -f "{st}/fstrim-sleep" ] || sleep "$(cat "{st}/fstrim-sleep")"
            echo "$mp: 1 GiB (1073741824 bytes) trimmed"
        ''')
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
