"""The LUN read of the guided cetrafs add (core/cetrafs.py LUNS_SCRIPT) through a real bash against
a made-up node: the multipath maps and their paths, a LUN seen over two iSCSI sessions without
multipath, local disks, the by-id links PegaProx picks its path from, holders, partitions,
mounts, swap, LVM PVs, the signatures wipefs, blkid and cetrafs_id read, the OCFS2 heartbeat
regions, the iSCSI targets and the datastore confs of PegaProx; and that it only reads.

LunNode is shared with the format tests: a node root under a temp dir whose block devices are
directories in sys/block and regular files in dev, with stubs for what reads a device.

MK Dec 2026
"""
import os
import shutil
import subprocess
import textwrap

import pytest

from pegaprox.core import cetrafs

pytestmark = pytest.mark.skipif(shutil.which('bash') is None, reason='needs bash')

# the lab LUN: TrueNAS over two iSCSI sessions, no multipath
LAB = '36589cfc000000380d72d5fec9e217399'
LAB_WWN = 'wwn-0x6589cfc000000380d72d5fec9e217399'
# a LUN behind a multipath map on its two paths
MP = '36001405aa11bb22cc33dd44ee55ff66'
UUID = '42a939d3-7a86-4e3f-aad4-03e8130999b7'
GIB = 1024 ** 3

_STUBS = {
    # the block devices are regular files: only the type question is made up
    'stat': '''
        case " $* " in *' %F '*) ;; *) exec /usr/bin/stat "$@" ;; esac
        p=${!#}
        [ -e "$p" ] || exit 1
        p=$(readlink -f -- "$p")
        case $p in "$ROOT"/dev/*) [ -f "$p" ] && { echo 'block special file'; exit 0; } ;; esac
        echo 'regular file' ''',
    'wipefs': '''
        echo "$*" >> "$CALLS/wipefs"
        d=$(basename "$(readlink -f -- "${!#}")")
        [ -e "$STATE/hang-$d" ] && sleep 10
        [ -f "$STATE/wipefs-$d" ] && cat "$STATE/wipefs-$d"
        exit 0''',
    'blkid': '''
        echo "$*" >> "$CALLS/blkid"
        d=$(basename "$(readlink -f -- "${!#}")")
        if [ -f "$STATE/blkid-$d" ]; then cat "$STATE/blkid-$d"; exit 0; fi
        exit 2''',
    'pvs': '''
        echo "$*" >> "$CALLS/pvs"
        [ -f "$STATE/pvs-hook" ] && bash "$STATE/pvs-hook"
        [ -e "$STATE/pvs-fail" ] && exit 5
        [ -f "$STATE/pvs" ] && cat "$STATE/pvs"
        exit 0''',
    'udevadm': '''
        echo "$*" >> "$CALLS/udevadm"
        case $1 in
          info) [ -f "$STATE/udev-props" ] && cat "$STATE/udev-props" ;;
        esac
        exit 0''',
    'dd': '''
        echo "$*" >> "$CALLS/dd"
        for a; do case $a in skip=*) off=${a#skip=} ;; if=*) dev=${a#if=} ;; esac; done
        d=$(basename "$(readlink -f -- "$dev")")
        [ -e "$STATE/hang-$d" ] && sleep 30
        if [ -e "$STATE/readfail-$d" ]; then head -c 4096 /dev/zero; echo 'dd: Input/output error' >&2; exit 1; fi
        if [ -e "$STATE/data-$d-$off" ]; then head -c 16777216 /dev/urandom; else head -c 16777216 /dev/zero; fi''',
    'mkfs.cetra': '''
        printf '%s\\n' "$*" >> "$CALLS/mkfs.cetra"
        # stdin is /dev/null, so that no question of mkfs.cetra is ever answered
        [ "$(readlink /proc/self/fd/0)" = /dev/null ] || { echo 'stdin is not /dev/null' >&2; exit 9; }
        case " $* " in *' -n '*)
          [ -e "$STATE/dry-fail" ] && { echo 'mkfs.cetra: 2 GiB hold 1 block group, -M 3 needs 3' >&2; exit 1; }
          # what mkfs.cetra 0.11 prints (the lab, 22.12.2026): Block Groups as state/bgs says (16
          # without), Zone Groups the larger of 16 and -M, no more than the Block Groups
          b=16; [ -e "$STATE/bgs" ] && b=$(cat "$STATE/bgs")
          m=; prev=
          for a; do [ "$prev" = -M ] && m=$a; prev=$a; done
          z=$m; [ "$z" -ge 16 ] || z=16
          if [ "$z" -gt "$b" ]; then
            echo "note: -z $z exceeds what this device can back ($b Block Group(s)); using -z $b instead"
            z=$b
          fi
          [ "$m" -gt "$b" ] && echo "warning: $z Zone Group(s) for up to $m nodes (-M): at most $b node(s) can ever write to this"
          echo 'cetrafs mkfs (DRY-RUN)'
          if [ -e "$STATE/dry-nocount" ]; then echo '  device bytes: 4294967296'; exit 0; fi
          echo "  ZGs: $z, BGs: $b, BG size: 262144 blocks (1024 MiB)"
          echo "  node_table: LBA 12368+64 (capacity $m nodes)"
          exit 0 ;;
        esac
        [ -e "$STATE/mkfs-fail" ] && { echo 'mkfs.cetra: device is in use' >&2; exit 3; }
        lab=; prev=
        for a; do [ "$prev" = -L ] && lab=$a; prev=$a; done
        # the new volume: what cetrafs_id reads on this node from now on
        printf 'ID_FS_TYPE=cetrafs\\nID_FS_UUID=%s\\nID_FS_LABEL=%s\\n' "$(cat "$STATE/new-uuid")" "$lab" \
          > "$STATE/cid-$(basename "$(readlink -f -- "$1")")"
        echo 'mkfs.cetra: done' ''',
}

_CID = '''#!/bin/bash
echo "$*" >> "$CALLS/cetrafs_id"
[ -f "$STATE/cid-rc" ] && exit "$(cat "$STATE/cid-rc")"
d=$(basename "$(readlink -f -- "$1")")
if [ -f "$STATE/cid-$d" ]; then cat "$STATE/cid-$d"; exit 0; fi
exit 1
'''


class LunNode:
    """A node root with block devices: disk(), mpath() and link() make them, the files under
    state/ decide what wipefs, blkid, cetrafs_id, pvs, dd and mkfs.cetra answer."""

    def __init__(self, base, tools=True):
        self.base = str(base)
        self.root = os.path.join(self.base, 'root')
        self.bin = os.path.join(self.base, 'bin')
        self.state = os.path.join(self.base, 'state')
        self.calls = os.path.join(self.base, 'calls')
        for d in (self.root, self.bin, self.state, self.calls):
            os.makedirs(d, exist_ok=True)
        for name, body in _STUBS.items():
            self._exe(os.path.join(self.bin, name), '#!/bin/bash\n' + textwrap.dedent(body).strip('\n') + '\n')
        if tools:
            self._exe(self.path(cetrafs.CETRAFS_ID), _CID)
        self.write('proc/self/mountinfo', '')
        self.write('proc/swaps', 'Filename\tType\tSize\tUsed\tPriority\n')
        os.makedirs(self.path('dev/disk/by-id'), exist_ok=True)
        self.minor = 0

    def _exe(self, p, text):
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'w') as fh:
            fh.write(text)
        os.chmod(p, 0o755)

    def path(self, rel):
        return os.path.join(self.root, rel.lstrip('/'))

    def write(self, rel, text):
        p = self.path(rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'w') as fh:
            fh.write(text)

    def set(self, name, text=''):
        with open(os.path.join(self.state, name), 'w') as fh:
            fh.write(text)

    def link(self, name, kname):
        p = self.path(f'dev/disk/by-id/{name}')
        if os.path.lexists(p):
            os.unlink(p)
        os.symlink(f'../../{kname}', p)

    def disk(self, sd, wwid=None, size=4 * GIB, vendor='TrueNAS', model='iSCSI Disk', state='running', vpd=None,
             serial=True, parts=(), links=True):
        self.minor += 16
        dev = f'8:{self.minor}'
        b = f'sys/block/{sd}'
        self.write(f'{b}/dev', dev + '\n')
        self.write(f'{b}/size', f'{size // 512}\n')
        self.write(f'{b}/device/state', state + '\n')
        self.write(f'{b}/device/vendor', vendor + '\n')
        self.write(f'{b}/device/model', model + '\n')
        if vpd:
            self.write(f'{b}/device/wwid', vpd + '\n')
        os.makedirs(self.path(f'{b}/holders'), exist_ok=True)
        for p in parts:
            os.makedirs(self.path(f'{b}/{p}'), exist_ok=True)
        if wwid and serial:
            self.write(f'run/udev/data/b{dev}', f'E:ID_SERIAL={wwid}\nE:DEVTYPE=disk\n')
        self.write(f'dev/{sd}', '')
        if wwid and links and wwid.startswith('3'):
            self.link(f'wwn-0x{wwid[1:]}', sd)
            self.link(f'scsi-{wwid}', sd)
        return dev

    def mpath(self, dm, wwid, slaves, size=8 * GIB):
        b = f'sys/block/{dm}'
        self.write(f'{b}/dev', f'252:{dm[3:]}\n')
        self.write(f'{b}/size', f'{size // 512}\n')
        self.write(f'{b}/dm/uuid', f'mpath-{wwid}\n')
        self.write(f'{b}/dm/name', f'{wwid}\n')
        os.makedirs(self.path(f'{b}/holders'), exist_ok=True)
        for s in slaves:
            self.disk(s, wwid, size=size, links=False)
            os.makedirs(self.path(f'{b}/slaves/{s}'), exist_ok=True)
            os.makedirs(self.path(f'sys/block/{s}/holders/{dm}'), exist_ok=True)
        self.write(f'dev/{dm}', '')
        self.link(f'dm-uuid-mpath-{wwid}', dm)
        self.link(f'scsi-{wwid}', dm)

    def hold(self, dev, holder):
        os.makedirs(self.path(f'sys/block/{dev}/holders/{holder}'), exist_ok=True)

    def called(self, name):
        p = os.path.join(self.calls, name)
        if not os.path.exists(p):
            return []
        with open(p) as fh:
            return fh.read().splitlines()

    def env(self, **extra):
        env = dict(os.environ, PEGAPROX_CETRAFS_ROOT=self.root, PEGAPROX_CETRAFS_PATH=f'{self.bin}:/usr/bin:/bin',
                   ROOT=self.root, STATE=self.state, CALLS=self.calls, PATH=f'{self.bin}:/usr/bin:/bin')
        env.update(extra)
        return env

    def run(self, script, stdin='', timeout=120, **extra):
        return subprocess.run(['bash', '-c', script], input=stdin, capture_output=True, text=True,
                              env=self.env(**extra), timeout=timeout)

    def read(self):
        r = self.run(cetrafs.LUNS_SCRIPT)
        assert r.returncode == 0, r.stderr
        return cetrafs.lun_facts(os.path.basename(self.base), r.stdout)


def lab_node(base, name):
    """A node of the lab's shape: the TrueNAS LUN on sdo and sdp without multipath, a multipath
    LUN on dm-3 (sdq, sdr) and the local boot disk sda with its partitions."""
    n = LunNode(os.path.join(str(base), name))
    n.disk('sdo', LAB)
    n.disk('sdp', LAB)
    n.mpath('dm-3', MP, ('sdq', 'sdr'))
    n.disk('sda', f'Samsung_SSD_860_{name}', size=500 * GIB, vendor='ATA', model='Samsung SSD', parts=('sda1', 'sda2'))
    return n


@pytest.fixture
def two(tmp_path):
    return lab_node(tmp_path, 'n1'), lab_node(tmp_path, 'n2')


def _list(nodes, **kw):
    facts = {os.path.basename(n.base): n.read() for n in nodes}
    luns, cut = cetrafs.lun_list(sorted(facts), facts, cluster_size=len(facts), **kw)
    return {x['wwid']: x for x in luns}, cut, facts


# --- what the read sees ------------------------------------------------------------------------

def test_the_script_is_framed_and_parses_with_bash():
    assert cetrafs.LUNS_SCRIPT.count(cetrafs.LUNS_HEADER) == 1 and cetrafs.LUNS_SENTINEL in cetrafs.LUNS_SCRIPT
    r = subprocess.run(['bash', '-n'], input=cetrafs.LUNS_SCRIPT, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr


def test_a_plain_lun_on_two_paths_and_a_multipath_lun_are_found_on_both_nodes(two):
    luns, cut, facts = _list(two)
    assert not cut and all(f['readable'] for f in facts.values())
    lab = luns[LAB]
    assert lab['state'] == 'empty' and lab['seen_on'] == ['n1', 'n2'] and lab['multipath'] is False
    # PegaProx picks the wwn link of the disk, the same on both nodes
    assert lab['path'] == f'/dev/disk/by-id/{LAB_WWN}'
    assert lab['size'] == 4 * GIB and lab['max_writers'] == 4 and lab['vendor'] == 'TrueNAS'
    assert lab['model'] == 'iSCSI Disk'
    # two paths without multipath: a warning, no reason
    assert {(w['code'], w['node']) for w in lab['warnings']} == {('no_multipath', 'n1'), ('no_multipath', 'n2')}
    mp = luns[MP]
    assert mp['state'] == 'empty' and mp['multipath'] is True
    assert mp['path'] == f'/dev/disk/by-id/dm-uuid-mpath-{MP}' and mp['warnings'] == []
    # the boot disk of each node: seen on one node only, with partitions
    local = [x for w, x in luns.items() if w.startswith('Samsung')]
    assert len(local) == 2 and all(x['state'] == 'blocked' for x in local)
    assert all({'local_disk', 'partitions'} <= {r['code'] for r in x['reasons']} for x in local)
    # the empty ones first, the largest first
    order = [x['wwid'] for x in cetrafs.lun_list(['n1', 'n2'], facts, cluster_size=2)[0]]
    assert order[:2] == [MP, LAB]


def test_the_read_only_reads(two):
    n1, _n2 = two
    n1.read()
    for line in n1.called('wipefs'):
        assert line.startswith('-n -- '), line
    for line in n1.called('blkid'):
        assert line.startswith('-p -o export -- '), line
    assert n1.called('pvs') == ['--readonly --noheadings -o pv_name,vg_name']
    assert n1.called('mkfs.cetra') == [] and n1.called('dd') == [] and n1.called('udevadm') == []
    # the paths of a map are read through the map, a disk on each of its paths
    read = sorted(ln.rsplit('/', 1)[-1] for ln in n1.called('blkid'))
    assert read == ['dm-3', 'sda', 'sdo', 'sdp']
    for word in ('mkfs', 'wipefs -a', 'dd ', 'udevadm trigger', 'modprobe', '--force'):
        assert word not in cetrafs._LUN_FUNCS, word


def test_a_cetrafs_volume_is_ready_to_add_with_its_uuid_and_label(two):
    for n in two:
        for d in ('sdo', 'sdp'):
            n.set(f'cid-{d}', f'ID_FS_TYPE=cetrafs\nID_FS_UUID={UUID}\nID_FS_LABEL=vmstore\n')
    luns, _cut, _f = _list(two)
    lab = luns[LAB]
    assert lab['state'] == 'cetrafs' and lab['uuid'] == UUID and lab['label'] == 'vmstore' and lab['reasons'] == []
    order = [x['wwid'] for x in cetrafs.lun_list(['n1', 'n2'], _f, cluster_size=2)[0]]
    assert order[0] == LAB


def test_a_cetrafs_volume_on_one_node_only_or_two_volumes_block_it(two):
    n1, n2 = two
    n1.set('cid-sdo', f'ID_FS_TYPE=cetrafs\nID_FS_UUID={UUID}\n')
    luns, _c, _f = _list(two)
    assert luns[LAB]['state'] == 'blocked' and [r['code'] for r in luns[LAB]['reasons']] == ['state_differs']
    n2.set('cid-sdo', 'ID_FS_TYPE=cetrafs\nID_FS_UUID=00000000-7a86-4e3f-aad4-03e8130999b7\n')
    luns, _c, _f = _list(two)
    assert [r['code'] for r in luns[LAB]['reasons']] == ['uuid_differs'] and luns[LAB]['uuid'] is None


def test_a_node_without_cetrafs_tools_cannot_say_a_lun_is_empty(tmp_path):
    n1 = lab_node(tmp_path, 'n1')
    n2 = LunNode(os.path.join(str(tmp_path), 'n2'), tools=False)
    n2.disk('sdo', LAB)
    n2.disk('sdp', LAB)
    luns, _c, _f = _list([n1, n2])
    assert luns[LAB]['state'] == 'blocked'
    assert [(r['code'], r['node']) for r in luns[LAB]['reasons']] == [('tools_missing', 'n2')]


@pytest.mark.parametrize('make, code', [
    (lambda n: n.write('proc/self/mountinfo', '30 1 8:16 / /mnt/x rw - ext4 /dev/sdo rw\n'), 'mounted'),
    (lambda n: n.write('proc/swaps', 'Filename Type\n/dev/sdp partition 1 0 -2\n'), 'mounted'),
    # listed by a /dev/mapper name that leads to the device
    (lambda n: (os.makedirs(n.path('dev/mapper'), exist_ok=True), os.symlink('../sdp', n.path('dev/mapper/swapmap')),
                n.write('proc/swaps', 'Filename Type\n/dev/mapper/swapmap partition 1 0 -2\n')), 'mounted'),
    (lambda n: n.hold('sdo', 'dm-7'), 'holders'),
    (lambda n: os.makedirs(n.path('sys/block/sdo/sdo1')), 'partitions'),
    (lambda n: n.set('blkid-sdo', 'PTTYPE=gpt\n'), 'partitions'),
    (lambda n: n.set('blkid-sdo', 'TYPE=ext4\nLABEL=backup\n'), 'signature'),
    (lambda n: n.set('wipefs-sdp', 'DEVICE OFFSET TYPE UUID LABEL\nsdp 0x438 xfs abc\n'), 'signature'),
    (lambda n: n.set('blkid-sdo', 'TYPE=LVM2_member\n'), 'lvm_pv'),
    (lambda n: n.set('pvs', '  /dev/sdp vg_san\n'), 'lvm_pv'),
    (lambda n: n.set('pvs-fail'), 'pvs_unread'),
    (lambda n: n.set('blkid-sdo', 'TYPE=ocfs2\n'), 'ocfs2'),
    (lambda n: n.write('sys/kernel/config/cluster/pp1/heartbeat/AB12/dev', 'sdo\n'), 'ocfs2'),
    (lambda n: n.set('hang-sdo') or n.set('hang-sdp'), 'signature_unread'),
    # a cetrafs_id that cannot run (127) or was killed says nothing, it never reads as "no cetrafs"
    (lambda n: n.set('cid-rc', '127'), 'signature_unread'),
    (lambda n: n.set('cid-rc', '137'), 'signature_unread'),
])
def test_what_uses_the_lun_on_one_node_blocks_it_with_that_node_named(two, make, code):
    make(two[1])
    luns, _c, _f = _list(two)
    lab = luns[LAB]
    assert lab['state'] == 'blocked'
    assert (code, 'n2') in {(r['code'], r['node']) for r in lab['reasons']}, lab['reasons']
    assert all(r['text'] and r['node'] in (None, 'n2') for r in lab['reasons'])


def test_a_path_that_is_down_is_not_read_and_the_other_one_is(two):
    n1, n2 = two
    n2.write('sys/block/sdo/device/state', 'transport-offline\n')
    luns, _c, _f = _list(two)
    lab = luns[LAB]
    assert lab['state'] == 'empty' and ('path_down', 'n2') in {(w['code'], w['node']) for w in lab['warnings']}
    assert not [ln for ln in n2.called('blkid') if ln.endswith('/sdo')]
    # with no path left that reads, nothing is known of its signatures
    n2.write('sys/block/sdp/device/state', 'offline\n')
    luns, _c, _f = _list(two)
    assert ('signature_unread', 'n2') in {(r['code'], r['node']) for r in luns[LAB]['reasons']}


def test_a_datastore_conf_of_pegaprox_on_a_node_blocks_its_lun(two):
    two[0].write('etc/pegaprox/cetrafs/san1.conf', cetrafs.datastore_conf('san1', f'/dev/disk/by-id/{LAB_WWN}', UUID))
    luns, _c, facts = _list(two)
    # udev's last word: the link of the LUN points at its second path
    assert facts['n1']['confs'] == [{'storage': 'san1', 'device': f'/dev/disk/by-id/{LAB_WWN}', 'uuid': UUID,
                                     'kname': 'sdp'}]
    assert [(r['code'], r['node']) for r in luns[LAB]['reasons']] == [('datastore', 'n1')]


def test_a_lun_one_node_names_by_its_map_and_the_other_by_its_disk_is_blocked(tmp_path):
    n1 = LunNode(os.path.join(str(tmp_path), 'n1'))
    n1.mpath('dm-4', LAB, ('sdo', 'sdp'), size=4 * GIB)
    n2 = LunNode(os.path.join(str(tmp_path), 'n2'))
    n2.disk('sdo', LAB)
    n2.disk('sdp', LAB)
    luns, _c, _f = _list([n1, n2])
    assert luns[LAB]['state'] == 'blocked' and luns[LAB]['path'] == ''
    assert [r['code'] for r in luns[LAB]['reasons']] == ['path_differs']


def test_a_disk_known_only_by_the_kernel_designator_gets_the_wwid_multipath_would_give(tmp_path):
    n1 = LunNode(os.path.join(str(tmp_path), 'n1'))
    n1.disk('sdo', LAB, serial=False, vpd='naa.' + LAB[1:])
    f = n1.read()
    assert LAB in cetrafs._node_luns(f)


def test_a_node_that_lists_more_devices_than_one_read_takes_says_its_list_was_cut(two, monkeypatch):
    script = cetrafs.LUNS_SCRIPT.replace(f'-gt {cetrafs.LUN_DEVS_MAX} ]', '-gt 2 ]')
    assert script != cetrafs.LUNS_SCRIPT
    n1, n2 = two
    r = n2.run(script)
    facts = {'n1': n1.read(), 'n2': cetrafs.lun_facts('n2', r.stdout)}
    assert facts['n2']['cut'] is True
    luns, cut = cetrafs.lun_list(['n1', 'n2'], facts, cluster_size=2)
    assert cut is True
    # the LAB disks are past the cut on n2: not known there, never "not seen"
    lab = next(x for x in luns if x['wwid'] == LAB)
    assert ('list_cut', 'n2') in {(r['code'], r['node']) for r in lab['reasons']}
    assert 'not_seen' not in {r['code'] for r in lab['reasons']}


def test_an_answer_cut_short_reads_as_a_node_not_read(two):
    r = two[0].run(cetrafs.LUNS_SCRIPT)
    half = r.stdout[:len(r.stdout) // 2]
    f = cetrafs.lun_facts('n1', half)
    assert f['readable'] is False and f['error']
    luns, _c = cetrafs.lun_list(['n1', 'n2'], {'n1': f, 'n2': two[1].read()}, cluster_size=2)
    lab = next(x for x in luns if x['wwid'] == LAB)
    assert ('node_unreadable', 'n1') in {(r['code'], r['node']) for r in lab['reasons']}


def test_a_device_started_at_the_end_of_the_signature_budget_still_gets_its_reads():
    # three reads of 6 s each after the last start: a section ended by its timeout leaves the
    # signatures of every LUN of the node unread
    secs = {name: t for name, t, _cap, _fn in cetrafs._LUN_SECTIONS}
    assert secs['sigs'] >= cetrafs.LUN_SIG_BUDGET + 3 * 6
    assert cetrafs.LUNS_SCRIPT.count('_bnd ') >= 3 and '_bnd cid 6 ' in cetrafs.LUNS_SCRIPT


def test_a_cetrafs_id_that_says_no_cetrafs_with_its_own_exit_leaves_the_lun_empty(two):
    # the stub says 1 for a device without cetrafs, as a udev helper does: that is an answer
    luns, _c, _f = _list(two)
    assert luns[LAB]['state'] == 'empty', luns[LAB]['reasons']
