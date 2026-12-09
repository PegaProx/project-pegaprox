"""The OCFS2 probe scripts run through a real bash against a made-up node: a directory tree for
/sys, /proc, /etc, /lib/modules and /run/udev, and stub commands for what talks to the kernel
or to daemons. So the shell code itself is tested, not just the reading of its answer:

  * every section comes back readable, with the values the tree holds
  * a mount whose stat hangs reads 'hanging' within seconds, and the probe still ends
  * a hostile mountpoint name neither ends the answer nor gets stat'ed
  * a tool that is not installed gives an 'absent' section, not an empty one
  * nothing under the node's tree changes, and the scripts hold no command that writes
  * the deep check reads a LUN by its kernel name, finds data in the samples and at the
    edges, and refuses a WWID that is not one before and on the node

MK Nov 2026
"""
import hashlib
import os
import re
import time

import pytest

from pegaprox.core import ocfs2_eval as E
from pegaprox.core import ocfs2_probe as P
from _ocfs2_node import CLUSTER, DATA, DATA_UUID, FREE, HB, IMAGE_FILES, REGIONS, NodeRoot, dm_of, stub

pytestmark = pytest.mark.skipif(not os.path.exists('/bin/bash') and not os.path.exists('/usr/bin/bash'),
                                reason='needs bash')


@pytest.fixture
def node(tmp_path):
    n = NodeRoot(tmp_path)
    n.probe_parts()
    return n


def _snapshot(root):
    out = {}
    for d, _dirs, files in os.walk(root):
        for f in files:
            p = os.path.join(d, f)
            st = os.lstat(p)
            with open(p, 'rb') as fh:
                out[p] = (st.st_mtime_ns, hashlib.sha256(fh.read()).hexdigest())
        out[d] = ('dir', tuple(sorted(os.listdir(d))))
    return out


def test_the_health_probe_reads_every_section_of_a_node(node):
    out = node.run(node.rooted(P.HEALTH_SCRIPT))
    assert out.returncode == 0, out.stderr
    res = P.parse_probe(out.stdout, node='node1')
    assert res['readable'], res['error']
    assert [s for s in P.HEALTH_SECTIONS if res[s]['state'] != 'ok'] == []
    assert res['host']['hostname'] == 'node1'
    assert res['packages']['packages']['ocfs2-tools']['installed'] is True
    assert res['packages']['packages']['open-iscsi']['installed'] is False
    # the newest release under /lib/modules has no OCFS2: the next reboot would lose it
    assert res['modules']['newest'] == '7.1.0-1-pve' and res['modules']['newest_ok'] is False
    with open(os.path.join(node.root, 'etc/ocfs2/cluster.conf'), 'rb') as f:
        assert res['cluster_conf']['sha256'] == hashlib.sha256(f.read()).hexdigest()
    c = res['configfs']['clusters'][CLUSTER]
    assert c['dead_threshold'] == 61 and sorted(c['regions']) == REGIONS and c['nodes']['node1']['local']
    assert res['o2hb']['live_regions'] == [0, 1, 2] and res['o2hb']['failed_regions'] == []
    assert res['units']['units']['ocfs2.service']['enabled'] == 'masked'
    assert res['units']['dropins'] == {'o2cb': True, 'ocfs2': True}
    m = res['mounts']['mounts'][0]
    assert m['target'].endswith('/mnt/pve/ocfsdata') and m['check'] == 'ok' and m['options']['localalloc_mb'] == 4096
    assert res['fs_state']['volumes'][DATA_UUID]['la_size_bits'] == 4096
    assert sorted(res['iscsi_sys']['sessions']) == ['session1', 'session2', 'session3']
    assert res['iscsi_sys']['sessions']['session2']['recovery_tmo'] == 120
    # the NOP-out interval and timeout of each session's connection
    assert {(s['recv_tmo'], s['ping_tmo']) for s in res['iscsi_sys']['sessions'].values()} == {(5, 5)}
    assert {d['wwid'] for d in res['multipath']['devices']} == set(res['blockdev']['maps'])
    assert res['mp_extra']['queueing'][DATA] == {'kind': 'retry', 'checks': 6}
    assert res['mp_extra']['config']['defaults']['polling_interval'] == '5'
    assert res['blockdev']['maps'][DATA]['slaves'][0]['serial'] == '0000000000d0001'
    assert res['kmsg']['counts']['o2hb'] == 2 and len(res['kmsg']['lines']) == 6
    assert res['fw_status']['enabled'] is False and res['cluster_fw']['present'] is False
    assert res['net']['addrs']['192.0.2.11'] == 'vmbr0' and res['net']['listen_7777'] == 1
    assert res['pp_conf']['files']['domain.conf']['CLUSTER'] == CLUSTER
    # what the threshold budget makes of it: 5 + 5 s NOP-out, 5 s recovery, 5 s polling, 6 checks
    b = E.effective_budget({'node1': res}, {DATA} | set(HB))
    assert b['known'] and b['complete'] and b['budget_s'] == 10 + 5 + 5 + 30 and b['threshold'] == E.THRESHOLD_FLOOR
    assert res['hb_labels']['regions'] == {r: {'dev': dm_of(1, HB[k]), 'label': f'{CLUSTER}-hb{k + 1}', 'read': True}
                                           for k, r in enumerate(REGIONS)}
    # the image files with their length, the hostile mountpoint not walked
    (mp,) = res['images']['mounts']
    assert mp.endswith('/mnt/pve/ocfsdata') and res['images']['mounts'][mp] == {'files': IMAGE_FILES, 'why': None,
                                                                                 'odd': 0}


def test_an_image_listing_that_hangs_is_given_up_and_the_probe_ends(node):
    stub(node.bin, 'find', f'case "$*" in *images*) exec sleep 30 ;; esac\nexec {node.real}/find "$@"\n')
    t0 = time.monotonic()
    res = P.parse_probe(node.run(node.rooted(P.HEALTH_SCRIPT).replace('_bnd img 10 ', '_bnd img 1 ')).stdout)
    assert time.monotonic() - t0 < 20
    assert res['readable'] and res['images']['state'] == 'ok'
    assert [m['why'] for m in res['images']['mounts'].values()] == ['the listing hangs']
    # what else reads the mount is not held up by it
    assert res['modules']['state'] == 'ok' and res['mounts']['mounts'][0]['check'] == 'ok'


def test_a_region_label_is_read_only_from_a_device_whose_heartbeat_writes(node):
    # the last heartbeat write of one region ended 30 s ago: a read of its device could hang
    node.f(f'sys/kernel/debug/o2hb/{REGIONS[1]}/elapsed_time_in_ms', '30000\n')
    # one whose read hangs nonetheless is given up on, and the probe ends
    stub(node.bin, 'mounted.ocfs2', f'echo "$*" >> {node.base}/scans\n'
                                    f'case "$*" in *{dm_of(1, HB[2])}) exec sleep 30 ;; esac\n'
                                    'exit 1\n')
    t0 = time.monotonic()
    res = P.parse_probe(node.run(node.rooted(P.HEALTH_SCRIPT).replace('_bnd scan 5 ', '_bnd scan 1 ')).stdout)
    assert time.monotonic() - t0 < 20
    got = res['hb_labels']['regions']
    assert res['hb_labels']['state'] == 'ok'
    assert got[REGIONS[1]] == {'dev': None, 'label': None, 'read': False}
    assert got[REGIONS[2]] == {'dev': dm_of(1, HB[2]), 'label': None, 'read': False}
    with open(os.path.join(node.base, 'scans')) as f:
        assert f.read().split('\n')[:-1] == [f'-d /dev/{dm_of(1, HB[0])}', f'-d /dev/{dm_of(1, HB[2])}']


def test_the_full_probe_reads_signatures_volumes_and_ocfs2_devices(node):
    node.full_stubs()
    out = node.run(node.rooted(P.FULL_SCRIPT))
    res = P.parse_probe(out.stdout, full=True)
    assert [s for s in P.FULL_SECTIONS if res[s]['state'] != 'ok'] == []
    sig = res['signatures']['maps']
    assert sig[dm_of(1, DATA)]['blkid']['values']['TYPE'] == 'ocfs2'
    assert sig[dm_of(1, FREE)] == {'wipefs': {'state': 'ok', 'rows': []}, 'blkid': {'state': 'ok', 'values': {}}}
    assert {p['vg'] for p in res['pvs']['pvs']} == {'thickvg', 'pve'}
    assert {r['uuid'] for r in res['ocfs2_devs']['rows']} == {DATA_UUID} | set(REGIONS)


def test_a_hostile_mountpoint_neither_ends_the_answer_nor_gets_stated(node):
    out = node.run(node.rooted(P.HEALTH_SCRIPT))
    res = P.parse_probe(out.stdout)
    assert res['readable']
    evil = res['mounts']['mounts'][1]
    assert evil['target'] == '/mnt/evil dir$(reboot)\n~~end pp-ocfs2-probe' and evil['check'] == 'skipped'
    assert '~~end pp-ocfs2-probe\n' not in out.stdout.replace(P.SENTINEL + '\n', '', 1)


def test_a_mount_whose_stat_hangs_reads_hanging_and_the_probe_still_ends(node):
    stub(node.bin, 'stat', 'exec sleep 30\n')
    script = node.rooted(P.HEALTH_SCRIPT).replace('_bnd check 8 ', '_bnd check 2 ')
    t0 = time.monotonic()
    out = node.run(script)
    took = time.monotonic() - t0
    res = P.parse_probe(out.stdout)
    assert res['readable'], res['error']
    assert res['mounts']['mounts'][0]['check'] == 'hanging'
    assert took < 20


def test_a_section_over_its_deadline_is_cut_off_and_reads_unknown(node):
    stub(node.bin, 'iscsiadm', 'exec sleep 30\n')
    script = node.rooted(P.HEALTH_SCRIPT).replace('_sec iscsi 15 ', '_sec iscsi 2 ')
    t0 = time.monotonic()
    res = P.parse_probe(node.run(script).stdout)
    assert time.monotonic() - t0 < 20
    assert res['readable'] and res['iscsi']['state'] == 'unknown' and 'in time' in res['iscsi']['error']
    assert res['iscsi_sys']['state'] == 'ok'


def test_a_section_over_its_byte_cap_is_cut_and_reads_unknown(node):
    stub(node.bin, 'dmesg', 'i=0; while [ $i -lt 5000 ]; do echo "2026-11-28T21:00:00,0+01:00 ocfs2: line $i"; i=$((i+1)); done\n')
    script = node.rooted(P.HEALTH_SCRIPT).replace('_sec kmsg 10 131072 ', '_sec kmsg 10 2000 ')
    res = P.parse_probe(node.run(script).stdout)
    assert res['readable'] and res['kmsg']['state'] == 'unknown' and 'cut short' in res['kmsg']['error']


def test_a_tool_that_is_not_installed_gives_an_absent_section(node):
    for t in ('iscsiadm', 'pve-firewall', 'dpkg-query'):
        os.unlink(os.path.join(node.bin, t))
    res = P.parse_probe(node.run(node.rooted(P.HEALTH_SCRIPT)).stdout)
    assert res['readable']
    for s in ('iscsi', 'fw_status', 'packages'):
        assert res[s]['state'] == 'absent', s
    assert res['iscsi']['sessions'] == [] and res['packages']['packages'] == {}


def test_nothing_on_the_node_changes(node):
    node.full_stubs()
    before = _snapshot(node.root)
    for script in (P.HEALTH_SCRIPT, P.FULL_SCRIPT):
        assert node.run(node.rooted(script)).returncode == 0
    assert _snapshot(node.root) == before


# commands and arguments that change a node; the probe scripts may hold none of them
_WRITES = (' of=', 'sg_persist --out', 'sg_persist -o', 'mkfs', 'tunefs', 'wipefs -a', 'wipefs --all', 'umount', ' rm ', 'rm -',
           'systemctl start', 'systemctl stop', 'systemctl restart', 'systemctl enable', 'systemctl disable',
           'systemctl mask', 'apt', '--login', '--logout', ' -o new', ' -o update', 'o2cb add', 'o2cb register', 'o2cb heartbeat',
           'o2cb.init', 'modprobe',
           'mount -', 'tee ', 'truncate', 'sysctl -w', 'pvcreate', 'vgcreate', 'iscsiadm -m node',
           'iscsiadm -m discovery', 'multipathd reconfigure', 'multipathd resize', 'blockdev --set',
           'mkdir', 'touch', 'chmod', 'chown', 'ln -', 'mv ', 'cp ', 'dd if=/dev/zero')


def _code(script):
    return '\n'.join(ln for ln in script.split('\n') if not ln.lstrip().startswith('#'))


@pytest.mark.parametrize('name', ['HEALTH_SCRIPT', 'FULL_SCRIPT', 'DEEP_SCRIPT'])
def test_the_scripts_hold_no_command_that_writes(name):
    script = _code(getattr(P, name))
    found = [w for w in _WRITES if w in script]
    assert found == []
    # outside quoted text (grep patterns, the awk programs) every redirection goes to
    # /dev/null or to another descriptor
    bare = re.sub(r"'[^']*'|\"(?:[^\"\\]|\\.)*\"", '', script)
    for m in re.finditer(r'>', bare):
        assert bare[m.end():].startswith(('/dev/null', '&')), bare[m.start() - 40:m.end() + 20]


def test_the_scripts_are_fixed_text():
    # nothing of a node, a user or the moment goes into them: the same text every time
    from importlib import reload
    texts = (P.HEALTH_SCRIPT, P.FULL_SCRIPT, P.DEEP_SCRIPT)
    reload(P)
    assert (P.HEALTH_SCRIPT, P.FULL_SCRIPT, P.DEEP_SCRIPT) == texts
    assert '{' + '}' not in P.HEALTH_SCRIPT and '%(' not in P.HEALTH_SCRIPT


# --- the deep check --------------------------------------------------------------------------

SIZE = 64 * 1024 * 1024


@pytest.fixture
def lun(node):
    """FREE as a 64 MiB file named by its kernel name, the stubs the deep check needs"""
    dev = os.path.join(node.root, 'dev', dm_of(1, FREE))
    os.makedirs(os.path.dirname(dev), exist_ok=True)
    with open(dev, 'wb') as f:
        f.truncate(SIZE)
    stub(node.bin, 'blockdev', f'case "$1" in --getsize64) echo {SIZE} ;; --getss) echo 512 ;; *) exit 1 ;; esac\n')
    stub(node.bin, 'sg_persist', '''\
        case "$*" in
          *" -k "*) echo "  PR generation=0x0, there are NO registered reservation keys" ;;
          *" -r "*) echo "  PR generation=0x0, there is NO reservation held" ;;
        esac
    ''')
    stub(node.bin, 'wipefs', 'exit 0\n')
    stub(node.bin, 'blkid', 'exit 2\n')
    node.dev = dev
    return node


def _deep(node, wwid=FREE):
    # O_DIRECT needs a block device; the file here stands in for one
    script = node.rooted(P.DEEP_SCRIPT).replace('"/dev/$PP_DM"', f'"{node.root}/dev/$PP_DM"') \
        .replace('iflag=direct,', 'iflag=')
    out = node.run(script, data=wwid + '\n', timeout=120)
    return out, P.parse_deep(out.stdout, wwid)


def test_the_deep_check_of_an_empty_lun_finds_nothing(lun):
    out, res = _deep(lun)
    assert out.returncode == 0, out.stderr
    assert res['readable'] and res['dm'] == dm_of(1, FREE) and res['size_bytes'] == SIZE
    assert res['head'] == {'offset': 0, 'bytes': P.EDGE_BYTES, 'nonzero': 0}
    assert res['tail']['offset'] == SIZE - P.EDGE_BYTES and res['tail']['nonzero'] == 0
    assert res['samples']['read'] == 256 and res['samples']['nonzero'] == []
    assert res['pr'] == {'state': 'ok', 'keys': [], 'reservation': None}
    assert res['signatures']['state'] == 'ok'
    items = E.deep_check_items('node1', res, size_bytes=SIZE)
    assert [i['code'] for i in items if i['severity'] == 'refusal'] == []


def test_the_deep_check_finds_data_registrations_and_a_reservation(lun):
    with open(lun.dev, 'r+b') as f:
        f.seek(40 * 1024 * 1024)
        f.write(b'\x01' * 4096)
        f.seek(SIZE - 8)
        f.write(b'tail')
    stub(lun.bin, 'sg_persist', '''\
        case "$*" in
          *" -k "*) echo "  PR generation=0x4, 2 registered reservation keys follow:"; echo "    0x1a2b3c"; echo "    0x4d5e6f" ;;
          *" -r "*) echo "  PR generation=0x4, Reservation follows:"; echo "    Key=0x1a2b3c"; echo "    scope: LU_SCOPE,  type: Write Exclusive, registrants only" ;;
        esac
    ''')
    _out, res = _deep(lun)
    assert res['tail']['nonzero'] == 4 and res['head']['nonzero'] == 0
    # on 64 MiB the 256 samples overlap: the MiB at 40 and the last one hold data
    assert set(res['samples']['nonzero']) == {40 * 1024 * 1024, SIZE - 1024 * 1024}
    assert res['pr']['keys'] == ['0x1a2b3c', '0x4d5e6f'] and res['pr']['reservation']['key'] == '0x1a2b3c'
    codes = {i['code'] for i in E.deep_check_items('node1', res, size_bytes=SIZE)}
    assert {'deep_tail_not_zero', 'deep_samples_not_zero', 'deep_pr_registrations', 'deep_pr_reservation'} <= codes
    assert 'deep_head_not_zero' not in codes


def test_the_deep_check_of_a_wwid_without_a_map_says_so(lun):
    _out, res = _deep(lun, wwid='3600140500000000000000000000ffff9')
    assert res['readable'] and res['dm'] is None
    assert 'deep_no_map' in {i['code'] for i in E.deep_check_items('node1', res)}


def test_a_wwid_that_is_not_one_is_refused_before_and_on_the_node(lun):
    out, _res = _deep(lun, wwid='x"; reboot; "')
    assert out.returncode == 3 and out.stdout.strip() == '~~bad-wwid'
    from _ocfs2_node import FakeShell
    shell = FakeShell((0, '', ''))
    res = P.run_deep_check(shell, '../../dm-1; reboot')
    assert res['readable'] is False and shell.calls == []
    shell = FakeShell((0, '', ''))
    P.run_deep_check(shell, FREE)
    call = shell.calls[0]
    # the WWID travels on stdin; the script is the same text for every LUN
    assert call['script'] == P.DEEP_SCRIPT and call['data'] == FREE + '\n' and FREE not in call['script']
    assert call['timeout'] == P.DEEP_TIMEOUT


def test_without_sg3_utils_the_registrations_are_unknown_and_refuse(lun):
    os.unlink(os.path.join(lun.bin, 'sg_persist'))
    res = _deep(lun)[1]
    assert res['pr']['state'] == 'absent'
    items = {i['code']: i for i in E.deep_check_items('node1', res)}
    assert items['deep_pr_unknown']['severity'] == 'refusal' and 'sg3-utils' in items['deep_pr_unknown']['message']
