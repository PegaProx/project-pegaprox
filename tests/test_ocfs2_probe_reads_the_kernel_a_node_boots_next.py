"""The probe reads what decides the next boot of a node - the pins of proxmox-boot-tool,
GRUB's default from /etc/default/grub and grub.d, GRUB's environment - and per kernel in
/boot whether its initrd is there and which OCFS2 modules modinfo cannot find. It also reads
the maintenance marker a node holds while it left its domain.

A boot part without its end line, with a line twice or with a line the script does not
print is unknown: a reboot gate must never take half a list of kernels for all of them.

MK Dec 2026
"""
import os

import pytest

from pegaprox.core import ocfs2_kernels as K
from pegaprox.core import ocfs2_probe as P
from _ocfs2_node import KERNELS, NodeRoot, bodies, stub


def sec(lines, rc=0):
    return {'state': 'ok' if rc == 0 else 'failed', 'rc': rc, 'lines': list(lines)}


def test_the_boot_part_of_a_healthy_node():
    r = P.parse_boot(sec(bodies(1)['boot']))
    assert r['state'] == 'ok' and r['running'] == '7.0.14-26-pve'
    assert r['nextpin'] is None and r['pin'] is None and r['grubdefault'] == '0'
    assert r['grubenv'] == {'saved_entry': None, 'next_entry': None}
    assert r['kernels']['7.0.6-2-pve'] == {'initrd': True, 'missing': []}
    assert r['more'] is False and r['odd'] == 0
    assert K.next_boot(r)['kernel'] == '7.0.14-26-pve'


def test_pins_grub_entries_and_what_a_kernel_lacks():
    b = bodies(1, boot={'nextpin': '7.0.6-2-pve', 'pin': '6.17.13-21-pve', 'grubdefault': 'saved',
                        'grubenv': ('gnulinux-advanced-x>gnulinux-7.0.2-6-pve-advanced-x', '-'),
                        'kernels': {'7.0.6-2-pve': (1, '-'), '7.1.0-1-pve': (0, 'ocfs2,ocfs2_dlmfs'),
                                    '7.0.2-6-pve': (1, '?')}})['boot']
    r = P.parse_boot(sec(b))
    assert r['nextpin'] == '7.0.6-2-pve' and r['pin'] == '6.17.13-21-pve' and r['grubdefault'] == 'saved'
    assert r['grubenv']['saved_entry'].endswith('-advanced-x') and r['grubenv']['next_entry'] is None
    assert r['kernels']['7.1.0-1-pve'] == {'initrd': False, 'missing': ['ocfs2', 'ocfs2_dlmfs']}
    # modinfo could not tell: unknown, not "nothing missing"
    assert r['kernels']['7.0.2-6-pve']['missing'] is None


@pytest.mark.parametrize('mutate', [
    lambda ls: ls[:-1],                                              # without its end line
    lambda ls: ls + ['kernel 7.2.0-1-pve 1 -'],                      # a line after the end
    lambda ls: [ln for ln in ls if not ln.startswith('pin ')],
    lambda ls: [ln for ln in ls if not ln.startswith('running ')],
    lambda ls: ls[:1] + ['nextpin -'] + ls[1:],                      # a line twice
    lambda ls: ls[:-1] + ['kernel 7.0.14-26-pve 1 -', 'done'],       # one kernel twice
    lambda ls: ls[:-1] + ['kernel 7.2.0-1-pve 1 ocfs2,rootkit', 'done'],
    lambda ls: ls[:-1] + ['kernel 7.2.0-1-pve 2 -', 'done'],
    lambda ls: ls[:-1] + ['kernel ../../x 1 -', 'done'],
    lambda ls: ls[:-1] + ['whatever', 'done'],
    lambda ls: [ln.replace('running 7.0.14-26-pve', 'running 7.0.14-26-pve;reboot') for ln in ls],
])
def test_a_boot_part_that_did_not_come_whole_is_unknown(mutate):
    r = P.parse_boot(sec(mutate(bodies(1)['boot'])))
    assert r['state'] == 'unknown' and r['kernels'] == {} and r['running'] is None
    assert K.next_boot(r)['candidates'] == []


def test_more_kernels_than_the_probe_reads_and_odd_names_are_said():
    r = P.parse_boot(sec(bodies(1)['boot'][:-1] + ['oddkernel', 'more', 'done']))
    assert r['state'] == 'ok' and r['more'] is True and r['odd'] == 1


def test_an_unknown_boot_part_shares_no_list():
    a = P.parse_boot(None)
    a['kernels']['x'] = 1
    assert P.parse_boot(None)['kernels'] == {} and a['state'] == 'unknown'


# --- the maintenance marker in the units part -------------------------------------------------

def test_the_maintenance_marker_with_its_time_without_it_and_unreadable():
    r = P.parse_units(sec(bodies(1)['units']))
    assert r['hold_marker'] is False and r['hold'] is None
    r = P.parse_units(sec(bodies(1, hold='1795900000')['units']))
    assert r['hold_marker'] is True and r['hold'] == 1795900000
    r = P.parse_units(sec(bodies(1, hold='?')['units']))
    assert r['hold_marker'] is True and r['hold'] is None


def test_an_answer_without_the_marker_line_leaves_it_unknown():
    lines = [ln for ln in bodies(1)['units'] if not ln.startswith('hold ')]
    r = P.parse_units(sec(lines))
    assert r['state'] == 'ok' and r['hold_marker'] is None and r['hold'] is None
    for odd in (['hold -', 'hold 12'], ['hold soon'], ['hold 1234567890123456']):
        assert P.parse_units(sec(lines + odd))['state'] == 'unknown'


# --- the script on a node ---------------------------------------------------------------------

pytestmark_bash = pytest.mark.skipif(not os.path.exists('/bin/bash') and not os.path.exists('/usr/bin/bash'),
                                     reason='needs bash')


@pytest.fixture
def node(tmp_path):
    n = NodeRoot(tmp_path)
    n.probe_parts()
    return n


def _boot(node):
    out = node.run(node.rooted(P.HEALTH_SCRIPT))
    assert out.returncode == 0, out.stderr
    res = P.parse_probe(out.stdout)
    assert res['readable'], res['error']
    return res


@pytestmark_bash
def test_the_script_reads_kernels_initrds_and_modules(node):
    os.unlink(os.path.join(node.root, 'boot/initrd.img-7.0.6-2-pve'))
    b = _boot(node)['boot']
    assert b['state'] == 'ok' and b['running'] == KERNELS[1]
    assert sorted(b['kernels']) == ['6.17.13-21-pve', '7.0.14-26-pve', '7.0.6-2-pve', '7.1.0-1-pve']
    assert b['kernels']['7.0.6-2-pve'] == {'initrd': False, 'missing': []}
    # 7.1.0-1-pve has no OCFS2 under /lib/modules: modinfo finds none of the six
    assert b['kernels']['7.1.0-1-pve']['missing'] == list(K.MODULES)
    nb = K.next_boot(b)
    assert nb == {'kernel': '7.1.0-1-pve', 'source': 'newest', 'candidates': ['7.1.0-1-pve']}
    assert K.readiness(b, '7.1.0-1-pve')['ready'] is False


@pytestmark_bash
def test_the_script_takes_the_pins_and_the_last_grub_default(node):
    node.f('etc/kernel/proxmox-boot-pin', '7.0.6-2-pve\n')
    node.f('etc/default/grub', 'GRUB_DEFAULT=0\n')
    node.f('etc/default/grub.d/proxmox-kernel-pin.cfg',
           'GRUB_DEFAULT="gnulinux-advanced-abc>gnulinux-7.0.6-2-pve-advanced-abc"  \n')
    b = _boot(node)['boot']
    assert b['pin'] == '7.0.6-2-pve' and b['nextpin'] is None
    assert b['grubdefault'] == 'gnulinux-advanced-abc>gnulinux-7.0.6-2-pve-advanced-abc'
    assert K.next_boot(b)['source'] == 'pin'
    node.f('etc/kernel/next-boot-pin', '6.17.13-21-pve\n')
    node.f('boot/grub/grubenv', '# GRUB Environment Block\nsaved_entry=Proxmox VE GNU/Linux\nnext_entry=\n')
    b = _boot(node)['boot']
    assert K.next_boot(b) == {'kernel': '6.17.13-21-pve', 'source': 'next-boot-pin', 'candidates': ['6.17.13-21-pve']}
    # spaces of a menu title are no spaces in the answer
    assert b['grubenv'] == {'saved_entry': 'Proxmox?VE?GNU/Linux', 'next_entry': None}


@pytestmark_bash
def test_a_modinfo_that_hangs_leaves_the_modules_unknown(node):
    stub(node.bin, 'modinfo', 'exec sleep 30\n')
    script = node.rooted(P.HEALTH_SCRIPT).replace('timeout 3 modinfo', 'timeout 1 modinfo')
    res = P.parse_probe(node.run(script, timeout=90).stdout)
    b = res['boot']
    assert b['state'] == 'ok' and all(k['missing'] is None for k in b['kernels'].values())
    assert K.readiness(b, '7.0.14-26-pve')['ready'] is False


@pytestmark_bash
def test_a_vmlinuz_whose_name_is_no_kernel_is_counted_not_listed(node):
    node.f('boot/vmlinuz-7.2.0-1-pve;reboot', '')
    node.f('boot/vmlinuz-linux', '')
    b = _boot(node)['boot']
    assert b['odd'] == 2 and '7.2.0-1-pve;reboot' not in b['kernels']
    assert K.next_boot(b)['kernel'] is None


@pytestmark_bash
def test_the_script_reads_the_maintenance_marker(node):
    assert _boot(node)['units']['hold_marker'] is False
    node.f('run/pegaprox/ocfs2-maint', '1795900000\n')
    u = _boot(node)['units']
    assert u['hold_marker'] is True and u['hold'] == 1795900000
    # a marker whose time is no time: the marker counts, its time is unknown
    for text in ('soon', 'yesterday $(reboot)', '1' * 20, ''):
        node.f('run/pegaprox/ocfs2-maint', text + '\n')
        u = _boot(node)['units']
        assert u['state'] == 'ok' and u['hold_marker'] is True and u['hold'] is None, text


@pytestmark_bash
def test_more_kernels_than_the_probe_reads_are_said(node):
    for k in range(P.BOOT_KERNELS_MAX):
        node.f(f'boot/vmlinuz-6.8.{k}-1-pve', '')
    b = _boot(node)['boot']
    assert b['state'] == 'ok' and b['more'] is True and len(b['kernels']) == P.BOOT_KERNELS_MAX
    assert K.next_boot(b)['candidates'] == []
