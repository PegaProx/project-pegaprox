"""The kernel's ocfs2_dlm leaking lock resources when o2cb stops (kmsg_dlm_slab_leak,
core/ocfs2_probe.py and ocfs2_eval.py).

In the lab, at each o2cb stop of a dead time change, two of three kernels logged "BUG
o2dlm_lockname (Tainted: ...): Objects remaining on __kmem_cache_shutdown()", the same for
o2dlm_lockres, and "kmem_cache_destroy ...: Slab cache still has objects": the module, unloaded
with o2cb, left objects in its slab caches, and the kernel was tainted (B) from then on. The
lines passed the probe's filter, but no kind took them and no look said anything.

Now they are a kind of their own and a warning on that node that says what happened: the
kernel is tainted until a reboot, and there is nothing to do for the data. They are no OCFS2
error of a datastore.

MK Dec 2026
"""
import re
import subprocess

import _ocfs2_node as N
from pegaprox.core import ocfs2_eval as E, ocfs2_probe as P

T = '2026-12-07T22:16:18,437448+01:00 '
LAB = ['BUG o2dlm_lockname (Tainted: P           O       ): Objects remaining on __kmem_cache_shutdown()',
       'kmem_cache_destroy o2dlm_lockname: Slab cache still has objects when called from '
       'dlm_destroy_master_caches+0x15/0x40 [ocfs2_dlm]',
       'BUG o2dlm_lockres (Tainted: P    B   W  O       ): Objects remaining on __kmem_cache_shutdown()',
       'kmem_cache_destroy o2dlm_lockres: Slab cache still has objects when called from '
       'dlm_destroy_master_caches+0x2c/0x40 [ocfs2_dlm]']


def _items(lines):
    probes = N.domain(per_node={1: {'kmsg_extra': [T + ln for ln in lines]}}, pve='9.3.1', fw=N.cluster_fw())
    return E.health(N.DOMAIN, probes)['items']


def test_every_lab_line_is_the_leak():
    for ln in LAB:
        assert P.kmsg_kind(T + ln) == 'dlm_slab_leak', ln


def test_the_probe_keeps_them():
    # the first pattern the node's grep takes the kernel lines by
    m = re.search(r"grep -E -e '\^~~klog ' -e '([^']+)'", P.HEALTH_SCRIPT)
    assert m
    out = subprocess.run(['grep', '-E', '-e', m.group(1)], input='\n'.join(LAB) + '\n', capture_output=True,
                         text=True, timeout=10)
    assert out.stdout.splitlines() == LAB


def test_the_node_is_told_its_kernel_is_tainted_and_the_data_needs_nothing():
    items = _items(LAB)
    (it,) = [i for i in items if i['code'] == 'kmsg_dlm_slab_leak']
    assert (it['severity'], it['node'], it['count']) == ('warning', 'node1', 4)
    assert it['message'].startswith("node1 logged 4 line(s) of the kernel's ocfs2_dlm leaking lock resources when "
                                    "o2cb stopped")
    for words in ('the kernel of node1 is tainted (B) until it reboots', 'Nothing to do for the data',
                  'Last: ' + T + LAB[3][:40]):
        assert words in it['message'], words
    # no OCFS2 error of a datastore, and nothing on the other nodes
    assert not [i for i in items if i['code'] == 'kmsg_ocfs2_error']
    assert [i['node'] for i in items if i['code'] == 'kmsg_dlm_slab_leak'] == ['node1']


def test_other_o2dlm_lines_are_no_leak():
    for ln in ('o2dlm: Joining domain D0000000000000000000000000000001 ( 1 2 3 ) 3 nodes',
               '(kworker/u8:2,77,1):dlm_send_remote_convert_request:405 ERROR: o2dlm status = DLM_IVLOCKID'):
        assert P.kmsg_kind(T + ln) != 'dlm_slab_leak', ln
    assert not [i for i in _items([]) if i['code'] == 'kmsg_dlm_slab_leak']
