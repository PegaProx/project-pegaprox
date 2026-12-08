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

The item then went with the kernel lines, not with the taint: the probe reads the newest 300
OCFS2 lines, and a few hundred newer ones (a crash, a path cut) pushed the leak out of them
while the kernel stayed tainted (B) until its reboot. The probe now also reads the taint
flags and the boot id, and on a kernel tainted B it counts the leak lines over the whole ring
buffer; the status keeps what it saw for that boot id while the kernel is tainted B. The taint
alone never names it (B has other causes), and a reboot (a new boot id) ends it. An answer of
a probe without the taint line reads as before.

MK Dec 2026
"""
import os
import re
import subprocess

import _ocfs2_node as N
from _ocfs2_node import NodeRoot, stub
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


# --- as long as the taint of that boot ----------------------------------------------------------

BOOT = '6f1c2e3a-0b4d-4c5e-9f60-718293a4b5c6'
REBOOTED = '9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d'
TAINTED = 4641      # P, B, W and O
CLEAN = 4097        # P and O
# what pushes the leak out of the newest lines: a crash or a path cut of another node
NEWER = [f'2026-12-08T01:{m:02d}:00,000000+01:00 o2net: Connection to node node2 (num 2) at 192.0.2.12:7777 '
         f'shutdown, state {m}' for m in range(30)]


def _kmsg(lines=(), taint=TAINTED, boot=BOOT, ring=None):
    """The kmsg section of node1: the taint line (none for a probe without it), the count over
    the whole ring buffer where the probe read it, the newest lines."""
    head = [] if taint is None else [f'~~ktaint {taint} {boot}']
    if ring is not None:
        head.append(f"~~kslab {len(ring)} {T + ring[-1] if ring else ''}".rstrip())
    return head + N.KMSG + [T + ln for ln in lines] + ['~~klog 0']


def _look(kmsg, carry=None):
    probes = N.domain(per_node={1: {'override': {'kmsg': kmsg}}}, pve='9.3.1', fw=N.cluster_fw())
    res = E.health(N.DOMAIN, probes, carry=carry)
    return [i for i in res['items'] if i['code'] == 'kmsg_dlm_slab_leak'], res['carry']


def test_it_stays_while_the_kernel_of_that_boot_is_tainted_and_goes_with_a_reboot():
    (it,), carry = _look(_kmsg(LAB))
    assert it['count'] == 4 and carry[E.KMSG_CARRY]['node1']['boot'] == BOOT
    # newer lines pushed the leak out of the newest ones, and the ring buffer went round
    (it,), carry = _look(_kmsg(NEWER, ring=[]), carry)
    assert (it['severity'], it['node'], it['count']) == ('warning', 'node1', 4)
    for words in ('in this boot (an earlier look read them', 'still tainted (B), until it reboots',
                  'Nothing to do for the data', 'Last: ' + T + LAB[3][:40]):
        assert words in it['message'], words
    # a look whose kernel lines could not be read forgets nothing
    items, carry = _look(['~~klog 1'], carry)
    assert not items and carry[E.KMSG_CARRY]['node1']['count'] == 4
    (it,), carry = _look(_kmsg(NEWER, ring=[]), carry)
    # the reboot: a new boot id ends it, whatever else taints the new kernel
    items, carry = _look(_kmsg(NEWER, boot=REBOOTED, ring=[]), carry)
    assert not items and E.KMSG_CARRY not in carry
    items, carry = _look(_kmsg(NEWER, ring=[]), carry)
    assert not items


def test_the_whole_ring_buffer_names_it_without_an_earlier_look():
    # PegaProx started after the leak had left the newest lines
    (it,), carry = _look(_kmsg(NEWER, ring=LAB + LAB))
    assert it['count'] == 8 and 'in this boot (its whole kernel ring buffer)' in it['message']
    assert it['message'].endswith('Last: ' + T + LAB[3][:160])
    assert carry[E.KMSG_CARRY]['node1'] == {'boot': BOOT, 'count': 8, 'last': T + LAB[3]}


def test_the_taint_alone_never_names_it():
    items, carry = _look(_kmsg(NEWER, ring=[]))
    assert not items and E.KMSG_CARRY not in carry
    # what was seen goes once the kernel reads untainted
    seen = {E.KMSG_CARRY: {'node1': {'boot': BOOT, 'count': 4, 'last': T + LAB[3]}}}
    items, carry = _look(_kmsg(NEWER, taint=CLEAN), seen)
    assert not items and E.KMSG_CARRY not in carry


def test_the_count_of_a_boot_never_goes_down():
    seen = {E.KMSG_CARRY: {'node1': {'boot': BOOT, 'count': 8, 'last': T + LAB[3]}}}
    # the ring buffer was not read this time; the newest lines hold two of the eight
    (it,), carry = _look(_kmsg(LAB[2:]), seen)
    assert it['count'] == 8 and 'in this boot (an earlier look read them all)' in it['message']
    assert carry[E.KMSG_CARRY]['node1']['count'] == 8


def test_an_answer_without_the_taint_line_reads_as_before():
    seen = {E.KMSG_CARRY: {'node1': {'boot': BOOT, 'count': 4, 'last': T + LAB[3]}}}
    (it,), carry = _look(_kmsg(LAB, taint=None), seen)
    assert it['count'] == 4 and 'in this boot' not in it['message']
    # nothing to tell a boot by: what was seen stays as it is
    assert carry[E.KMSG_CARRY]['node1'] == seen[E.KMSG_CARRY]['node1']
    items, _c = _look(_kmsg(NEWER, taint=None), seen)
    assert not items


def test_the_parser_takes_the_taint_lines_strictly():
    sec = {'state': 'ok', 'lines': _kmsg(LAB, ring=LAB), 'rc': 0}
    k = P.parse_kmsg(sec)
    assert (k['tainted'], k['boot_id'], k['slab']['count']) == (TAINTED, BOOT, 4) and len(k['lines']) == 10
    old = P.parse_kmsg({'state': 'ok', 'lines': _kmsg(LAB, taint=None), 'rc': 0})
    assert old['state'] == 'ok' and (old['tainted'], old['boot_id'], old['slab']) == (None, None, None)
    assert P.parse_kmsg({'state': 'ok', 'lines': ['~~ktaint - -'] + N.KMSG + ['~~klog 0'], 'rc': 0})['tainted'] is None
    # a count over the ring buffer of a kernel not tainted B, or with a last line that is none
    for lines in (_kmsg(LAB, taint=CLEAN, ring=LAB), ['~~ktaint 4641 ' + BOOT, '~~kslab 2 something else', '~~klog 0']):
        assert P.parse_kmsg({'state': 'ok', 'lines': lines, 'rc': 0})['state'] == 'unknown', lines


def test_the_probe_counts_the_leak_over_the_ring_buffer_only_of_a_kernel_tainted_b(tmp_path):
    node = NodeRoot(tmp_path)
    node.probe_parts()
    # the leak, then more OCFS2 lines than the probe keeps of the newest
    newer = [f'2026-12-08T01:{m // 60:02d}:{m % 60:02d},000000+01:00 o2net: line {m}' for m in range(400)]
    stub(node.bin, 'dmesg', "cat <<'EOF'\n" + '\n'.join([T + ln for ln in LAB] + newer) + '\nEOF\n')
    for taint, want in ((TAINTED, 4), (CLEAN, None)):
        node.f('proc/sys/kernel/tainted', f'{taint}\n')
        res = P.parse_probe(node.run(node.rooted(P.HEALTH_SCRIPT)).stdout, node='node1')
        k = res['kmsg']
        assert k['state'] == 'ok' and k['tainted'] == taint and k['boot_id'] == N.BOOT_ID, k
        assert not k['counts']['dlm_slab_leak'] and len(k['lines']) == P.KMSG_KEEP
        if want is None:
            assert k['slab'] is None
        else:
            assert k['slab'] == {'count': want, 'last': T + LAB[3]}
    # a node without the file says so, and nothing is counted
    os.unlink(os.path.join(node.root, 'proc/sys/kernel/tainted'))
    k = P.parse_probe(node.run(node.rooted(P.HEALTH_SCRIPT)).stdout, node='node1')['kmsg']
    assert k['state'] == 'ok' and k['tainted'] is None and k['slab'] is None
