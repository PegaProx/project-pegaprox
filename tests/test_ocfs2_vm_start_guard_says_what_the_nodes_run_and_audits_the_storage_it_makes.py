"""The VM start guard says what the nodes of an unguarded VM run, and audits every storage it
makes (core/ocfs2_vmguard.py).

In the lab every node ran node bundle 12, no holder ran anywhere, and vm_start_unguarded said
of the owner's VM "Their node holds their disks". And the guard of a VM PegaProx had just made
created the storage pegaprox-snippets with no audit line, while "Guard VM starts" audits the
same change.

  * vm_start_unguarded says the disks are held only where a holder of the VM was seen holding
    them; a node on node scripts older than bundle 16, or one the look could not read, is said
    to be too old to guard them, and a node of the guard without a holder yet is said as such.
    VMs of several kinds are named per kind
  * the storage the guard of one VM makes or offers on more nodes is audited as the job audits it

MK Dec 2026
"""
import _ocfs2_node as N
from _ocfs2_fake_clone import _resp
from pegaprox.core import ocfs2_vmguard as G
from test_ocfs2_vm_start_guard_reaches_the_nodes_the_vms_and_the_status import (  # noqa: F401 (world)
    CID, GUESTS, HOLDER, SNIPPET_STORE, _items, world)

OLD = {'conf_extra': {'bundle.conf': {'VERSION': '12'}}, 'override': {'vmlock': []}}
HELD_101 = {'vmlock': {'holders': {101: (True, dict(HOLDER, VMID='101', MODE='adopt'))},
                       'running': {101: N.CLOCK - 901}}}
# a VM without the hookscript that runs on node3 too
MORE = GUESTS + [{'node': 'node3', 'vmid': 104, 'type': 'qemu', 'status': 'running', 'template': False,
                  'config': {'scsi0': 'ocfsdata:104/vm-104-disk-0.qcow2'}}]


def _unguarded(per_node, guests=GUESTS):
    its, _u, _v = _items(per_node, guests=guests)
    (it,) = [i for i in its if i['code'] == 'vm_start_unguarded']
    return it


def test_on_nodes_older_than_the_guard_the_disks_are_not_said_to_be_held():
    # the lab: every node on node bundle 12, no holder anywhere
    it = _unguarded({n: OLD for n in (1, 2, 3)})
    assert it['vmids'] == [101] and (it['held'], it['old_scripts']) == (0, 1)
    assert 'holds their disks' not in it['message'].replace('nothing holds their disks', '')
    assert it['message'] == (
        '1 VM(s) with disks on these datastores run without the hookscript of the VM start guard: VM 101. Their node '
        'runs node scripts older than node bundle 16, or ones the last look could not read, too old to guard them: '
        'nothing holds their disks there, and a start on another node is not refused and would run them twice on the '
        'same disks. "Update node scripts" first. "Guard VM starts" gives them the hookscript.')
    # bundle 15 without a holder of the VM, and a node whose scripts were not read, alike
    it = _unguarded({2: {'conf_extra': {'bundle.conf': {'VERSION': '15'}}}})
    assert it['old_scripts'] == 1 and 'Their node runs node scripts older than node bundle 16' in it['message']
    it = _unguarded({2: {'override': {'pp_conf': ['dir 0'], 'vmlock': []}}})
    assert it['old_scripts'] == 1 and 'Their node runs node scripts older' in it['message']


def test_a_holder_seen_holding_them_is_what_says_they_are_held():
    it = _unguarded({2: HELD_101})
    assert (it['held'], it['old_scripts']) == (1, 0)
    assert 'VM 101. Their node holds their disks, but a start on another node is not refused' in it['message']
    # the node runs the guard, its reconcile has not adopted the VM yet
    it = _unguarded({})
    assert (it['held'], it['old_scripts']) == (0, 0)
    assert 'VM 101. No holder of the VM start guard holds their disks on their node yet' in it['message']
    # a holder that is gone, or still waits, holds nothing
    for h in ((False, dict(HOLDER, VMID='101')), (True, dict(HOLDER, VMID='101', STATE='waiting', HELD=''))):
        it = _unguarded({2: {'vmlock': {'holders': {101: h}, 'running': {101: N.CLOCK - 901}}}})
        assert it['held'] == 0 and 'Their node holds their disks' not in it['message'], h


def test_vms_of_several_kinds_are_named_per_kind():
    it = _unguarded({2: HELD_101, 3: OLD}, guests=MORE)
    assert it['vmids'] == [101, 104] and it['count'] == 2
    assert it['message'] == (
        '2 VM(s) with disks on these datastores run without the hookscript of the VM start guard: VM 101, 104. '
        'VM 101: their node holds their disks, but a start on another node is not refused and would run them twice '
        'on the same disks. VM 104: their node runs node scripts older than node bundle 16, or ones the last look '
        'could not read, too old to guard them: nothing holds their disks there, and a start on another node is not '
        'refused and would run them twice on the same disks. "Update node scripts" first. "Guard VM starts" gives '
        'them the hookscript.')


def test_the_storage_the_guard_of_one_vm_makes_is_audited_as_the_job_audits_it(world, db):
    assert G.guard_vm(world.mgr, CID, 100, 'create') == 'set'
    assert ('POST', '/storage', dict(SNIPPET_STORE, shared=0)) in world.pve.wrote('POST')
    audit = [a['details'] for a in reversed(db.get_audit_log(limit=20, action='ocfs2.vm.guard'))]
    assert audit[0] == (f'Storage pegaprox-snippets made for node1, node2, node3, for the hookscript of the VM start '
                        f'guard of OCFS2 domain {N.CLUSTER} (after the create of VM 100 by PegaProx) [{CID}]')
    assert audit[1].startswith('VM 100 on node1: hookscript pegaprox-snippets:snippets/pegaprox-ocfs2-vmlock.sh set')
    assert len(audit) == 2


def test_one_offered_on_more_nodes_is_audited_and_one_there_already_is_not(world, db):
    world.pve.storages.append(dict(SNIPPET_STORE, nodes='node1,node9'))
    assert G.guard_vm(world.mgr, CID, 100, 'create') == 'set'
    (said,) = [a['details'] for a in db.get_audit_log(limit=20, action='ocfs2.vm.guard')
               if a['details'].startswith('Storage ')]
    assert said.startswith('Storage pegaprox-snippets offered for node1, node2, node3, node9, for the hookscript')
    world.pve.guests[102]['config'].pop('hookscript', None)
    assert G.guard_vm(world.mgr, CID, 102, 'clone') == 'set'
    assert len([a for a in db.get_audit_log(limit=20, action='ocfs2.vm.guard')
                if a['details'].startswith('Storage ')]) == 1


def test_a_storage_proxmox_did_not_take_is_not_audited(world, db):
    real = world.pve.write

    def write(method, url, **kw):
        if method == 'POST' and url.endswith('/api2/json/storage'):
            return _resp(500, message="storage ID 'pegaprox-snippets' already defined")
        return real(method, url, **kw)
    world.mgr._api_post.side_effect = lambda url, **kw: write('POST', url, **kw)
    assert G.guard_vm(world.mgr, CID, 100, 'create') == 'failed'
    assert db.get_audit_log(limit=20, action='ocfs2.vm.guard') == []
