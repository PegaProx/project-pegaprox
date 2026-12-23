"""Guests QEMU stopped after an I/O error on a disk on the datastores, in the status
(ocfs2_datapath.paused_items).

A disk with werror or rerror stop (what the domain option pause on error gives new disks)
makes QEMU stop the guest instead of passing the error on; Proxmox VE then lists it as
io-error. Such a guest never goes on by itself, also not once the paths are back (lab: paused
at +31 s of a path loss on its node, still paused 20 s after the paths returned, until Resume).
While its node cannot use the datastore it is a warning; once it can, critical, since only a
resume is missing. A guest paused by hand, a stopped one and a template are none of these. A
guest in io-error still runs for the HA coverage.

MK Dec 2026
"""
import _ocfs2_node as N
from pegaprox.core import ocfs2_eval as E
from pegaprox.core import ocfs2_probe

GOOD = {'pve': '9.3.1', 'fw': N.cluster_fw()}


def guests(**status):
    cfg = {101: {'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,aio=native,werror=stop,rerror=stop'},
           102: {'scsi0': 'ocfsdata:102/vm-102-disk-0.qcow2,aio=native,werror=stop,rerror=stop'},
           103: {'sata0': 'local-lvm:vm-103-disk-0'}}
    node = {101: 'node1', 102: 'node2', 103: 'node1'}
    return [{'node': node[v], 'vmid': v, 'type': 'qemu', 'config': c, 'status': status.get(f'g{v}', 'running'),
             'template': False} for v, c in cfg.items()]


def items(probes, gs, **dom):
    # no HA resource on the cluster
    res = E.health(dict(N.DOMAIN, managed=True, **dom), probes, storages=N.STORAGES, guests=gs, lists=lambda path: [])
    return {i['code']: i for i in res['items'] if i['code'].startswith('guests_paused_on_error')}, res


def _paths_down(probes, node):
    for dev in probes[node]['multipath']['devices']:
        if dev['wwid'] == N.DATA:
            dev['active_paths'] = 0


def test_a_guest_stopped_on_an_io_error_waits_for_a_resume_once_its_node_has_the_datastore_again():
    got, _res = items(N.domain(**GOOD), guests(g101='io-error'))
    (it,) = got.values()
    assert (it['code'], it['severity'], it['vmids'], it['count']) == ('guests_paused_on_error_back', 'critical', [101], 1)
    assert 'VM 101 on node1' in it['message'] and 'does not go on by itself' in it['message']
    assert 'Resume' in it['message']


def test_while_its_node_cannot_use_the_datastore_it_is_a_warning():
    probes = N.domain(**GOOD)
    _paths_down(probes, 'node1')
    got, _res = items(probes, guests(g101='io-error', g102='io-error'))
    assert set(got) == {'guests_paused_on_error', 'guests_paused_on_error_back'}
    assert got['guests_paused_on_error']['vmids'] == [101] and got['guests_paused_on_error']['severity'] == 'warning'
    # the guest on the node that has its paths waits for a resume
    assert got['guests_paused_on_error_back']['vmids'] == [102]
    assert 'None goes on by itself' in got['guests_paused_on_error']['message']


def test_a_node_that_could_not_be_read_is_no_node_with_the_datastore_back():
    probes = N.domain(**GOOD)
    probes['node1'] = ocfs2_probe.unreadable('node node1: no answer', node='node1')
    got, _res = items(probes, guests(g101='io-error'))
    assert list(got) == ['guests_paused_on_error']


def test_a_guest_paused_by_hand_a_stopped_one_a_template_and_one_elsewhere_are_not_named():
    gs = guests(g101='paused', g102='stopped', g103='io-error')
    assert items(N.domain(**GOOD), gs)[0] == {}
    gs = guests(g101='io-error')
    gs[0]['template'] = True
    assert items(N.domain(**GOOD), gs)[0] == {}


def test_it_is_named_for_a_discovered_domain_too():
    res = E.health(N.DOMAIN, N.domain(**GOOD), storages=N.STORAGES, guests=guests(g101='io-error'))
    assert 'guests_paused_on_error_back' in {i['code'] for i in res['items']}


def test_a_guest_in_io_error_runs_for_the_ha_coverage():
    assert 'io-error' in E.GUEST_RUNS
    _got, res = items(N.domain(**GOOD), guests(g101='io-error', g102='stopped', g103='stopped'))
    (no_ha,) = [i for i in res['items'] if i['code'] == 'guests_without_ha']
    assert no_ha['vmids'] == [101]
    assert res['views']['ocfs2_datapath']['ha_coverage']['running_without_ha'] == 1
