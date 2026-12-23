"""GET /api/clusters/<id>/resources when the guest list was not read.

The manager answers an UnreadList when it could not read the guests (cluster/resources of
Proxmox VE, the instance list of an Incus cluster that kept failing). The route sent it on
as 200 [], a cluster without guests, so every view showed none until the next read; on an
error answer they keep what they showed. Seen when the member an Incus cluster was added
at went down (lab, 23.12.2026).
MK Dec 2026
"""
import pytest

from pegaprox.core.manager import UnreadList
from test_node_and_storage_reads_confine_1218 import (  # noqa: F401  (fixtures)
    mgr, who, BASE, CONFINED, WHOLE)

GUESTS = [{'vmid': 100, 'node': 'n1', 'type': 'qemu', 'name': 'portal-web', 'status': 'running'}]


@pytest.mark.parametrize('kind', WHOLE + CONFINED)
@pytest.mark.parametrize('unread,status', [
    (UnreadList('', 0, offline=True), 503),         # out of reach
    (UnreadList('internal error', 500), 502),       # PVE answered with an error
])
def test_a_list_that_was_not_read_is_an_error_not_an_empty_cluster(who, mgr, kind, unread, status):
    mgr.get_vm_resources.return_value = unread
    r = who[kind].get(f'{BASE}/resources')
    assert r.status_code == status, (kind, r.status_code, r.data)
    assert isinstance(r.get_json(), dict) and r.get_json().get('error')


@pytest.mark.parametrize('kind', WHOLE)
def test_a_list_that_was_read_still_goes_out_whole(who, mgr, kind):
    mgr.get_vm_resources.return_value = list(GUESTS)
    r = who[kind].get(f'{BASE}/resources')
    assert r.status_code == 200 and [g['vmid'] for g in r.get_json()] == [100]
    # and an empty one that was read is an empty cluster
    mgr.get_vm_resources.return_value = []
    r = who[kind].get(f'{BASE}/resources')
    assert r.status_code == 200 and r.get_json() == []
