"""An ESXi import holds the fill limit of an OCFS2 datastore when it starts, and a bulk run
holds it for its guests together.

A dry run refused an import that would take an OCFS2 datastore past its fill limit, but the
same request without nic_map / disk_map never had its plan checked and its job went on to
create the VM; a plan checked a while ago said nothing of the level by then either. The job
asks now, right before its first allocation, with the sizes the plan counts. A bulk check
held each guest to the limit alone, and two that fit alone could pass it together.

MK Dec 2026
"""
import pytest

from pegaprox.core import ocfs2_fill

import test_v2p_tpm_and_folder_copy as farm
from test_esxi_bulk import env, GiB  # noqa: F401 (fixture)

REFUSED = 'ocfsdata would go from 75% to 85% full, past its fill limit of 80%.'


@pytest.fixture
def fill(monkeypatch):
    seen = []

    def refusal(mgr, cluster_id, targets, action='copy', adds=None):
        seen.append({'cluster': cluster_id, 'targets': list(targets), 'action': action, 'adds': dict(adds or {})})
        return fill.answer
    fill.answer = None
    monkeypatch.setattr(ocfs2_fill, 'refusal', refusal)
    fill.seen = seen
    return fill


def test_a_job_without_maps_is_held_to_the_fill_limit_before_it_creates_anything(monkeypatch, fill):
    fill.answer = REFUSED
    r = farm.Run(monkeypatch, mode='offline', ndisks=2, tpm=False).go()
    assert r.task.status == 'failed'
    assert REFUSED in r.task.error and 'Nothing was changed on ESXi or Proxmox' in r.task.error
    assert r.task.proxmox_vmid is None and r.posts() == []
    want = sum(d['capacity_bytes'] for d in farm._disks(2))
    assert fill.seen == [{'cluster': 'pve-cl', 'targets': ['local-lvm'], 'action': 'import',
                          'adds': {'local-lvm': want}}]


def test_a_job_whose_disks_fit_goes_on_and_a_skipped_disk_is_not_counted(monkeypatch, fill):
    r = farm.Run(monkeypatch, mode='offline', ndisks=2, tpm=False)
    r.task.disk_map = {1: {'skip': True, 'storage': None}}
    r.go()
    assert fill.seen and fill.seen[0]['adds'] == {'local-lvm': farm._disks(2)[0]['capacity_bytes']}
    assert r.task.proxmox_vmid is not None


def test_guests_that_fit_an_ocfs2_datastore_alone_are_held_to_its_limit_together(env, fill, monkeypatch):
    def refusal(mgr, cluster_id, targets, action='copy', adds=None):
        fill.seen.append(dict(adds or {}))
        # 8 GiB each: alone a guest fits, the two together do not
        return REFUSED if sum((adds or {}).values()) > 8 * GiB else None
    monkeypatch.setattr(ocfs2_fill, 'refusal', refusal)
    d = env.post(dry_run=True, vms=['vm-1', 'vm-3'], target_storage='fast-lvm').get_json()
    assert all(it['ok'] for it in d['items']), d['items']
    assert d['ok'] is False and any(REFUSED in e and 'together' in e for e in d['errors']), d['errors']
    assert {'fast-lvm': 16 * GiB} in fill.seen
