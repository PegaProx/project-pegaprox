"""The plan list and the plan detail say the same about the copies at the source.

The list counted with its own SQL: an explicit owed after a planned failover was left out,
and gone (a planned failover moves the guest, nothing stays behind) and release were not
counted at all, while the detail counted them. The banner of the list and the one of the
plan then told two stories. MK Dec 2026
"""
import pytest

from _sr_two_sites import pair, plan


@pytest.fixture
def two(api, seed, monkeypatch):
    seed.tenant('tenant_a', clusters=['site_a', 'site_b'])
    pair(monkeypatch)
    return seed.db, api.as_user(seed.user('root', role='admin'))


def test_list_and_detail_give_the_same_fence_counts(two):
    db, admin = two
    plan(db, [(100, 'qemu', ''), (101, 'qemu', ''), (102, 'qemu', ''), (103, 'qemu', ''),
              (104, 'qemu', ''), (105, 'qemu', '')])
    for vmid, mark, state in ((100, 'planned', ''), (101, 'planned', 'owed'), (102, 'emergency', ''),
                              (103, 'emergency', 'release'), (104, 'emergency', 'fenced')):
        db.execute("UPDATE site_recovery_vms SET failed_over = ?, failed_over_at = '2026-12-01T08:00:00', "
                   "fence_state = ? WHERE vmid = ?", (mark, state, vmid))
    listed = admin.get('/api/site-recovery/plans').get_json()
    detail = admin.get('/api/site-recovery/plans/p1').get_json()
    counts = listed[0]['authority']['fence_counts']
    assert counts == detail['authority']['fence_counts'], (counts, detail['authority']['fence_counts'])
    assert (counts['gone'], counts['owed'], counts['release'], counts['fenced']) == (1, 2, 1, 1)
