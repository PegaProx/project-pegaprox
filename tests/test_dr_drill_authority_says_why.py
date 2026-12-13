"""The drill's authority check says which of its two reasons failed it (#806).

Every copy at the source fenced, one of them after it ran beside the failed-over copy: the
summary read "a copy left at the source is not fenced", which was not so; only the detail
line named the divergence. The summary names each reason with its count now.
MK Dec 2026
"""
from datetime import datetime

import pytest

import pegaprox.api.dr_drill as drill


def _plan(db, guests):
    db.execute("INSERT INTO site_recovery_plans (id, group_id, name, source_cluster, target_cluster) "
               "VALUES ('p1', 'g1', 'Plan p1', 'cluster_1', 'cluster_2')")
    for vmid, fence, diverged in guests:
        db.execute("INSERT INTO site_recovery_vms (id, plan_id, vmid, vm_name, boot_group, failed_over, "
                   "failed_over_vmid, fence_state, source_diverged) VALUES (?, 'p1', ?, ?, 0, 'emergency', ?, ?, ?)",
                   (f'p1-{vmid}', vmid, f'vm{vmid}', vmid, fence, diverged))
    db.execute("INSERT INTO dr_drills (id, plan_id, plan_name, started_at, status, started_by) "
               "VALUES ('d1', 'p1', 'Plan p1', ?, 'running', 'root')", (datetime.now().isoformat(),))
    drill._execute_drill('d1')
    return dict(db.query_one("SELECT status, message, detail FROM dr_drill_checks WHERE drill_id = 'd1' "
                             "AND name = 'source_copies'"))


@pytest.mark.parametrize('guests,said,not_said', [
    ([(102, 'fenced', 0), (103, 'fenced', 1)], 'both copies of 1 guest(s) took writes', 'not fenced'),
    ([(102, 'failed', 0), (103, 'fenced', 0)], '1 copy left at the source not fenced', 'took writes'),
    ([(102, 'failed', 1), (103, 'fenced', 1)], '1 copy left at the source not fenced; both copies of 2 guest(s)', None),
])
def test_the_summary_names_the_reason_it_failed(db, guests, said, not_said):
    got = _plan(db, guests)
    assert got['status'] == 'fail'
    assert said in got['message'], got
    if not_said:
        assert not_said not in got['message'], got
    assert 'vmid 103' in got['detail']
