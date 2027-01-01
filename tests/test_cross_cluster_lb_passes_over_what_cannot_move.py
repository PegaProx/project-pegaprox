"""The cross-cluster balancer passes over a guest or a cluster that cannot take the move.

A guest site recovery holds where it is (the copy of a failed-over guest, the one left at
its source) ended the whole pass when it ranked first, and every pass after it stopped on
the same guest. And a least loaded cluster whose OCFS2 datastore is at its fill limit ended
the pass as well, though the next cluster of the group had room. The guest stays, the next
one moves; the full cluster is passed over, as one with an older migration tunnel is.

MK Dec 2026
"""
import types
from unittest.mock import MagicMock

import pytest

import pegaprox.background.cross_cluster_lb as xclb


@pytest.fixture
def balance(monkeypatch):
    """Clusters by id: their load score; hi is the busiest. held: the guests site recovery
    keeps where they are; full: the clusters at their OCFS2 fill limit."""
    def go(clusters, held=(), full=()):
        mgrs = {}
        for cid, score in clusters.items():
            m = MagicMock(id=cid)
            m.host, m.api_port, m.score = f'{cid}.example', 8006, score
            m.config.name, m.config.transfer_network, m.config.host = cid, '', m.host

            def candidate(source_node, target_node, exclude_vmids=None, **kw):
                for vmid in (100, 101, 102):
                    if vmid not in (exclude_vmids or ()):
                        return {'vmid': vmid, 'name': f'g{vmid}', 'type': 'qemu'}
                return None
            m.find_migration_candidate.side_effect = candidate
            m.create_api_token.return_value = {'success': True, 'token_id': 'root@pam!x', 'token_value': 's'}
            m.get_cluster_fingerprint.return_value = {'success': True, 'host': m.host, 'fingerprint': 'AA'}
            m.remote_migrate_vm.return_value = {'success': True, 'task': 'UPID:hi1:1:qmigrate'}
            mgrs[cid] = m
        from pegaprox.background import sr_fence
        from pegaprox.core import ocfs2_fill
        monkeypatch.setattr(sr_fence, 'move_refusal',
                            lambda cid, vmid: 'held by a recovery plan' if int(vmid) in held else None)
        monkeypatch.setattr(ocfs2_fill, 'remote_refusal',
                            lambda src, node, vmid, kind, cid, storage: 'at its fill limit' if cid in full else None)
        monkeypatch.setattr(xclb.migration_tunnel, 'refusal', lambda *a, **k: None)
        monkeypatch.setattr(xclb, 'cluster_managers', mgrs)
        monkeypatch.setattr(xclb, 'compute_cluster_score', lambda m: m.score)
        monkeypatch.setattr(xclb, '_pick_node', lambda m, highest: f'{m.id}1')
        group = {'id': 'g1', 'name': 'group', 'cross_cluster_threshold': 5, 'cross_cluster_dry_run': 0,
                 'cross_cluster_include_containers': 0, 'cross_cluster_lb_enabled': 1}
        monkeypatch.setattr(xclb, 'get_db', lambda: types.SimpleNamespace(
            query=lambda *a, **k: [{'id': cid} for cid in clusters], query_one=lambda *a, **k: dict(group),
            execute=lambda *a, **k: None))
        monkeypatch.setattr(xclb.ha, 'is_active', lambda: True)
        monkeypatch.setattr(xclb.ha, 'confirm_step', lambda *a, **k: True)
        monkeypatch.setattr(xclb.transfer_net, 'drop_token_when_done', lambda *a, **k: None)
        monkeypatch.setattr(xclb.transfer_net, 'migration_route', lambda *a, **k: None)
        monkeypatch.setattr(xclb, 'log_audit', lambda *a, **k: None)
        xclb.run_cross_cluster_balance_check(dict(group))
        return mgrs
    return go


def _moved(m):
    return [c.kwargs['vmid'] for c in m['hi'].remote_migrate_vm.call_args_list]


def test_a_guest_site_recovery_holds_stays_and_the_next_one_moves(balance):
    m = balance({'hi': 90.0, 'lo': 10.0}, held={100})
    assert _moved(m) == [101]


def test_a_pass_with_every_guest_held_moves_nothing(balance):
    m = balance({'hi': 90.0, 'lo': 10.0}, held={100, 101, 102})
    assert _moved(m) == [] and not m['lo'].create_api_token.called


def test_a_cluster_at_its_fill_limit_is_passed_over_for_the_next_one(balance):
    m = balance({'hi': 90.0, 'full': 10.0, 'room': 20.0}, full={'full'})
    assert not m['full'].create_api_token.called
    assert m['room'].create_api_token.called and _moved(m) == [100]
    assert 'host=room.example' in m['hi'].remote_migrate_vm.call_args.kwargs['target_endpoint']
