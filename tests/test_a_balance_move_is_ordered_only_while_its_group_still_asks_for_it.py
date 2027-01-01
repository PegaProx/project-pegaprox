"""A cross-cluster balance move is ordered only while its group still asks for it.

The check read its group's settings and the member list at its start and never looked
again. Before the order to migrate it asks the members a good deal - their load, a
candidate, the tunnel versions, a token, the fingerprint - and a member that answers a
byte at a time runs into no timeout. So a target that sat on its token request was still
sent a guest, deleted at the source, under the settings of the start, after balancing had
been switched off, the target taken out of the group and deleted from PegaProx.

The group, both clusters of the move and their managers are looked up again before a
token is made, and once more before the order, after the target's last answer.
MK Jan 2027
"""
from unittest.mock import MagicMock

import pytest

import pegaprox.background.cross_cluster_lb as xclb


@pytest.fixture
def estate(db, monkeypatch):
    db.execute("INSERT INTO cluster_groups (id, name, cross_cluster_lb_enabled, cross_cluster_threshold, "
               "cross_cluster_dry_run, cross_cluster_target_storage) VALUES ('g1', 'burst', 1, 5, 0, 'ceph')")
    for cid in ('provider', 'acme'):
        db.execute("INSERT INTO clusters (id, name, host, user, pass_encrypted, group_id) "
                   "VALUES (?, ?, 'h', 'u', 'p', 'g1')", (cid, cid))
    db.conn.commit()
    hi, lo = MagicMock(id='provider'), MagicMock(id='acme')
    hi.find_migration_candidate.return_value = {'vmid': 500, 'name': 'beta-database', 'type': 'qemu'}
    hi.remote_migrate_vm.return_value = {'success': True, 'task': 'UPID:provider-node:1:qmigrate'}
    lo.create_api_token.return_value = {'success': True, 'token_id': 'root@pam!x', 'token_value': 's'}
    lo.get_cluster_fingerprint.return_value = {'success': True, 'host': '127.0.0.11', 'fingerprint': 'AA'}
    managers = {'provider': hi, 'acme': lo}
    monkeypatch.setattr(xclb, 'cluster_managers', managers)
    monkeypatch.setattr(xclb, 'compute_cluster_score', lambda m: 90.0 if m is hi else 0.0)
    monkeypatch.setattr(xclb, '_pick_node', lambda m, highest: f'{m.id}-node')
    monkeypatch.setattr(xclb.ha, 'is_active', lambda: True)
    monkeypatch.setattr(xclb.ha, 'confirm_step', lambda *a, **k: True)
    monkeypatch.setattr(xclb.migration_tunnel, 'refusal', lambda *a, **k: None)
    monkeypatch.setattr(xclb.transfer_net, 'migration_route', lambda mgr, node=None: None)
    monkeypatch.setattr(xclb.transfer_net, 'drop_token_when_done', lambda *a, **k: None)
    monkeypatch.setattr(xclb, 'log_audit', lambda *a, **k: None)
    from pegaprox.background import sr_fence
    from pegaprox.core import ocfs2_fill
    monkeypatch.setattr(sr_fence, 'move_refusal', lambda cid, vmid: None)
    monkeypatch.setattr(ocfs2_fill, 'remote_refusal', lambda *a, **k: None)
    return db, managers, hi, lo


def _check(db):
    """Started the way the timer and balance-now do: handed the group's row as just read."""
    xclb.run_cross_cluster_balance_check(dict(db.query_one("SELECT * FROM cluster_groups WHERE id = 'g1'")))


def _switched_off(db, managers):
    db.execute("UPDATE cluster_groups SET cross_cluster_lb_enabled = 0 WHERE id = 'g1'")


def _set_to_dry_run(db, managers):
    db.execute("UPDATE cluster_groups SET cross_cluster_dry_run = 1 WHERE id = 'g1'")


def _given_another_storage(db, managers):
    db.execute("UPDATE cluster_groups SET cross_cluster_target_storage = 'local-lvm' WHERE id = 'g1'")


def _given_a_higher_threshold(db, managers):
    db.execute("UPDATE cluster_groups SET cross_cluster_threshold = 95 WHERE id = 'g1'")


def _group_deleted(db, managers):
    db.execute("DELETE FROM cluster_groups WHERE id = 'g1'")


def _target_out_of_the_group(db, managers):
    db.execute("UPDATE clusters SET group_id = NULL WHERE id = 'acme'")


def _source_out_of_the_group(db, managers):
    db.execute("UPDATE clusters SET group_id = NULL WHERE id = 'provider'")


def _target_deleted(db, managers):
    # as delete_cluster leaves it: no row, no manager, but the check still holds the object
    db.execute("DELETE FROM clusters WHERE id = 'acme'")
    del managers['acme']


def _target_connected_anew(db, managers):
    # as a re-configure leaves it: another manager under the same id
    managers['acme'] = MagicMock(id='acme')


def _target_paused(db, managers):
    managers['acme'].running = False


CHANGES = [_switched_off, _set_to_dry_run, _given_another_storage, _given_a_higher_threshold, _group_deleted,
           _target_out_of_the_group, _source_out_of_the_group, _target_deleted, _target_connected_anew,
           _target_paused]


def test_a_check_nothing_changed_under_moves_the_guest(estate):
    db, managers, hi, lo = estate

    _check(db)

    assert hi.remote_migrate_vm.call_count == 1
    assert hi.remote_migrate_vm.call_args.kwargs['target_storage'] == 'ceph'
    assert not lo.delete_api_token.called


@pytest.mark.parametrize('change', CHANGES, ids=lambda c: c.__name__.strip('_'))
def test_a_target_that_holds_its_token_back_gets_no_guest_the_group_withdrew(estate, change):
    db, managers, hi, lo = estate

    def held(name, **kw):
        change(db, managers)
        return {'success': True, 'token_id': 'root@pam!' + name, 'token_value': 's'}
    lo.create_api_token.side_effect = held

    _check(db)

    assert lo.create_api_token.call_count == 1
    assert not hi.remote_migrate_vm.called, 'the guest was moved with what the check read at its start'
    lo.delete_api_token.assert_called_once_with(lo.create_api_token.call_args.args[0])


@pytest.mark.parametrize('change', CHANGES, ids=lambda c: c.__name__.strip('_'))
def test_the_fingerprint_is_the_last_answer_waited_for(estate, change):
    db, managers, hi, lo = estate

    def held():
        change(db, managers)
        return {'success': True, 'host': '127.0.0.11', 'fingerprint': 'AA'}
    lo.get_cluster_fingerprint.side_effect = held

    _check(db)

    assert not hi.remote_migrate_vm.called
    assert lo.delete_api_token.call_count == 1


@pytest.mark.parametrize('change', CHANGES, ids=lambda c: c.__name__.strip('_'))
def test_a_member_that_holds_an_earlier_answer_back_is_asked_for_no_token(estate, change):
    """A change that came in while a member answered for its candidate saves the token: a
    write on a cluster that may have left the group."""
    db, managers, hi, lo = estate

    def held(*a, **kw):
        change(db, managers)
        return {'vmid': 500, 'name': 'beta-database', 'type': 'qemu'}
    hi.find_migration_candidate.side_effect = held

    _check(db)

    assert not lo.create_api_token.called and not hi.remote_migrate_vm.called


def test_the_fingerprint_read_has_a_limit(monkeypatch):
    from pegaprox.core.manager import PegaProxManager
    seen = []
    monkeypatch.setattr(PegaProxManager, 'tls_fingerprint',
                        staticmethod(lambda host, port, timeout=None, verify=False: seen.append(timeout) or 'AA'))
    m = PegaProxManager.__new__(PegaProxManager)
    m.config = MagicMock(host='10.0.0.11', via_proxy=False)
    m.is_connected = True
    m.logger = MagicMock()
    assert m.get_cluster_fingerprint()['success'] is True
    assert seen and seen[0] is not None and seen[0] <= 30


def test_a_stored_negative_threshold_moves_nothing_between_equals(estate, monkeypatch):
    """Stored before the group route checked it: a difference of 0 was over it on every pass."""
    db, managers, hi, lo = estate
    monkeypatch.setattr(xclb, 'compute_cluster_score', lambda m: 50.0)
    db.execute("UPDATE cluster_groups SET cross_cluster_threshold = -5 WHERE id = 'g1'")

    _check(db)

    # equal scores, so either may have been taken for the busier one
    for m in (hi, lo):
        assert not m.create_api_token.called and not m.remote_migrate_vm.called
