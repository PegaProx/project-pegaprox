"""A slot change asked again after one that stopped once tunefs.ocfs2 had run
(core/ocfs2_offline.py, slots_resume):

  * the hold that run left (OFFLINE=slots, no check of it ended) is taken over: no tunefs and
    no confirmation of one, the fsck unit in check mode under a hold of its own, the count
    into the database, the datastore back with the storages the first run switched off
  * the same when the datastore came back by other means and only the database keeps fewer
  * a hold whose check found errors, a hold for fsck, or one taken before tunefs ran refuse:
    a repair, or bringing it back, goes first
  * a count the volume and the database both have already is no slot change

MK Dec 2026
"""
import pytest

import _ocfs2_fake_offline as O
import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env, plan, run_job
from pegaprox.core import ocfs2_files as F, ocfs2_flows as FL, ocfs2_state

SID = 'ocfsdata'
CONF = F.datastore_conf_path(SID)
UNIT = f'pegaprox-ocfs2@{SID}.service'
OLD = '0123456789abcdef'


def _p(slots=12):
    return {'storeid': SID, 'slots': slots, 'stop_guests': False}


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=[dict(s) for s in WITH_DATASTORE])
    db_domain()
    O.honour_holds(monkeypatch)
    e.confirmed = []
    monkeypatch.setattr(FL.ha, 'confirm_step', lambda what: e.confirmed.append(what) or True)
    return e


def _codes(p, kind='refusals'):
    return [i['code'] for i in p.public()[kind]]


def _slots_db():
    return ocfs2_state.list_domains(CID)[0]['datastores'][0]['slots']


def _tuned(env, slots=12):
    """tunefs ran on the volume, the database was not told."""
    env.c.formatted[N.DATA]['slots'] = slots


def _back(env):
    for n, node in env.c.nodes.items():
        assert 'OFFLINE=' not in node.files[CONF] and node.units[UNIT][0] == 'enabled' and SID in node.mounts, n
    assert 'disable' not in next(s for s in env.pve.data['/storage'] if s['storage'] == SID)


def test_the_hold_of_a_run_that_stopped_after_tunefs_is_taken_over(env):
    _tuned(env)
    O.hold(env, reason='slots', id=OLD, mode='check')
    p = plan(env, 'datastore-slots', _p())
    assert p.ok, p.public()['refusals']
    assert 'slots_resume' in _codes(p, 'infos') and 'slots_journals_fragment' not in _codes(p, 'infos')
    assert p.facts['resume'] is True and p.facts['journal_bytes_added'] == 0
    assert 'does not run again' in next(s['text'] for s in p.steps if s['id'] == 'tunefs')
    row = run_job(env, 'datastore-slots', _p())
    assert row['state'] == 'done', row
    _back(env)
    assert _slots_db() == 12 and env.c.formatted[N.DATA]['slots'] == 12
    # the step read the count back and tuned nothing; only the check was confirmed
    assert env.confirmed == [f'OCFS2 fsck of {SID}']
    (node, conf), = env.c.fsck_confs
    assert conf['OFFLINE'] == 'slots' and conf['OFFLINE_ID'] != OLD and conf['FSCK_MODE'] == 'check'
    assert 'from a tunefs.ocfs2 that ran before' in [s for s in row['steps'] if s['step'] == 'tunefs'][0]['message']


def test_a_failed_take_over_puts_the_earlier_hold_back(env):
    _tuned(env)
    O.hold(env, reason='slots', id=OLD, mode='check')
    env.c.fail[('node2', 'fsck:free')] = 'this node is still in the DLM domain of ocfsdata'
    row = run_job(env, 'datastore-slots', _p())
    assert row['state'] == 'failed' and 'rolled back' in row['error'], row
    for node in env.c.nodes.values():
        assert f'OFFLINE_ID={OLD}' in node.files[CONF] and 'OFFLINE=slots' in node.files[CONF]
        assert SID not in node.mounts and node.units[UNIT][0] == 'disabled'
    assert _slots_db() == 8


def test_a_volume_back_with_more_slots_than_the_database_keeps_is_checked_and_counted(env):
    _tuned(env)
    p = plan(env, 'datastore-slots', _p())
    assert p.ok and 'slots_resume' in _codes(p, 'infos'), p.public()['refusals']
    row = run_job(env, 'datastore-slots', _p())
    assert row['state'] == 'done', row
    _back(env)
    assert _slots_db() == 12 and env.confirmed == [f'OCFS2 fsck of {SID}']


def test_a_count_the_volume_and_the_database_have_is_no_slot_change(env):
    _tuned(env)
    ocfs2_state.update_datastore(CID, SID, slots=12)
    p = plan(env, 'datastore-slots', _p())
    assert 'slots_not_higher' in _codes(p) and 'slots_resume' not in _codes(p, 'infos')


@pytest.mark.parametrize('how', ['errors', 'fsck', 'before_tunefs', 'other_count'])
def test_a_hold_that_is_not_one_to_go_on_from_refuses(env, how):
    if how != 'before_tunefs':
        _tuned(env)
    h = O.hold(env, reason='fsck' if how == 'fsck' else 'slots', id=OLD, mode='check')
    if how == 'errors':
        env.c.nodes['node1'].results[SID] = O.result(oid=h['id'], rc=4)
    p = plan(env, 'datastore-slots', _p(16 if how == 'other_count' else 12))
    assert 'datastore_offline' in _codes(p), p.public()['refusals']
    assert not p.ok
