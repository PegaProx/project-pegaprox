"""The mkfs of a heartbeat LUN in a domain prepare that did not end cleanly.

A LUN whose mkfs answered done carries a filesystem PegaProx made, and the failed job says
so. A LUN whose mkfs started and then failed may carry part of one: the job names it as
such, and never as a filesystem PegaProx made, so the admin checks it before reusing it.

MK Nov 2026
"""
import pytest

import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_flows import make_env, run_job

# the domain of three heartbeat LUNs, now with its first datastore on DATA
DOMAIN_PARAMS = FR.create_params(hb=list(N.HB), arrays=['array-a', 'array-b', 'array-c'])

MADE = 'filesystem PegaProx made'
MAYBE = 'may carry part of an OCFS2 filesystem'


@pytest.fixture
def env(db, monkeypatch):
    return make_env(monkeypatch)


def _result(row):
    return next(s['message'] for s in row['steps'] if s['step'] == 'result')


def test_the_first_heartbeat_mkfs_failing_names_its_lun_as_maybe_formatted(env):
    # the datastore LUN goes through first, the first heartbeat LUN starts and fails
    env.c.fail[('node1', 'mkfs')] = [None, 'mkfs.ocfs2 ended with exit 1']
    row = run_job(env, 'domain-create', DOMAIN_PARAMS)
    assert row['state'] == 'failed', row
    said = _result(row)
    made, _sep, maybe = said.partition(MADE)
    assert N.DATA in made and N.HB[0] not in made, said
    assert N.HB[0] in maybe and MAYBE in maybe, said


def test_a_later_heartbeat_mkfs_failing_tells_the_made_one_from_the_maybe_one(env):
    # the datastore and the first heartbeat LUN go through, the second starts and fails
    env.c.fail[('node1', 'mkfs')] = [None, None, 'mkfs.ocfs2 ended with exit 1']
    row = run_job(env, 'domain-create', DOMAIN_PARAMS)
    assert row['state'] == 'failed', row
    assert set(env.c.formatted) == {N.DATA, N.HB[0]}
    said = _result(row)
    made, _sep, maybe = said.partition(MADE)
    assert N.HB[0] in made and N.DATA in made and N.HB[1] not in made, said
    assert N.HB[1] in maybe and MAYBE in maybe and N.HB[0] not in maybe, said


def test_the_datastore_mkfs_failing_names_its_lun_as_maybe_formatted(env):
    env.c.fail[('node1', 'mkfs')] = 'mkfs.ocfs2 ended with exit 1'
    row = run_job(env, 'domain-create', DOMAIN_PARAMS)
    assert row['state'] == 'failed', row
    said = _result(row)
    assert N.DATA in said and MAYBE in said and MADE not in said, said
    assert MAYBE in row['error'] and MADE not in row['error'], row['error']
