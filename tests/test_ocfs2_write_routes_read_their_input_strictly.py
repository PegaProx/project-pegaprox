"""What the OCFS2 plan and the aio fix (api/ocfs2.py) take from a request, and what they refuse
before anything is read or started.

A plan's slot count is ASCII digits or a 400: str.isdigit() also says yes to a superscript
digit that int() then refuses, and that was a 500. The aio fix hands its guest list on as
sent: left out or empty it is every guest the status lists, anything else that is not a
list of guests is a 400 - never a false, a 0, an empty text or an empty object read as
"all".

MK Nov 2026
"""
import pytest

import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env
from pegaprox.api import ocfs2 as R
from pegaprox.background import ocfs2_aio as A, ocfs2_health as H
from pegaprox.core import ocfs2_state

BASE = f'/api/clusters/{CID}/ocfs2'


@pytest.fixture
def world(api, seed, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(R, '_busy', set())
    c = Cluster(domain=True)
    env = make_env(monkeypatch, c, storages=WITH_DATASTORE)
    api.set_manager(CID, env.mgr)
    db_domain()
    env.admin = api.as_user(seed.user('root', role='admin'))
    return env


SLOTS = ['%C2%B2', '%D9%A3', '1%C2%B9']


@pytest.mark.parametrize('slots', SLOTS)
def test_slots_that_are_not_ascii_digits_are_400_before_any_login(world, slots):
    r = world.admin.get(f'{BASE}/plan?op=datastore-create&wwid={N.FREE}&storeid=ocfsnew&slots={slots}')
    assert r.status_code == 400, r.get_json()
    assert 'slots' in r.get_json()['error']
    assert world.c.calls == []


@pytest.mark.parametrize('slots', SLOTS)
def test_an_import_takes_no_slots_and_is_not_thrown_by_odd_ones(world, slots):
    r = world.admin.get(f'{BASE}/plan?op=datastore-import&wwid={N.DATA}&storeid=ocfsdata&slots={slots}')
    assert r.status_code == 200, r.get_json()


def test_ascii_slots_still_reach_the_plan(world):
    r = world.admin.get(f'{BASE}/plan?op=datastore-create&wwid={N.FREE}&storeid=ocfsnew&slots=12')
    assert r.status_code == 200, r.get_json()
    assert r.get_json()['facts']['slots'] >= 12


@pytest.mark.parametrize('guests', [{}, False, 0, '', {'vmid': 100}])
def test_a_guest_list_of_the_wrong_kind_is_400_and_starts_no_fix(world, monkeypatch, guests):
    started = []
    # read as "all", the fix would ask what the status lists first
    monkeypatch.setattr(A, 'fixable', lambda cid: started.append(cid) or {})
    r = world.admin.post(f'{BASE}/aio-fix', json={'guests': guests})
    assert r.status_code == 400, r.get_json()
    assert started == []
    assert ocfs2_state.running_jobs(CID) == []


@pytest.mark.parametrize('body', [{'guests': []}, {}])
def test_an_empty_or_missing_guest_list_is_every_guest_the_status_lists(world, monkeypatch, body):
    picked = []

    def start_fix(cid, guests=None, user='', ip=None, vet=None):
        picked.append(A._parse_guests(guests))
        raise A.FixRefused('No VM is listed with a drive on io_uring', 409)
    monkeypatch.setattr(A, 'start_fix', start_fix)
    r = world.admin.post(f'{BASE}/aio-fix', json=body)
    assert r.status_code == 409
    assert picked == [{}]
