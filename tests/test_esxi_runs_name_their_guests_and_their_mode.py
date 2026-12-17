"""What the migration list of the redesign reads: a bulk run with its guests, a run with its mode.

- GET /api/vmware/bulk-migrate?items=1 lists each run with its guests, as GET .../<run_id> does:
  the list groups a run's migrations under it with one read instead of one read per run. Without
  it the list stays as it was (counts, no guests), the guests are the ones the caller may see and
  no guest carries the password or a login
- a migration says the transfer mode it runs with (config.transfer_mode): the phases a run goes
  through depend on it, Live Mirror has no pre-sync

The ESXi server and the Proxmox target are the fakes of tests/test_esxi_bulk.py. MK Dec 2026
"""
import json

from pegaprox.core.v2p import V2PMigrationTask

from test_esxi_bulk import PW, _over, _started, _wait, env  # noqa: F401


def test_the_runs_come_with_their_guests_when_asked(env):  # noqa: F811
    env.runner.hold_planning = True
    run = _started(env.post(vms=['vm-1', 'vm-2'], width=1))
    _wait(lambda: len(env.runner.names()) == 1, what='the first guest started')
    plain = env.admin.get('/api/vmware/bulk-migrate').get_json()['runs']
    assert [r['id'] for r in plain] == [run['id']] and 'items' not in plain[0]
    r = env.admin.get('/api/vmware/bulk-migrate?items=1')
    assert r.status_code == 200, r.get_data(as_text=True)
    (got,) = r.get_json()['runs']
    assert got['id'] == run['id'] and got['total'] == 2
    states = {it['vm_id']: it['state'] for it in got['items']}
    assert states == {'vm-1': 'starting', 'vm-2': 'wait'} or states == {'vm-1': 'migrating', 'vm-2': 'wait'}, states
    first = next(it for it in got['items'] if it['vm_id'] == 'vm-1')
    # the migration a guest became is what the list groups by
    assert first['migration_id'] and first['name'] == 'web01'
    # nothing private of a guest or the run is in the answer
    text = r.get_data(as_text=True)
    assert PW not in text
    assert not [k for it in got['items'] for k in it if k.startswith('_')]
    # the same with the host named, and none for another host
    assert [x['id'] for x in env.admin.get('/api/vmware/bulk-migrate?vmware_id=vw1&items=1').get_json()['runs']] == [run['id']]
    assert env.admin.get('/api/vmware/bulk-migrate?vmware_id=other&items=1').get_json() == {'runs': []}
    env.runner.end_all()
    _wait(lambda: _over(run['id']) or len(env.runner.names()) == 2, what='the second guest')
    env.runner.end_all()


def test_who_did_not_start_a_run_gets_no_guests_of_it(env):  # noqa: F811
    bob = env.api.as_user(env.seed.user('bob', role='user'))
    carol = env.api.as_user(env.seed.user('carol', role='user'))
    env.runner.hold_planning = True
    run = _started(env.post(bob, vms=['vm-1'], width=1))
    assert carol.get('/api/vmware/bulk-migrate?items=1').get_json() == {'runs': []}
    (mine,) = bob.get('/api/vmware/bulk-migrate?items=1').get_json()['runs']
    assert mine['id'] == run['id'] and [it['vm_id'] for it in mine['items']] == ['vm-1']


def test_a_migration_says_its_transfer_mode():
    mirror = V2PMigrationTask('m1', 'vw1', 'vm-1', 'pve-cl', 'pve1', 'local-lvm', 'web01',
                              {'transfer_mode': 'sshfs_boot', 'esxi_password': PW})
    out = mirror.to_dict()
    assert out['config']['transfer_mode'] == 'sshfs_boot'
    assert PW not in json.dumps(out)
    # a run started without one runs the default and says so
    assert V2PMigrationTask('m2', 'vw1', 'vm-2', 'pve-cl', 'pve1', 'local-lvm').to_dict()['config']['transfer_mode'] == 'auto'


def test_a_run_of_the_bulk_route_carries_the_mode_into_the_list(env):  # noqa: F811
    env.runner.hold_planning = True
    run = _started(env.post(vms=['vm-1'], width=1, transfer_mode='offline'))
    _wait(lambda: len(env.runner.names()) == 1, what='the guest started')
    (m,) = [x for x in env.admin.get('/api/vmware/migrations?limit=0').get_json() if x['vm_id'] == 'vm-1']
    assert m['config']['transfer_mode'] == 'offline'
    env.runner.end_all()
    _wait(lambda: _over(run['id']), what='the run to end')
