"""A cross-hypervisor migration starts the copy on the target only for a caller who may start it.

start_after is on unless the body turns it off, and the runners then start the copy on the
target: POST .../status/start on Proxmox VE, VM.start on an XCP-ng pool. The route asked
vm.migrate and nothing of the start, so an account refused the power route there got its
copy started anyway. It asks now what the power route of the target asks, vm.start on
Proxmox VE and xapi.vm.power on XCP-ng, as the create routes do: a start asked for without
it is a 403, one left out leaves the copy stopped with a warning. 'false' as text starts
nothing. An ESXi source starts nothing on this route and is not asked.
MK Jan 2027
"""
import types

import pytest

from pegaprox.api import xhm

GB = 1024 ** 3
PVE, XCP = 'cluster_1', 'xcp1'


def _mgr(api, cid, cluster_type, rows):
    m = api.make_fake_manager(cid, cluster_type=cluster_type)
    m.is_connected = True
    m.config.name = cid
    m.host, m.api_port = f'{cid}.example', 8006
    m.get_vm_resources = lambda max_age=0: list(rows)
    return api.set_manager(cid, m)


@pytest.fixture
def move(api, seed, monkeypatch):
    _mgr(api, PVE, 'proxmox', [{'vmid': 100, 'node': 'pve1', 'type': 'qemu', 'maxcpu': 1,
                                'maxmem': GB, 'maxdisk': GB}])
    _mgr(api, XCP, 'xcpng', [{'vmid': 300, 'maxcpu': 1, 'maxmem': GB, 'maxdisk': GB}])
    # the runner is not what is asked here
    monkeypatch.setattr(xhm.threading, 'Thread', lambda *a, **k: types.SimpleNamespace(start=lambda: None))

    def run(perms, direction='xcpng_to_pve', **over):
        user = seed.user(f"mover_{len(seed.db.conn.execute('SELECT * FROM users').fetchall())}",
                         role='viewer', permissions=['vm.migrate', 'xapi.vm.migrate'] + list(perms))
        if direction == 'xcpng_to_pve':
            body = {'source_cluster': XCP, 'source_vmid': 300, 'target_cluster': PVE,
                    'target_storage': 'local-lvm', 'target_node': 'pve1'}
        else:
            body = {'source_cluster': PVE, 'source_vmid': 100, 'source_node': 'pve1',
                    'target_cluster': XCP, 'target_storage': 'sr1'}
        body.update(over)
        r = api.as_user(user).post('/api/xhm/migrate', json=body)
        task = xhm._xhm_migrations.get((r.get_json() or {}).get('migration_id'))
        return r, task
    yield run
    xhm._xhm_migrations.clear()


@pytest.mark.parametrize('direction,needed', [('xcpng_to_pve', 'vm.start'), ('pve_to_xcpng', 'xapi.vm.power')])
@pytest.mark.parametrize('asked', [True, 'yes'])
def test_a_start_asked_for_needs_the_power_permission_of_the_target(move, direction, needed, asked):
    r, task = move([], direction, start_after=asked)
    assert r.status_code == 403, r.get_data(as_text=True)
    assert r.get_json()['required'] == needed
    assert task is None
    r, task = move([needed], direction, start_after=asked)
    assert r.status_code == 202, r.get_data(as_text=True)
    assert task.start_after is True


@pytest.mark.parametrize('direction,needed', [('xcpng_to_pve', 'vm.start'), ('pve_to_xcpng', 'xapi.vm.power')])
def test_a_start_left_out_leaves_the_copy_stopped_without_it(move, direction, needed):
    r, task = move([], direction)
    assert r.status_code == 202, r.get_data(as_text=True)
    assert task.start_after is False
    assert needed in r.get_json()['warnings'][0]
    r, task = move([needed], direction)
    assert r.status_code == 202 and 'warnings' not in r.get_json()
    assert task.start_after is True


def test_the_permission_of_the_other_hypervisor_is_not_enough(move):
    # vm.start does not start a guest on XCP-ng, xapi.vm.power none on Proxmox VE
    r, _ = move(['vm.start'], 'pve_to_xcpng', start_after=True)
    assert r.status_code == 403 and r.get_json()['required'] == 'xapi.vm.power'
    r, _ = move(['xapi.vm.power'], 'xcpng_to_pve', start_after=True)
    assert r.status_code == 403 and r.get_json()['required'] == 'vm.start'


@pytest.mark.parametrize('off', [False, 'false', 0, 'no'])
def test_a_start_turned_off_needs_nothing_and_starts_nothing(move, off):
    r, task = move([], start_after=off)
    assert r.status_code == 202, r.get_data(as_text=True)
    assert task.start_after is False and 'warnings' not in r.get_json()
    # with the permission too: 'false' as text was a start for the runner
    r, task = move(['vm.start'], start_after=off)
    assert task.start_after is False
