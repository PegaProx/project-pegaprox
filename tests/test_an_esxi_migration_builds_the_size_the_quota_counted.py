"""The guest an ESXi migration builds is the guest the tenant quota was asked about.

A migrate request has the route read the guest on ESXi and count its cores, memory and disks
against the caller's tenant quota. The job then reads the guest a second time, with fill-ins
of its own, and created the VM at the size of that answer: whoever runs the ESXi host, or
resizes the guest between the two reads, had a guest of 2 cores counted and one of 64 built.
A request that sent sockets alone on a guest of 16 vCPUs was counted as 2 cores and built
with 32. Now the single route and every guest of a bulk run hand the job the counted size,
the count fills in what the request leaves out as the create call does, and the job copies
no more disk than was counted. A guest the route cannot read is a 502, not a count of nothing.
"""
import types

import pytest

import pegaprox.api.vmware as vmwareapi

from test_esxi_mapping_verify import Run, route  # noqa: F401 (route is a fixture)
from test_esxi_bulk import env, _started, _wait, _over  # noqa: F401 (env is a fixture)
from test_tenant_quota_beyond_create import _users, _tenant, _mgr, CL, GB


def _create(r):
    created = [dict(e[2]) for e in r.posts() if e[1].endswith('/qemu')]
    assert len(created) == 1, r.posts()
    return created[0]


def _counted(esxi, vm_id, body=None, skipped=()):
    """(the body the route hands the job, the footprint the quota is asked about)"""
    body = dict(body or {})
    detail = esxi.get_vm(vm_id)
    vmwareapi._v2p_pin_size(detail, body, set(skipped))
    return body, vmwareapi._v2p_footprint(detail, body, set(skipped))


def _grow(r, monkeypatch, cpu=64, memory=65536, disk=1):
    """Every read of the guest after this call gets a larger one from ESXi"""
    export = r.esxi.get_vm_disks_for_export('vm-42')
    export['data'].update(cpu_count=cpu, memory_mb=memory)
    for d in export['data']['disks']:
        d['capacity_bytes'] *= disk
    detail = r.esxi.get_vm('vm-42')
    detail['data']['cpu'] = {'count': cpu, 'sockets': 1, 'cores_per_socket': cpu}
    detail['data']['memory'] = {'size_MiB': memory}
    monkeypatch.setattr(r.esxi, 'get_vm_disks_for_export', lambda vm_id: export)
    monkeypatch.setattr(r.esxi, 'get_vm', lambda vm_id: detail)


# --------------------------------------------------------------------------- the job

@pytest.mark.parametrize('sizing', [{}, {'sockets': 2}, {'cores_per_socket': 1}, {'memory': '1024'},
                                    {'sockets': 0, 'cores_per_socket': 0, 'memory': 0}])
def test_a_guest_that_grew_on_esxi_after_the_count_lands_as_it_was_counted(monkeypatch, sizing):
    r = Run(monkeypatch)
    body, counted = _counted(r.esxi, 'vm-42', sizing)
    # the task takes its config when it is built: a run with the counted body, and the guest
    # grows only after that
    r = Run(monkeypatch, config=body)
    _grow(r, monkeypatch)
    r.go()
    vm = _create(r)
    assert int(vm['sockets']) * int(vm['cores']) == counted['cores'] <= 4, (vm, counted)
    assert int(vm['memory']) == counted['memory_gb'] * 1024 <= 2048, (vm, counted)


@pytest.mark.parametrize('sizing, cores', [({'sockets': 8}, 16), ({'cores_per_socket': 8}, 8),
                                           ({'sockets': 2, 'cores_per_socket': 3}, 6), ({}, 2)])
def test_the_count_fills_in_what_the_request_leaves_out_as_the_create_call_does(monkeypatch, sizing, cores):
    # no sockets: the job builds one; no cores per socket: it takes every vCPU of the guest
    r = Run(monkeypatch)
    assert vmwareapi._v2p_footprint(r.esxi.get_vm('vm-42'), sizing, set())['cores'] == cores
    vm = _create(Run(monkeypatch, config=sizing).go())
    assert int(vm['sockets']) * int(vm['cores']) == cores, vm


def _as_counted(esxi, disks):
    # the body the route hands the job for this guest, written out
    return {'sockets': 1, 'cores_per_socket': 2, 'memory': 2048,
            'counted_disk_bytes': sum(d['capacity_bytes'] for d in esxi.disks[:disks])}


def test_the_count_of_the_route_is_the_body_written_out(monkeypatch):
    r = Run(monkeypatch)
    body, counted = _counted(r.esxi, 'vm-42')
    assert body == _as_counted(r.esxi, 2)
    assert counted['disk_gb'] * 1024 ** 3 == body['counted_disk_bytes']


def test_a_disk_that_grew_on_esxi_after_the_count_is_not_copied(monkeypatch):
    r = Run(monkeypatch)
    body = _as_counted(r.esxi, 2)
    r = Run(monkeypatch, config=body)
    _grow(r, monkeypatch, cpu=2, memory=2048, disk=4)
    r.go()
    assert r.task.status == 'failed' and 'were counted' in r.task.error, r.task.error
    # the node was left alone: no VM, no volume
    assert not [e for e in r.posts() if e[1].endswith('/qemu')]
    assert not any(c.startswith('pvesm alloc') for c in r.nodecmds())


def test_a_disk_left_out_of_the_count_is_not_copied_either(monkeypatch):
    # disk 1 is skipped in the count and, by the same disk_map, in the job: that run goes.
    # With a third disk on the later read there is more to copy than was counted
    skip = {'disk_map': [{'index': 1, 'skip': True}]}
    r = Run(monkeypatch)
    body = dict(_as_counted(r.esxi, 1), **skip)
    assert Run(monkeypatch, config=body).go().task.status == 'completed'
    r = Run(monkeypatch, ndisks=3, config=body)
    r.go()
    assert r.task.status == 'failed' and 'were counted' in r.task.error, r.task.error


def test_a_job_started_without_a_count_runs_as_before(monkeypatch):
    r = Run(monkeypatch).go()
    assert r.task.status == 'completed', r.task.error
    vm = _create(r)
    assert (int(vm['cores']), int(vm['memory'])) == (2, 2048)


@pytest.mark.parametrize('detail', [
    {'data': {'cpu': [64], 'memory': 'x', 'disks': ['x', 7]}},
    {'data': {'cpu': {'count': 'x'}, 'memory': {'size_MiB': [1]}}},
    {'data': {'cpu': {'count': float('inf')}, 'memory': {'size_MiB': float('nan')},
              'disks': {'2000': {'capacity': {}}}}},
    {'data': {}}, {'data': 'x'}, {'error': 'VM not found'}, None,
])
def test_an_answer_that_is_no_guest_is_counted_and_built_as_the_smallest_one(detail):
    # the quota gate takes a count that raised for "could not check" and lets the migration in
    body = {}
    vmwareapi._v2p_pin_size(detail, body, set())
    assert body == {'sockets': 1, 'cores_per_socket': 1, 'memory': 2048, 'counted_disk_bytes': 0}
    assert vmwareapi._v2p_footprint(detail, {}, set()) == {'cores': 1, 'memory_gb': 2.0, 'disk_gb': 0.0}


# --------------------------------------------------------------------------- the routes

def test_the_migrate_route_hands_the_job_the_size_it_counted(route):
    # a counted_disk_bytes the caller sends is replaced by the route's own count
    r = route.post(disk_map=[{'index': 2, 'skip': True}], counted_disk_bytes=1024 ** 5)
    assert r.status_code == 202, r.get_data(as_text=True)
    task = route.wait_started()[0]
    assert (task.sockets, task.cores_per_socket, task.memory) == (1, 2, 2048)
    assert task.config['counted_disk_bytes'] == sum(d['capacity_bytes'] for d in route.esxi.disks[:2])


def test_a_guest_of_a_bulk_run_is_handed_the_size_that_was_counted(env):
    run = _started(env.post(vms=['vm-2']))
    _wait(lambda: env.runner.names() == ['db01'], what='the guest to start')
    task = env.runner.task('db01')
    assert (task.sockets, task.cores_per_socket, task.memory) == (1, 2, 2048)
    assert task.config['counted_disk_bytes'] == 12 * 1024 ** 3
    env.runner.end_all()
    _wait(lambda: _over(run['id']), what='the run to end')


@pytest.fixture
def wide(api, seed, monkeypatch):
    """A tenant with 4 of 8 cores free and a guest of 16 vCPUs (16 sockets of one) on ESXi"""
    import pegaprox.globals as g
    us = _users(seed)
    _tenant(seed.db, quota_max_vms=10, quota_max_cores=8, quota_max_memory_gb=100, quota_max_disk_gb=1000)
    _mgr(api).nodes = {'pve1': {'node': 'pve1', 'status': 'online'}}
    answer = {'data': {'name': 'web', 'cpu': {'count': 16, 'sockets': 16, 'cores_per_socket': 1},
                       'memory': {'size_MiB': 2048}, 'disks': {'2000': {'capacity': 10 * GB}}}}
    esx = types.SimpleNamespace(host='10.0.0.9', linked_clusters=[], ensure_connected=lambda: None,
                                get_vm=lambda vid: answer)
    g.vmware_managers['esxi1'] = esx
    started = []
    monkeypatch.setattr(vmwareapi, '_run_v2p_migration', lambda task: started.append(task))
    monkeypatch.setattr(vmwareapi, '_vmware_migrations', {})
    client = api.as_user(us['tenant'])

    def post(**extra):
        body = {'target_cluster': CL, 'target_node': 'pve1', 'target_storage': 'local-lvm', 'esxi_password': 'x'}
        body.update(extra)
        return client.post('/api/vmware/esxi1/vms/vm-1/migrate', json=body)
    try:
        yield types.SimpleNamespace(post=post, migrations=vmwareapi._vmware_migrations, esx=esx, answer=answer)
    finally:
        g.vmware_managers.pop('esxi1', None)


def test_sockets_alone_on_a_wide_guest_is_counted_as_it_is_built(wide):
    # two sockets of all 16 vCPUs each is what the create call makes of it
    r = wide.post(sockets=2)
    assert r.status_code == 403 and 'quota' in r.get_json()['error'].lower(), r.get_data(as_text=True)
    assert wide.migrations == {}


def test_a_size_that_fits_still_starts(wide):
    r = wide.post(sockets=2, cores_per_socket=1)
    assert r.status_code == 202, r.get_data(as_text=True)
    (task,) = wide.migrations.values()
    assert (task.sockets, task.cores_per_socket) == (2, 1)


def test_a_guest_the_route_cannot_read_starts_nothing(wide):
    wide.esx.get_vm = lambda vid: {'error': 'session expired'}
    r = wide.post(sockets=1, cores_per_socket=1)
    assert r.status_code == 502 and 'session expired' in r.get_json()['error'], r.get_data(as_text=True)
    assert wide.migrations == {}
