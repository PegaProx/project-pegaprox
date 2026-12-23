"""The protocol fake itself, for the stages that build on it: identity across a rename
and a project move, a copy with a new uuid, a standalone server, counters that grow with
the fake clock, the token operation in the operations list, and a scale seed that stays
fast. Through the real IncusClient.
"""
import time

import pytest

from _incus_fake import IncusFake
from pegaprox.core.incus_client import IncusClient, IncusError, api_path, instance_path, member_path
from pegaprox.core.incus_identity import generate_identity


@pytest.fixture(scope='module')
def ident():
    return generate_identity('pegaprox')


def _client(fake, ident, **kw):
    fake.trust(ident.cert_pem, **kw)
    return IncusClient(fake.host, fake.port, ident.cert_pem, ident.key_pem, fake.cert_pem)


def test_rename_and_project_move_keep_the_uuid_and_a_copy_gets_a_new_one(ident):
    with IncusFake() as fake, _client(fake, ident) as c:
        fake.add_project('tenant-a')
        uid = fake.add_instance('web1', status='Stopped')['config']['volatile.uuid']
        fake.rename_instance('web1', 'web2')
        fake.move_instance('web2', 'tenant-a')
        got = c.get(instance_path('web2'), project='tenant-a')
        assert got['config']['volatile.uuid'] == uid
        copy = fake.copy_instance('web2', 'web3', project='tenant-a')
        assert copy['config']['volatile.uuid'] != uid
        # a rename through the API keeps it as well
        r = c.post(instance_path('web2'), {'name': 'web4'}, project='tenant-a')
        c.wait(r, timeout=5)
        assert c.get(instance_path('web4'), project='tenant-a')['config']['volatile.uuid'] == uid


def test_a_standalone_server(ident):
    with IncusFake(server_name='solo', clustered=False) as fake, _client(fake, ident) as c:
        fake.add_instance('ct1')
        info = c.server()
        assert info['environment']['server_clustered'] is False
        assert info['environment']['server_name'] == 'solo'
        assert c.get(instance_path('ct1'))['location'] == 'none'
        assert c.get(api_path('cluster'))['enabled'] is False
        with pytest.raises(IncusError):
            c.get(api_path('cluster', 'members'))
        assert 'sysinfo' in c.get(member_path('none', 'state'))
        assert 'name="ct1"' in c.text(api_path('metrics'))


def test_counters_grow_with_the_fake_clock_and_stopped_instances_have_no_metrics(ident):
    now = [100.0]
    with IncusFake() as fake, _client(fake, ident) as c:
        fake.clock = lambda: now[0]
        fake.add_instance('busy', load={'cpu': 2.0, 'rx': 1000.0})
        fake.add_instance('idle', status='Stopped')
        a = c.get(instance_path('busy', 'state'))
        now[0] += 10
        b = c.get(instance_path('busy', 'state'))
        assert b['cpu']['usage'] - a['cpu']['usage'] == int(2.0 * 10 * 1e9)
        rx = b['network']['eth0']['counters']['bytes_received'] - a['network']['eth0']['counters']['bytes_received']
        assert rx == 10_000
        assert c.get(instance_path('idle', 'state'))['cpu']['usage'] == 0
        text = c.text(api_path('metrics'))
        assert 'name="busy"' in text and 'name="idle"' not in text
        assert 'incus_network_receive_bytes_total{device="eth0",name="busy",project="default",type="container"} 10000' in text


def test_a_token_is_a_running_token_operation(ident):
    with IncusFake() as fake, _client(fake, ident) as c:
        fake.issue_token('someone')
        ops = c.get(api_path('operations'), recursion=1)
        assert [o['class'] for o in ops['running']] == ['token']
        # Incus shows the secret to a trusted admin here: whoever lists operations must drop it
        assert ops['running'][0]['metadata']['secret']


def test_member_status_and_operations_of_all_projects(ident):
    with IncusFake() as fake, _client(fake, ident) as c:
        fake.add_member('incus2')
        fake.add_project('tenant-a')
        fake.add_instance('web1', project='tenant-a', location='incus2')
        fake.plan_operation(hold=True, may_cancel=True)
        r = c.put(instance_path('web1', 'state'), {'action': 'stop'}, project='tenant-a')
        assert r.metadata['location'] == 'incus2'
        assert r.metadata['resources'] == {'instances': ['/1.0/instances/web1?project=tenant-a']}
        assert c.get(api_path('operations'), recursion=1) == {}
        listed = c.get(api_path('operations'), all_projects=True, recursion=1)
        assert [o['id'] for o in listed['running']] == [r.operation]
        fake.set_member('incus2', status='Offline', message='No heartbeat')
        rows = c.get(api_path('cluster', 'members'), recursion=1)
        assert {m['server_name']: m['status'] for m in rows} == {'incus1': 'Online', 'incus2': 'Offline'}


def test_the_scale_seed_is_fast_and_lists_in_one_call(ident):
    with IncusFake() as fake, _client(fake, ident) as c:
        t0 = time.monotonic()
        fake.seed_scale(members=200, instances=2000)
        assert time.monotonic() - t0 < 5
        assert len(fake.members) == 200 and len(fake.instances) == 2000
        rows = c.get(api_path('instances'), all_projects=True, recursion=1, max_bytes=64 << 20)
        assert len(rows) == 2000
        dup = {r['name'] for r in rows if r['project'] == 'tenant-a'}
        assert dup and all((('default', n) in fake.instances) for n in dup)
