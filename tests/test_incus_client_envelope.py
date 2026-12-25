"""IncusClient against the protocol fake: the sync, async and error envelope, ETag and
If-Match, operations (wait, failure, cancel, the bounded wait), recursion, projects and
the metrics text. Real TLS with a client certificate on an ephemeral port.
"""
import pytest

from _incus_fake import IncusFake
from pegaprox.core.incus_client import (
    IncusClient, IncusError, IncusNameError, api_path, instance_path, member_path, operation_path,
)
from pegaprox.core.incus_identity import generate_identity


@pytest.fixture(scope='module')
def ident():
    return generate_identity('pegaprox')


@pytest.fixture
def fake():
    f = IncusFake().start()
    yield f
    f.stop()


@pytest.fixture
def client(fake, ident):
    fake.trust(ident.cert_pem)
    c = IncusClient(fake.host, fake.port, ident.cert_pem, ident.key_pem, fake.cert_pem, cluster_id='c1')
    yield c
    c.close()


def test_a_sync_answer_gives_its_metadata_and_the_etag(fake, client):
    fake.add_instance('web1', config={'limits.cpu': '2'})
    r = client.request('GET', instance_path('web1'))
    assert r.kind == 'sync' and r.http_status == 200 and r.status_code == 200
    assert r.metadata['name'] == 'web1' and r.metadata['config']['limits.cpu'] == '2'
    assert r.metadata['config']['volatile.uuid']
    assert r.etag and r.etag.startswith('"')
    meta, etag = client.get_etag(instance_path('web1'))
    assert etag == r.etag and meta['name'] == 'web1'


def test_an_error_envelope_raises_with_the_incus_code_and_text(fake, client):
    with pytest.raises(IncusError) as e:
        client.get(instance_path('nope'))
    assert e.value.status == 404 and e.value.code == 'INCUS_API_ERROR'
    assert e.value.message == 'Instance not found'


@pytest.mark.parametrize('status', [400, 401, 403, 409, 500])
def test_every_error_code_comes_through(fake, client, status):
    fake.fail('/1.0/instances', status=status, message=f'failed with {status}')
    with pytest.raises(IncusError) as e:
        client.get(api_path('instances'))
    assert e.value.status == status and e.value.message == f'failed with {status}'


def test_an_http_error_without_an_envelope_still_raises(fake, client):
    fake.fail('/1.0/instances', kind='raw', raw=(502, {'Content-Type': 'text/html'}, b'<h1>bad gateway</h1>'))
    with pytest.raises(IncusError) as e:
        client.get(api_path('instances'))
    assert e.value.status == 502 and '<h1>' not in e.value.message


def test_an_answer_that_is_no_api_response_is_refused(fake, client):
    fake.fail('/1.0/instances', kind='garbage')
    with pytest.raises(IncusError) as e:
        client.get(api_path('instances'))
    assert e.value.code == 'INCUS_BAD_RESPONSE'


def test_a_put_with_a_stale_etag_gets_412_and_changes_nothing(fake, client):
    inst = fake.add_instance('web1', config={'limits.cpu': '2'})
    meta, etag = client.get_etag(instance_path('web1'))
    client.patch(instance_path('web1'), {'config': {'limits.cpu': '4'}}, etag=etag)
    assert inst['config']['limits.cpu'] == '4'
    with pytest.raises(IncusError) as e:
        client.patch(instance_path('web1'), {'config': {'limits.cpu': '1'}}, etag=etag)
    assert e.value.status == 412
    assert inst['config']['limits.cpu'] == '4'
    sent = fake.calls_to('/1.0/instances/web1', 'PATCH')
    assert sent[0].headers.get('If-Match') == etag


def test_an_async_call_returns_the_operation_and_wait_follows_it(fake, client):
    inst = fake.add_instance('web1', status='Running')
    r = client.put(instance_path('web1', 'state'), {'action': 'stop', 'force': True, 'timeout': 30})
    assert r.kind == 'async' and r.http_status == 202 and r.status_code == 100
    assert r.metadata['id'] == r.operation and r.metadata['class'] == 'task'
    assert r.metadata['resources'] == {'instances': ['/1.0/instances/web1']}
    assert r.location == f'/1.0/operations/{r.operation}'
    done = client.wait(r, timeout=5)
    assert done['status'] == 'Success' and done['status_code'] == 200
    assert inst['status'] == 'Stopped'
    assert inst['_actions'] == [{'action': 'stop', 'force': True, 'timeout': 30}]
    waits = [c for c in fake.calls if c.path.endswith('/wait')]
    assert waits and all(1 <= int(c.query['timeout']) <= 30 for c in waits)


def test_a_failed_operation_raises_with_the_incus_text(fake, client):
    fake.add_instance('web1', status='Running')
    r = client.put(instance_path('web1', 'state'), {'action': 'start'})
    with pytest.raises(IncusError) as e:
        client.wait(r, timeout=5)
    assert e.value.code == 'INCUS_OP_FAILED' and e.value.status == 400
    assert e.value.message == 'The instance is already running' and e.value.operation == r.operation
    # check=False hands the operation back for a task log
    done = client.wait(r.operation, timeout=5, check=False)
    assert done['status'] == 'Failure' and done['err'] == 'The instance is already running'


def test_the_wait_is_bounded_and_the_operation_goes_on(fake, client):
    fake.add_instance('web1', status='Running')
    fake.plan_operation(hold=True, may_cancel=True)
    r = client.put(instance_path('web1', 'state'), {'action': 'stop'})
    with pytest.raises(IncusError) as e:
        client.wait(r, timeout=1)
    assert e.value.code == 'INCUS_OP_TIMEOUT'
    assert client.operation(r)['status'] == 'Running'
    client.cancel(r)
    with pytest.raises(IncusError) as e:
        client.wait(r, timeout=2)
    assert e.value.code == 'INCUS_OP_CANCELLED'
    assert fake.instance('web1')['status'] == 'Running'


def test_an_operation_that_may_not_be_cancelled_says_so(fake, client):
    fake.add_instance('web1', status='Running')
    fake.plan_operation(hold=True, may_cancel=False)
    r = client.put(instance_path('web1', 'state'), {'action': 'stop'})
    with pytest.raises(IncusError) as e:
        client.cancel(r)
    assert e.value.status == 400 and "can't be cancelled" in e.value.message
    fake.finish_operation(r.operation)
    assert client.wait(r, timeout=2)['status'] == 'Success'


def test_a_finished_operation_is_gone_after_its_linger(fake, client):
    now = [1000.0]
    fake.clock = lambda: now[0]
    fake.add_instance('web1', status='Running')
    r = client.put(instance_path('web1', 'state'), {'action': 'freeze'})
    now[0] += 1
    assert client.wait(r, timeout=2)['status'] == 'Success'
    now[0] += fake.op_linger + 1
    with pytest.raises(IncusError) as e:
        client.operation(r)
    assert e.value.status == 404


def test_recursion_and_all_projects_of_the_instance_list(fake, client):
    fake.add_project('tenant-a')
    fake.add_instance('web1')
    fake.add_instance('web1', project='tenant-a', itype='virtual-machine')
    urls = client.get(api_path('instances'), all_projects=True, recursion=0)
    assert sorted(urls) == ['/1.0/instances/web1', '/1.0/instances/web1?project=tenant-a']
    rows = client.get(api_path('instances'), all_projects=True, recursion=1)
    assert {(r['name'], r['project'], r['type']) for r in rows} == {
        ('web1', 'default', 'container'), ('web1', 'tenant-a', 'virtual-machine')}
    assert len({r['config']['volatile.uuid'] for r in rows}) == 2
    assert 'state' not in rows[0]
    full = client.get(api_path('instances'), project='tenant-a', recursion=2)
    assert [r['project'] for r in full] == ['tenant-a'] and full[0]['state']['status'] == 'Running'
    assert fake.calls[-1].query == {'project': 'tenant-a', 'recursion': '2'}


def test_a_name_with_a_slash_or_a_bad_project_is_never_sent(fake, client):
    fake.clear_calls()
    for bad in ('web1/../x', 'a?b', 'a#b', 'a%2f', '..', '', 'web 1', '-web', '123'):
        with pytest.raises(IncusNameError):
            instance_path(bad)
    with pytest.raises(IncusNameError):
        api_path('instances', 'x/y')
    with pytest.raises(IncusNameError):
        member_path('bad/member')
    with pytest.raises(IncusNameError):
        operation_path('not-a-uuid')
    for project in ('a/b', 'a?b', '', '.', 'a' * 64, 'x y'):
        with pytest.raises(IncusNameError):
            client.get(api_path('instances'), project=project)
    with pytest.raises(IncusNameError):
        client.get(api_path('instances'), target='a/b')
    with pytest.raises(IncusNameError):
        client.request('GET', '/1.0/instances?project=x')
    with pytest.raises(IncusNameError):
        client.request('GET', '/2.0/instances')
    assert fake.calls == []


def test_a_member_name_may_start_with_a_digit():
    # shared/validate.IsHostname: only an all-digit name is refused
    assert instance_path('1web') == '/1.0/instances/1web'
    assert member_path('3node', 'state') == '/1.0/cluster/members/3node/state'


def test_members_their_state_and_the_metrics_text(fake, client):
    fake.add_member('incus2', status='Offline')
    fake.add_instance('web1', location='incus1', config={'limits.cpu': '2'})
    fake.add_instance('db1', location='incus2')
    members = client.get(api_path('cluster', 'members'), recursion=1)
    assert [(m['server_name'], m['status']) for m in members] == [('incus1', 'Online'), ('incus2', 'Offline')]
    state = client.get(member_path('incus1', 'state'))
    assert set(state['sysinfo']) >= {'uptime', 'load_averages', 'total_ram', 'free_ram', 'processes'}
    assert state['storage_pools']['local']['space']['total'] > 0
    with pytest.raises(IncusError) as e:
        client.get(member_path('incus2', 'state'))
    # MK Dec 2026 - seen on Incus 7.0.2: an offline member's state is a 503, not a 500
    assert (e.value.status, e.value.message) == (503, 'Cluster member "incus2" is offline')
    text = client.text(api_path('metrics'), target='incus1')
    assert 'incus_cpu_seconds_total{cpu="1",mode="user",name="web1",project="default",type="container"}' in text
    assert 'name="db1"' not in text
