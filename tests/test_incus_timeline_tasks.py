"""The tasks of an Incus cluster in the timeline (GET /api/timeline, api/timeline.py _tasks):
the operations of Incus as the manager lists them, a backup as a backup, a failed one as a
warning, a confined caller's own guests only, and an operation listing that was not read
(or is old) is a source that was not read, not a cluster where nothing ran. Proxmox VE is
as before (tests/test_timeline.py).

Against the protocol fake. MK Dec 2026 (#542)
"""
import pytest

from _incus_parity_env import CID, admin, app_lab, lab, listed, tenant, vmid  # noqa: F401


@pytest.fixture
def ran(app_lab):
    """Three operations Incus ran: a backup of tenant-a's web1 that went through, a stop of
    alp1 that failed, an image download of no guest."""
    api, mgr, fake = app_lab
    ops = [
        (fake._new_op('tenant-a', 'Backing up instance', {'instances': ['/1.0/instances/web1?project=tenant-a']},
                      'incus-2', None, hold=True), 'success', ''),
        (fake._new_op('default', 'Stopping instance', {'instances': ['/1.0/instances/alp1']}, 'incus-3', None,
                      hold=True), 'failure', 'Failed stopping instance: the fake was told to fail'),
        (fake._new_op('default', 'Downloading image', {}, 'incus-1', None, hold=True), 'success', ''),
    ]
    for op, outcome, err in ops:
        fake.finish_operation(op.id, outcome, err)
    assert mgr.refresh_now('operations')
    return api, mgr, fake, [op.id for op, _o, _e in ops]


def _timeline(client, **q):
    query = '&'.join(f'{k}={v}' for k, v in dict(cluster=CID, kinds='task,backup', **q).items())
    r = client.get(f'/api/timeline?{query}')
    assert r.status_code == 200, r.get_json()
    return r.get_json()


def test_the_operations_of_incus_are_the_tasks_of_the_timeline(ran, seed):
    api, mgr, fake, (backup, stop, download) = ran
    body = _timeline(admin(api, seed))
    events = {e['id'].split(':', 1)[1]: e for e in body['events']}
    assert {backup, stop, download} <= set(events), body
    b, s, d = events[backup], events[stop], events[download]
    a_web1, alp1 = vmid(mgr, 'web1', 'tenant-a'), vmid(mgr, 'alp1')
    assert (b['kind'], b['severity'], b['guest'], b['node'], b['params']['type']) == \
        ('backup', 'info', a_web1, 'incus-2', 'vzdump')
    assert (s['kind'], s['severity'], s['guest'], s['node'], s['params']['type']) == \
        ('task', 'warning', alp1, 'incus-3', 'vzstop')
    assert 'the fake was told to fail' in s['details']
    assert (d['kind'], d['guest'], d['params']['type']) == ('task', None, 'download')
    assert body['sources']['task']['why'] == '' and body['sources']['backup']['why'] == ''


def test_a_tenant_gets_the_tasks_of_its_own_guests_and_no_member_task(ran, seed):
    api, mgr, fake, (backup, stop, download) = ran
    tina = tenant(api, seed, 'tina', {'tenant-a': ['vm.view']})
    ids = [e['id'] for e in _timeline(tina)['events']]
    assert ids == [f'backup:{backup}'], ids


def test_an_operation_listing_that_was_not_read_is_no_empty_timeline(ran, seed):
    api, mgr, fake, _ops = ran
    client = admin(api, seed)
    mgr._step_ok.pop('operations')
    body = _timeline(client)
    assert body['events'] == [] and body['sources']['task']['why'] == 'unread', body['sources']
    # a listing that keeps failing while the rest answers is no live one either
    mgr._step_ok['operations'] = mgr._mono() - 10 * mgr.stale_after('operations')
    body = _timeline(client)
    assert body['events'] == [] and body['sources']['backup']['why'] == 'unread'
    mgr._step_ok['operations'] = mgr._mono()
    assert len(_timeline(client)['events']) == 3
