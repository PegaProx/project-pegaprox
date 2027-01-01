"""A backup job's root-only vzdump options need the whole cluster, as a guest's config does (#1102).

The job routes asked only which guests a job backs up; every other key of the body went to
/cluster/backup on the cluster's login. script, dumpdir, tmpdir and job-id are options
Proxmox VE takes from root@pam alone (stop too), so on a cluster PegaProx reaches with
root@pam's password a caller confined to one container set a hook script of their own, and
vzdump ran it as root on the node when the job ran, at its schedule or at run now. A confined
caller now gets PVE_ROOT_CLUSTER_WIDE for setting, changing or deleting one of them; a value
the stored job has already passes, so the edit dialog can send an admin's job back whole, and
run now does not fire a job that carries one. Admins and operators of the whole cluster keep
them. MK Jan 2027
"""
from unittest.mock import MagicMock

import pytest

CID = 'cluster_1'
JOBS = f'/api/clusters/{CID}/datacenter/backup'
HOOK = '/rpool/data/subvol-101-disk-0/root/hook.sh'
STORED = {'id': 'job-1', 'type': 'vzdump', 'vmid': '101', 'storage': 'local', 'schedule': '02:00',
          'enabled': 1, 'mode': 'snapshot', 'script': '/usr/local/bin/admin-hook.sh'}


def _manager(api, stored=None):
    m = api.make_fake_manager(CID)
    m.is_connected = True
    m.host, m.api_port = 'pve', 8006
    m.config.name = CID
    s = m._create_session.return_value
    s.post.return_value = MagicMock(status_code=200, text='{}', **{'json.return_value': {'data': None}})
    s.put.return_value = MagicMock(status_code=200, text='{}')
    s.get.return_value = MagicMock(status_code=200, **{'json.return_value': {'data': dict(stored or STORED)}})
    m._api_get.return_value = MagicMock(status_code=200, **{'json.return_value': {'data': [dict(stored or STORED)]}})
    m._api_post.return_value = MagicMock(status_code=200, **{'json.return_value': {'data': 'UPID:pve1:vzdump'}})
    api.set_manager(CID, m)
    return m


@pytest.fixture
def who(api, seed):
    seed.tenant('tenant_x', [])
    seed.tenant('ops', [CID])
    # reaches the cluster through a VM-ACL on container 101 alone
    tenant = seed.user('mallory', role='user', tenant_id='tenant_x', permissions=['backup.schedule'])
    seed.vm_acl(CID, 101, ['mallory'])
    return {
        'confined': api.as_user(tenant),
        'operator': api.as_user(seed.user('op', role='user', tenant_id='ops', permissions=['backup.schedule'])),
        'admin': api.as_user(seed.user('root', role='admin')),
    }


def _refused(r):
    assert r.status_code == 403, r.get_data(as_text=True)
    assert r.get_json().get('code') == 'PVE_ROOT_CLUSTER_WIDE', r.get_json()


@pytest.mark.parametrize('key, value', [('script', HOOK), ('dumpdir', '/etc'), ('tmpdir', '/root'),
                                        ('job-id', 'other-job'), ('stop', 1)])
def test_a_confined_caller_creates_no_job_with_a_root_option(api, who, key, value):
    m = _manager(api)
    _refused(who['confined'].post(JOBS, json={'vmid': '101', 'storage': 'local', key: value}))
    m._create_session.return_value.post.assert_not_called()


def test_a_confined_caller_still_creates_a_job_of_their_guest(api, who):
    m = _manager(api)
    r = who['confined'].post(JOBS, json={'vmid': '101', 'storage': 'local', 'schedule': '02:00'})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert m._create_session.return_value.post.called


@pytest.mark.parametrize('body', [
    {'script': HOOK},                                   # changed
    {'tmpdir': '/root'},                                # new
    {'delete': 'script'},
    {'delete': 'mailto,script'},
    {'delete': 'mailto script'},
    {'delete': 'mailto\tscript'},
    {'delete': 'mailto;script'},
    {'delete': ['mailto', 'script']},
    {'delete': ['mailto\tscript']},
])
def test_a_confined_caller_changes_no_root_option_of_a_job(api, who, body):
    m = _manager(api)
    _refused(who['confined'].put(f'{JOBS}/job-1', json=dict({'vmid': '101', 'storage': 'local'}, **body)))
    m._create_session.return_value.put.assert_not_called()


def test_the_stored_value_sent_back_whole_passes(api, who):
    """The edit dialog sends the job as it was listed, the admin's hook included."""
    m = _manager(api)
    body = {k: v for k, v in STORED.items() if k not in ('id', 'type')}
    r = who['confined'].put(f'{JOBS}/job-1', json=dict(body, schedule='03:00'))
    assert r.status_code == 200, r.get_data(as_text=True)
    assert m._create_session.return_value.put.call_args.kwargs['data']['script'] == STORED['script']


@pytest.mark.parametrize('caller', ['admin', 'operator'])
def test_the_whole_cluster_keeps_the_options(api, who, caller):
    m = _manager(api)
    r = who[caller].post(JOBS, json={'vmid': '101', 'storage': 'local', 'script': HOOK})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert m._create_session.return_value.post.call_args.kwargs['data']['script'] == HOOK
    r = who[caller].put(f'{JOBS}/job-1', json={'vmid': '101', 'storage': 'local', 'delete': 'script'})
    assert r.status_code == 200, r.get_data(as_text=True)


def test_run_now_does_not_fire_a_stored_hook_for_a_confined_caller(api, seed):
    seed.tenant('tenant_x', [])
    seed.tenant('ops', [CID])
    confined = api.as_user(seed.user('mallory', role='user', tenant_id='tenant_x', permissions=['vm.backup']))
    seed.vm_acl(CID, 101, ['mallory'])
    operator = api.as_user(seed.user('op', role='user', tenant_id='ops', permissions=['vm.backup']))
    m = _manager(api, dict(STORED, script=HOOK, node='pve1'))
    _refused(confined.post(f'{JOBS}/job-1/run'))
    m._api_post.assert_not_called()
    # a job without one runs for them as before
    m = _manager(api, {k: v for k, v in STORED.items() if k != 'script'} | {'node': 'pve1'})
    r = confined.post(f'{JOBS}/job-1/run')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert 'script' not in m._api_post.call_args.kwargs['data']
    # an operator of the cluster runs the one with the hook
    m = _manager(api, dict(STORED, script=HOOK, node='pve1'))
    r = operator.post(f'{JOBS}/job-1/run')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert m._api_post.call_args.kwargs['data']['script'] == HOOK
