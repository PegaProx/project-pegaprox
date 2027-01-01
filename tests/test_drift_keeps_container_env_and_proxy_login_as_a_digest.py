"""Config drift keeps a container's environment and the login of the datacenter proxy as a digest.

The `env` option of a container is where an OCI image finds its passwords
(POSTGRES_PASSWORD=...), the variables separated by a NUL; a container configured by hand
carries them as lxc.environment lines. The http_proxy of datacenter.cfg is
http://user:password@host:port/. The scan stored both as read, and GET .../drift/events handed
them to an account that holds admin.audit and is refused the container config or the
datacenter options. A baseline and an event diff now hold a digest of them: a change is still
a change, the proxy host stays readable.

What an earlier release wrote still has the value in it. A baseline is redacted as it is
loaded, so no new event can pick the value up, and a stored event as it is handed out. The
audit line of a config change names env with ***, an older line is masked on the way out.
MK Jan 2027
"""
import json

import pytest

import pegaprox.api.drift as drift
from pegaprox.utils.audit import masked_details

from tests.test_config_audit_masks_secrets import CID, env, _rows, _write  # noqa: F401
from tests.test_drift_more_kinds import CL, pve, estate, auditor, _events  # noqa: F401

OLD = 'POSTGRES_USER=app\0POSTGRES_PASSWORD=first-db-password'
NEW = 'POSTGRES_USER=app\0POSTGRES_PASSWORD=second-db-password'
CT = '/nodes/n1/lxc/201/config'
PROXY_OLD = 'http://svc-pve:Spring-proxy-pw@proxy.example:3128/'
PROXY_NEW = 'http://svc-pve:Autumn-proxy-pw@proxy.example:3128/'


def _container(pve, env=OLD):
    """One container on the fake node, with a baseline as an older release left it: env in clear."""
    pve.guests.append({'vmid': 201, 'node': 'n1', 'type': 'lxc'})
    pve.routes[CT] = {'hostname': 'db', 'env': env}
    drift._scan_cluster(CL, autobaseline=True)
    drift._set_baseline(CL, 'vm_config', 'lxc/201', {'hostname': 'db', 'env': OLD}, 'system')


# -- what a snapshot holds ---------------------------------------------------------------------

def test_the_env_of_a_container_never_reaches_the_drift_record():
    clean = drift._strip_volatile({'hostname': 'db', 'env': OLD}, drift._VM_VOLATILE_KEYS)
    assert 'first-db-password' not in repr(clean)
    assert clean['env'].startswith('<redacted:')
    assert clean['hostname'] == 'db'


def test_a_changed_env_is_still_a_change_and_the_same_one_is_none():
    before = drift._strip_volatile({'env': OLD}, drift._VM_VOLATILE_KEYS)
    after = drift._strip_volatile({'env': NEW}, drift._VM_VOLATILE_KEYS)
    diffs = drift._flat_diff(before, after)
    assert [d['path'] for d in diffs] == ['env']
    assert 'db-password' not in repr(diffs)
    assert drift._flat_diff(before, drift._strip_volatile({'env': OLD}, drift._VM_VOLATILE_KEYS)) == []


def test_a_raw_lxc_environment_line_is_redacted_and_the_other_lines_stay():
    cfg = {'lxc': [['lxc.apparmor.profile', 'unconfined'],
                   ['lxc.environment', 'MYSQL_ROOT_PASSWORD=hunter2']]}
    clean = drift._strip_volatile(cfg, drift._VM_VOLATILE_KEYS)
    assert 'hunter2' not in repr(clean)
    assert clean['lxc'][0] == ['lxc.apparmor.profile', 'unconfined']
    assert clean['lxc'][1][0] == 'lxc.environment' and clean['lxc'][1][1].startswith('<redacted:')
    # the dict that was read goes on to the guest index, so it has to be left as it was
    assert cfg['lxc'][1] == ['lxc.environment', 'MYSQL_ROOT_PASSWORD=hunter2']


@pytest.mark.parametrize('url,host', [
    (PROXY_OLD, 'proxy.example:3128/'),
    ('http://svc:p@ss@word@proxy.example:3128', 'proxy.example:3128'),
    ('svc:pw@proxy.example:3128', 'proxy.example:3128'),
])
def test_the_proxy_login_is_a_digest_and_the_host_stays(url, host):
    clean = drift._strip_volatile({'http_proxy': url, 'keyboard': 'de'}, set(), set())
    assert 'pw' not in clean['http_proxy'] and 'word' not in clean['http_proxy']
    assert clean['http_proxy'].split('@')[-1] == host and '<redacted:' in clean['http_proxy']
    assert clean['keyboard'] == 'de'
    assert drift._strip_volatile({'http_proxy': 'http://proxy.example:3128/'}, set(), set()) == \
        {'http_proxy': 'http://proxy.example:3128/'}


def test_a_marker_stays_the_marker_it_is():
    marker = drift._redact_secret(OLD)
    assert drift._redact_secret(marker) == marker
    again = drift._strip_volatile(drift._strip_volatile({'env': OLD}, set()), set())
    assert again == {'env': marker}
    once = drift._strip_volatile({'http_proxy': PROXY_OLD}, set(), set())
    assert drift._strip_volatile(once, set(), set()) == once


# -- a scan ------------------------------------------------------------------------------------

def test_a_rotated_proxy_login_is_a_change_without_the_login(pve, db):
    pve.routes['/cluster/options'] = {'keyboard': 'en-us', 'http_proxy': PROXY_OLD}
    drift._scan_cluster(CL, autobaseline=True)
    pve.routes['/cluster/options']['http_proxy'] = PROXY_NEW
    drift._scan_cluster(CL)
    ev = _events(db, kind='cluster_options')
    assert len(ev) == 1 and 'proxy-pw' not in ev[0]['diff']
    assert [d['path'] for d in json.loads(ev[0]['diff'])] == ['http_proxy']
    snap = drift._load_baselines(CL)[('cluster_options', 'global')]['snapshot']
    assert 'proxy-pw' not in json.dumps(snap)


def test_a_baseline_with_env_in_clear_is_no_drift_after_the_upgrade(pve, db):
    _container(pve)
    assert drift._scan_cluster(CL)['events_count'] == 0
    assert _events(db, kind='vm_config') == []


def test_a_baseline_with_the_proxy_login_in_clear_is_no_drift_after_the_upgrade(pve, db):
    pve.routes['/cluster/options'] = {'keyboard': 'en-us', 'http_proxy': PROXY_OLD}
    drift._scan_cluster(CL, autobaseline=True)
    drift._set_baseline(CL, 'cluster_options', 'global', {'keyboard': 'en-us', 'http_proxy': PROXY_OLD},
                        'system')
    assert drift._scan_cluster(CL)['events_count'] == 0


def test_a_change_against_a_baseline_in_clear_writes_no_value(pve, db):
    _container(pve)
    pve.routes[CT]['env'] = NEW
    assert drift._scan_cluster(CL)['events_count'] == 1
    ev = _events(db, kind='vm_config', scope='lxc/201')
    assert len(ev) == 1 and 'db-password' not in ev[0]['diff']
    d = json.loads(ev[0]['diff'])
    assert [x['path'] for x in d] == ['env']
    assert d[0]['before'] == drift._redact_secret(OLD) and d[0]['after'] == drift._redact_secret(NEW)


def test_a_removed_container_with_a_baseline_in_clear_writes_no_value(pve, db):
    _container(pve)
    pve.guests.pop()
    assert drift._scan_cluster(CL)['removed'] == ['lxc/201']
    ev = _events(db, kind='vm_config', scope='lxc/201')
    assert len(ev) == 1 and 'db-password' not in ev[0]['diff']
    assert json.loads(ev[0]['diff'])[0]['before'] == {'hostname': 'db', 'env': drift._redact_secret(OLD)}


# -- what the events route hands out -----------------------------------------------------------

def test_an_event_stored_with_env_in_clear_is_handed_out_without_it(auditor, db):
    drift._record_event(CL, 'vm_config', 'lxc/201',
                        [{'path': 'env', 'op': 'changed', 'before': OLD, 'after': NEW},
                         {'path': 'hostname', 'op': 'changed', 'before': 'db', 'after': 'db2'}],
                        'info', 'vm_config lxc/201: env, hostname')
    drift._record_event(CL, 'vm_config', 'lxc/202',
                        [{'path': '*', 'op': 'removed', 'before': {'hostname': 'old', 'env': OLD}, 'after': None}],
                        'warning', 'vm_config lxc/202: object removed')
    drift._record_event(CL, 'cluster_options', 'global',
                        [{'path': 'http_proxy', 'op': 'changed', 'before': PROXY_OLD, 'after': PROXY_NEW}],
                        'warning', 'cluster_options global: http_proxy')
    r = auditor.get(f'/api/clusters/{CL}/drift/events?status=all')
    text = r.get_data(as_text=True)
    assert r.status_code == 200, text
    assert 'db-password' not in text and 'proxy-pw' not in text
    diffs = {e['scope']: e['diff'] for e in r.get_json()['events']}
    assert diffs['lxc/201'] == [
        {'path': 'env', 'op': 'changed', 'before': drift._redact_secret(OLD), 'after': drift._redact_secret(NEW)},
        {'path': 'hostname', 'op': 'changed', 'before': 'db', 'after': 'db2'}]
    assert diffs['lxc/202'] == [{'path': '*', 'op': 'removed', 'after': None,
                                 'before': {'hostname': 'old', 'env': drift._redact_secret(OLD)}}]
    assert diffs['global'][0]['after'].split('@')[-1] == 'proxy.example:3128/'


# -- the audit line of a config change ---------------------------------------------------------

def test_an_older_audit_line_with_env_in_clear_is_masked():
    line = f'LXC 201 config updated: hostname=db, env={OLD}, cores=2 [lab]'
    assert masked_details(line, 'lab') == 'LXC 201 config updated: hostname=db, env=*** [lab]'
    first = f'LXC 201 config updated: env={OLD} [lab]'
    assert masked_details(first, 'lab') == 'LXC 201 config updated: env=*** [lab]'
    done = 'LXC 201 config updated: hostname=db, env=*** [lab]'
    assert masked_details(done, 'lab') == done
    other = 'oci.deploy: image=postgres env=3 variables'
    assert masked_details(other) == other


def test_a_config_change_names_env_with_stars(env, api, seed):
    """The line is read with cluster.view; the cluster still gets the value as sent."""
    _write(env, {'hostname': 'db', 'env': OLD}, url=f'/api/clusters/{CID}/vms/pve1/lxc/200/config')
    assert env.m.update_vm_config.call_args[0][3]['env'] == OLD
    admin = api.as_user(seed.user('root', role='admin'))
    rows = _rows(admin.get('/api/audit?limit=50').get_json())
    assert rows and rows[0]['details'] == 'LXC 200 config updated: hostname=db, env=*** [lab]'
