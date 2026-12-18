"""Client Portal: what the guest list (my-vms) adds for the page, and the hoster's links.

  - each guest carries os_family and os_label from the ostype of its config, and neither
    when the ostype tells nothing or the config cannot be read,
  - a guest's config is read at most once in five minutes, however often the page reloads
    the list, and one list reads a bounded number of configs,
  - the list carries the tenant's quota and usage, as check_tenant_quota counts them, when
    the tenant has a quota; not without one, and not while a cluster the quota counts did
    not answer (it would show less than the tenant uses),
  - neither ever costs the customer the list,
  - the teardown and the snapshot policies, which ask the list for ownership only, read no
    config and no quota,
  - support_url and terms_url reach the page only as http(s) links with a host.

MK Dec 2026
"""
import contextlib
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import plugins.client_portal as portal
from pegaprox.core.manager import UnreadList
from pegaprox.utils import rbac


def _ok(status=200, data=None):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = {'data': data}
    r.text = ''
    return r


OSTYPES = {100: 'win10', 101: 'l26', 102: None, 200: 'ubuntu'}
ROWS = [
    {'vmid': 100, 'type': 'qemu', 'node': 'pve1', 'name': 'win', 'status': 'running', 'maxcpu': 2,
     'maxmem': 4 * 1024 ** 3, 'maxdisk': 40 * 1024 ** 3},
    {'vmid': 101, 'type': 'qemu', 'node': 'pve1', 'name': 'lin', 'status': 'stopped', 'maxcpu': 1,
     'maxmem': 1024 ** 3, 'maxdisk': 8 * 1024 ** 3},
    {'vmid': 102, 'type': 'qemu', 'node': 'pve1', 'name': 'blank', 'status': 'stopped', 'maxcpu': 1,
     'maxmem': 1024 ** 3, 'maxdisk': 8 * 1024 ** 3},
    {'vmid': 200, 'type': 'lxc', 'node': 'pve1', 'name': 'ct', 'status': 'stopped', 'maxcpu': 1,
     'maxmem': 512 * 1024 ** 2, 'maxdisk': 4 * 1024 ** 3},
]


def _pve(url, **kw):
    for vmid, ostype in OSTYPES.items():
        if url.endswith(f'/{vmid}/config'):
            return _ok(data={'ostype': ostype, 'cipassword': 'x'} if ostype else {'cores': 1})
    return _ok(404)


@pytest.fixture
def estate(api, seed, monkeypatch):
    for cid in ('c1', 'c2'):
        seed.db.execute('''INSERT INTO clusters (id, name, host, user, pass_encrypted)
                           VALUES (?, ?, '10.0.0.1', 'root@pam', 'x')''', (cid, cid))
    made = {}
    for cid, rows in (('c1', ROWS), ('c2', [])):
        m = api.make_fake_manager(cid)
        m.is_connected = True
        m.host, m.api_port = '192.0.2.10', 8006
        m.config.name = cid
        m.get_vm_resources.return_value = [dict(r) for r in rows]
        m._api_get.side_effect = _pve
        api.set_manager(cid, m)
        made[cid] = m
    seed.tenant('t_cust', ['c1', 'c2'])
    seed.user('cust', role='user', tenant_id='t_cust', portal_only=True)
    for vmid in OSTYPES:
        seed.vm_acl('c1', vmid, ['cust'])
    monkeypatch.setattr(portal, '_load_config', lambda: {'show_ip_addresses': False, 'show_resource_usage': True})
    monkeypatch.setattr(portal, '_os_seen', {})
    monkeypatch.setattr(portal, '_os_invalidated', {})
    monkeypatch.setattr(portal, '_quota_shown', {})
    monkeypatch.setattr(rbac, '_quota_holds', {})
    return made


@contextlib.contextmanager
def _as(api, username='cust'):
    from flask import request
    with api.app.test_request_context('/', base_url='http://localhost'):
        request.session = {'user': username, 'role': 'user'}
        yield


def _list(api):
    with _as(api):
        return portal._my_vms_route()


def _config_reads(m):
    return sorted(c.args[0].rsplit('/', 2)[-2] for c in m._api_get.call_args_list if c.args[0].endswith('/config'))


def _quota(seed, **quota):
    seed.db.save_tenant('t_cust', dict({'name': 't_cust', 'clusters': ['c1', 'c2']}, **quota))


# --- the OS ----------------------------------------------------------------------------------

def test_each_guest_shows_the_os_of_its_ostype(api, estate):
    out = _list(api)

    by_id = {v['vmid']: v for v in out['vms']}
    assert (by_id[100]['os_family'], by_id[100]['os_label']) == ('windows', 'Windows 10 / Server 2016-2019')
    assert (by_id[101]['os_family'], by_id[101]['os_label']) == ('linux', 'Linux')
    assert (by_id[200]['os_family'], by_id[200]['os_label']) == ('linux', 'Ubuntu')
    # no ostype in its config: nothing is made up
    assert 'os_family' not in by_id[102] and 'os_label' not in by_id[102]
    # and nothing else of the config comes along
    assert not any('cipassword' in v or 'ostype' in v for v in out['vms'])


def test_a_config_is_read_once_for_two_lists(api, estate):
    first = _list(api)
    second = _list(api)

    assert _config_reads(estate['c1']) == ['100', '101', '102', '200']
    assert [v.get('os_label') for v in first['vms']] == [v.get('os_label') for v in second['vms']]
    assert second['vms'][0]['os_label'] == 'Windows 10 / Server 2016-2019'


def test_after_five_minutes_the_config_is_read_again(api, estate, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(portal, 'time', SimpleNamespace(monotonic=lambda: clock[0]))
    _list(api)
    clock[0] += portal._OS_TTL - 1
    _list(api)
    assert len(_config_reads(estate['c1'])) == 4
    clock[0] += 2
    _list(api)
    assert len(_config_reads(estate['c1'])) == 8


def test_a_config_that_cannot_be_read_is_not_asked_on_every_list(api, estate):
    estate['c1']._api_get.side_effect = lambda url, **kw: _ok(500)
    out = _list(api)
    _list(api)

    assert not any('os_label' in v for v in out['vms'])
    assert len(_config_reads(estate['c1'])) == 4


def test_one_list_reads_a_bounded_number_of_configs(api, estate, seed, monkeypatch):
    monkeypatch.setattr(portal, '_OS_READS_AT_ONCE', 3)
    first = _list(api)
    assert len(_config_reads(estate['c1'])) == 3
    assert sum('os_label' in v for v in first['vms']) <= 3
    # the rest come with the next list, the ones read before are not read again
    _list(api)
    assert _config_reads(estate['c1']) == ['100', '101', '102', '200']


def test_the_cache_is_bounded(monkeypatch):
    monkeypatch.setattr(portal, '_os_seen', {})
    monkeypatch.setattr(portal, '_OS_KEPT', 8)
    for vmid in range(100, 140):
        portal._os_remember('c1', vmid, 'qemu', 'l26', now=1.0)
    assert len(portal._os_seen) <= 8
    # the newest one is kept
    assert portal._os_known('c1', 139, 'qemu', 2.0) == (True, 'l26')


def test_a_vmid_given_to_a_guest_of_the_other_type_is_read_again(api, estate):
    _list(api)
    rows = [dict(r) for r in ROWS]
    rows[0]['type'] = 'lxc'
    estate['c1'].get_vm_resources.return_value = rows
    estate['c1']._api_get.side_effect = lambda url, **kw: (_ok(data={'ostype': 'alpine'})
                                                           if url.endswith('/lxc/100/config') else _pve(url, **kw))
    out = _list(api)

    assert _config_reads(estate['c1']).count('100') == 2
    assert (out['vms'][0]['os_family'], out['vms'][0]['os_label']) == ('linux', 'Alpine')


def test_a_vmid_given_to_another_guest_of_the_same_type_is_read_again(api, estate):
    # MK Dec 2026 - PVE hands a freed id to the next create: the new owner of 100 must not
    # be shown the Windows of the guest before it
    _list(api)
    rows = [dict(r) for r in ROWS]
    rows[0]['name'] = 'web-new'
    estate['c1'].get_vm_resources.return_value = rows
    estate['c1']._api_get.side_effect = lambda url, **kw: (_ok(data={'ostype': 'l26'})
                                                           if url.endswith('/qemu/100/config') else _pve(url, **kw))
    out = _list(api)

    assert _config_reads(estate['c1']).count('100') == 2
    assert (out['vms'][0]['os_family'], out['vms'][0]['os_label']) == ('linux', 'Linux')


def test_a_guest_the_portal_made_or_deleted_leaves_no_os_behind(monkeypatch):
    monkeypatch.setattr(portal, '_os_seen', {})
    portal._os_remember('c1', 100, 'qemu', 'win11', now=1.0, name='same')
    assert portal._os_known('c1', 100, 'qemu', 2.0, 'same') == (True, 'win11')

    portal._os_forget('c1', 100)

    assert portal._os_known('c1', 100, 'qemu', 2.0, 'same') == (False, None)


def test_a_guest_granted_for_an_action_alone_is_not_listed(api, estate, seed):
    # MK Dec 2026 - an ACL row with vm.start and no vm.view: the inventory does not show
    # the guest, and neither does the portal - nothing of it is read for the caller
    seed.vm_acl('c1', 101, ['cust'], inherit_role=False, permissions=['vm.start'])
    out = _list(api)

    by_id = {v['vmid']: v for v in out['vms']}
    assert 101 not in by_id, by_id[101]
    assert '101' not in _config_reads(estate['c1'])
    assert not [c for c in estate['c1']._api_get.call_args_list if '/101/' in c.args[0]]
    assert by_id[100]['os_label'] == 'Windows 10 / Server 2016-2019'


def test_a_pool_grant_shows_its_members(api, estate, seed):
    # a grant on a pool carries the view of its members (#793), whatever action it names:
    # vm.view cannot be stored in a pool grant. The portal lists them as the inventory does
    import time
    pooled = {'vmid': 300, 'type': 'lxc', 'node': 'pve1', 'name': 'pooled', 'status': 'stopped', 'maxcpu': 1,
              'maxmem': 512 * 1024 ** 2, 'maxdisk': 4 * 1024 ** 3}
    estate['c1'].get_vm_resources.return_value = [dict(r) for r in ROWS] + [pooled]
    seed.pool('c1', 'pool_1', 'cust', ['vm.start'])
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache['c1'] = {'data': {'300:lxc': 'pool_1'}, 'timestamp': time.time(),
                                             'refreshing': False}
    out = _list(api)

    assert 300 in {v['vmid'] for v in out['vms']}


def test_a_read_past_the_deadline_lets_the_next_list_move_on(api, estate, monkeypatch):
    from pegaprox.utils import concurrent
    real = concurrent.run_per_node
    calls = []

    def slow_first(jobs, **kw):
        calls.append(sorted(jobs))
        # the first guest's read never comes back in time
        return {k: v for k, v in real(jobs, **kw).items() if not k.endswith('/100')}
    monkeypatch.setattr(concurrent, 'run_per_node', slow_first)
    monkeypatch.setattr(portal, '_OS_READS_AT_ONCE', 1)

    _list(api)
    _list(api)

    # the second list read the next guest, not 100 again
    assert calls[0] == ['c1/100'] and calls[1] == ['c1/101'], calls


def test_a_read_that_started_before_a_delete_puts_nothing_back(api, estate, monkeypatch):
    from pegaprox.utils import concurrent
    real = concurrent.run_per_node

    def forgotten_meanwhile(jobs, **kw):
        got = real(jobs, **kw)
        portal._os_forget('c1', 100)   # the portal deleted 100 while the read ran
        return got
    monkeypatch.setattr(concurrent, 'run_per_node', forgotten_meanwhile)

    _list(api)

    assert ('c1', 100) not in portal._os_seen
    assert ('c1', 101) in portal._os_seen


def test_a_vmid_given_to_a_guest_of_the_same_name_and_other_size_is_read_again(api, estate):
    _list(api)
    rows = [dict(r) for r in ROWS]
    rows[0]['maxdisk'] = 80 * 1024 ** 3
    estate['c1'].get_vm_resources.return_value = rows
    _list(api)

    assert _config_reads(estate['c1']).count('100') == 2


def test_each_guest_names_the_rights_the_account_holds_on_it(api, estate, seed):
    # MK Dec 2026 - the page offers a button only where the server would let it through
    seed.vm_acl('c1', 102, ['cust'], inherit_role=False, permissions=['vm.view', 'vm.console'])
    out = _list(api)

    by_id = {v['vmid']: v for v in out['vms']}
    assert by_id[102]['actions'] == ['vm.console'], by_id[102]
    assert {'vm.start', 'vm.stop', 'vm.console'} <= set(by_id[100]['actions']), by_id[100]
    assert set(by_id[100]['actions']) <= set(portal._PORTAL_RIGHTS)


def test_the_list_leaves_a_silent_agent_alone_for_a_minute(api, estate, monkeypatch):
    monkeypatch.setattr(portal, '_load_config', lambda: {'show_ip_addresses': True, 'show_resource_usage': True})
    monkeypatch.setattr(portal, '_agent_quiet', {})
    estate['c1']._api_get.side_effect = lambda url, **kw: _ok(500) if '/agent/' in url else _pve(url, **kw)
    agent = lambda: [c for c in estate['c1']._api_get.call_args_list if '/agent/' in c.args[0]]

    _list(api)
    _list(api)

    assert len(agent()) == 1, agent()


def test_the_list_asks_the_agent_and_the_container_on_the_port_the_cluster_answers(api, estate, monkeypatch):
    """A cluster whose API is not on 8006: the list reads the guest agent and the container's
    interfaces where the cluster answers, as the details do. A read on 8006 failed there, and
    its failure kept the agent of the guest quiet for the details too."""
    monkeypatch.setattr(portal, '_load_config', lambda: {'show_ip_addresses': True, 'show_resource_usage': True})
    monkeypatch.setattr(portal, '_agent_quiet', {})
    m = estate['c1']
    m.api_port = 8443
    m.get_vm_resources.return_value = [dict(ROWS[0]), dict(ROWS[3], status='running')]
    agent = {'result': [{'name': 'eth0', 'ip-addresses': [{'ip-address': '198.51.100.7'}]}]}
    ct = [{'name': 'eth0', 'inet': '198.51.100.8/24'}]

    def pve(url, **kw):
        if ':8443/' not in url:
            return _ok(595)
        if url.endswith('/agent/network-get-interfaces'):
            return _ok(data=agent)
        if url.endswith('/lxc/200/interfaces'):
            return _ok(data=ct)
        return _pve(url, **kw)
    m._api_get.side_effect = pve

    by_id = {v['vmid']: v for v in _list(api)['vms']}

    assert by_id[100].get('ips') == ['198.51.100.7'] and by_id[200].get('ips') == ['198.51.100.8']
    assert not portal._agent_silent('c1', 100)
    assert all(':8443/' in c.args[0] for c in m._api_get.call_args_list), m._api_get.call_args_list


def test_a_broken_os_read_does_not_cost_the_list(api, estate, monkeypatch):
    def boom(*a, **kw):
        raise RuntimeError('broken')
    monkeypatch.setattr(portal, '_add_os_labels', boom)
    out = _list(api)

    assert [v['vmid'] for v in out['vms']] == [100, 101, 102, 200]


# --- the quota -------------------------------------------------------------------------------

def test_a_tenant_with_a_quota_sees_it_and_its_usage(api, estate, seed):
    _quota(seed, quota_max_vms=10, quota_max_cores=8, quota_enforcement='block')
    out = _list(api)

    assert out['quota'] == {'vms': 10, 'cores': 8, 'memory_gb': 0, 'disk_gb': 0}
    assert out['usage'] == {'vms': 4, 'cores': 5, 'memory_gb': 6.5, 'disk_gb': 60.0}, out['usage']
    # counted the way the create form counts it
    q = rbac.check_tenant_quota('t_cust', add_vms=0)
    assert out['usage'] == {k: q['usage'][k] for k in out['usage']}


def test_the_list_only_looks_at_the_quota_and_reads_it_once_a_minute(api, estate, seed, monkeypatch):
    _quota(seed, quota_max_vms=10)
    asked = []
    real = rbac.check_tenant_quota

    def check(*a, **kw):
        asked.append(kw.get('observe'))
        return real(*a, **kw)
    monkeypatch.setattr(rbac, 'check_tenant_quota', check)

    first = _list(api)
    second = _list(api)

    # a display retires no create hold, and two lists in a minute read it once
    assert asked == [True]
    assert first['quota'] == second['quota']


def test_lists_at_the_same_moment_share_one_quota_read(monkeypatch):
    import gevent
    monkeypatch.setattr(portal, '_quota_shown', {})
    reads = []

    def slow(rbac_mod, tenant_id):
        reads.append(tenant_id)
        gevent.sleep(0.2)
        return ({'vms': 6}, {'vms': 5})
    monkeypatch.setattr(portal, '_quota_read', slow)
    monkeypatch.setattr(rbac, 'quota_tenant', lambda user: 't_cust')

    jobs = [gevent.spawn(portal._quota_and_usage, {'username': 'cust'}) for _ in range(5)]
    gevent.joinall(jobs, timeout=5)

    assert reads == ['t_cust'] and all(j.value == ({'vms': 6}, {'vms': 5}) for j in jobs)


def test_a_tenant_without_a_quota_sees_none(api, estate):
    out = _list(api)

    assert 'quota' not in out and 'usage' not in out
    assert len(out['vms']) == 4


def test_no_quota_while_a_cluster_it_counts_did_not_answer(api, estate, seed):
    _quota(seed, quota_max_vms=10)
    estate['c2'].get_vm_resources.return_value = UnreadList('timeout')
    out = _list(api)

    assert 'quota' not in out and 'usage' not in out
    assert len(out['vms']) == 4


def test_a_quota_check_that_failed_open_shows_none(api, estate, seed, monkeypatch):
    _quota(seed, quota_max_disk_gb=100)

    def boom(*a, **kw):
        raise RuntimeError('internal')
    monkeypatch.setattr(rbac, '_pending_usage', boom)
    out = _list(api)

    assert 'quota' not in out and 'usage' not in out


def test_a_quota_that_raises_does_not_cost_the_list(api, estate, seed, monkeypatch):
    _quota(seed, quota_max_vms=10)

    def boom(*a, **kw):
        raise RuntimeError('broken')
    monkeypatch.setattr(rbac, 'check_tenant_quota', boom)
    out = _list(api)

    assert 'quota' not in out and len(out['vms']) == 4


def test_the_ownership_callers_read_no_config_and_no_quota(api, estate, seed, monkeypatch):
    _quota(seed, quota_max_vms=10)
    asked = []
    monkeypatch.setattr(rbac, 'check_tenant_quota', lambda *a, **kw: asked.append(a) or {})
    with _as(api):
        out = portal._get_my_vms()

    assert 'quota' not in out and not any('os_label' in v for v in out['vms'])
    assert asked == [] and _config_reads(estate['c1']) == []


# --- the links -------------------------------------------------------------------------------

@pytest.mark.parametrize('value,shown', [
    ('https://help.example.com/tickets?lang=en', 'https://help.example.com/tickets?lang=en'),
    ('http://example.com/terms', 'http://example.com/terms'),
    ('  https://example.com  ', 'https://example.com'),
    ('HTTPS://EXAMPLE.COM/', 'HTTPS://EXAMPLE.COM/'),
    ('javascript:alert(document.cookie)', ''),
    ('JavaScript://example.com/%0aalert(1)', ''),
    ('data:text/html,<script>alert(1)</script>', ''),
    ('example.com', ''),
    ('www.example.com/support', ''),
    ('//example.com', ''),
    ('https://', ''),
    ('https:///path', ''),
    ('https://example.com/"onmouseover="alert(1)', ''),
    ('https://example.com/<x>', ''),
    ('https://exa mple.com', ''),
    ('https://example.com/\nx', ''),
    ('https://[::1', ''),
    ('https://user:secret@example.com/support', ''),
    ('https://token@example.com/', ''),
    ('https://example.com:abc/', ''),
    ('https://example.com:8443/help', 'https://example.com:8443/help'),
    ('', ''),
    (None, ''),
    (42, ''),
    (['https://example.com'], ''),
])
def test_only_a_web_link_reaches_the_page(monkeypatch, value, shown):
    cfg = {'support_url': value, 'terms_url': value}
    monkeypatch.setattr(portal, '_load_config', lambda: dict(cfg))
    from flask import Flask
    with Flask(__name__).test_request_context():
        out = portal._get_portal_config()

    assert out['support_url'] == shown and out['terms_url'] == shown


def test_an_install_without_the_keys_gets_no_links(monkeypatch):
    monkeypatch.setattr(portal, '_load_config', lambda: {})
    from flask import Flask
    with Flask(__name__).test_request_context():
        out = portal._get_portal_config()

    assert out['support_url'] == '' and out['terms_url'] == ''
