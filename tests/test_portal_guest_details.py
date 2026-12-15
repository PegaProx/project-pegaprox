"""Client Portal: the server page of a guest, vm/details and vm/rrd.

Both are read-only and need vm.view on the guest, through its ACL row or a pool grant, as the
power and console routes ask it. These tests check that:
  - details builds its answer field by field: a guest config that carries the Cloud-Init
    password, SSH keys, args, a hookscript, the description, network lines, smbios and tags
    gives none of it away, and a key the answer does not know never shows up,
  - the disks leave out the CD-ROM, the Cloud-Init drive, EFI/TPM state and anything that is
    a path of the node (a passed-through device, a container's bind mount),
  - the addresses leave out loopback and link-local ones, and the OS name the guest agent
    reports is plain text of at most 80 characters,
  - a guest the caller has no ACL row for is refused by both routes before PVE is asked
    anything about it, an admin is sent to the dashboard, a vmid that is no plain number and
    an unknown cluster are refused first,
  - rrd takes hour, day, week and month only, asks PVE for the averages, and gives the seven
    series and the time only, a missing sample as null.

MK Dec 2026
"""
import contextlib
import json
from unittest.mock import MagicMock

import pytest

import plugins.client_portal as portal


CLUSTER = 'c1'
SECRET = 'SECRET'

VM_CONFIG = {
    'ostype': 'win11', 'cores': 2, 'sockets': 2, 'memory': 'current=4096', 'agent': 'enabled=1,fstrim_cloned_disks=1',
    'boot': 'order=scsi0;ide2',
    'scsi0': 'ceph-ssd:vm-100-disk-0,iothread=1,size=40G',
    'scsi1': 'ceph-ssd:vm-100-disk-1,size=512M',
    'virtio2': '/dev/disk/by-id/ata-SECRET-serial,size=100G',
    'ide2': 'local:iso/virtio-win.iso,media=cdrom,size=500M',
    'ide0': 'ceph-ssd:vm-100-cloudinit,media=cdrom',
    'efidisk0': 'ceph-ssd:vm-100-disk-2,efitype=4m,size=1M',
    'tpmstate0': 'ceph-ssd:vm-100-disk-3,size=4M,version=v2.0',
    'unused0': 'ceph-ssd:vm-100-disk-9',
    'ciuser': 'cust',
    'cipassword': 'SECRET-cipassword', 'sshkeys': 'ssh-ed25519%20AAAASECRETKEY',
    'args': '-fw_cfg name=opt/x,string=SECRET-args', 'hookscript': 'local:snippets/SECRET-hook.pl',
    'description': 'SECRET-description', 'net0': 'virtio=BC:24:11:00:00:01,bridge=vmbrSECRET',
    'ipconfig0': 'ip=10.9.9.9/24,gw=SECRET', 'smbios1': 'uuid=SECRET-uuid', 'tags': 'SECRET-tag',
    'vmgenid': 'SECRET-vmgenid', 'cicustom': 'user=local:snippets/SECRET.yaml', 'nameserver': 'SECRET',
}
CT_CONFIG = {
    'ostype': 'debian', 'cores': 2, 'memory': 1024, 'swap': 512, 'hostname': 'SECRET-host',
    'rootfs': 'local-lvm:vm-200-disk-0,size=8G',
    'mp0': 'local-lvm:vm-200-disk-1,mp=/data,size=16G',
    'mp1': '/mnt/SECRET-host-path,mp=/host',
    'net0': 'name=eth0,bridge=vmbr0,ip=10.0.0.5/24,gw=SECRET',
    'description': 'SECRET-description', 'lxc': [['lxc.apparmor.profile', 'SECRET']],
}
AGENT_IFACES = [
    {'name': 'lo', 'ip-addresses': [{'ip-address': '127.0.0.1'}, {'ip-address': '::1'}]},
    {'name': 'Ethernet', 'ip-addresses': [
        {'ip-address': '203.0.113.10', 'ip-address-type': 'ipv4', 'prefix': 24},
        {'ip-address': 'fe80::1%7', 'ip-address-type': 'ipv6', 'prefix': 64},
        {'ip-address': '2001:db8::10', 'ip-address-type': 'ipv6', 'prefix': 64},
        {'ip-address': '169.254.3.4', 'ip-address-type': 'ipv4', 'prefix': 16}]},
]
# the guest owner writes this: a bidi override, an escape sequence, a line break, and far too long
OS_NAME = 'Windows Server 2022\u202e Datacenter\x1b[31m\n' + 'x' * 200
DETAIL_KEYS = {'vmid', 'type', 'ostype', 'os_family', 'os_label', 'os_name', 'cores', 'sockets',
               'memory_mb', 'disks', 'cdrom', 'cdrom_drive', 'cdrom_media', 'ciuser', 'ipv4', 'ipv6'}
RRD_KEYS = {'t', 'cpu', 'mem', 'maxmem', 'diskread', 'diskwrite', 'netin', 'netout'}


def _ok(status=200, data=None):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = {'data': data}
    r.text = ''
    return r


RRD = [
    {'time': 1765700000, 'cpu': 0.25, 'mem': 1073741824, 'maxmem': 4294967296, 'diskread': 10.5,
     'diskwrite': 3, 'netin': 100, 'netout': 50, 'maxcpu': 4, 'disk': 0, 'maxdisk': 42949672960,
     'pressurecpusome': 0.1},
    {'time': 1765700060},
    {'time': 1765700120, 'cpu': 'nan', 'mem': True, 'netin': '7'},
    {'cpu': 0.5},
]


def _pve(url, **kw):
    """What PVE answers the portal: every VM has VM_CONFIG and its agent runs, every container
    has CT_CONFIG."""
    if '/qemu/' in url and url.endswith('/config'):
        return _ok(data=dict(VM_CONFIG))
    if '/lxc/' in url and url.endswith('/config'):
        return _ok(data=dict(CT_CONFIG))
    if url.endswith('/agent/network-get-interfaces'):
        return _ok(data={'result': AGENT_IFACES})
    if url.endswith('/agent/get-osinfo'):
        return _ok(data={'result': {'pretty-name': OS_NAME, 'name': 'Microsoft Windows', 'id': 'mswindows'}})
    if url.endswith('/interfaces'):
        return _ok(data=[{'name': 'lo', 'inet': '127.0.0.1/8', 'inet6': '::1/128'},
                         {'name': 'eth0', 'inet': '10.0.0.5/24', 'inet6': 'fe80::2/64', 'hwaddr': 'aa'}])
    if url.endswith('/rrddata'):
        return _ok(data=[dict(p) for p in RRD])
    return _ok(404)


@pytest.fixture
def estate(api, seed, monkeypatch):
    m = api.make_fake_manager(CLUSTER)
    m.is_connected = True
    m.host, m.api_port = '192.0.2.10', 8006
    m.config.name = CLUSTER
    m.get_vm_resources.return_value = [
        {'vmid': 100, 'type': 'qemu', 'node': 'pve1', 'name': 'web', 'status': 'running', 'maxmem': 4 * 1024 ** 3},
        {'vmid': 200, 'type': 'lxc', 'node': 'pve1', 'name': 'db', 'status': 'running', 'maxcpu': 2},
        {'vmid': 300, 'type': 'qemu', 'node': 'pve1', 'name': 'someone-elses', 'status': 'running'},
    ]
    m._api_get.side_effect = _pve
    api.set_manager(CLUSTER, m)
    seed.user('cust', role='user', portal_only=True)
    seed.user('boss', role='admin')
    seed.user('other', role='user', portal_only=True)
    seed.vm_acl(CLUSTER, 100, ['cust'])
    seed.vm_acl(CLUSTER, 200, ['cust'])
    seed.vm_acl(CLUSTER, 300, ['other'])
    monkeypatch.setattr(portal, '_load_config', lambda: {'allowed_actions': ['vm.view'], 'show_ip_addresses': True,
                                                         'show_resource_usage': True})
    monkeypatch.setattr(portal, '_os_seen', {})
    return m


@contextlib.contextmanager
def _as(api, username, **query):
    from flask import request
    with api.app.test_request_context('/', base_url='http://localhost', query_string=query):
        request.session = {'user': username, 'role': 'admin' if username == 'boss' else 'user'}
        yield


def _call(api, handler, username='cust', **query):
    with _as(api, username, **query):
        res = handler()
    return res if isinstance(res, tuple) else (res, 200)


def _asked(m, part):
    return [c.args[0] for c in m._api_get.call_args_list if part in c.args[0]]


# --- details ---------------------------------------------------------------------------------

def test_the_details_of_a_vm_are_the_listed_fields_and_nothing_else(api, estate):
    out, status = _call(api, portal._vm_details, cluster_id=CLUSTER, vmid='100')

    assert status == 200, out
    assert set(out) == DETAIL_KEYS, set(out) ^ DETAIL_KEYS
    assert SECRET not in json.dumps(out), out
    assert out['vmid'] == 100 and out['type'] == 'qemu'
    assert (out['ostype'], out['os_family'], out['os_label']) == ('win11', 'windows', 'Windows 11 / Server 2022-2025')
    assert (out['cores'], out['sockets'], out['memory_mb']) == (2, 2, 4096)
    # no CD-ROM, no Cloud-Init drive, no EFI or TPM state, no detached volume, no device of the node
    assert out['disks'] == [{'id': 'scsi0', 'size_gb': 40.0, 'storage': 'ceph-ssd'},
                            {'id': 'scsi1', 'size_gb': 0.5, 'storage': 'ceph-ssd'}]
    assert out['cdrom'] == 'local:iso/virtio-win.iso'
    assert out['ciuser'] == 'cust'
    assert out['ipv4'] == ['203.0.113.10'] and out['ipv6'] == ['2001:db8::10']


def test_the_os_name_the_guest_reports_is_one_plain_line(api, estate):
    out, _ = _call(api, portal._vm_details, cluster_id=CLUSTER, vmid='100')

    name = out['os_name']
    assert isinstance(name, str) and 0 < len(name) <= 80
    assert name.startswith('Windows Server 2022 Datacenter')
    assert not any(c in name for c in '\u202e\x1b\n\r'), repr(name)


def test_the_details_of_a_container(api, estate):
    out, status = _call(api, portal._vm_details, cluster_id=CLUSTER, vmid='200')

    assert status == 200, out
    assert set(out) == {'vmid', 'type', 'ostype', 'os_family', 'os_label', 'cores', 'sockets', 'memory_mb',
                        'disks', 'ipv4', 'ipv6'}, out
    assert SECRET not in json.dumps(out), out
    assert (out['os_family'], out['os_label']) == ('linux', 'Debian')
    assert (out['cores'], out['memory_mb']) == (2, 1024)
    # the bind mount would show a path of the node
    assert out['disks'] == [{'id': 'rootfs', 'size_gb': 8.0, 'storage': 'local-lvm'},
                            {'id': 'mp0', 'size_gb': 16.0, 'storage': 'local-lvm'}]
    assert out['ipv4'] == ['10.0.0.5'] and out['ipv6'] == []


def test_a_stopped_guest_or_one_without_the_agent_is_not_asked_through_it(api, estate):
    estate.get_vm_resources.return_value = [dict(estate.get_vm_resources.return_value[0], status='stopped')]
    out, _ = _call(api, portal._vm_details, cluster_id=CLUSTER, vmid='100')
    assert out['ipv4'] == [] and 'os_name' not in out
    assert _asked(estate, '/agent/') == []

    estate.get_vm_resources.return_value = [dict(estate.get_vm_resources.return_value[0], status='running')]
    estate._api_get.side_effect = lambda url, **kw: (_ok(data=dict(VM_CONFIG, agent='0')) if url.endswith('/config')
                                                     else _pve(url, **kw))
    out, _ = _call(api, portal._vm_details, cluster_id=CLUSTER, vmid='100')
    assert out['ipv4'] == [] and 'os_name' not in out
    assert _asked(estate, '/agent/') == []


def test_the_hosters_switch_for_addresses_holds_in_the_details(api, estate, monkeypatch):
    monkeypatch.setattr(portal, '_load_config', lambda: {'show_ip_addresses': False})
    out, _ = _call(api, portal._vm_details, cluster_id=CLUSTER, vmid='100')

    assert out['ipv4'] == [] and out['ipv6'] == []
    assert _asked(estate, 'network-get-interfaces') == []


def test_an_empty_cdrom_and_a_vm_without_cloud_init_user(api, estate):
    raw = {k: v for k, v in VM_CONFIG.items() if k != 'ciuser'}
    raw['ide2'] = 'none,media=cdrom'
    estate._api_get.side_effect = lambda url, **kw: _ok(data=raw) if url.endswith('/config') else _pve(url, **kw)
    out, _ = _call(api, portal._vm_details, cluster_id=CLUSTER, vmid='100')

    assert out['cdrom'] is None and 'ciuser' not in out
    # the Cloud-Init drive in ide0 is nothing the customer put in, and nothing to eject
    assert (out['cdrom_drive'], out['cdrom_media']) == (None, False), out


@pytest.mark.parametrize('media', ['cdrom', '/dev/sr0', 'local:100/install.raw', 'local:iso/bad\x07name.iso'],
                         ids=['drive_of_the_node', 'path_of_the_node', 'no_iso_volume', 'unprintable_name'])
def test_a_disc_that_is_no_iso_has_no_name_and_can_be_ejected(api, estate, media):
    """A CD the portal cannot name (the node's own drive, a path of the node, a volume that is
    no ISO of a storage) is said to be there and its drive comes along for the eject, without
    the name: a path of the node is not the customer's to see."""
    raw = dict(VM_CONFIG, ide2=f'{media},media=cdrom')
    estate._api_get.side_effect = lambda url, **kw: _ok(data=raw) if url.endswith('/config') else _pve(url, **kw)
    out, status = _call(api, portal._vm_details, cluster_id=CLUSTER, vmid='100')

    assert status == 200 and (out['cdrom'], out['cdrom_drive'], out['cdrom_media']) == (None, 'ide2', True), out
    assert media == 'cdrom' or media not in json.dumps(out), out


def test_a_config_that_cannot_be_read_is_no_answer(api, estate):
    estate._api_get.side_effect = lambda url, **kw: _ok(500) if url.endswith('/config') else _pve(url, **kw)
    out, status = _call(api, portal._vm_details, cluster_id=CLUSTER, vmid='100')

    assert status == 503 and set(out) == {'error'}, out


# --- who may ask -----------------------------------------------------------------------------

@pytest.mark.parametrize('handler,query', [(portal._vm_details, {}), (portal._vm_rrd, {'timeframe': 'hour'})],
                         ids=['details', 'rrd'])
def test_a_guest_without_an_acl_row_for_the_caller_is_refused(api, estate, handler, query):
    out, status = _call(api, handler, cluster_id=CLUSTER, vmid='300', **query)

    assert (status, out) == (403, {'error': 'Permission denied'})
    assert _asked(estate, '/300/') == []
    # counter-check: the account it belongs to gets it
    out, status = _call(api, handler, 'other', cluster_id=CLUSTER, vmid='300', **query)
    assert status == 200 and 'error' not in out, out


@pytest.mark.parametrize('handler', [portal._vm_details, portal._vm_rrd, portal._my_vms_route],
                         ids=['details', 'rrd', 'my-vms'])
def test_an_admin_is_sent_to_the_dashboard(api, estate, handler):
    out, status = _call(api, handler, 'boss', cluster_id=CLUSTER, vmid='100', timeframe='hour')

    assert (status, out) == (200, {'redirect': '/', 'reason': 'admin'})
    assert estate._api_get.call_args_list == []


@pytest.mark.parametrize('handler', [portal._vm_details, portal._vm_rrd], ids=['details', 'rrd'])
@pytest.mark.parametrize('query,status', [
    ({'cluster_id': CLUSTER}, 400),
    ({'vmid': '100'}, 400),
    ({'cluster_id': CLUSTER, 'vmid': '1_00'}, 400),
    ({'cluster_id': CLUSTER, 'vmid': ' 100'}, 400),
    ({'cluster_id': CLUSTER, 'vmid': '100/../300'}, 400),
    ({'cluster_id': CLUSTER, 'vmid': '-1'}, 400),
    ({'cluster_id': 'nope', 'vmid': '100'}, 403),
], ids=['no_vmid', 'no_cluster', 'underscore', 'space', 'path', 'negative', 'unknown_cluster'])
def test_the_arguments_are_checked_before_pve_is_asked(api, estate, handler, query, status):
    out, got = _call(api, handler, **query)

    assert got == status and set(out) == {'error'}, out
    estate.get_vm_resources.assert_not_called()
    assert estate._api_get.call_args_list == []


def test_the_drive_the_iso_is_in_comes_along(api, estate):
    out, status = _call(api, portal._vm_details, cluster_id=CLUSTER, vmid='100')

    assert status == 200 and (out['cdrom'], out['cdrom_drive']) == ('local:iso/virtio-win.iso', 'ide2'), out
    assert out['cdrom_media'] is True


def test_a_malformed_address_list_costs_nothing_else(api, estate):
    bad = [{'name': 'eth0', 'ip-addresses': 1},
           {'name': 'eth1', 'ip-addresses': [{'ip-address': '203.0.113.10'}]}]
    estate._api_get.side_effect = lambda url, **kw: (_ok(data={'result': bad}) if url.endswith('/network-get-interfaces')
                                                     else _pve(url, **kw))
    out, status = _call(api, portal._vm_details, cluster_id=CLUSTER, vmid='100')

    assert status == 200 and out['ipv4'] == ['203.0.113.10'], out


def test_a_sample_too_big_for_a_number_is_null(api, estate):
    huge = [{'time': 1765700000, 'cpu': 10 ** 400, 'mem': 1}, {'time': 10 ** 400, 'cpu': 0.5}]
    estate._api_get.side_effect = lambda url, **kw: (_ok(data=huge) if url.endswith('/rrddata') else _pve(url, **kw))
    out, status = _call(api, portal._vm_rrd, cluster_id=CLUSTER, vmid='100', timeframe='hour')

    assert status == 200 and [p['t'] for p in out['points']] == [1765700000], out
    assert out['points'][0]['cpu'] is None and out['points'][0]['mem'] == 1


def test_an_agent_that_does_not_answer_is_left_alone_for_a_minute(api, estate, monkeypatch):
    # MK Dec 2026 - an agent turned on in the config but not running costs PVE's own wait per
    # call: the addresses that failed spare the OS name, and the next minute asks none
    monkeypatch.setattr(portal, '_agent_quiet', {})
    estate._api_get.side_effect = lambda url, **kw: (_ok(500) if '/agent/' in url else _pve(url, **kw))

    first, status = _call(api, portal._vm_details, cluster_id=CLUSTER, vmid='100')
    assert status == 200 and first['ipv4'] == [] and 'os_name' not in first
    assert len(_asked(estate, '/agent/')) == 1, _asked(estate, '/agent/')

    _call(api, portal._vm_details, cluster_id=CLUSTER, vmid='100')
    assert len(_asked(estate, '/agent/')) == 1, 'asked again within the minute'

    portal._agent_quiet[(CLUSTER, 100)] -= portal._AGENT_QUIET_FOR + 1
    _call(api, portal._vm_details, cluster_id=CLUSTER, vmid='100')
    assert len(_asked(estate, '/agent/')) == 2, 'asked again after the minute'


@pytest.mark.parametrize('handler', [portal._vm_details, portal._vm_rrd], ids=['details', 'rrd'])
def test_a_customer_cannot_tell_a_cluster_that_exists_from_one_that_does_not(api, estate, handler):
    # MK Dec 2026 - the right is asked before the cluster is looked up, as the power and
    # console routes do
    here = _call(api, handler, cluster_id=CLUSTER, vmid='999', timeframe='hour')
    made_up = _call(api, handler, cluster_id='made-up', vmid='999', timeframe='hour')

    assert here == made_up == ({'error': 'Permission denied'}, 403)


def test_both_routes_are_registered_and_reach_the_page(api, db, estate, monkeypatch):
    import sys
    import pegaprox.api.plugins as plugins
    # load_plugin puts its own module under this name: the one the other tests imported comes back
    if 'plugins.client_portal' in sys.modules:
        monkeypatch.setitem(sys.modules, 'plugins.client_portal', sys.modules['plugins.client_portal'])
    else:
        monkeypatch.delitem(sys.modules, 'plugins.client_portal', raising=False)
    monkeypatch.setattr(plugins, '_loaded_plugins', dict(plugins._loaded_plugins))
    monkeypatch.setattr(plugins, '_plugin_routes', dict(plugins._plugin_routes))
    ok, err = plugins.load_plugin(api.app, 'client_portal')
    assert ok, err
    mod = plugins._loaded_plugins['client_portal']
    monkeypatch.setattr(mod, '_load_config', lambda: {'show_ip_addresses': True, 'show_resource_usage': True})
    monkeypatch.setattr(mod, '_os_seen', {})
    client = api.as_user(db.get_user('cust') | {'username': 'cust'})

    r = client.get(f'/api/plugins/client_portal/api/vm/details?cluster_id={CLUSTER}&vmid=100')
    assert r.status_code == 200 and set(r.get_json()) == DETAIL_KEYS, r.get_json()
    r = client.get(f'/api/plugins/client_portal/api/vm/rrd?cluster_id={CLUSTER}&vmid=100&timeframe=day')
    assert r.status_code == 200 and r.get_json()['timeframe'] == 'day', r.get_json()
    r = client.get(f'/api/plugins/client_portal/api/vm/details?cluster_id={CLUSTER}&vmid=300')
    assert r.status_code == 403 and r.get_json() == {'error': 'Permission denied'}


# --- graphs ----------------------------------------------------------------------------------

@pytest.mark.parametrize('timeframe', ['hour', 'day', 'week', 'month'])
def test_the_graphs_are_the_seven_series_pve_averages(api, estate, timeframe):
    out, status = _call(api, portal._vm_rrd, cluster_id=CLUSTER, vmid='200', timeframe=timeframe)

    assert status == 200, out
    assert set(out) == {'timeframe', 'points'} and out['timeframe'] == timeframe
    # the slot without a time is no point
    assert len(out['points']) == 3
    assert all(set(p) == RRD_KEYS for p in out['points']), out['points']
    assert out['points'][0] == {'t': 1765700000, 'cpu': 0.25, 'mem': 1073741824.0, 'maxmem': 4294967296.0,
                                'diskread': 10.5, 'diskwrite': 3.0, 'netin': 100.0, 'netout': 50.0}
    assert out['points'][1] == dict.fromkeys(RRD_KEYS, None) | {'t': 1765700060}
    # NaN and a boolean are no samples
    assert out['points'][2]['cpu'] is None and out['points'][2]['mem'] is None and out['points'][2]['netin'] == 7.0
    call = next(c for c in estate._api_get.call_args_list if c.args[0].endswith('/lxc/200/rrddata'))
    assert call.kwargs['params'] == {'timeframe': timeframe, 'cf': 'AVERAGE'}


@pytest.mark.parametrize('timeframe', ['year', 'HOUR', 'hour&cf=MAX', 'decade', ''])
def test_another_timeframe_is_refused(api, estate, timeframe):
    out, status = _call(api, portal._vm_rrd, cluster_id=CLUSTER, vmid='100', timeframe=timeframe)

    if timeframe == '':
        # none given is the last hour
        assert status == 200 and out['timeframe'] == 'hour', out
        return
    assert status == 400 and set(out) == {'error'}, out
    assert _asked(estate, 'rrddata') == []
    estate.get_vm_resources.assert_not_called()


def test_the_hosters_switch_for_usage_holds_for_the_graphs(api, estate, monkeypatch):
    monkeypatch.setattr(portal, '_load_config', lambda: {'show_resource_usage': False})
    out, status = _call(api, portal._vm_rrd, cluster_id=CLUSTER, vmid='100', timeframe='hour')

    assert status == 403 and set(out) == {'error'}, out
    assert _asked(estate, 'rrddata') == []


def test_graphs_pve_does_not_answer_are_an_error(api, estate):
    estate._api_get.side_effect = lambda url, **kw: _ok(500) if url.endswith('/rrddata') else _pve(url, **kw)
    out, status = _call(api, portal._vm_rrd, cluster_id=CLUSTER, vmid='100', timeframe='week')

    assert status == 503 and set(out) == {'error'}, out


# --- pieces ----------------------------------------------------------------------------------

@pytest.mark.parametrize('vm_type,ostype,want', [
    ('qemu', 'win11', ('windows', 'Windows 11 / Server 2022-2025')),
    ('qemu', 'win10', ('windows', 'Windows 10 / Server 2016-2019')),
    ('qemu', 'win8', ('windows', 'Windows')),
    ('qemu', 'win7', ('windows', 'Windows')),
    ('qemu', 'w2k8', ('windows', 'Windows')),
    ('qemu', 'wvista', ('windows', 'Windows')),
    ('qemu', 'wxp', ('windows', 'Windows')),
    ('qemu', 'w2k', ('windows', 'Windows')),
    ('qemu', 'w2k3', ('windows', 'Windows')),
    ('qemu', 'l26', ('linux', 'Linux')),
    ('qemu', 'l24', ('linux', 'Linux')),
    ('qemu', 'solaris', ('other', 'Solaris')),
    ('qemu', 'other', ('other', 'Other')),
    ('qemu', 'debian', (None, None)),
    ('qemu', None, (None, None)),
    ('qemu', '', (None, None)),
    ('lxc', 'debian', ('linux', 'Debian')),
    ('lxc', 'ubuntu', ('linux', 'Ubuntu')),
    ('lxc', 'alpine', ('linux', 'Alpine')),
    ('lxc', 'archlinux', ('linux', 'Arch Linux')),
    ('lxc', 'opensuse', ('linux', 'openSUSE')),
    ('lxc', 'unmanaged', ('linux', 'Linux')),
    ('lxc', 'rocky', ('linux', 'Rocky')),
    ('lxc', 'Debian<script>', (None, None)),
    ('lxc', None, (None, None)),
])
def test_the_os_of_an_ostype(vm_type, ostype, want):
    assert portal._os_of(vm_type, ostype) == want


@pytest.mark.parametrize('raw,on', [({'agent': '1'}, True), ({'agent': 1}, True), ({'agent': 'enabled=1,type=virtio'}, True),
                                    ({'agent': 'fstrim_cloned_disks=1,enabled=1'}, True), ({'agent': '0'}, False),
                                    ({'agent': 'enabled=0'}, False), ({'agent': 'fstrim_cloned_disks=1'}, False), ({}, False)])
def test_the_agent_option(raw, on):
    assert portal._agent_on(raw) is on
