"""The hardware of one member of an Incus cluster, on demand (phase 4b):
IncusNodesMixin.get_member_hardware and GET /api/clusters/<id>/incus/members/<m>/hardware.

  * one GET /1.0/resources?target=<member> per click, with a cap on the answer, kept
    HW_TTL seconds; a second caller while it runs waits for it and asks nothing itself
  * every list cut to its bound, every text to 128 characters, and `cut` says what went;
    no UUID, SKU or serial of the system, nothing of a BMC
  * node.view and not for a caller confined to some guests, a name that is no member, an
    offline member and members that were not read reach no Incus call
  * what did not answer is an error with its status, never an empty inventory

Against the protocol fake (tests/_incus_fake.py) and the whole resources document of
tests/_incus_parity_env.py. MK Dec 2026 (#542)
"""
import gevent

from _incus_parity_env import (CID, admin, app_lab, full_resources, lab, listed, serve_resources,  # noqa: F401
                               tenant)
from pegaprox.core import incus_nodes, incus_routes
from pegaprox.core.manager import UnreadDict


def _url(member):
    return f'/api/clusters/{CID}/incus/members/{member}/hardware'


def _reads(fake):
    return fake.calls_to('/1.0/resources', 'GET')


def test_the_hardware_of_a_member_in_the_shape_the_view_reads(app_lab, seed):
    api, mgr, fake = app_lab
    serve_resources(fake, {'incus-2': full_resources('incus-2')})
    fake.clear_calls()
    r = admin(api, seed).get(_url('incus-2'))
    assert r.status_code == 200, r.get_json()
    hw = r.get_json()
    (read,) = _reads(fake)
    assert read.query.get('target') == 'incus-2'
    assert hw['success'] is True and hw['member'] == 'incus-2' and isinstance(hw['read_at'], int)
    assert hw['cpu'] == {'architecture': 'x86_64', 'total': 8, 'sockets': [{
        'socket': 0, 'vendor': 'AuthenticAMD', 'name': 'Fake CPU of incus-2', 'cores': 4, 'threads': 8,
        'frequency': 3000, 'frequency_turbo': 4500}]}
    assert hw['memory'] == {'total': 16 << 30, 'used': 4 << 30, 'hugepages_total': 4, 'hugepages_used': 1,
                            'numa_nodes': 1}
    assert hw['gpus'] == [{'vendor': 'NVIDIA Corporation', 'product': 'GA102', 'driver': 'nvidia',
                           'driver_version': '550.1', 'pci_address': '0000:00:00.0', 'numa_node': 0}]
    (nic,) = hw['nics']
    assert nic['driver'] == 'virtio_net' and [p['id'] for p in nic['ports']] == ['enp0s0', 'enp0s1']
    assert nic['ports'][0] == {'id': 'enp0s0', 'address': 'bc:24:11:00:00:00', 'link_detected': True,
                               'link_speed': 10000, 'link_duplex': 'full', 'protocol': 'ethernet'}
    assert hw['disks'] == [{'id': 'sd0', 'model': 'QEMU HARDDISK', 'serial': 'drive-scsi0', 'size': 24 << 30,
                            'type': 'scsi', 'rpm': 0, 'removable': False, 'read_only': False, 'wwn': '0x50000000'}]
    assert hw['usb'][0]['driver'] == 'usbhid' and hw['usb'][0]['speed'] == 480.0
    assert hw['pci'][0] == {'vendor': 'Red Hat, Inc.', 'product': 'Virtio block device', 'vendor_id': '1af4',
                            'product_id': '1001', 'pci_address': '0000:00:00.0', 'driver': 'virtio-pci',
                            'iommu_group': 0, 'numa_node': 0}
    assert hw['system'] == {'vendor': 'QEMU', 'product': 'Standard PC', 'family': 'pc', 'version': 'pc-q35-9.0',
                            'type': 'virtual-machine',
                            'firmware': {'vendor': 'SeaBIOS', 'version': '1.16.3', 'date': '04/01/2014'},
                            'motherboard': {'vendor': 'QEMU', 'product': 'Q35', 'version': '1'},
                            'chassis': {'vendor': 'QEMU', 'type': 'Other', 'version': '9.0'}}
    assert hw['cut'] == {}
    # what names the box and nothing of a BMC
    text = r.get_data(as_text=True)
    for word in ('4c4c4544', 'system-serial', 'chassis-serial', 'board-serial', 'sku-1', 'GPU-secret-uuid',
                 'bmc', 'sensor'):
        assert word.lower() not in text.lower(), word


def test_every_list_and_text_is_cut_and_the_answer_says_what_went(app_lab, seed):
    api, mgr, fake = app_lab
    serve_resources(fake, {'incus-1': full_resources('incus-1', gpus=40, nics=70, ports=20, disks=300, usb=200,
                                                     pci=300, text='x' * 5000)})
    hw = admin(api, seed).get(_url('incus-1')).get_json()
    assert len(hw['gpus']) == incus_nodes.GPUS_MAX == 32
    assert len(hw['nics']) == incus_nodes.NICS_MAX == 64
    assert all(len(n['ports']) == incus_nodes.PORTS_MAX == 16 for n in hw['nics'])
    assert len(hw['disks']) == incus_nodes.DISKS_MAX == 256
    assert len(hw['usb']) == incus_nodes.USB_MAX == 128
    assert len(hw['pci']) == incus_nodes.PCI_MAX == 256
    assert hw['cut'] == {'gpus': 8, 'nics': 6, 'nic_ports': 64 * 4, 'disks': 44, 'usb': 72, 'pci': 44}
    assert len(hw['cpu']['sockets'][0]['name']) == incus_nodes.HW_TEXT == 128


def test_an_answer_past_the_cap_is_a_502_not_a_short_inventory(app_lab, seed, monkeypatch):
    api, mgr, fake = app_lab
    monkeypatch.setattr(incus_nodes, 'HW_MAX_BYTES', 4096)
    serve_resources(fake, {'incus-1': full_resources('incus-1', disks=50)})
    r = admin(api, seed).get(_url('incus-1'))
    assert r.status_code == 502 and r.get_json()['code'] == 'INCUS_TOO_LARGE', r.get_json()


def test_a_second_caller_within_the_ttl_asks_incus_nothing(app_lab, seed, monkeypatch):
    api, mgr, fake = app_lab
    serve_resources(fake, {'incus-2': full_resources('incus-2')})
    client = admin(api, seed)
    fake.clear_calls()
    first = client.get(_url('incus-2')).get_json()
    second = client.get(_url('incus-2')).get_json()
    assert first == second and len(_reads(fake)) == 1
    # a copy each: what one caller changes is not what the next one reads
    held = mgr.get_member_hardware('incus-2')
    held['gpus'].clear()
    assert mgr.get_member_hardware('incus-2')['gpus'] != []
    monkeypatch.setattr(incus_nodes, 'HW_TTL', 0.0)
    client.get(_url('incus-2'))
    assert len(_reads(fake)) == 2


def test_one_read_runs_per_member_and_a_second_caller_waits_for_it(app_lab, monkeypatch):
    api, mgr, fake = app_lab
    serve_resources(fake, {'incus-3': full_resources('incus-3')})
    client = mgr._client
    real = client.get
    started = []

    def slow(path, **kw):
        if path == '/1.0/resources':
            started.append(path)
            gevent.sleep(0.3)
        return real(path, **kw)
    monkeypatch.setattr(client, 'get', slow)
    fake.clear_calls()
    jobs = [gevent.spawn(mgr.get_member_hardware, 'incus-3') for _ in range(3)]
    gevent.joinall(jobs, timeout=10)
    got = [j.value for j in jobs]
    assert all(g['success'] for g in got) and got[0] == got[1] == got[2]
    assert len(started) == 1 and len(_reads(fake)) == 1


def test_no_member_an_offline_one_or_unread_members_reach_no_incus_call(app_lab, seed):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    fake.clear_calls()
    r = client.get(_url('incus-9'))
    assert r.status_code == 404 and r.get_json()['code'] == 'INCUS_NOT_A_MEMBER'
    fake.set_member('incus-3', status='Offline', message='No heartbeat')
    assert mgr.refresh_now('members')
    fake.clear_calls()
    assert mgr.get_member_hardware('incus-3')['code'] == 'INCUS_MEMBER_OFFLINE'
    r = client.get(_url('incus-3'))
    assert r.status_code == 503, r.get_json()
    mgr._step_ok.pop('members')
    r = client.get(_url('incus-1'))
    # incus_member_refusal answers members that were not read as a read that failed
    assert r.status_code == 502 and 'members were not read' in r.get_json()['error'], r.get_json()
    assert isinstance(mgr.get_member_hardware('incus-1'), UnreadDict)
    assert _reads(fake) == []


def test_what_incus_answers_instead_is_said_with_its_status(app_lab, seed):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    # the member went down after the list was read (ResolveTarget, internal/server/cluster/resolve.go)
    fake.fail('/1.0/resources', status=503, message='Cluster member "incus-1" is offline')
    r = client.get(_url('incus-1'))
    assert r.status_code == 503 and r.get_json()['code'] == 'INCUS_MEMBER_OFFLINE', r.get_json()
    fake.fail('/1.0/resources', status=403, message='Certificate is restricted')
    r = client.get(_url('incus-1'))
    assert r.status_code == 403 and r.get_json()['code'] == 'INCUS_RESTRICTED', r.get_json()
    # a GET whose connection broke goes once more on a new one: broken twice
    fake.fail('/1.0/resources', kind='reset', times=2)
    r = client.get(_url('incus-1'))
    assert r.status_code == 503 and r.get_json()['offline'] is True, r.get_json()
    fake.fail('/1.0/resources', kind='garbage')
    r = client.get(_url('incus-1'))
    assert r.status_code == 502, r.get_json()
    # none of these was kept: the next caller reads again
    fake.clear_calls()
    assert client.get(_url('incus-1')).status_code == 200
    assert len(_reads(fake)) == 1


def test_node_view_and_an_unconfined_caller_are_asked_first(app_lab, seed):
    api, mgr, fake = app_lab
    fake.clear_calls()
    assert api.anon().get(_url('incus-1')).status_code == 401
    tina = tenant(api, seed, 'tina', {'tenant-a': ['vm.view']})
    r = tina.get(_url('incus-2'))
    assert r.status_code == 403 and 'whole cluster' in r.get_json()['error'], r.get_json()
    nobody = api.as_user(seed.user('nobody', role='user', denied=['node.view']))
    assert nobody.get(_url('incus-1')).status_code == 403
    assert _reads(fake) == []
    # a user of the whole cluster with node.view
    assert api.as_user(seed.user('viv', role='viewer')).get(_url('incus-1')).status_code == 200


def test_the_route_answers_only_an_incus_cluster_and_only_while_the_gate_lists_it(api, seed, db, lab, monkeypatch):
    from _incus_parity_env import connect
    pve = api.make_fake_manager(cluster_id='cluster_1')
    api.set_manager('cluster_1', pve)
    r = admin(api, seed).get('/api/clusters/cluster_1/incus/members/pve1/hardware')
    assert r.status_code == 400 and r.get_json()['code'] == 'ONLY_ON_INCUS'
    assert not pve.get_member_hardware.called
    m = connect(db, lab)
    api.set_manager(CID, m)
    try:
        # phase 4b: the gate lists it (core/incus_routes.py); taken out, it answers NOT_ON_INCUS before it runs
        assert admin(api, seed).get(_url('incus-1')).status_code == 200
        monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS - {'incus_cluster.member_hardware'})
        r = admin(api, seed).get(_url('incus-1'))
        assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS'
    finally:
        m.stop()
