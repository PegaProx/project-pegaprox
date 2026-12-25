"""The SPICE console of an Incus VM (api/incus_spice_api.py, core/incus_spice.py), against
the protocol fake, whose vga console links SPICE channels as QEMU did in the S0 spike.

The page asks for a session (POST .../spice-session) and connects one socket per SPICE
channel; the main channel comes first and opens the vga console on Incus (the POST, control),
every channel then gets a socket of its own to fd 0 of that one operation. Here: the whole
session as spice-html5 links it (10 channels), bytes both ways, every way it ends (the page,
Incus, the re-check, the idle limit, the hang-up of its session), a console another client
holds (force for an admin only), the refusals before anything goes to Incus, the subprotocol
of the real handshake, and a cluster of Proxmox VE as before.

MK Dec 2026 (#542)
"""
import struct

import gevent
import pytest

import _incus_fake_ws as fws
import pegaprox.utils.realtime as rtu
from _incus_spice_env import (CID, LISTED, OPEN, SOCKET, Page, Spice, console_posts, env, fake,  # noqa: F401
                              held, new_session, nothing_held, run_channel, session_path, socket_path,
                              spice_state, vga_session, wait_until)
from pegaprox.api import incus_console_api as relay_mod
from pegaprox.api import incus_spice_api as spice_api
from pegaprox.api import vms
from pegaprox.core import ha, incus_routes
from pegaprox.core.incus_policy import ADMIN, Caller
from pegaprox.utils import rbac


def _audit_rows(db, action):
    rows = db.conn.execute('SELECT action, details FROM audit_log WHERE action = ? ORDER BY id', (action,)).fetchall()
    return [(r['action'], r['details']) for r in rows]


# -- the session -----------------------------------------------------------------------------

def test_a_whole_session_links_every_channel_through_one_operation_and_ends_with_the_page(env, fake, db):
    api, mgr, ids, client = env
    got = new_session(client, ids['vm1'])
    sid = got['session']
    assert got['path'] == socket_path(sid) and got['expires_in'] == 60 and got['channels'] == 12
    # nothing went to Incus for the session itself
    assert console_posts(fake) == []
    spice = Spice(api, sid)
    listed = spice.link_main()
    assert len(listed) == LISTED == 9
    (call,) = console_posts(fake)
    assert call.json == {'type': 'vga'}
    pages = spice.link_listed()
    vga = vga_session(fake)
    # one operation, control and one fd 0 socket per channel: 10 in all, inputs among them
    assert len(vga.controls) == 1 and len(vga.channels) == 10
    assert sorted(c.name for c in vga.linked()) == sorted(
        ['main'] + [fws.SPICE_CHANNEL_NAMES[t] for t, _ in fws.SPICE_CHANNELS])
    assert rtu.consoles_open() == 1 and relay_mod.relays_open() == spice_api.SPICE_CHANNELS
    assert _audit_rows(db, 'vm.console') == [('vm.console', f"SPICE console opened: qemu/{ids['vm1']} [lab]")]

    # the page closes the console: control first, every channel and every page socket after it
    spice.leave()
    assert spice.join()
    assert vga.ended and vga.op.status == 'Success'
    assert all(c.closed_by is not None for c in vga.channels)
    assert spice.main.closed == (1000, 'The page closed the console')
    assert all(p.closed == (1000, 'The page closed the console') for p in pages)
    assert nothing_held()


def test_bytes_go_both_ways_whole_and_unchanged(env, fake):
    api, mgr, ids, client = env
    seen = []

    def handler(ch, msg_type, payload):
        seen.append((ch.name, msg_type, payload))
        # a display frame of 32 KiB and one of 100 bytes back
        if ch.name == 'display':
            return fws.spice_message(300, b'\xaa' * (32 * 1024 - 6)) + fws.spice_message(301, bytes(range(100)))
        return None
    fake.spice_handler = handler
    spice = Spice(api, new_session(client, ids['vm1'])['session'])
    spice.link_main()
    pages = dict(zip([fws.SPICE_CHANNEL_NAMES[t] + str(i) for t, i in spice.listed], spice.link_listed()))
    display, inputs = pages['display0'], pages['inputs0']
    display.put(fws.spice_message(101, b'init'))
    assert Spice.message(display) == (300, b'\xaa' * (32 * 1024 - 6))
    assert Spice.message(display) == (301, bytes(range(100)))
    keys = fws.spice_message(101, struct.pack('<I', 0x1e))
    inputs.put(keys)
    assert wait_until(lambda: ('inputs', 101, struct.pack('<I', 0x1e)) in seen)
    spice.leave()
    assert spice.join()


def test_the_console_ends_when_incus_ends_it_and_every_page_socket_is_closed(env, fake):
    api, mgr, ids, client = env
    spice = Spice(api, new_session(client, ids['vm1'])['session'])
    spice.link_main()
    pages = spice.link_listed()
    vga_session(fake).end('success')
    assert spice.join()
    assert spice.main.closed == (1000, 'The console ended')
    assert all(p.closed is not None and p.closed[0] == 1000 for p in pages)
    assert nothing_held()


def test_a_session_id_opens_one_console_once(env, fake):
    api, mgr, ids, client = env
    spice = Spice(api, new_session(client, ids['vm1'])['session'])
    spice.link_main()
    # a second main channel on the same id is refused before anything goes to Incus
    fake.clear_calls()
    second = Page()
    job = run_channel(api, second, spice.sid)
    second.put(fws.spice_link(1))
    job.join(5)
    assert second.closed == (1008, 'This console has its main channel already') and console_posts(fake) == []
    spice.leave()
    assert spice.join()
    # and after the end the id is gone
    late = Page()
    job = run_channel(api, late, spice.sid)
    job.join(5)
    assert late.closed == (1008, spice_api.UNKNOWN_SESSION)


# -- refused before anything goes to Incus ---------------------------------------------------

def _refused_channel(api, sid, first=None, cid=CID):
    page = Page()
    job = run_channel(api, page, sid, cid)
    if first is not None:
        page.put(first)
    job.join(12)
    assert job.ready()
    return page.closed


@pytest.mark.parametrize('case', ['unknown', 'other-cluster', 'expired', 'not-main-first', 'text', 'not-spice',
                                  'standby'])
def test_a_channel_is_refused_before_anything_goes_to_incus(env, fake, monkeypatch, case):
    api, mgr, ids, client = env
    sid = new_session(client, ids['vm1'])['session']
    fake.clear_calls()
    first, path_sid, path_cid = fws.spice_link(1), sid, CID
    want = (1008, spice_api.UNKNOWN_SESSION)
    if case == 'unknown':
        path_sid = sid[:-4] + 'AAAA'
    elif case == 'other-cluster':
        path_cid = 'inc0other'
    elif case == 'expired':
        monkeypatch.setattr(spice_api, 'SESSION_FIRST_CONNECT', 0.2)
        gevent.sleep(0.3)
    elif case == 'not-main-first':
        first, want = fws.spice_link(2), (1008, 'The main channel of this console is not open')
    elif case == 'text':
        first, want = 'REDQ' + 'x' * 40, (1003, spice_api.NOT_SPICE)
    elif case == 'not-spice':
        first, want = b'GET / HTTP/1.1\r\n\r\n' + b'x' * 20, (1003, spice_api.NOT_SPICE)
    elif case == 'standby':
        monkeypatch.setattr(ha, 'consoles_here', lambda: False)
        want = (1008, vms.STANDBY_CONSOLE_ERROR)
    assert _refused_channel(api, path_sid, first, path_cid) == want
    assert fake.calls == [] and console_posts(fake) == []
    assert rtu.consoles_open() == 0 and relay_mod.relays_open() == 0


def test_a_container_a_stopped_vm_and_an_unknown_one_get_no_session(env, fake):
    api, mgr, ids, client = env
    fake.instance('iso1')['status'] = 'Stopped'
    for vmid, status, code in ((ids['web1'], 400, None), (ids['iso1'], 409, 'INCUS_NOT_RUNNING'), (999999, 404, None)):
        r = client.post(session_path(vmid), json={})
        assert r.status_code == status, (vmid, r.get_json())
        if code:
            assert r.get_json()['code'] == code
    assert console_posts(fake) == [] and spice_api.sessions_open() == 0
    r = client.post(session_path(ids['web1']), json={})
    assert r.get_json()['error'] == 'SPICE is the console of a VM; a container has its text console'


def test_a_body_that_is_not_the_force_flag_is_refused(env, fake):
    api, mgr, ids, client = env
    for body in ([], {'force': 'yes'}, {'force': 1}):
        r = client.post(session_path(ids['vm1']), json=body)
        assert r.status_code == 400 and r.get_json()['code'] == 'INVALID_BODY', body
    assert spice_api.sessions_open() == 0


# -- who may ---------------------------------------------------------------------------------

def _alice(seed, ids, permissions=('vm.view', 'vm.console')):
    seed.tenant('t-else', clusters=['pve-else'])
    user = seed.user('alice', role='user', tenant_id='t-else')
    seed.vm_acl(CID, ids['vm1'], ['alice'], inherit_role=False, permissions=list(permissions))
    rbac.invalidate_vm_acls_cache()
    return user


def test_vm_console_on_the_vm_is_asked_for_the_session_and_for_every_channel(env, fake, seed):
    api, mgr, ids, client = env
    alice = api.as_user(_alice(seed, ids))
    # without vm.console on the VM there is no session at all
    seed.tenant('t-else', clusters=['pve-else'])
    bob = api.as_user(seed.user('bob', role='user', tenant_id='t-else'))
    r = bob.post(session_path(ids['vm1']), json={})
    assert r.status_code == 403 and spice_api.sessions_open() == 0
    spice = Spice(api, new_session(alice, ids['vm1'])['session'])
    spice.link_main()
    # the right goes while the main channel is open: the next channel is refused
    seed.db.delete_vm_acl(CID, ids['vm1'])
    rbac.invalidate_vm_acls_cache()
    page, _ = Page(), None
    job = run_channel(api, page, spice.sid)
    page.put(fws.spice_link(2, 0, spice.session_id))
    job.join(5)
    assert page.closed == (1008, 'Permission denied')
    assert len(vga_session(fake).channels) == 1
    spice.leave()
    assert spice.join()


def test_a_grant_on_the_project_of_the_vm_opens_the_console_for_a_tenant_with_no_cluster(env, fake, seed):
    """A tenant with no cluster of its own reaches an Incus cluster through a grant on a
    project there (check_cluster_access, #555). With vm.console in that grant the session
    and every channel are let through, as each other route lets it in; without it, no."""
    api, mgr, ids, client = env
    seed.tenant('t-none', clusters=[])
    tina = api.as_user(seed.user('tina', role='user', tenant_id='t-none'))
    seed.pool(CID, 'default', 'tina', ['pool.view', 'vm.console'])
    rbac.invalidate_pool_cache(CID)
    spice = Spice(api, new_session(tina, ids['vm1'])['session'])
    spice.link_main()
    pages = spice.link_listed()
    assert len(pages) == LISTED and all(p.closed is None for p in pages)
    spice.leave()
    assert spice.join()
    tom = api.as_user(seed.user('tom', role='user', tenant_id='t-none'))
    seed.pool(CID, 'default', 'tom', ['pool.view', 'vm.start'])
    rbac.invalidate_pool_cache(CID)
    r = tom.post(session_path(ids['vm1']), json={})
    assert r.status_code == 403 and spice_api.sessions_open() == 0, r.get_json()


def test_the_project_reach_of_the_console_gate_is_no_arm_of_a_proxmox_cluster(api, seed, spice_state):
    """The same tenant with the same pool grant on a Proxmox VE cluster is refused the console
    at the cluster gate as before."""
    from pegaprox.api.vms import _console_authz
    api.set_manager('pve1', api.make_fake_manager('pve1', cluster_type='proxmox'))
    seed.tenant('t-none', clusters=[])
    user = seed.user('tina', role='user', tenant_id='t-none')
    seed.pool('pve1', 'gold', 'tina', ['pool.view', 'vm.console'])
    rbac.invalidate_pool_cache('pve1')
    assert _console_authz(user, 'pve1', 100, 'qemu') == (False, 'no cluster access')


def test_a_right_that_went_closes_the_whole_session_at_the_next_check(env, fake, seed, monkeypatch):
    api, mgr, ids, client = env
    monkeypatch.setattr(vms, 'CONSOLE_REAUTHZ_INTERVAL', 0.3)
    alice = api.as_user(_alice(seed, ids))
    spice = Spice(api, new_session(alice, ids['vm1'])['session'])
    spice.link_main()
    pages = spice.link_listed()
    vga = vga_session(fake)
    seed.db.delete_vm_acl(CID, ids['vm1'])
    rbac.invalidate_vm_acls_cache()
    assert spice.join(6)
    assert spice.main.closed == (1008, 'Permission denied')
    assert all(p.closed == (1008, 'Permission denied') for p in pages)
    assert vga.ended and all(c.closed_by is not None for c in vga.channels)
    assert nothing_held()


def test_the_end_of_the_session_it_was_opened_under_hangs_it_up(env, fake):
    api, mgr, ids, client = env
    spice = Spice(api, new_session(client, ids['vm1'])['session'])
    spice.link_main()
    pages = spice.link_listed()
    vga = vga_session(fake)
    assert rtu.end_session_channels('root', sids=[client.session_id]) >= 1
    assert spice.join(6)
    assert spice.main.closed == (1000, spice_api.HUNG_UP) and all(p.closed is not None for p in pages)
    assert wait_until(lambda: vga.ended) and nothing_held()


def test_a_console_without_a_byte_for_the_idle_limit_ends(env, fake, monkeypatch):
    api, mgr, ids, client = env
    monkeypatch.setattr(spice_api, 'SPICE_IDLE', 1)
    spice = Spice(api, new_session(client, ids['vm1'])['session'])
    spice.link_main()
    vga = vga_session(fake)
    assert spice.join(6)
    assert spice.main.closed == (4408, 'The console was idle for 1 minute')
    assert vga.ended and nothing_held()


# -- a console another client holds ----------------------------------------------------------

def _cli_text_console(fake, name='vm1'):
    from _incus_env import trusted_identity
    from pegaprox.core.incus_client import IncusClient, instance_path
    ident = trusted_identity(fake, name='cli')
    cli = IncusClient(fake.host, fake.port, ident['client_cert_pem'], ident['client_key_pem'], fake.cert_pem)
    r = cli.post(instance_path(name, 'console'), {'type': 'console', 'width': 80, 'height': 24})
    ws = cli.open_operation_socket(r.operation, r.metadata['metadata']['fds']['0'])
    theirs = [s for s in fake.sessions if s.kind == 'console' and not getattr(s, 'vga', False)][-1]
    assert wait_until(lambda: theirs.started)
    return cli, ws, theirs


def test_a_console_another_client_holds_closes_the_main_channel_with_4409_and_an_admin_takes_it_over(
        env, fake, seed, db):
    api, mgr, ids, client = env
    cli, cli_ws, theirs = _cli_text_console(fake)
    try:
        spice = Spice(api, new_session(client, ids['vm1'])['session'])
        spice.main.put(fws.spice_link(1))
        assert spice.join()
        assert spice.main.closed == (4409, f"Another client holds the console of VM {ids['vm1']}")
        assert not theirs.ended and nothing_held()
        assert all(len(s.channels) == 0 for s in fake.sessions if getattr(s, 'vga', False))

        # force is an admin's: refused for anyone else before anything goes to Incus
        alice = api.as_user(_alice(seed, ids))
        r = alice.post(session_path(ids['vm1']), json={'force': True})
        assert r.status_code == 403 and r.get_json()['code'] == 'INCUS_ADMIN_ONLY'
        assert spice_api.sessions_open() == 0 and not theirs.ended

        # an admin takes it over: the other client's console ends, this one links
        spice = Spice(api, new_session(client, ids['vm1'], force=True)['session'])
        spice.link_main()
        assert console_posts(fake)[-1].json == {'type': 'vga', 'force': True}
        assert wait_until(lambda: theirs.ended) and theirs.op.status == 'Cancelled'
        assert _audit_rows(db, 'vm.console')[-1][1] == f"SPICE console opened: qemu/{ids['vm1']} (taken over) [lab]"
        spice.leave()
        assert spice.join()
    finally:
        cli_ws.close()
        cli.close()


def test_the_manager_refuses_force_for_anyone_but_an_admin_and_no_caller_at_all(env, fake):
    from pegaprox.core.incus_policy import CONFINED, USER
    api, mgr, ids, client = env
    fake.clear_calls()
    for kind in (USER, CONFINED):
        err = mgr.spice_check(ids['vm1'], caller=Caller(kind, 'u', CID), force=True)
        assert err['http_status'] == 403 and err['code'] == 'INCUS_ADMIN_ONLY'
        console, err = mgr.open_spice(ids['vm1'], caller=Caller(kind, 'u', CID), force=True)
        assert console is None and err['http_status'] == 403 and err['code'] == 'INCUS_ADMIN_ONLY'
    for caller in (None, 'admin', Caller(ADMIN, 'root', 'inc0other')):
        console, err = mgr.open_spice(ids['vm1'], caller=caller)
        assert console is None and err['http_status'] == 403 and err['code'] == 'INCUS_NO_CALLER'
    assert fake.calls == []


def test_a_control_socket_that_does_not_connect_ends_its_operation_and_frees_the_console(env, fake, monkeypatch):
    """Incus holds the console lock of the VM (the text console's as well) until the vga
    operation ends, 10 s after a control socket that did not come. Ended at once, the next
    click opens the console, without force."""
    from pegaprox.core.incus_client import IncusError
    api, mgr, ids, client = env
    real = mgr._client.open_operation_socket

    def refused(op_id, secret, timeout=None):
        raise IncusError('The websocket handshake did not complete', code='INCUS_TLS')
    monkeypatch.setattr(mgr._client, 'open_operation_socket', refused)
    root = Caller(ADMIN, 'root', CID)
    fake.clear_calls()
    console, err = mgr.open_spice(ids['vm1'], caller=root)
    assert console is None and err['http_status'] == 502, err
    session = vga_session(fake)
    assert wait_until(lambda: session.ended), 'the operation still holds the console'
    assert [(c.method, c.path) for c in fake.calls if c.method == 'DELETE'] == \
        [('DELETE', f'/1.0/operations/{session.op.id}')]
    monkeypatch.setattr(mgr._client, 'open_operation_socket', real)
    console, err = mgr.open_spice(ids['vm1'], caller=root)
    assert err is None, err
    console.close()
    assert [b.get('force') for b in (c.json for c in console_posts(fake))] == [None, None]


def test_no_spice_on_the_host_closes_the_main_channel_and_says_so(env, fake):
    api, mgr, ids, client = env
    fake.spice_supported = False
    spice = Spice(api, new_session(client, ids['vm1'])['session'])
    spice.main.put(fws.spice_link(1))
    assert spice.join()
    assert spice.main.closed == (1011, spice_api.NO_SPICE.format(vmid=ids['vm1']))
    assert fake.vga_refusals == ['SPICE is not supported by the host']
    assert vga_session(fake).ended and nothing_held()


def test_a_refusal_of_the_lease_closes_the_main_channel_to_try_again(env, fake, monkeypatch):
    api, mgr, ids, client = env
    sid = new_session(client, ids['vm1'])['session']

    def no_lease(*a, **kw):
        raise ha.NoLease('this instance holds no lease')
    monkeypatch.setattr(mgr._client, 'post', no_lease)
    spice = Spice(api, sid)
    spice.main.put(fws.spice_link(1))
    assert spice.join()
    assert spice.main.closed[0] == 1013 and 'no lease' in spice.main.closed[1]
    assert nothing_held()


def test_a_standby_that_serves_no_users_opens_no_session(env, fake, monkeypatch):
    api, mgr, ids, client = env
    monkeypatch.setattr(ha, 'consoles_here', lambda: False)
    fake.clear_calls()
    r = client.post(session_path(ids['vm1']), json={})
    assert r.status_code == 409 and r.get_json()['code'] == 'HA_STANDBY'
    assert fake.calls == [] and spice_api.sessions_open() == 0
    console, err = mgr.open_spice(ids['vm1'], caller=Caller(ADMIN, 'root', CID))
    assert console is None and err['http_status'] == 503 and fake.calls == []


# -- the gate and the other clusters ---------------------------------------------------------

def test_the_gate_refuses_both_routes_until_they_are_listed(env, fake, monkeypatch):
    from test_incus_route_gate import _UPGRADE
    api, mgr, ids, client = env
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS - {OPEN, SOCKET})
    fake.clear_calls()
    r = client.post(session_path(ids['vm1']), json={})
    assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS'
    r = client.get(socket_path('x' * 43), headers=dict(_UPGRADE))
    assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS'
    assert fake.calls == [] and spice_api.sessions_open() == 0


def test_a_cluster_of_proxmox_ve_gets_no_spice_session_and_is_not_asked(api, seed, spice_state):
    root = api.as_user(seed.user('root', role='admin'))
    pve = api.set_manager('pve1', api.make_fake_manager('pve1', cluster_type='proxmox'))
    r = root.post(session_path(100, 'pve1'), json={})
    assert r.status_code == 400 and r.get_json()['code'] == 'ONLY_ON_INCUS'
    assert pve.method_calls == [] and spice_api.sessions_open() == 0


# -- the handshake ---------------------------------------------------------------------------

def _handshake(api, path, protocols):
    """The real flask-sock route behind `path`, upgraded over a socketpair: (its endpoint,
    the answer of simple-websocket's handshake). The route then refuses the socket (no such
    session, no such cluster), which is all the handshake needs."""
    import socket
    from test_incus_route_gate import _UPGRADE
    ours, theirs = socket.socketpair()
    headers = dict(_UPGRADE)
    if protocols:
        headers['Sec-WebSocket-Protocol'] = protocols
    try:
        endpoint, args = api.app.url_map.bind('localhost').match(path, websocket=True)
        with api.app.test_request_context(path, headers=headers, environ_base={'werkzeug.socket': ours}):
            api.app.view_functions[endpoint](**args)
        theirs.settimeout(5)
        head = b''
        while b'\r\n\r\n' not in head:
            chunk = theirs.recv(4096)
            if not chunk:
                break
            head += chunk
    finally:
        ours.close()
        theirs.close()
    return endpoint, head.decode('latin-1')


def test_the_spice_socket_answers_the_subprotocol_binary_and_no_other_socket_does(env):
    api, mgr, ids, client = env
    endpoint, head = _handshake(api, socket_path('x' * 43), 'binary')
    assert endpoint == SOCKET and head.startswith('HTTP/1.1 101')
    assert 'sec-websocket-protocol: binary' in head.lower()
    # the VNC socket of a guest of Proxmox VE asked the same: no subprotocol, as before
    endpoint, head = _handshake(api, '/api/clusters/pve1/vms/pve1/qemu/100/vncwebsocket', 'binary')
    assert endpoint == '__flask_sock.vnc_websocket_proxy' and head.startswith('HTTP/1.1 101')
    assert 'sec-websocket-protocol' not in head.lower()
    # and the options of every socket are those of api/__init__.py
    opts = api.app.config['SOCK_SERVER_OPTIONS']
    assert opts['ping_interval'] == 40 and opts['max_message_size'] == 1 << 20 and opts['receive_bytes'] == 65536
