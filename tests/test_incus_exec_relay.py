"""The exec shell of an Incus guest (mode=shell of the terminal route): a root login shell
(`su -l`) inside the guest, for a caller who holds vm.exec on it.

vm.exec is admin only (D3): it comes with the admin role, and to anyone else only through a
VM ACL row that lists it. A row that inherits the role does not carry it, nor does the role
of an API token that lacks it, and the re-check of an open console hangs up a shell whose
vm.exec went. The request goes out interactive with wait-for-websocket only; closing it
closes the control socket first, and Incus kills the shell (what it put in the background
stays, lab 7.0.2). A VM without its agent says so.

MK Dec 2026 (#542)
"""
import pytest

from _incus_term_env import (CID, Page, env, fake, held, posts, refusal, run_page,  # noqa: F401
                             token, wait_until)
from pegaprox.api import incus_console_api as relay_mod
from pegaprox.api import vms
from pegaprox.core import incus_console
from pegaprox.utils import rbac


def _shell_of(fake, name):
    return next(s for s in reversed(fake.sessions) if s.kind == 'exec' and s.inst['name'] == name)


def _audit_rows(db, action):
    rows = db.conn.execute('SELECT details FROM audit_log WHERE action = ? ORDER BY id', (action,)).fetchall()
    return [r['details'] for r in rows]


def _leave_after(needle):
    def script(p):
        p.wait_for(needle)
        p.leave()
    return script


def test_the_shell_of_an_admin_is_a_login_shell_and_ends_with_exit(env, fake, db):
    api, mgr, ids = env

    def script(p):
        p.wait_for('root@web1:~# ')
        p.resize(100, 30)
        p.type('stty size\r')
        p.wait_for('30 100\r\n')
        p.type('exit\r')
        p.wait_closed()
    page = run_page(api, Page(), ids['web1'], token=token('root'), mode='shell', script=script)
    (call,) = posts(fake, 'exec')
    # interactive with its websockets, nothing recorded, as root, no other command
    assert call.json == {'command': ['su', '-l'], 'interactive': True, 'wait-for-websocket': True,
                         'width': 80, 'height': 24, 'environment': {'TERM': 'xterm-256color'}}
    assert page.sent[0] == '{"status":"connected"}'
    assert page.closed == (1000, 'The shell ended (exit 0)')
    assert _shell_of(fake, 'web1').resizes == [(100, 30)]
    assert _audit_rows(db, 'vm.exec') == [f"Shell opened: lxc/{ids['web1']} [lab]"]
    assert relay_mod.relays_open() == 0


def test_a_page_that_goes_away_leaves_no_shell_running(env, fake):
    """Control first, as the incus client does it: Incus kills the command when its control
    socket closes (SIGKILL, return 137 in the lab once both sockets are closed). The fake
    answers a data socket closed first with a hangup (129) the shell could ignore."""
    api, mgr, ids = env
    run_page(api, Page(), ids['web1'], token=token('root'), mode='shell', script=_leave_after('# '))
    s = _shell_of(fake, 'web1')
    assert wait_until(lambda: s.ended)
    assert s.op.metadata.get('return') == 137, s.op.metadata.get('return')


def test_a_vm_with_its_agent_opens_a_shell(env, fake):
    api, mgr, ids = env
    page = run_page(api, Page(), ids['vm1'], vm_type='qemu', token=token('root'), mode='shell',
                    script=_leave_after('root@vm1:~# '))
    assert page.frames()[0] == {'status': 'connected'}


def test_a_vm_without_its_agent_says_so(env, fake):
    api, mgr, ids = env
    page = run_page(api, Page(), ids['iso1'], vm_type='qemu', token=token('root'), mode='shell',
                    script=lambda p: p.wait_closed())
    assert page.frames()[-1] == {'status': 'error', 'message': "VM agent isn't currently running"}
    assert page.closed[0] == 1011 and relay_mod.relays_open() == 0


def test_the_shell_of_a_stopped_guest_is_refused_before_anything_goes_out(env, fake):
    api, mgr, ids = env
    said, _ = refusal(run_page(api, Page(), ids['off1'], token=token('root'), mode='shell'))
    assert said == f"CT {ids['off1']} is not running" and not posts(fake, 'exec')


# -- who may open one ------------------------------------------------------------------------

def _as(seed, ids, who):
    """(ws token, whether the console mode opens) for each kind of caller."""
    vmid = ids['web1']
    if who == 'admin':
        return token('root'), True
    if who == 'user-role':
        seed.user('uma', role='user')
        return token('uma', 'user'), True
    if who == 'viewer':
        seed.user('vic', role='viewer')
        return token('vic', 'viewer'), True
    # the rows below name an account of another tenant: it reaches the cluster by them alone
    seed.tenant('t-else', clusters=['pve-else'])
    seed.user('alice', role='user', tenant_id='t-else')
    console = True
    if who == 'row-inherits':
        seed.vm_acl(CID, vmid, ['alice'], inherit_role=True)
    elif who == 'row-lists-it':
        seed.vm_acl(CID, vmid, ['alice'], inherit_role=False, permissions=['vm.view', 'vm.console', 'vm.exec'])
    elif who == 'row-without-console':
        seed.vm_acl(CID, vmid, ['alice'], inherit_role=False, permissions=['vm.view', 'vm.exec'])
        console = False
    rbac.invalidate_vm_acls_cache()
    return token('alice', 'user'), console


@pytest.mark.parametrize('who, shell', [
    ('admin', True),
    ('user-role', False),
    ('viewer', False),
    ('row-inherits', False),
    ('row-lists-it', True),
    # the route asks vm.console of every terminal first
    ('row-without-console', False),
])
def test_who_may_open_a_shell(env, fake, seed, who, shell):
    api, mgr, ids = env
    tok, console = _as(seed, ids, who)
    page = run_page(api, Page(), ids['web1'], token=tok, mode='shell', script=_leave_after('# ') if shell else None)
    if shell:
        assert page.frames()[0] == {'status': 'connected'} and len(posts(fake, 'exec')) == 1
    else:
        assert refusal(page)[0] == 'Permission denied' and not posts(fake, 'exec')
    # the console of the same guest asks vm.console only
    tok, _ = _as(seed, ids, who)
    page = run_page(api, Page(), ids['web1'], token=tok, script=_leave_after('login: ') if console else None)
    assert (page.frames()[0] == {'status': 'connected'}) is console, page.sent


def test_the_role_of_an_api_token_caps_the_shell_of_an_admin(env, fake):
    """#1116 - a ws token minted by an API token acts under the token's role."""
    api, mgr, ids = env
    page = run_page(api, Page(), ids['web1'], token=token('root', 'user', api_token=True), mode='shell')
    assert refusal(page)[0] == 'Permission denied' and not posts(fake, 'exec')


# -- the re-check ----------------------------------------------------------------------------

def test_a_shell_whose_vm_exec_went_is_hung_up_at_the_next_check(env, fake, seed, monkeypatch):
    """vm.console stays: the console of the guest would still open, the shell may not."""
    api, mgr, ids = env
    monkeypatch.setattr(vms, 'CONSOLE_REAUTHZ_INTERVAL', 0.3)
    seed.tenant('t-else', clusters=['pve-else'])
    seed.user('alice', role='user', tenant_id='t-else')
    seed.vm_acl(CID, ids['web1'], ['alice'], inherit_role=False, permissions=['vm.view', 'vm.console', 'vm.exec'])
    rbac.invalidate_vm_acls_cache()

    def script(p):
        p.wait_for('root@web1:~# ')
        seed.vm_acl(CID, ids['web1'], ['alice'], inherit_role=False, permissions=['vm.view', 'vm.console'])
        rbac.invalidate_vm_acls_cache()
        p.wait_closed(5)
    page = run_page(api, Page(), ids['web1'], token=token('alice', 'user'), mode='shell', script=script)
    assert page.frames()[-1] == {'status': 'error', 'message': 'Permission denied'}
    s = _shell_of(fake, 'web1')
    # the shell in the guest went with it
    assert wait_until(lambda: s.ended, 3) and s.op.metadata.get('return') == 137
    assert relay_mod.relays_open() == 0


def test_the_session_hands_out_no_secret(env, fake):
    from pegaprox.core.incus_policy import ADMIN, Caller
    api, mgr, ids = env
    session, err = mgr.open_terminal(ids['web1'], 'lxc', incus_console.EXEC, caller=Caller(ADMIN, 'root', CID))
    try:
        assert err is None
        kept = repr(session) + repr(vars(session))
        assert fake.issued_secrets and not any(s in kept for s in fake.issued_secrets)
    finally:
        session.close()
