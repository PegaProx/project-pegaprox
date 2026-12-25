"""No secret of a console or exec operation leaves the manager: not to the page, not to a
log line (the manager's own log included), not to the audit, not to a task row, not to an
error, whatever Incus answers.

The secrets are the fds of the operation, in the 202 of its request only (the fake keeps
every one it handed out in issued_secrets). Here the fake leaks them as a careless server
would, in the operation list and its events too, and its refusals of a socket echo them.
The audit says the mode and the guest, nothing else.

MK Dec 2026 (#542)
"""
import json
import logging

import _incus_fake_ws as fws
from _incus_env import trusted_identity
from _incus_term_env import (CID, Page, env, fake, held, run_page,  # noqa: F401
                             session_of, token, wait_until)
from pegaprox.core.incus_client import IncusClient, instance_path
from pegaprox.core.incus_policy import ADMIN, Caller


class _Lines(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lines = []

    def emit(self, record):
        try:
            self.lines.append(record.getMessage())
        except Exception:
            self.lines.append(str(record.msg))


def _leave_after(needle):
    def script(p):
        p.wait_for(needle)
        p.leave()
    return script


def test_no_secret_of_a_terminal_reaches_a_page_a_log_the_audit_or_a_task(env, fake, db, monkeypatch):
    api, mgr, ids = env
    fake.leak_op_secrets = True
    lines = _Lines()
    root = logging.getLogger()
    old_level = root.level
    root.addHandler(lines)
    root.setLevel(logging.DEBUG)
    mgr.logger.addHandler(lines)
    pages, errors = [], []
    try:
        # a console with input and a window
        def console(p):
            p.wait_for('login: ')
            p.resize(100, 30)
            p.type('hostname\r')
            p.wait_for('web1\r\n')
            p.leave()
        pages.append(run_page(api, Page(), ids['web1'], token=token('root'), script=console))

        # a shell that ends, and one on a VM without its agent
        def shell(p):
            p.wait_for('# ')
            p.type('exit\r')
            p.wait_closed()
        pages.append(run_page(api, Page(), ids['web1'], token=token('root'), mode='shell', script=shell))
        pages.append(run_page(api, Page(), ids['iso1'], vm_type='qemu', token=token('root'), mode='shell',
                              script=lambda p: p.wait_closed()))

        # a console another client holds
        ident = trusted_identity(fake, name='cli')
        cli = IncusClient(fake.host, fake.port, ident['client_cert_pem'], ident['client_key_pem'], fake.cert_pem)
        r = cli.post(instance_path('web1', 'console'), {'type': 'console'})
        cli_ws = cli.open_operation_socket(r.operation, r.metadata['metadata']['fds']['0'])
        assert wait_until(lambda: session_of(fake, 'console').started)
        pages.append(run_page(api, Page(), ids['web1'], token=token('root')))
        cli_ws.close()
        cli.close()

        # a socket refused with an answer that echoes its secret
        real = fake.ws_serve

        def leaky(handler, call):
            if '/operations/' not in call.path:
                return real(handler, call)
            secret = call.query.get('secret')
            status, headers, out = fws._error(403, f'secret {secret} refused, ?secret={secret}')
            handler._write(status, headers, out)
        monkeypatch.setattr(fake, 'ws_serve', leaky)
        pages.append(run_page(api, Page(), ids['vm1'], vm_type='qemu', token=token('root')))
        session, err = mgr.open_terminal(ids['vm1'], 'qemu', 'exec', caller=Caller(ADMIN, 'root', CID))
        assert session is None
        errors.append(err)
        monkeypatch.setattr(fake, 'ws_serve', real)

        # the operation list, with the fds a careless server leaves in it
        assert mgr.refresh_cache(force=True)
        tasks = json.dumps(mgr.get_tasks(limit=500), default=str)
    finally:
        root.removeHandler(lines)
        root.setLevel(old_level)
        mgr.logger.removeHandler(lines)

    secrets = list(fake.issued_secrets)
    assert len(secrets) >= 12, 'every session above handed out its fds'
    said = json.dumps([p.sent for p in pages]) + json.dumps([p.closed for p in pages])
    audit = json.dumps([dict(r) for r in db.conn.execute('SELECT * FROM audit_log').fetchall()], default=str)
    logged = '\n'.join(lines.lines)
    # what was looked at is really there
    assert 'web1 login: ' in said and "VM agent isn't currently running" in said and 'refused' in said
    assert 'Console of lxc/' in logged and 'vm.exec' in audit and 'Showing console' in tasks
    for where, text in (('page', said), ('log', logged), ('audit', audit), ('tasks', tasks),
                        ('errors', json.dumps(errors))):
        leaked = [s for s in secrets if s in text]
        assert not leaked, f'a secret of an operation is in the {where}'


def test_the_audit_says_the_mode_and_the_guest_only(env, fake, db):
    api, mgr, ids = env
    run_page(api, Page(), ids['web1'], token=token('root'), script=_leave_after('login: '))
    run_page(api, Page(), ids['web1'], token=token('root'), mode='shell', script=_leave_after('# '))
    rows = db.conn.execute("SELECT action, details FROM audit_log WHERE action IN ('vm.terminal', 'vm.exec') "
                           "ORDER BY id").fetchall()
    assert [(r['action'], r['details']) for r in rows] == [
        ('vm.terminal', f"Console opened: lxc/{ids['web1']} [lab]"),
        ('vm.exec', f"Shell opened: lxc/{ids['web1']} [lab]")]
