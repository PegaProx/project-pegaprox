"""No secret of the vga console of an Incus VM leaves the manager: not to a page (its bytes,
its close reasons, the answer of the session), not to a log line (the manager's own log
included), not to the audit, not to a task row, not to an error, whatever Incus answers.

The secrets are the fds of the operation ("0" and "control"), in the 202 of its POST only;
the fake keeps every one it handed out in issued_secrets and, as a careless server would,
leaves them in the operation list and its events too, and its refusals of a socket echo
them. The page's address holds the session id of PegaProx and nothing else: spice-html5
prints it on errors. The S0 result: both secrets and any URL with ?secret= stay inside.

MK Dec 2026 (#542)
"""
import json
import logging
import re

import _incus_fake_ws as fws
from _incus_spice_env import (CID, Spice, env, fake, held, new_session, socket_path, spice_state,  # noqa: F401
                              vga_session)
from pegaprox.api import incus_spice_api as spice_api


class _Lines(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lines = []

    def emit(self, record):
        try:
            self.lines.append(record.getMessage())
        except Exception:
            self.lines.append(str(record.msg))


def _leaky(fake, real):
    """ws_serve of the fake whose refusal of every operation socket echoes its secret."""
    def serve(handler, call):
        if '/operations/' not in call.path:
            return real(handler, call)
        secret = call.query.get('secret')
        status, headers, out = fws._error(403, f'secret {secret} refused, wss://x/1.0/operations/y?secret={secret}')
        handler._write(status, headers, out)
    return serve


def test_no_secret_of_the_vga_console_reaches_a_page_a_log_the_audit_or_a_task(env, fake, db, monkeypatch):
    api, mgr, ids, client = env
    fake.leak_op_secrets = True
    lines = _Lines()
    root = logging.getLogger()
    old_level = root.level
    root.addHandler(lines)
    root.setLevel(logging.DEBUG)
    mgr.logger.addHandler(lines)
    pages, answers, consoles = [], [], []
    try:
        # a whole session, bytes both ways
        fake.spice_handler = lambda ch, t, p: fws.spice_message(300, b'frame') if ch.name == 'display' else None
        got = new_session(client, ids['vm1'])
        answers.append(got)
        spice = Spice(api, got['session'])
        spice.link_main()
        linked = spice.link_listed()
        linked[0].put(fws.spice_message(101, b'hello'))
        consoles.append(repr(vga_session(fake)))
        session = spice_api._sessions[got['session']]
        consoles += [repr(session), repr(session.console)]

        # a channel Incus refuses with an answer that echoes its secret
        real = fake.ws_serve
        monkeypatch.setattr(fake, 'ws_serve', _leaky(fake, real))
        refused = spice.open(2, 1)
        refused.wait_closed()
        monkeypatch.setattr(fake, 'ws_serve', real)
        spice.leave()
        assert spice.join()
        pages += spice.pages
        assert refused.closed == (1011, 'Incus did not open the channel')

        # and a console whose control socket Incus refuses that way
        monkeypatch.setattr(fake, 'ws_serve', _leaky(fake, real))
        got = new_session(client, ids['vm1'])
        answers.append(got)
        second = Spice(api, got['session'])
        second.main.put(fws.spice_link(1))
        assert second.join()
        monkeypatch.setattr(fake, 'ws_serve', real)
        pages += second.pages
        assert second.main.closed[0] == 1011 and 'refused' in second.main.closed[1]

        # the operation list, with the fds a careless server leaves in it
        assert mgr.refresh_cache(force=True)
        tasks = json.dumps(mgr.get_tasks(limit=500), default=str)
    finally:
        root.removeHandler(lines)
        root.setLevel(old_level)
        mgr.logger.removeHandler(lines)

    secrets = list(fake.issued_secrets)
    assert len(secrets) >= 4, 'both sessions handed out their fds'
    said = json.dumps([p.closed for p in pages]) + json.dumps([p.texts for p in pages]) + json.dumps(answers)
    sent = b''.join(bytes(p.got) for p in pages)
    audit = json.dumps([dict(r) for r in db.conn.execute('SELECT * FROM audit_log').fetchall()], default=str)
    logged = '\n'.join(lines.lines)
    # what was looked at is really there
    assert b'frame' in sent and 'refused' in said and 'Showing console' in tasks
    assert 'SPICE console of qemu/' in logged and 'did not open' in logged and 'SPICE console opened' in audit
    for where, text in (('page', said), ('log', logged), ('audit', audit), ('tasks', tasks),
                        ('repr', '\n'.join(consoles))):
        leaked = [s for s in secrets if s in text]
        assert not leaked, f'a secret of the operation is in the {where}'
        assert not re.search(r'secret=(?!\*\*\*)\w', text), f'a URL with its secret is in the {where}'
    assert not [s for s in secrets if s.encode() in sent], 'a secret went to a page in its bytes'


def test_the_address_of_the_page_holds_the_session_id_and_nothing_else(env, fake):
    api, mgr, ids, client = env
    got = new_session(client, ids['vm1'])
    sid = got['session']
    assert got['path'] == socket_path(sid) == f'/api/clusters/{CID}/incus/spice/{sid}/ws'
    assert re.fullmatch(r'[A-Za-z0-9_-]{43}', sid), sid           # 32 random bytes
    assert set(got) == {'success', 'session', 'path', 'expires_in', 'channels'}
    spice = Spice(api, sid)
    spice.link_main()
    assert sid not in fake.issued_secrets and not any(s in json.dumps(got) for s in fake.issued_secrets)
    console = spice_api._sessions[sid].console
    spice.leave()
    assert spice.join()
    # the secret of fd 0 goes with the console
    assert console._secret is None and console.ended


def test_the_audit_says_the_guest_and_a_take_over_only(env, fake, db):
    api, mgr, ids, client = env
    spice = Spice(api, new_session(client, ids['vm1'])['session'])
    spice.link_main()
    spice.leave()
    assert spice.join()
    rows = db.conn.execute("SELECT action, details FROM audit_log WHERE action = 'vm.console' ORDER BY id").fetchall()
    assert [(r['action'], r['details']) for r in rows] == [('vm.console', f"SPICE console opened: qemu/{ids['vm1']} [lab]")]
