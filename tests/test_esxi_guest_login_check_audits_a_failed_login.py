"""A Windows login check in an ESXi guest that failed is in the audit log.

POST /api/vmware/<id>/vms/<vm_id>/guest-login tries one login in the guest per call. It was
rate limited in memory and audited nothing, so it answered "is this the password" for every
guest the caller could migrate with no trace. Each check that tried the login and failed is
audited now with the caller, the guest and the account name tried; the password and the rest
of the body are never in it. The rate limits stay as they were.
"""
import pytest

from test_esxi_mapping_verify import route  # noqa: F401 (fixture)
from test_v2p_winprep_api import PW, _Sess, _windows_guest, fresh_login_limit  # noqa: F401 (fixture)

URL = '/api/vmware/vw1/vms/vm-42/guest-login'
EXTRA = 'Extra-Body-Value-7f3a'


@pytest.fixture
def audits(route, monkeypatch):  # noqa: F811
    got = []
    monkeypatch.setattr(route.module, 'log_audit', lambda *a, **k: got.append((a, k)))
    return got


@pytest.fixture
def guest(route, monkeypatch):  # noqa: F811
    import pegaprox.core.esxi_guestops as go
    _Sess.calls, _Sess.refuse = [], True
    monkeypatch.setattr(go, 'GuestSession', _Sess)
    route.esxi.guest_state = _windows_guest
    return _Sess


def _said(entry):
    """Everything an audit call was handed, as one text"""
    args, kwargs = entry
    return ' '.join(str(x) for x in list(args) + list(kwargs.values()))


def test_a_refused_login_is_audited_with_caller_guest_and_account(route, audits, guest):
    r = route.admin.post(URL, json={'guest_user': 'CORP\\backup', 'guest_password': PW, 'note': EXTRA})
    assert r.status_code == 200 and r.get_json()['ok'] is False
    assert len(guest.calls) == 1, 'the login was tried in the guest'
    failed = [e for e in audits if e[0][1] == 'vmware.guest_login.failed']
    assert len(failed) == 1, audits
    (user, _action, details), _kw = failed[0]
    assert user == 'root'
    assert 'vm-42' in details and 'CORP\\backup' in details
    # never the password, nothing else of the body
    for entry in audits:
        said = _said(entry)
        assert PW not in said and EXTRA not in said


def test_every_failed_check_is_audited_and_the_limits_stay(route, audits, guest):
    body = {'guest_user': 'Administrator', 'guest_password': PW}
    codes = [route.admin.post(URL, json=body).status_code for _ in range(6)]
    assert codes == [200] * 5 + [429]
    assert len(guest.calls) == 5
    failed = [e for e in audits if e[0][1] == 'vmware.guest_login.failed']
    assert len(failed) == 5
    assert all(PW not in _said(e) for e in audits)


def test_a_login_that_works_leaves_no_failure(route, audits, guest):
    guest.refuse = False
    r = route.admin.post(URL, json={'guest_user': 'Administrator', 'guest_password': PW})
    assert r.get_json()['ok'] is True
    assert not [e for e in audits if e[0][1] == 'vmware.guest_login.failed']
    assert all(PW not in _said(e) for e in audits)


def test_the_session_is_closed_even_when_the_audit_fails(route, monkeypatch, guest):
    closed = []
    monkeypatch.setattr(guest, 'close', lambda self: closed.append(True))

    def broken(*a, **k):
        raise RuntimeError('audit store gone')
    monkeypatch.setattr(route.module, 'log_audit', broken)
    try:
        route.admin.post(URL, json={'guest_user': 'Administrator', 'guest_password': PW})
    except RuntimeError:
        pass
    assert closed == [True], 'the guest session stayed open'
