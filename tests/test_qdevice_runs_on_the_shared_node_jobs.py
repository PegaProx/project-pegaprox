"""The QDevice setup runs on the shared node commands and jobs (core/nodejobs.py) and the
shared consent of api/plan_consent.py, under the names it always had.
MK Nov 2026
"""
import ast
import os

import pytest
from flask import Flask

from pegaprox.api import plan_consent
from pegaprox.core import nodejobs, qnetd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(autouse=True)
def _clean():
    qnetd.reset_for_tests()
    yield
    qnetd.reset_for_tests()


def test_the_old_names_are_the_shared_ones():
    assert qnetd.NodeShell is nodejobs.NodeShell and qnetd.NodeError is nodejobs.NodeError
    assert qnetd.Busy is nodejobs.Busy and qnetd._StepFailed is nodejobs.StepFailed
    assert qnetd._exec_bounded is nodejobs.exec_bounded and qnetd._all_ok is nodejobs.all_ok
    assert qnetd.DIGEST_RE is nodejobs.DIGEST_RE and qnetd.JOB_ID_RE is nodejobs.JOB_ID_RE
    assert qnetd.FANOUT == 8 and qnetd.NODE_TIMEOUT == 60
    assert qnetd._lock is qnetd._board.lock and isinstance(qnetd.Job('setup', None, ['c1'], 'a', ''), nodejobs.Job)


def test_a_stand_in_for_the_shell_of_qnetd_is_the_one_that_opens(monkeypatch):
    class Fake:
        def __init__(self, mgr, node):
            self.node = node

        def close(self):
            pass
    monkeypatch.setattr(qnetd, 'NodeShell', Fake)
    shells, errors = qnetd._open_shells(object(), ['pve1', 'pve2'])
    assert errors == {} and all(isinstance(s, Fake) for s in shells.values())

    def refuse(mgr, node):
        raise qnetd.NodeError(f'node {node}: unknown')
    monkeypatch.setattr(qnetd, '_open_shell', refuse)
    assert qnetd._open_shells(object(), ['pve1']) == ({}, {'pve1': 'node pve1: unknown'})


def test_a_qdevice_job_claims_its_qnetd_host_and_clusters_as_before():
    a = qnetd.register(qnetd.Job('bulk', 'aaaaaaaaaaaa', ['c1', 'c2'], 'admin', ''))
    with pytest.raises(qnetd.Busy, match='^Another QDevice job runs against this QNetd host$'):
        qnetd.register(qnetd.Job('setup', 'aaaaaaaaaaaa', ['c3'], 'admin', ''))
    with pytest.raises(qnetd.Busy, match='^Another QDevice job runs on cluster c2$'):
        qnetd.register(qnetd.Job('remove', 'bbbbbbbbbbbb', ['c2'], 'admin', ''))
    # a removal does not claim the QNetd host
    r = qnetd.register(qnetd.Job('remove', 'aaaaaaaaaaaa', ['c4'], 'admin', ''))
    assert qnetd.busy_with('c4') == f'remove job {r.id}' and qnetd.busy_with(qnetd_id='aaaaaaaaaaaa') == \
        f'bulk job {a.id}'
    view = a.view()
    assert set(view) == {'id', 'kind', 'qnetd_id', 'cluster_ids', 'user', 'state', 'error', 'created_at',
                         'finished_at', 'clusters', 'steps'}
    assert view['clusters']['c1']['state'] == 'waiting' and qnetd.get_job(a.id) is a


def test_the_shared_module_leans_on_no_feature_and_no_route():
    tree = ast.parse(open(os.path.join(ROOT, 'pegaprox', 'core', 'nodejobs.py'), encoding='utf-8').read())
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            names.add(node.module or '')
            names |= {f'{node.module}.{a.name}' for a in node.names}
    assert not [n for n in names if n.startswith('pegaprox.api') or 'qnetd' in n or 'qdevice' in n], names


# --- the consent of a route -------------------------------------------------------------------

D = 'ab' * 32


@pytest.mark.parametrize('consent,got', [
    ({'accepted': True, 'digest': D}, D),
    ({'accepted': 'true', 'digest': D}, None),
    ({'accepted': 1, 'digest': D}, None),
    ({'digest': D}, None),
    ({'accepted': True}, None),
    ({'accepted': True, 'digest': D.upper()}, None),
    ({'accepted': True, 'digest': D[:-1]}, None),
    ({'accepted': True, 'digest': D + '\n'}, None),
    ({'accepted': True, 'digest': ['x']}, None),
    (D, None),
    (None, None),
])
def test_only_an_accepted_digest_is_a_consent(consent, got):
    assert plan_consent.agreed_digest(consent) == got


def test_a_standby_refuses_and_a_refused_consent_says_why(monkeypatch):
    from pegaprox.core import ha
    app = Flask(__name__)
    with app.app_context():
        monkeypatch.setattr(ha, 'is_standby', lambda: False)
        assert plan_consent.standby_refusal('not here') is None
        monkeypatch.setattr(ha, 'is_standby', lambda: True)
        body, code = plan_consent.standby_refusal('not here')
        assert code == 503 and body.get_json() == {'error': 'not here'}
        body, code = plan_consent.consent_refusal('agree first', 'c1')
        assert code == 400 and body.get_json() == {'error': 'agree first', 'code': 'consent_required',
                                                    'cluster_id': 'c1'}
        body, _code = plan_consent.consent_refusal('agree first')
        assert 'cluster_id' not in body.get_json()
