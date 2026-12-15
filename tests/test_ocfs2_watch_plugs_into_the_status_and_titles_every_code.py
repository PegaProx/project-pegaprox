"""core/ocfs2_watch.py as a part of the status look (ocfs2_eval._ITEM_MODULES).

  * it is listed, and every code it makes has a fixed text: a code that can be critical or a
    warning one the alert rule counts, a note one it never does; no text names a WWID, a
    path or a placeholder, and none takes a code of the status itself
  * through a real look of a managed domain: a healthy domain stays ok, the view lands under
    its key, what it carries comes back with the next look, and a caller without
    cluster.admin sees no address, lock name or LUN

MK Dec 2026
"""
import ast
import os
import re

import pytest

import _ocfs2_node as N
from _ocfs2_pve import CID, Logins, Pve, health_answers, seed_domain
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_eval as E, ocfs2_state
from pegaprox.core import ocfs2_watch as W
from pegaprox.globals import cluster_managers

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _made():
    """{code: {severities}} of every item(...) call in the module; None for a severity that
    is worked out when it runs"""
    with open(os.path.join(ROOT, 'pegaprox', 'core', 'ocfs2_watch.py'), encoding='utf-8') as fh:
        tree = ast.parse(fh.read())
    out = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, 'attr', None) == 'item' and node.args:
            code, sev = node.args[0], node.args[1]
            if isinstance(code, ast.Constant):
                out.setdefault(code.value, set()).add(sev.value if isinstance(sev, ast.Constant) else None)
            else:
                # the kernel line kinds: their codes come from the table
                assert isinstance(code, ast.Name)
    for _kind, code, gravity, _w, _m in W.KMSG_WATCH:
        out.setdefault(code, set()).update({None})
    return out


def test_it_is_a_part_of_every_look():
    assert 'pegaprox.core.ocfs2_watch' in E._ITEM_MODULES
    assert dict(E.item_modules())['ocfs2_watch'] is W


def test_every_code_has_its_text_and_only_notes_stay_out_of_the_alerts():
    made = _made()
    alerting = {c for c, sevs in made.items() if sevs & {'critical', 'warning', None}}
    notes = set(made) - alerting
    assert alerting == set(W.TITLES), sorted(alerting ^ set(W.TITLES))
    assert notes == set(W.INFO_TITLES), sorted(notes ^ set(W.INFO_TITLES))
    assert not (set(W.TITLES) | set(W.INFO_TITLES)) & (set(H.TITLES) | set(H.INFO_TITLES))
    for t in list(W.TITLES.values()) + list(W.INFO_TITLES.values()):
        assert not re.search(r'[0-9a-f]{16}|/mnt|/dev|\{', t), t
    assert set(W.TITLES) <= set(H.ALERT_CODES) and not set(W.INFO_TITLES) & set(H.ALERT_CODES)
    assert H.title('heartbeat_fence_risk') == 'a node is close to fencing itself'


@pytest.fixture
def env(db, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_opener', Logins(health_answers(pve='9.2.25', fw=N.cluster_fw())))
    seed_domain()
    cluster_managers[CID] = Pve().manager()
    yield cluster_managers[CID]
    cluster_managers.pop(CID, None)


def _look_once(mgr):
    d = ocfs2_state.list_domains(CID)[0]
    H._look(H._managed_target(d), H._Seen(CID, mgr))
    return H._cache[(CID, N.CLUSTER)]


def test_a_look_carries_the_view_and_what_it_keeps(env):
    entry = _look_once(env)
    view = entry['views']['ocfs2_watch']
    assert set(view) == {'heartbeat', 'locks', 'latency', 'network', 'kernels'}
    assert set(entry['carry']['ocfs2_watch']) == {'locks', 'dmstat'}
    assert not [u for u in entry['unknown'] if u['what'] == 'ocfs2_watch']
    assert entry['state'] == 'ok', [(i['code'], i['message']) for i in entry['items'] if i['severity'] != 'info']
    # the kernels are rated: nothing is shipped as tested yet, which is a note
    assert {i['code'] for i in entry['items'] if i['code'] in W.TITLES} == {'kernel_untested'}
    first = entry['carry']['ocfs2_watch']['locks']
    entry = _look_once(env)
    assert entry['carry']['ocfs2_watch']['locks'] == first
    assert entry['views']['ocfs2_watch']['locks']['ocfsdata']['node1']['mean_ms'] == {'pr': None, 'ex': None}
    full = H.status(CID)['domains'][0]
    assert 'carry' not in full and full['views']['ocfs2_watch']['network']
    pub = H.public_view(full)['views']['ocfs2_watch']
    assert set(pub) == {'heartbeat', 'locks', 'latency', 'kernels'}
    text = str(pub)
    for secret in (N.DATA, N.HB[0], N.REGIONS[0], N.PORTALS[0], '192.0.2.1'):
        assert secret not in text, secret
