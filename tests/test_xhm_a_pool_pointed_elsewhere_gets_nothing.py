"""A cross-hypervisor run keeps to the XCP-ng pool it started on.

Every XAPI call and raw VDI url of a run asks the cluster's manager of that moment (a pool
edited in the settings logs in anew). A cluster id pointed at another host meanwhile handed
the run that host's manager: its session went to the host the run started on, its calls to
another pool. The run stops there now, before it sends anything.

MK Dec 2026
"""
import types

import pytest

import pegaprox.core.xhm as xhm


def _mgr(host, ref):
    sess = types.SimpleNamespace(_session=ref, xenapi=types.SimpleNamespace(VM=types.SimpleNamespace(
        get_all=lambda: [f'{host}-vm'])))
    return types.SimpleNamespace(host=host, _session=sess, _api=lambda: sess.xenapi)


def test_a_cluster_id_pointed_at_another_host_stops_the_run(monkeypatch):
    first = _mgr('10.0.1.1', 'OpaqueRef:pool-a')
    monkeypatch.setitem(xhm.cluster_managers, 'xcp1', _mgr('10.0.9.9', 'OpaqueRef:pool-b'))
    with pytest.raises(ConnectionError, match='points to another host'):
        xhm._xcp_session_ref('xcp1', first)
    with pytest.raises(ConnectionError, match='points to another host'):
        xhm._LiveXapi('xcp1', first).VM.get_all()


def test_the_same_pool_under_a_new_manager_is_followed(monkeypatch):
    first = _mgr('10.0.1.1', 'OpaqueRef:old')
    monkeypatch.setitem(xhm.cluster_managers, 'xcp1', _mgr('10.0.1.1', 'OpaqueRef:new'))
    assert xhm._xcp_session_ref('xcp1', first) == 'OpaqueRef:new'
    assert xhm._LiveXapi('xcp1', first).VM.get_all() == ['10.0.1.1-vm']
