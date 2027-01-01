"""The node of a container create is a node name, never a piece of the URL.

The portal's container create read ct_create.node from its config.json and the manager put it
into .../nodes/{node}/lxc as it came. Whoever holds plugins.manage writes that file, so
"pve1/lxc?mp0=local-lvm:vm-100-disk-0,mp=/victim&start=1&description=" sent a create with
another guest's disk as a mount point, under the cluster's credential, and the customer got a
console on it. create_container refuses a node that would not stay one path segment now, for
every caller, and the portal takes ct_create.node only as a node name: otherwise the create
answers 503 and the form shows no button. MK Jan 2027
"""
import types

import pytest

import plugins.client_portal as portal
from pegaprox.core.manager import PegaProxManager
from tests.test_portal_ct_create import CT_FORM, _as, _cfg, mgr  # noqa: F401

ODD = ['pve1/lxc?mp0=local-lvm:vm-100-disk-0,mp=/victim&start=1&description=', 'pve1/lxc', 'pve1%2Flxc',
       'pve1#', 'pve1?x=1', '..', 'pve1\n', '', ['pve1'], 7, None]
IDS = ['query', 'slash', 'encoded', 'fragment', 'question', 'dots', 'newline', 'empty', 'list', 'number', 'none']


def _with_node(monkeypatch, node):
    cfg = _cfg()
    cfg['ct_create']['node'] = node
    monkeypatch.setattr(portal, '_load_config', lambda: cfg)


@pytest.mark.parametrize('node', ODD, ids=IDS)
def test_a_node_that_is_no_node_name_creates_nothing(api, mgr, monkeypatch, node):
    _with_node(monkeypatch, node)
    with _as(api, 'cust', CT_FORM):
        res = portal._create_ct()
        shown = portal._ct_create_options()

    assert isinstance(res, tuple) and res[1] in (403, 503), res
    mgr.create_container.assert_not_called()
    assert shown['enabled'] is False


def test_a_plain_node_name_still_creates(api, mgr, monkeypatch):
    _with_node(monkeypatch, 'pve-01.lab')
    with _as(api, 'cust', CT_FORM):
        res = portal._create_ct()
    assert not isinstance(res, tuple) and res['success'] is True, res
    assert mgr.create_container.call_args.args[0] == 'pve-01.lab'


@pytest.mark.parametrize('node', [n for n in ODD if n != ''], ids=[i for i in IDS if i != 'empty'])
def test_the_manager_sends_no_create_for_such_a_node(node):
    sent = []
    fake = types.SimpleNamespace(is_connected=True, host='10.0.0.1', api_port=8006,
                                 _api_post=lambda *a, **kw: sent.append(a), logger=types.SimpleNamespace(
                                     info=lambda *a: None, error=lambda *a: None, warning=lambda *a: None))
    res = PegaProxManager.create_container(fake, node, {'vmid': 200, 'template': 'local:vztmpl/x.tar.zst'})
    assert res == {'success': False, 'error': 'Invalid node name'}
    assert sent == []


def test_the_manager_takes_a_plain_node_name_on(monkeypatch):
    # not connected and no connection to be had: the answer says so, past the node check
    fake = types.SimpleNamespace(is_connected=False, connect_to_proxmox=lambda: False)
    res = PegaProxManager.create_container(fake, 'pve1', {'vmid': 200})
    assert res == {'success': False, 'error': 'Could not connect to Proxmox'}
