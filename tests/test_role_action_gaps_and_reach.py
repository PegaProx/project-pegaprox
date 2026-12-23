"""The cells of test_role_action_matrix.py that are no row of its own.

Each known gap against the model, as a strict xfail with its reason: a gap that closes turns
its test red until the entry goes from KNOWN_GAPS there. Then every guest out of a role's
reach, for every VM action. And the Client Portal, the one place a portal_only account may
act at all. Next to the matrix rather than in it, so the two run side by side. MK Dec 2026
"""
import json

import pytest

from test_role_action_matrix import (  # noqa: F401  (estate is a fixture)
    CLUSTER, GUEST, KNOWN_GAPS, N, QEMU_ONLY, VM_ACTIONS, _Reply, _manager, estate, expected,
    run_cell)


# --- the known gaps --------------------------------------------------------------------

@pytest.mark.parametrize('action, role', [
    pytest.param(a, r, marks=pytest.mark.xfail(strict=True, reason=why), id=f'{a}-{r}')
    for (a, r), (_, why) in KNOWN_GAPS.items()])
def test_the_known_gaps_against_the_model(api, db, estate, action, role):
    got, text = run_cell(api, db, estate, action, role)
    assert got == expected(action, role), text


# --- out of reach ----------------------------------------------------------------------

@pytest.mark.parametrize('role, foreign', [
    ('pool_op', (101, 103)), ('pool_power', (101, 103)), ('pool_admin', (101, 103)),
    ('pool_viewer', (101, 103)), ('acl', (100, 102, 103)), ('acl_viewer', (100, 102, 103)),
    ('acl_denied', (100, 102, 103)), ('other', (100, 101, 102, 103))])
def test_no_role_does_anything_to_a_guest_out_of_its_reach(api, db, estate, role, foreign):
    wrong = []
    for vmid in foreign:
        for action in VM_ACTIONS:
            if action in QEMU_ONLY and GUEST[vmid]['type'] != 'qemu':
                continue
            got, text = run_cell(api, db, estate, action, role, vmid=vmid)
            if got != N:
                wrong.append(f'{action} on {vmid}: {got} - {text}')
    assert not wrong, f'{role}:\n  ' + '\n  '.join(wrong)


# --- the client portal -----------------------------------------------------------------

PORTAL_CFG = {'allowed_actions': ['vm.view', 'vm.start', 'vm.stop', 'vm.console'],
              'show_resource_usage': True, 'show_ip_addresses': False}


@pytest.fixture
def portal(api, monkeypatch):
    """The client_portal plugin, loaded for this test only."""
    import pegaprox.api.plugins as plugins
    monkeypatch.setattr(plugins, '_loaded_plugins', dict(plugins._loaded_plugins))
    monkeypatch.setattr(plugins, '_plugin_routes', dict(plugins._plugin_routes))
    ok, err = plugins.load_plugin(api.app, 'client_portal')
    assert ok, err
    mod = plugins._loaded_plugins['client_portal']
    monkeypatch.setattr(mod, '_load_config', lambda: json.loads(json.dumps(PORTAL_CFG)))
    return mod


PORTAL = '/api/plugins/client_portal/api'


@pytest.mark.parametrize('role, mine', [('portal', [101]), ('acl', [101]), ('pool_op', [100, 102]),
                                        ('other', [])])
def test_what_the_portal_shows_and_lets_do(api, db, estate, portal, role, mine):
    """portal_only keeps an account off the API of the matrix and on the portal, where it
    reaches the guests of its ACL rows and pool grants, as the other accounts do there."""
    client = estate[role]
    m = _manager(api)
    listed = client.get(f'{PORTAL}/my-vms')
    assert listed.status_code == 200, listed.get_data(as_text=True)
    assert sorted(v['vmid'] for v in listed.get_json()['vms']) == mine

    # the portal answers a refusal with an error in the body, so that and the call decide
    m._api_post.return_value = _Reply(200, 'UPID:pve1:start')
    for vmid in (100, 101, 102, 103):
        m._api_post.reset_mock()
        r = client.post(f'{PORTAL}/vm/power', json={'cluster_id': CLUSTER, 'vmid': vmid,
                                                    'action': 'start'})
        said = r.get_json(silent=True) or {}
        assert (r.status_code == 200 and said.get('success') is True) == (vmid in mine), (vmid, said)
        assert m._api_post.called == (vmid in mine), vmid

    for vmid in (100, 101, 102, 103):
        m.get_vnc_ticket.reset_mock()
        r = client.get(f'{PORTAL}/vm/console?cluster_id={CLUSTER}&vmid={vmid}')
        said = r.get_json(silent=True) or {}
        assert (r.status_code == 200 and bool(said.get('ws_token'))) == (vmid in mine), (vmid, said)
        assert m.get_vnc_ticket.called == (vmid in mine), vmid
