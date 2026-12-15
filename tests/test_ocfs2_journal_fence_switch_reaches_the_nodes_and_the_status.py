"""ocfs2_journal_fence: whether a node whose journal of a datastore aborted fences itself
(core/ocfs2_state.py, core/ocfs2_files.py, core/ocfs2_flows.py, core/ocfs2_probe.py,
core/ocfs2_eval.py, background/ocfs2_health.py).

  * a server switch next to the other OCFS2 switches, on until an admin saves it: the kernel
    panics a cluster mount only when a new transaction meets the aborted journal, and the
    lab node that aborted it in its commit thread held the others up for 1001 s. Saved, on
    or off, is what counts; the bulk save leaves it alone like the others, a turn is audited
  * it reaches the nodes as /etc/pegaprox/ocfs2/jfence with the node scripts: a new domain,
    a node add, the undo of a teardown and Update node scripts write it as the switch is
    then. A switch that cannot be read stops that write instead of writing it off
  * node bundle 14 ships the fence: its script and unit in the bundle, the unit brought up
    and restarted on an update, the installer, the unit step and the support bundle know it,
    and a teardown takes its marker along
  * the probe reads the switch file the way the fence does, the marker, and the boot the
    node runs; the status says the node fences itself where the fence is on and runs, and
    the reboot as the way out where it is not, names a node that fenced itself, a fence that
    does not run while the switch is on, and a node switched otherwise than PegaProx

MK Dec 2026
"""
import os
import re

import pytest

import _ocfs2_node as N
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_bundle, ocfs2_eval as E, ocfs2_files as F, ocfs2_flows as FL
from pegaprox.core import ocfs2_probe as P, ocfs2_state as st, ocfs2_steps as T
from tests.conftest import _seed_user

SETTINGS = '/api/settings/server'
PKG = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'packaging', 'ocfs2')


# --- the switch ---------------------------------------------------------------------------------

def test_it_is_on_until_an_admin_saves_it_and_needs_no_main_switch(api, db):
    admin = api.as_user(_seed_user(db, 'root', role='admin'))
    body = admin.get(SETTINGS).get_json()
    assert body['ocfs2_journal_fence'] is True and body['ocfs2_enabled'] is False
    assert st.SWITCH_JOURNAL_FENCE in st.SWITCHES and st.SWITCH_DEFAULTS[st.SWITCH_JOURNAL_FENCE] is True
    # the nodes act on it themselves: the main switch off does not turn it off
    assert st.journal_fence_on() is True and st.switch_on(st.SWITCH_JOURNAL_FENCE) is True
    r = admin.post(SETTINGS, json={'ocfs2_journal_fence': False})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert db.get_server_setting('ocfs2_journal_fence', 'missing') is False and st.journal_fence_on() is False
    assert admin.get(SETTINGS).get_json()['ocfs2_journal_fence'] is False
    audit = [e['details'] for e in db.get_audit_log(limit=10, action='settings.ocfs2')]
    assert audit == ['OCFS2 journal fence switched off']
    admin.post(SETTINGS, json={'ocfs2_journal_fence': True})
    assert st.journal_fence_on() is True


@pytest.mark.parametrize('stored', ['true', 1, 'yes', 'false', 0])
def test_anything_stored_but_true_is_off_as_for_the_others(db, stored):
    db.save_server_setting('ocfs2_journal_fence', stored)
    assert st.journal_fence_on() is False


def test_a_switch_that_cannot_be_read_raises_rather_than_answer_off(db, monkeypatch):
    def broken(*a, **kw):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(type(db), 'get_server_setting', broken)
    with pytest.raises(st.Ocfs2StateError, match='ocfs2_journal_fence could not be read'):
        st.journal_fence_on()
    with pytest.raises(st.Ocfs2StateError):
        FL.jfence_file()
    # the look leaves out what compares the nodes with it
    assert H._journal_fence() is None


def test_the_bulk_save_leaves_it_alone(db):
    from pegaprox.api.helpers import save_server_settings
    db.save_server_setting('ocfs2_journal_fence', False)
    assert save_server_settings({'ocfs2_journal_fence': True, 'domain': 'x'})
    assert db.get_server_setting('ocfs2_journal_fence') is False


def test_a_delegate_with_admin_settings_cannot_turn_it(api, db):
    delegate = api.as_user(_seed_user(db, 'ops', role='user', permissions=['admin.settings']))
    r = delegate.post(SETTINGS, json={'ocfs2_journal_fence': False})
    assert r.status_code == 403 and r.get_json()['code'] == 'OCFS2_ADMIN_ONLY'
    assert db.get_server_setting('ocfs2_journal_fence', 'missing') == 'missing'


# --- the file on the nodes ----------------------------------------------------------------------

def test_the_switch_file_is_rendered_byte_for_byte_and_installed_as_the_reclaim_file_is():
    assert F.JFENCE_CONF == '/etc/pegaprox/ocfs2/jfence' and not F.JFENCE_CONF.endswith('.conf')
    assert F.jfence_conf(True) == F.HEADER + '\nFORMAT=1\nFENCE=1\n'
    assert F.jfence_conf(False) == F.HEADER + '\nFORMAT=1\nFENCE=0\n'
    for bad in (None, 1, 'false', 0):
        with pytest.raises(F.Ocfs2FilesError):
            F.jfence_conf(bad)
    assert F.RENDERED[F.JFENCE_CONF] == 0o644 and F.mode_of(F.JFENCE_CONF) == 0o644
    assert F.JFENCE_CONF in F.NODE_FILES
    with open(os.path.join(PKG, F.INSTALLER)) as fh:
        assert '/etc/pegaprox/ocfs2/jfence|' in fh.read()


def test_every_write_of_the_node_scripts_takes_the_switch_as_it_is(db):
    assert FL.jfence_file() == {F.JFENCE_CONF: F.jfence_conf(True)}
    st.save_switch(st.SWITCH_JOURNAL_FENCE, False)
    assert FL.jfence_file() == {F.JFENCE_CONF: F.jfence_conf(False)}
    # a new domain, the undo of a teardown, Update node scripts and a node add
    src = open(FL.__file__, encoding='utf-8').read()
    assert src.count('files.update(jfence_file())') == 3
    from pegaprox.core import ocfs2_members
    assert open(ocfs2_members.__file__, encoding='utf-8').read().count('files.update(ocfs2_flows.jfence_file())') == 1


# --- node bundle 14 -------------------------------------------------------------------------------

def test_bundle_14_ships_the_fence_and_brings_its_unit_up():
    b = F.bundle()
    assert b['version'] >= 14
    paths = {f['path']: f['mode'] for f in b['files']}
    assert paths['/usr/lib/pegaprox/ocfs2-jfence'] == 0o755
    assert paths['/etc/systemd/system/pegaprox-ocfs2-jfence.service'] == 0o644
    assert ('pegaprox-ocfs2-jfence.service', 'restart-on-update') in F.NODE_UNITS
    assert 'restart:pegaprox-ocfs2-jfence.service' in FL.units_refresh()
    assert 'enable-now:pegaprox-ocfs2-jfence.service' in FL.units_up(('enable-now', 'restart-on-update'))
    assert 'stop:pegaprox-ocfs2-jfence.service' in FL.units_down()
    # the unit step takes it, the probe and the support bundle name it
    T.units(['restart:pegaprox-ocfs2-jfence.service', 'disable:pegaprox-ocfs2-jfence.service'])
    assert 'pegaprox-ocfs2-jfence.service' in T.UNITS and 'pegaprox-ocfs2-jfence.service' in P.UNITS
    assert ocfs2_bundle.BUNDLE_SCRIPT.count('pegaprox-ocfs2-jfence.service') == 2
    # a teardown takes the marker along: a later domain would report that fence as its own
    assert T.JFENCE_MARKER == '/var/lib/pegaprox-ocfs2/ocfs2-jfence.marker' and T.JFENCE_MARKER in T.STATE_FILES
    assert '"$STATE"/ocfs2-jfence.marker)' in T.SCRIPTS['units']


# --- the probe --------------------------------------------------------------------------------------

def sec(lines):
    return {'state': 'ok', 'rc': 0, 'lines': list(lines)}


MARKER = {'FORMAT': '1', 'AT': str(N.CLOCK - 3600), 'BOOT': 'a' * 8 + '-1111-2222-3333-' + 'b' * 12, 'DEVICE': 'dm-7',
          'JOURNAL': '553', 'MOUNTPOINT': '/mnt/pve/ocfsdata', 'STOREID': 'ocfsdata', 'WWID': N.DATA, 'METHOD': 'reset'}


def test_the_probe_reads_the_switch_as_the_fence_does_the_marker_and_the_boot():
    r = P.parse_jfence(sec(N.jfence_lines()))
    assert r == {'state': 'ok', 'error': None, 'boot_id': N.BOOT_ID, 'switch_file': False, 'switch': True,
                 'marker': None}
    r = P.parse_jfence(sec(N.jfence_lines(switch=F.jfence_conf(False).splitlines(), marker=MARKER)))
    assert (r['switch_file'], r['switch'], r['marker']) == (True, False, MARKER)
    assert P.parse_jfence(sec(N.jfence_lines(switch=F.jfence_conf(True).splitlines())))['switch'] is True
    # off only for what PegaProx writes
    for text in ([], ['FENCE=0'], ['FORMAT=2', 'FENCE=0'], ['FORMAT=1', 'FENCE=0', 'X=1'], ['FORMAT=1', 'FENCE=0', ''] * 8,
                 ['FORMAT=1', 'FENCE=0', 'FENCE=0'], ['FORMAT=1', 'FENCE=off'], [' FORMAT=1', 'FENCE=0']):
        assert P.jfence_switch(text) is True, text
    assert P.jfence_switch(['# a comment', '', 'FENCE=0', 'FORMAT=1']) is False


@pytest.mark.parametrize('mutate', [
    lambda f: f[:-1],                                   # without its end line
    lambda f: ['boot nope'] + f[1:],
    lambda f: f[:1] + ['switch 2'] + f[2:],
    lambda f: f[:2] + ['s FENCE=0'] + f[2:],            # lines of a file that is not there
    lambda f: f[:-2] + ['kv AT=1', 'done'],             # a marker line without its marker
    lambda f: f[:-1] + ['hello', 'done'],
])
def test_a_jfence_answer_that_is_not_whole_is_unknown(mutate):
    r = P.parse_jfence(sec(mutate(N.jfence_lines())))
    assert r['state'] == 'unknown' and r['switch'] is None and r['marker'] is None


def test_the_probe_script_reads_the_real_files_on_a_node(tmp_path):
    n = N.NodeRoot(tmp_path)
    n.probe_parts()
    n.f('etc/pegaprox/ocfs2/jfence', F.jfence_conf(False))
    n.f('var/lib/pegaprox-ocfs2/ocfs2-jfence.marker', ''.join(f'{k}={v}\n' for k, v in MARKER.items()))
    res = P.parse_probe(n.run(n.rooted(P.HEALTH_SCRIPT)).stdout, node='node1')
    jf = res['jfence']
    assert jf['state'] == 'ok' and jf['boot_id'] == N.BOOT_ID, jf
    assert jf['switch'] is False and jf['marker'] == MARKER
    assert res['units']['units']['pegaprox-ocfs2-jfence.service'] == {'enabled': 'enabled', 'active': 'active'}
    # a marker in a state directory another user can change is none
    os.chmod(os.path.join(n.root, 'var/lib/pegaprox-ocfs2'), 0o777)
    res = P.parse_probe(n.run(n.rooted(P.HEALTH_SCRIPT)).stdout, node='node1')
    assert res['jfence']['state'] == 'ok' and res['jfence']['marker'] is None


# --- the status ---------------------------------------------------------------------------------------

T0 = '2026-11-28T21:45:00,000000+01:00 '
ABORT = [f'JBD2: I/O error when updating journal superblock for {N.dm_of(1, N.DATA)}-553.',
         f'Aborting journal on device {N.dm_of(1, N.DATA)}-553.']


def _look(per_node=None, fence=True, managed=True):
    domain = dict(N.DOMAIN, managed=managed, journal_fence=fence)
    return E.Look(domain, N.domain(per_node=per_node), now=N.CLOCK)


def _aborted(**node1):
    look = _look({1: dict(node1, kmsg_extra=[T0 + ln for ln in ABORT])}, managed=True)
    (it,) = [i for i in E._journal_items(look)]
    assert (it['code'], it['severity'], it['node'], it['storage']) == ('kmsg_journal_aborted', 'critical', 'node1',
                                                                       'ocfsdata')
    return it['message']


def test_the_abort_says_the_node_fences_itself_where_its_fence_is_on_and_runs():
    msg = _aborted()
    assert 'its journal fence is on: node1 fences itself as o2cb would, within seconds of the abort' in msg
    assert 'Still up, the fence did not take: migrate what can still move off node1, then reboot it' in msg
    assert 'Only a reboot' not in msg and 'Runbooks: A node aborted its journal' in msg


@pytest.mark.parametrize('node1, why', [
    ({'jfence': {'switch': F.jfence_conf(False).splitlines()}}, ', and its journal fence is off (ocfs2_journal_fence)'),
    ({'jfence_unit': 'enabled failed'}, ', and its journal fence does not run'),
    ({'conf_extra': {'bundle.conf': {'VERSION': '13'}}}, ', and its node scripts have no journal fence'),
])
def test_where_it_does_not_fence_the_reboot_is_the_way_out_and_it_says_why(node1, why):
    msg = _aborted(**node1)
    assert f'its heartbeat runs on other LUNs, so it does not fence{why}. Only a reboot of node1 releases them' in msg


def test_a_domain_pegaprox_does_not_manage_keeps_the_words_of_before():
    look = E.Look(N.DOMAIN, N.domain(per_node={1: {'kmsg_extra': [T0 + ln for ln in ABORT]}}))
    (it,) = E._journal_items(look)
    assert 'its heartbeat runs on other LUNs, so it does not fence. Only a reboot of node1 releases them' in it['message']
    assert E.jfence_state(look, 'node1') is None


def _fenced(marker, boot=None):
    look = _look({2: {'jfence': {'marker': marker, **({'boot': boot} if boot else {})}}})
    return [i for i in E.jfence_items(look) if i['code'] == 'journal_fence_fenced']


def test_a_node_that_fenced_itself_is_named_with_the_datastore_and_the_time():
    (it,) = _fenced(MARKER)
    assert (it['severity'], it['node'], it['storage'], it['at']) == ('warning', 'node2', 'ocfsdata', N.CLOCK - 3600)
    assert it['message'].startswith('node2 fenced itself by a reset at 2026-11-28 20:50 UTC: its journal of ocfsdata '
                                    '(dm-7) aborted')
    assert 'Runbooks: A node aborted its journal' in it['message']
    (it,) = _fenced(dict(MARKER, METHOD='panic', AT=str(N.CLOCK - 2 * 86400)))
    assert it['severity'] == 'info' and 'by a panic' in it['message']
    assert _fenced(dict(MARKER, AT=str(N.CLOCK - 8 * 86400))) == []
    # a datastore the domain no longer has is named by its mountpoint
    (it,) = _fenced(dict(MARKER, STOREID='gone', MOUNTPOINT='/mnt/pve/gone'))
    assert 'storage' not in it and 'its journal of /mnt/pve/gone (dm-7)' in it['message']
    assert _fenced(dict(MARKER, FORMAT='2')) == [] and _fenced(dict(MARKER, AT='soon')) == []


def test_a_marker_of_the_boot_the_node_still_runs_is_a_fence_that_did_not_take():
    (it,) = _fenced(dict(MARKER, BOOT=N.BOOT_ID))
    assert it['severity'] == 'critical' and 'still runs the same boot: the SysRq write did not take' in it['message']


def test_a_fence_that_does_not_run_while_the_switch_is_on_is_a_warning():
    items = E.jfence_items(_look({3: {'jfence_unit': 'enabled failed'}}))
    (it,) = [i for i in items if i['code'] == 'journal_fence_not_running']
    assert (it['severity'], it['node']) == ('warning', 'node3')
    assert it['message'].startswith('The journal fence of node3 does not run (its unit is failed)')
    assert 'Restart pegaprox-ocfs2-jfence.service on node3, or update the node scripts.' in it['message']
    # switched off, or on older node scripts (scripts_outdated says those), it is none
    assert not [i for i in E.jfence_items(_look({3: {'jfence_unit': 'enabled failed',
                                                     'jfence': {'switch': F.jfence_conf(False).splitlines()}}},
                                                fence=False)) if i['code'] == 'journal_fence_not_running']
    assert E.jfence_items(_look({3: {'jfence_unit': 'enabled failed',
                                     'conf_extra': {'bundle.conf': {'VERSION': '13'}}}})) == []


def test_a_node_switched_otherwise_than_pegaprox_is_named_until_its_scripts_are_updated():
    off = {'jfence': {'switch': F.jfence_conf(False).splitlines()}}
    (it,) = E.jfence_items(_look({1: off}))
    assert (it['code'], it['severity'], it['node']) == ('journal_fence_differs', 'warning', 'node1')
    assert it['message'] == ('The journal fence is on on this PegaProx (ocfs2_journal_fence), but off on node1: '
                             '"Update node scripts" writes it to the nodes.')
    assert [i['node'] for i in E.jfence_items(_look(fence=False))] == ['node1', 'node2', 'node3']
    assert E.jfence_items(_look({1: off, 2: off, 3: off}, fence=False)) == []
    # a switch the look could not read compares nothing
    assert E.jfence_items(_look({1: off}, fence=None)) == []
    assert E.jfence_items(_look({1: off}, managed=False)) == []


def test_a_jfence_part_that_could_not_be_read_is_unknown_never_fine():
    look = _look({2: {'override': {'jfence': ['boot -']}}})
    assert E.jfence_items(look) == []
    assert {'node': 'node2', 'what': 'journal fence'} in [{k: u[k] for k in ('node', 'what')} for u in look.unknown]


def test_the_codes_have_their_titles_and_the_look_the_switch():
    titles = H.titles()
    for code in ('journal_fence_fenced', 'journal_fence_not_running', 'journal_fence_differs'):
        assert code in titles and not re.search(r'[0-9a-f]{16}|/mnt|/dev|\{', titles[code]), code


def test_the_look_of_a_managed_domain_carries_the_switch(db):
    from _ocfs2_flows import db_domain
    db_domain()
    (d,) = st.list_domains()
    assert H._managed_target(d)['domain']['journal_fence'] is True
    st.save_switch(st.SWITCH_JOURNAL_FENCE, False)
    assert H._managed_target(d)['domain']['journal_fence'] is False
    assert [t['domain']['journal_fence'] for t in H.targets([d])] == [False]
