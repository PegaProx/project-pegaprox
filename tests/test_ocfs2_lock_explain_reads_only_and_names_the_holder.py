"""Explain of a lock wait: the step `locks` (core/ocfs2_steps.py), explain_locks() (core/
ocfs2_watch.py) and GET .../datastores/<storeid>/locks?node= (api/ocfs2.py).

  * the step reads only: locking_state of the datastore's volume through the shared awk,
    debugfs.ocfs2 findpath and dlm_locks on the LUN, never a write and never locking_filter
  * lock names reach the node only through the document, checked in Python and again by
    the script; a whole answer names every waiter's master (or that it could not be read)
    and every inode's path
  * explain_locks asks the master of each lock who holds it, names the file and the VM, and
    says which master gave no answer; a datastore or node outside the domain is refused, a
    waiting node that gives no whole answer is a failure, never an empty list
  * the route is cluster.admin on the whole cluster, one live read per cluster at a time,
    forwarded by a standby to the active, and not relayed to another site

MK Dec 2026
"""
import os
import time

import pytest

import _ocfs2_node as N
from _ocfs2_pve import CID, Logins, Pve, seed_domain
from _ocfs2_scripts import ScriptNode
import pegaprox.utils.rbac as rbac
from pegaprox.api import ocfs2 as R
from pegaprox.core import federation_relay, ha
from pegaprox.core import ocfs2_steps as T
from pegaprox.core import ocfs2_watch as W

U = N.DATA_UUID
INODE = N.lock_name('M', 0x1a2b, 0x5e)
SUPER = N.lock_name('S', 2)
PATH = '/images/101/vm-101-disk-0.qcow2'
RULE = '/api/clusters/<cluster_id>/ocfs2/datastores/<storeid>/locks'
URL = f'/api/clusters/{CID}/ocfs2/datastores/ocfsdata/locks?node=node1'


def answer(lines, end='ok'):
    return '\n'.join(['~~pp-ocfs2-step locks 1'] + lines + [f'~~end pp-ocfs2-step locks {end}']) + '\n'


# --- the step on a node --------------------------------------------------------------------

DLM_LOCKS = f'''Lockres: {INODE}  Owner: 2    State: 0x0
Last Used: 0      ASTs Reserved: 0    Inflight: 0    Migration Pending: No
Refs: 4    Locks: 2    On Lists: None
Reference Map: 1 3
 Lock-Queue  Node  Level  Conv  Cookie           Refs  AST  BAST  Pending-Action
 Granted     3     EX     -1    3:12             2     No   No    None
 Converting  1     PR     EX    1:44             2     No   No    None
'''


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    now_us = int(time.time() * 1e6)
    n.f(f'sys/kernel/debug/ocfs2/{U}/locking_state',
        N.lockstate_line(SUPER) + '\n' + N.lockstate_line(INODE, flags=0x43, level=3, requested=5,
                                                         wait_us=now_us - 12_500_000) + '\n')
    n.rec('uname', 'echo 7.0.14-26-pve\n')
    n.f('boot/config-7.0.14-26-pve', 'CONFIG_OCFS2_FS_STATS=y\n')
    with open(os.path.join(n.state, 'dlm_locks'), 'w') as fh:
        fh.write(DLM_LOCKS)
    n.rec('debugfs.ocfs2', f'''\
        case "$2" in
          findpath*) b=${{2#findpath <}}; b=${{b%>}}; printf '\\t%s\\t{PATH}\\n' "$b" ;;
          'dlm_locks {INODE}') [ ! -e "{n.state}/dlm-fail" ] || exit 1; cat "{n.state}/dlm_locks" ;;
          *) exit 1 ;;
        esac
    ''')
    return n


def _run(node, call):
    out = node.run_text(T.script(call.step), data=call.data, timeout=60)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


def test_the_step_names_the_waiter_its_file_and_its_master(node):
    res = _run(node, T.locks('waiters', 'ocfsdata', N.DATA, U))
    assert res['ok'], res
    assert (res['stats'], res['lockres'], res['waiting'], res['cut']) == (True, 2, 1, False)
    [w] = res['waiters']
    assert w['name'] == INODE and (w['level'], w['requested']) == (3, 5)
    assert 10_000_000 <= w['age_us'] <= 40_000_000
    assert res['paths'] == {INODE: PATH} and res['owners'] == {INODE: 2}
    assert res['queues'] == {INODE: [{'queue': 'Granted', 'node': 3, 'level': 'EX'},
                                     {'queue': 'Converting', 'node': 1, 'level': 'PR'}]}
    dev = '/dev/' + N.dm_of(1, N.DATA)
    assert node.called('debugfs.ocfs2') == [f'-R findpath <{0x1a2b}> {dev}', f'-R dlm_locks {INODE} {dev}']


def test_a_master_that_cannot_be_read_is_said_and_the_rest_stands(node):
    node.flag('dlm-fail')
    res = _run(node, T.locks('waiters', 'ocfsdata', N.DATA, U))
    assert res['ok'] and res['unread'] == [INODE] and res['owners'] == {} and res['paths'] == {INODE: PATH}


def test_the_master_reads_the_queues_of_named_locks(node):
    res = _run(node, T.locks('owners', 'ocfsdata', N.DATA, U, [INODE]))
    assert res['ok'] and res['waiters'] == [] and res['owners'] == {INODE: 2} and len(res['queues'][INODE]) == 2
    assert node.called('debugfs.ocfs2') == [f"-R dlm_locks {INODE} /dev/{N.dm_of(1, N.DATA)}"]


def test_a_volume_not_mounted_on_the_node_is_a_failure(node):
    os.unlink(node.path(f'sys/kernel/debug/ocfs2/{U}/locking_state'))
    res = _run(node, T.locks('waiters', 'ocfsdata', N.DATA, U))
    assert not res['ok'] and 'no lock state on this node' in res['error']
    assert node.called('debugfs.ocfs2') == []


@pytest.mark.parametrize('names', ['M0;reboot', 'M000000 1a2b', 'm0000000000000000001a2b0000005e', '$(id)'])
def test_a_name_off_the_pattern_is_refused_by_the_script_before_anything_runs(node, names):
    doc = (f'pegaprox-ocfs2-step locks 1\nACTION=owners\nSTOREID=ocfsdata\nWWID={N.DATA}\nUUID={U}\n'
           f'NAMES={names}\nend\n')
    out = node.run_text(T.script('locks'), data=doc, timeout=60)
    assert out.returncode == 3 and 'refused NAMES has a value this step does not take' in out.stdout
    assert node.called('debugfs.ocfs2') == []
    # and names go with owners only
    doc = f'pegaprox-ocfs2-step locks 1\nACTION=waiters\nSTOREID=ocfsdata\nWWID={N.DATA}\nUUID={U}\nNAMES={INODE}\nend\n'
    out = node.run_text(T.script('locks'), data=doc, timeout=60)
    assert out.returncode == 3 and 'NAMES goes with owners only' in out.stdout


@pytest.mark.parametrize('args', [
    ('waiters', 'ocfsdata', N.DATA, U, [INODE]), ('owners', 'ocfsdata', N.DATA, U, []),
    ('owners', 'ocfsdata', N.DATA, U, ['M0;reboot']), ('owners', 'ocfsdata', N.DATA, U, ['M000000 1a2b']),
    ('owners', 'ocfsdata', N.DATA, U, [INODE, INODE]), ('owners', 'ocfsdata', N.DATA, U, [INODE] * 9),
    ('owners', 'ocfsdata', N.DATA, U.lower(), [INODE]), ('write', 'ocfsdata', N.DATA, U, ()),
    ('waiters', 'domain x', N.DATA, U, ()), ('waiters', 'ocfsdata', '../sda', U, ()),
])
def test_python_refuses_what_the_script_would(args):
    with pytest.raises(T.StepError):
        T.locks(*args)


def test_the_script_only_reads():
    text = T.script('locks')
    assert 'locking_filter' not in text and ' -w ' not in text and 'dlm_locks' in text and 'findpath' in text
    assert not [ln for ln in text.splitlines() if '/sys/kernel/debug' in ln and '>' in ln.split('/sys/kernel/debug')[0]]


@pytest.mark.parametrize('lines,why', [
    (['stats 1', 'count 2 1 1 0 0', f'waiter {INODE} 12500000 3 5', f'path {INODE} {PATH}'], 'lacks'),
    (['stats 1', 'count 2 1 1 0 0', f'waiter {INODE} 12500000 3 5', f'owner {INODE} 2'], 'lacks'),
    (['stats 1', 'count 2 1 1 0 0', f'waiter {INODE} 12500000 3 5', f'path {INODE} {PATH}', f'owner {SUPER} 2'],
     'add up'),
    (['stats 1', 'count 2 1 1 0 0', f'waiter {INODE} 12500000 3 5', f'path {INODE} {PATH}',
      f'queue {INODE} Granted 3 EX', f'owner {INODE} 2'], 'add up'),
    (['stats 1', 'stats 1', 'count 2 0 0 0 0'], 'add up'),
    (['count 2 0 0 0 0'], 'lacks'),
])
def test_an_answer_short_of_a_master_or_a_path_for_every_waiter_is_no_answer(lines, why):
    res = T.parse(T.locks('waiters', 'ocfsdata', N.DATA, U), 0, answer(lines))
    assert res['ok'] is False and res['error'], res
    assert ('does not add up' in res['error']) == (why == 'add up')


# --- explain_locks -------------------------------------------------------------------------

class Opener:
    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def __call__(self, mgr, node):
        opener = self

        class Shell:
            def run(self, script, data=None, timeout=None, limit=None):
                opener.calls.append((node, data))
                a = opener.answers.get(node)
                return a(data) if callable(a) else a if a is not None else (255, '', 'EOFError')

            def close(self):
                pass
        return Shell()


ON_NODE1 = ['stats 1', 'count 1520 1 1 0 0', f'waiter {INODE} 12500000 3 5', f'path {INODE} {PATH}',
            f'owner {INODE} 2', f'queue {INODE} Converting 1 PR']
ON_NODE2 = [f'owner {INODE} 2', f'queue {INODE} Granted 3 EX', f'queue {INODE} Converting 1 PR']


@pytest.fixture
def domain(db):
    seed_domain()


def test_the_master_says_who_holds_the_lock_a_guest_waits_for(domain):
    op = Opener({'node1': (0, answer(ON_NODE1), ''), 'node2': (0, answer(ON_NODE2), '')})
    res = W.explain_locks(None, CID, 'ocfsdata', 'node1', opener=op)
    assert res['unread'] == [] and res['stats'] is True and (res['lockres'], res['waiting']) == (1520, 1)
    assert res['waiters'] == [{
        'lock': INODE, 'type': 'inode', 'inode': 0x1a2b, 'path': PATH, 'vmid': 101, 'wait_ms': 12500, 'level': 'PR',
        'wants': 'EX', 'master': 'node2', 'master_number': 2, 'holders': [{'node': 'node3', 'level': 'EX'}],
        'waiting_on_master': [{'node': 'node1', 'level': 'PR', 'queue': 'Converting'}]}]
    assert [n for n, _d in op.calls] == ['node1', 'node2']
    assert op.calls[0][1] == T.locks('waiters', 'ocfsdata', N.DATA, U).data
    assert op.calls[1][1] == T.locks('owners', 'ocfsdata', N.DATA, U, [INODE]).data


def test_a_master_without_an_answer_is_named_and_its_holders_stay_unknown(domain):
    op = Opener({'node1': (0, answer(ON_NODE1), ''), 'node2': (1, answer(['failed it broke'], 'failed'), '')})
    res = W.explain_locks(None, CID, 'ocfsdata', 'node1', opener=op)
    assert res['unread'] == ['node2'] and res['waiters'][0]['holders'] is None
    assert res['waiters'][0]['waiting_on_master'] is None and res['waiters'][0]['master'] == 'node2'


def test_the_node_that_masters_the_lock_itself_needs_no_second_read(domain):
    lines = ON_NODE1[:4] + [f'owner {INODE} 1', f'queue {INODE} Granted 3 EX', f'queue {INODE} Blocked 2 EX']
    op = Opener({'node1': (0, answer(lines), '')})
    w = W.explain_locks(None, CID, 'ocfsdata', 'node1', opener=op)['waiters'][0]
    assert w['master'] == 'node1' and w['holders'] == [{'node': 'node3', 'level': 'EX'}]
    assert w['waiting_on_master'] == [{'node': 'node2', 'level': 'EX', 'queue': 'Blocked'}]
    assert [n for n, _d in op.calls] == ['node1']
    # a master outside the domain: named by number, nobody asked
    lines = ON_NODE1[:4] + [f'owner {INODE} 7']
    op = Opener({'node1': (0, answer(lines), '')})
    w = W.explain_locks(None, CID, 'ocfsdata', 'node1', opener=op)['waiters'][0]
    assert (w['master'], w['master_number'], w['holders']) == (None, 7, None) and len(op.calls) == 1


@pytest.mark.parametrize('storeid,node,status', [('other', 'node1', 404), ('ocfsdata', 'node9', 400)])
def test_a_datastore_or_node_outside_the_domain_is_refused_before_a_login(domain, storeid, node, status):
    op = Opener({})
    with pytest.raises(W.LockReadError) as e:
        W.explain_locks(None, CID, storeid, node, opener=op)
    assert e.value.status == status and op.calls == []


@pytest.mark.parametrize('got', [(255, '', 'EOFError'), (0, answer(['stats 1']), ''), (0, 'Welcome!\n', '')])
def test_a_waiting_node_without_a_whole_answer_is_a_failure_not_an_empty_list(domain, got):
    with pytest.raises(W.LockReadError) as e:
        W.explain_locks(None, CID, 'ocfsdata', 'node1', opener=Opener({'node1': got}))
    assert e.value.status == 502 and 'could not be read' in str(e.value)


# --- the route ----------------------------------------------------------------------------

@pytest.fixture
def world(api, seed, monkeypatch):
    monkeypatch.setattr(R, '_busy', set())
    seed.tenant('acme', clusters=[CID])
    seed.tenant('t_pool', clusters=[])
    seed.pool(CID, 'pool1', 'pooled', ['vm.view'])
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[CID] = {'data': {'100:qemu': 'pool1'}, 'timestamp': time.time(),
                                            'refreshing': False}
    users = {
        'admin': seed.user('root', role='admin'),
        'confined': seed.user('pooled', role='user', tenant_id='t_pool', permissions=['storage.view', 'cluster.admin']),
        'operator': seed.user('storeop', role='user', tenant_id='acme'),
        'cluster_admin': seed.user('clusterop', role='user', tenant_id='acme', permissions=['cluster.admin']),
        'portal': seed.user('portaluser', role='user', tenant_id='acme', portal_only=True),
    }
    seed_domain()
    pve = Pve()
    api.set_manager(CID, pve.manager())
    logins = Logins({'node1': lambda script, data: (0, answer(ON_NODE1), ''),
                     'node2': lambda script, data: (0, answer(ON_NODE2), '')})
    monkeypatch.setattr(R, '_opener', logins)
    w = type('W', (), {})()
    w.as_ = {k: api.as_user(u) for k, u in users.items()}
    w.logins, w.api = logins, api
    return w


@pytest.mark.parametrize('kind', ['admin', 'cluster_admin'])
def test_a_cluster_admin_reads_who_holds_what(world, kind):
    r = world.as_[kind].get(URL)
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    body = r.get_json()
    assert body['node'] == 'node1' and body['waiters'][0]['holders'] == [{'node': 'node3', 'level': 'EX'}]
    assert world.logins.count == {'node1': 1, 'node2': 1} and not R._busy


@pytest.mark.parametrize('kind,code', [('operator', 'MISSING_PERMISSION'), ('confined', None), ('portal', 'PORTAL_ONLY')])
def test_nobody_else_reaches_a_node(world, kind, code):
    r = world.as_[kind].get(URL)
    assert r.status_code == 403 and (code is None or r.get_json()['code'] == code), r.get_json()
    assert world.logins.count == {}


def test_one_live_read_per_cluster(world):
    R._busy.add(CID)
    r = world.as_['admin'].get(URL)
    assert r.status_code == 409 and r.get_json()['code'] == 'OCFS2_READ_BUSY' and world.logins.count == {}


@pytest.mark.parametrize('url,status', [
    (f'/api/clusters/{CID}/ocfs2/datastores/ocfsdata/locks', 400),
    (f'/api/clusters/{CID}/ocfs2/datastores/ocfsdata/locks?node=node1;id', 400),
    (f'/api/clusters/{CID}/ocfs2/datastores/ocfsdata/locks?node=node9', 400),
    (f'/api/clusters/{CID}/ocfs2/datastores/nothere/locks?node=node1', 404),
])
def test_what_names_no_node_or_datastore_of_the_domain_logs_in_nowhere(world, url, status):
    r = world.as_['admin'].get(url)
    assert r.status_code == status, r.get_json()
    assert world.logins.count == {}


def test_a_node_that_gives_no_answer_is_a_bad_gateway(world):
    world.logins.answers['node1'] = lambda script, data: (255, '', 'EOFError')
    r = world.as_['admin'].get(URL)
    assert r.status_code == 502 and 'could not be read' in r.get_json()['error']


def test_a_standby_hands_it_on_and_no_other_site_gets_it(world):
    assert RULE in ha.FORWARDED_READS and RULE not in ha.LEADER_ONLY_READS
    rule = next(r for r in world.api.app.url_map.iter_rules() if r.rule == RULE)
    assert rule.methods - {'HEAD', 'OPTIONS'} == {'GET'}
    assert federation_relay.rule_verdict(world.api.app, 'GET', rule) == 'san'
