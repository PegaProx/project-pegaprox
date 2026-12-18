"""The dialog that adds VMs to a pool: ticked and searched (#1244).

Settings > Permissions > Pool Permissions > Manage Pools > the "VM" button of a pool opens the
dialog (web/src/settings_modal.js). It listed every VM without a pool by id and by name, and a
click added that one VM and closed it: one VM at a time, every one picked by hand, with nothing
to find one among hundreds. Now every row has a checkbox, the list is searched by id and by
name (several words must all be found, whatever their case), "All that match" ticks what the
search shows, and one button adds every VM that is ticked, one after another, through the
route that adds one member: no route is new. What was added leaves the list when it is read
again; what was refused stays ticked with the reason beside it. One toast says how many went
in and one how many did not.

The lists of the pools, of the guests and of the permissions of a pool are those of the
cluster and the pool picked now: each is cleared when what it belongs to is picked anew, an
answer that comes for a cluster or a pool that was left is dropped, and an answer that is no
list of its kind, or a row that cannot be drawn, takes no page down: it is said in the console
and taken as empty. A read the server refused says so in the console too.

The source checks read web/src and the bundle and run everywhere. The runtime tests drive the
built bundle in headless Chromium against the fake server of tests/test_ha_ui.py with the
routes of the pools answered here; they skip where Playwright is not installed.

LW Dec 2026
"""
import json
import os
import re
import shutil
import subprocess
import time

import pytest

from test_ha_ui import BASE, _App, _FakeServer, browser  # noqa: F401
from test_settings_federation_tab_ui import TOAST_SPY

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POOLS = '/api/clusters/c1/pools'
LIST = '/api/clusters/c1/vms-without-pool'
MEMBERS = POOLS + '/pool1/members'
CLUSTER = {'id': 'c1', 'name': 'Testi', 'display_name': 'Testi', 'host': '10.0.0.1',
           'connected': True, 'status': 'running', 'cluster_type': 'proxmox', 'enabled': True}
POOL = {'poolid': 'pool1', 'comment': 'web', 'vms': 1, 'members': [{'vmid': 200, 'name': 'old', 'type': 'qemu'}]}
GUESTS = [
    {'vmid': 100, 'name': 'web-01', 'type': 'qemu', 'status': 'running', 'node': 'pve1'},
    {'vmid': 101, 'name': 'db-01', 'type': 'lxc', 'status': 'stopped', 'node': 'pve1'},
    {'vmid': 102, 'name': 'app-02', 'type': 'qemu', 'status': 'running', 'node': 'pve2'},
    {'vmid': 103, 'name': 'app-03', 'type': 'qemu', 'status': 'stopped', 'node': 'pve2'},
]
CLUSTER2 = dict(CLUSTER, id='c2', name='Second', display_name='Second', host='10.0.0.2')
GUESTS2 = [
    {'vmid': 200, 'name': 'web-02', 'type': 'qemu', 'status': 'running', 'node': 'pve1'},
    {'vmid': 201, 'name': 'db-02', 'type': 'lxc', 'status': 'stopped', 'node': 'pve1'},
]
POOL2 = {'poolid': 'pool2', 'comment': 'second', 'vms': 1, 'members': [{'vmid': 300, 'name': 'old', 'type': 'qemu'}]}
POOLS_OF = {'c1': POOLS, 'c2': '/api/clusters/c2/pools'}
LISTS = {'c1': LIST, 'c2': '/api/clusters/c2/vms-without-pool'}
MEMBERS_OF = {'c1': MEMBERS, 'c2': '/api/clusters/c2/pools/pool2/members'}
PERMS_OF = {('c1', 'pool1'): POOLS + '/pool1/permissions', ('c2', 'pool2'): '/api/clusters/c2/pools/pool2/permissions'}
GIVEABLE = ['pool.view', 'vm.start', 'vm.stop', 'vm.restart']
ROW = {'id': 1, 'cluster_id': 'c1', 'pool_id': 'pool1', 'subject_type': 'user', 'subject_id': 'root-pool1',
       'permissions': ['pool.view', 'vm.start'], 'created_at': '2026-12-11T10:00:00', 'updated_at': '2026-12-11T10:00:00'}
ROW2 = dict(ROW, id=2, cluster_id='c2', pool_id='pool2', subject_type='group', subject_id='devs-pool2',
            permissions=['vm.stop'])
PERMS = {key: {'pool_id': key[1], 'permissions': rows, 'available_permissions': GIVEABLE}
         for key, rows in ((('c1', 'pool1'), [ROW]), (('c2', 'pool2'), [ROW2]))}
POOL3 = dict(POOL, poolid='pool3', comment='third')
ROW3 = dict(ROW, id=3, pool_id='pool3', subject_id='ops-pool3', permissions=['vm.restart'])
ROW4 = dict(ROW, id=4, cluster_id='c2', pool_id='pool1', subject_type='group', subject_id='devs-c2-pool1',
            permissions=['vm.stop'])


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


@pytest.fixture(scope='module')
def src():
    return _read('web', 'src', 'settings_modal.js')


def _node(code):
    if not shutil.which('node'):
        pytest.skip('needs node')
    run = subprocess.run(['node', '-'], input=code, capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr[-2000:]
    return json.loads(run.stdout)


def _pure(src, expr):
    """poolPickMatches in node: the function alone, from its comment to the banner after it."""
    head = src[src.index('        // LW Dec 2026 (#1244) - what the search of the dialog'):
              src.index('        // ═══════════════════════════════════════════════\n        // PegaProx - Settings Modal')]
    return _node(head + '\nprocess.stdout.write(JSON.stringify(' + expr + '));')


# --- the search --------------------------------------------------------------------------------

def test_the_search_finds_a_vm_by_its_id_and_its_name(src):
    assert 'function poolPickMatches(' in src, 'the dialog has no search of its own'
    vm = {'vmid': 100, 'name': 'web-01'}
    UNSET = '__undefined__'        # what JSON has no word for
    cases = [
        [vm, ''], [vm, '   '], [vm, None], [vm, UNSET], [vm, '100'], [vm, 'WEB'], [vm, 'web-01'],
        [vm, '01 web'], [vm, '101'], [vm, '  '], [vm, 'customer'],
        [{'vmid': 7, 'name': 'x'}, '7'], [{'vmid': 7, 'name': 'x'}, 'customer'],
        [None, ''], [None, 'a'], [UNSET, ''], [UNSET, 'a'], [{'vmid': 8}, '8'], [{'vmid': 8}, ''],
    ]
    out = _pure(src, json.dumps(cases) + """.map(([vm, s]) => poolPickMatches(
        vm === '__undefined__' ? undefined : vm, s === '__undefined__' ? undefined : s))""")
    # nothing to search for takes every VM, a VM without a name included; one word in the id and
    # one in the name is found; a word in neither is not
    assert out == [True, True, True, True, True, True, True, True, False, True, False,
                   True, False, True, False, True, False, True, True]


# --- what the dialog is made of ----------------------------------------------------------------

def test_the_dialog_ticks_searches_and_adds_one_after_another(src):
    assert 'function poolPickMatches(' in src
    start = src.index('{/* Add VM to Pool Modal')
    dialog = src[start:src.index('\n' + ' ' * 36 + ')}\n', start) + len('\n' + ' ' * 36 + ')}\n')]
    # every row is ticked by a checkbox of its own, and by a click anywhere on the row
    assert dialog.count('data-pool-pick-box={id}') == 1 and dialog.count('data-pool-pick-row={id}') == 1
    assert dialog.count('<label') == 2 and dialog.count('</label>') == 2, \
        'the row and "all that match" are labels: a click anywhere ticks'
    assert 'checked={picked}' in dialog
    # the list shows what the search finds, and the search and its tick stay while the list scrolls
    assert 'const poolShown = vmsWithoutPool.filter(vm => poolPickMatches(vm, poolPickSearch));' in src
    assert '{poolShown.length === 0 ? (' in dialog and dialog.count('poolShown.map(vm => {') == 1
    assert '{vmsWithoutPool.map(vm' not in dialog
    assert '<div className="flex-1 overflow-hidden flex flex-col">' in dialog
    assert '<div className="flex-1 overflow-y-auto mt-2 space-y-2" data-pool-pick-list="">' in dialog
    # the button adds what is ticked and nothing else, and not while an add is under way
    assert 'onClick={() => addVmsToPool(showAddVmToPool, poolPicked)}' in dialog
    assert 'disabled={poolManagerLoading || poolPicked.length === 0}' in dialog
    assert 'disabled={poolManagerLoading}\n' in dialog, 'the dialog cannot be closed while an add is under way'
    # one request per VM, to the route that adds one member, one after another, in the order of the list
    add = src[src.index('const addVmsToPool = async'):src.index('const poolPickSet = new Set(poolPick);')]
    assert 'for (const vm of vms) {' in add and 'const r = await fetch(' in add
    assert add.count('`${API_URL}/clusters/${selectedPoolCluster}/pools/${poolId}/members`') == 1
    assert 'body: JSON.stringify({ vmid: vm.vmid })' in add
    # the reason of a refusal is what the server said, else the status of its answer; and when
    # nothing came the row says so
    assert 'const data = (await r.json().catch(() => null)) || {};' in add
    assert 'if (!r.ok || data.success !== true) why = data.error || `HTTP ${r.status}`;' in add, \
        'an answer of 2xx without the confirmation of the route counts as an add'
    assert "why = t('poolPickNoAnswer') || 'the server did not answer';" in add
    assert 'failed[poolPickId(vm)] = why;' in add
    assert 'Promise.all' not in add, 'the adds wait for each other'
    assert '} finally {\n                    setPoolManagerLoading(false);\n                }' in add
    # what was refused stays ticked, with the reason beside it; one toast each way
    assert 'setPoolPick(Object.keys(failed));' in add
    # ... in the dialog that asked for it and in no other
    assert 'if (poolPickSession.current === session && poolListCluster.current === cluster) {' in add
    assert 'poolPickSession.current += 1;' in src[src.index('const openAddVmToPool = (poolId) => {'):]
    # the ticks stay as they are while an add is under way: what it ends with replaces them
    assert dialog.count('disabled={poolManagerLoading}\n') == 2
    assert 'disabled={poolManagerLoading || poolShown.length === 0}' in dialog
    # the dialog is named as one for a screen reader, and the search has the focus
    assert 'role="dialog" aria-modal="true" aria-labelledby="pool-pick-title"' in dialog \
        and '<h3 id="pool-pick-title"' in dialog
    assert 'autoFocus' in dialog
    assert "{(t('poolPickFailed') || 'Could not be added: {reason}').replace('{reason}', poolPickFailed[id])}" in dialog
    assert ".replace('{added}', added).replace('{pool}', poolId), 'success');" in add
    assert ".replace('{failed}', Object.keys(failed).length), 'error');" in add
    # the dialog opens empty for a pool
    opened = src[src.index('const openAddVmToPool = (poolId) => {'):]
    opened = opened[:opened.index('};') + 2]
    assert 'setPoolPick([]);' in opened and "setPoolPickSearch('');" in opened \
        and 'setPoolPickFailed(Object.create(null));' in opened
    # what the route answers is data: the list is an array of guests, set in one place, and the
    # reasons are kept by an id over an object without a prototype
    assert "setVmsWithoutPool(Array.isArray(data) ? data.filter(poolPickGuest) : []);" in src
    # ... and a guest is an id that is a number or a text, with nothing but texts said of it
    guest = src[src.index('const poolPickGuest = vm => {'):src.index('const fetchVmsWithoutPool = async')]
    assert "typeof id === 'number' && Number.isFinite(id)" in guest and "typeof id === 'string' && id.trim()" in guest
    assert "['name', 'status', 'node'].every(" in guest
    # the list is the list of the cluster picked now, and of no other: cleared when the cluster
    # is picked anew, and an answer for a cluster that was left is dropped
    assert re.findall(r'setVmsWithoutPool\([^\n]*', src) == [
        'setVmsWithoutPool(Array.isArray(data) ? data.filter(poolPickGuest) : []);', 'setVmsWithoutPool([]);'], \
        'the list is set in another place, or kept when the cluster changes'
    # ... and the pools of the manager likewise: cleared when the cluster is picked anew, and an
    # answer for a cluster that was left is dropped, for the pools and for the list
    assert re.findall(r'setPools\([^\n]*', src) == [
        'setPools(Array.isArray(data) ? data.filter(poolOfList) : []);', 'setPools([]);'], \
        'the pools are set in another place, or kept when the cluster changes'
    assert src.count('if (poolListCluster.current !== clusterId) return;') == 2
    assert 'const failed = Object.create(null);' in add
    # the search has a name for a screen reader, and the count is said as it changes
    assert "aria-label={t('poolPickSearch') || 'Search by ID or name'}" in dialog
    assert 'data-pool-pick-count="" aria-live="polite"' in dialog
    # the line of Testing over the dialog is as it was, and the change has a line of its own
    assert ('{/* Add VM to Pool Modal */}\n'
            '                                    {/* LW Dec 2026 (#1244) - the VMs are ticked and added together, '
            'and the list is searched */}') in src
    assert 'onClick={() => openAddVmToPool(pool.poolid)}' in src
    # and it is in the bundle
    bundle = _read('web', 'index.html')
    for marker in ('data-pool-pick-search', 'data-pool-pick-all', 'data-pool-pick-list', 'poolPickMatches(',
                   'poolPickNoAnswer', 'the server did not answer', 'filter(poolOfList)', 'filter(poolPermRow)',
                   'The pools came as no list:'):
        assert marker in bundle, marker


def test_the_lists_of_the_pools_and_of_the_permissions_take_what_the_page_can_draw(src):
    """The pools and the permissions of a pool, as the lists set them: an answer for a pool or
    a cluster that was left is dropped, a row is a row, and a read the server refused says so."""
    # a pool of the list is an id that is a text, with nothing but a number or a text where it
    # says how many VMs it holds and what it is for
    assert 'const poolOfList = pool => {' in src, 'the list of the pools checks nothing'
    pool = src[src.index('const poolOfList = pool => {'):src.index('const fetchPools = async')]
    assert "typeof id === 'string' && id" in pool and "['vms', 'comment'].every(" in pool
    # the permissions of a pool likewise: an answer for a pool that was left since, by another
    # pool picked or by another cluster, is dropped
    assert 'poolOfPerms.current = selectedPool;' in src, 'the pool the permissions belong to is not kept'
    assert 'if (poolListCluster.current !== clusterId || poolOfPerms.current !== poolId) return;' in src, \
        'the permissions of a pool that was left are not dropped'
    assert re.findall(r'setPoolPermissions\([^\n]*', src) == [
        'setPoolPermissions(held ? held.filter(poolPermRow) : []);', 'setPoolPermissions([]);',
        'setPoolPermissions([]);', 'setPoolPermissions([]);'], \
        'the permissions are set in another place, or kept when the pool or the cluster changes'
    assert 'setAvailablePoolPerms(giveable ? giveable.filter(text => typeof text === \'string\') : []);' in src, \
        'what can be given is set as it came'
    row = src[src.index('const poolPermRow = perm =>'):src.index('const fetchPoolPermissions = async')]
    assert "typeof perm.subject_type === 'string' && perm.subject_type" in row \
        and "typeof perm.subject_id === 'string' && perm.subject_id" in row
    assert "perm.permissions.every(p => typeof p === 'string')" in row
    # ... and a read the server refused says so, for the three lists
    assert re.findall(r"console\.warn\('(The [^']*?) did not come:", src) == [
        'The pools', 'The permissions of the pool', 'The VMs without a pool'], 'a read the server refused says nothing'


def test_a_pool_of_the_list_and_a_row_of_the_permissions_are_what_the_page_can_draw(src):
    """poolOfList and poolPermRow in node. An object where a text is expected cannot be drawn:
    React gives up and takes the whole page down. Such a pool and such a row are no pool and
    no row; a row without a holder and without a list of permissions has buttons that would
    send something else."""
    assert 'const poolOfList = pool => {' in src and 'const poolPermRow = perm =>' in src, \
        'the list of the pools and the list of the permissions check nothing'
    first = src.index('            const poolOfList = pool => {')
    second = src.index('            const poolPermRow = perm =>')
    code = src[first:src.index('            const fetchPools = async')] \
        + src[second:src.index('            const fetchPoolPermissions = async')]
    UNSET = '__undefined__'        # what JSON has no word for
    pools = [[POOL, True], [None, False], ['junk', False], [5, False], [UNSET, False],
             [dict(POOL, poolid=''), False], [dict(POOL, poolid=7), False],
             [dict(POOL, comment={'a': 1}), False], [dict(POOL, vms={'a': 1}), False],
             [dict(POOL, vms='two', comment=None), True], [{'poolid': 'p'}, True],
             [dict(POOL, members=None), True], [dict(POOL, members=[]), True],
             [dict(POOL, members=[{'id': 'storage/pve1/local', 'type': 'storage', 'node': 'pve1',
                                   'storage': 'local'}]), True],
             [dict(POOL, members='bad'), False], [dict(POOL, members={'vmid': 1}), False],
             [dict(POOL, members=[None]), False], [dict(POOL, members=['qemu/100']), False],
             [dict(POOL, members=[{'vmid': 100, 'name': {'a': 1}, 'type': 'qemu'}]), False],
             [dict(POOL, members=[{'vmid': [100], 'type': 'qemu'}]), False]]
    rows = [[ROW, True], [dict(ROW, subject_type='group', permissions=[]), True],
            [None, False], ['junk', False], [5, False], [UNSET, False],
            [dict(ROW, permissions='pool.view'), False], [dict(ROW, permissions=[5]), False],
            [dict(ROW, permissions=['pool.view', None]), False], [dict(ROW, subject_id=''), False],
            [{'permissions': ['pool.view']}, False]]
    out = _node(code + '\nconst und = (v) => v === "__undefined__" ? undefined : v;'
                '\nprocess.stdout.write(JSON.stringify([' + json.dumps(pools) + '.map(([v, said]) => [poolOfList(und(v)), said]),'
                + json.dumps(rows) + '.map(([v, said]) => [poolPermRow(und(v)), said])]));')
    assert all(came == said for came, said in out[0]), out[0]
    assert all(came == said for came, said in out[1]), out[1]


# --- in the browser ---------------------------------------------------------------------------

class _PoolServer(_FakeServer):
    """The routes of the pools on top of the HA fake: the pools, the VMs without a pool, and the
    add of a member, one at a time. `refuse` answers a VMID with (status, body): a body that is
    not a dict goes out as it is, a status of 'abort' means no answer at all. `hold` keeps the
    requests of those VMIDs until release_adds(). `guests` is the list the route answers, and
    `list_answer` anything else, as broken as a proxy in front of the server can make it.
    `second` adds a second cluster (c2) with guests of its own, and `hold_list` keeps the reads
    of the list of those cluster ids until release_lists(). `hold_pools` does the same for the
    reads of the pools, until release_pools(). `status` says which status a read answers with
    instead of 200, by its route. `pools` is the list of the pools of c1 and `pools2` that of
    c2, and `pools_answer` anything else, as broken as a proxy in front of the server can make
    it. `perms_of` says what the permissions of a pool answer, by (cluster id, pool id),
    `hold_perms` keeps those reads until release_perms(), and every permission removed goes to
    `deleted` as (cluster id, pool id, type, who)."""

    def __init__(self, refuse=None, hold=(), guests=None, list_answer=None, second=False, hold_list=(),
                 hold_pools=(), status=None, pools=None, pools2=None, pools_answer=None, perms_of=None,
                 hold_perms=(), **kw):
        kw.setdefault('role', 'standalone')
        super().__init__(clusters=[CLUSTER, CLUSTER2] if second else [CLUSTER], **kw)
        self.guests = [dict(guest) for guest in (GUESTS if guests is None else guests)]
        self.guests_of = {'c1': self.guests, 'c2': [dict(guest) for guest in GUESTS2]}
        self.list_answer = list_answer
        self.refuse = dict(refuse or {})
        self.hold = set(hold)
        self.held_adds = []
        self.added = []
        self.hold_list = set(hold_list)
        self.held_lists = []
        self.hold_pools = set(hold_pools)
        self.held_pools = []
        self.status = dict(status or {})
        self.pools_answer = pools_answer
        # None: the pools as they are, with the adds
        self.pools_of = {'c1': None if pools is None else [dict(pool) for pool in pools],
                         'c2': [dict(POOL2)] if pools2 is None else [dict(pool) for pool in pools2]}
        # as broken an answer as it is stays as it is: the dialog has to take it
        self.perms_of = {key: dict(answer) if isinstance(answer, dict) else answer
                         for key, answer in (perms_of if perms_of is not None else PERMS).items()}
        self.hold_perms = set(hold_perms)
        self.held_perms = []
        self.deleted = []

    def _answer(self, route, status, data):
        return route.fulfill(status=status, body=json.dumps(data), headers={'Content-Type': 'application/json'})

    def _read(self, route, path, data, refused):
        """A read answers its data, or the status the test gave its route with a line that says so."""
        return self._answer(route, self.status.get(path, 200), data if self.status.get(path, 200) == 200 else refused)

    def _list(self, route, cid):
        if cid == 'c1' and self.list_answer is not None:
            return self._read(route, LISTS[cid], self.list_answer, {'error': 'the VMs did not come'})
        return self._read(route, LISTS[cid], [dict(guest) for guest in self.guests_of[cid]], {'error': 'the VMs did not come'})

    def release_lists(self):
        for route, cid in self.held_lists:
            self._list(route, cid)
        self.held_lists = []

    def release_pools(self):
        for route, cid in self.held_pools:
            self._pools(route, cid)
        self.held_pools = []

    def _perms(self, route, key):
        answer = self.perms_of.get(key, {'pool_id': key[1], 'permissions': [], 'available_permissions': GIVEABLE})
        return self._read(route, POOLS_OF[key[0]] + f'/{key[1]}/permissions', answer, {'error': 'the permissions did not come'})

    def release_perms(self, key):
        """Answer the held reads of that pool; those of other pools stay held."""
        keep = []
        for route, held in self.held_perms:
            if held == key:
                self._perms(route, held)
            else:
                keep.append((route, held))
        self.held_perms = keep

    def _pools(self, route, cid):
        refused = {'error': 'the pools did not come'}
        if cid == 'c1' and self.pools_answer is not None:
            return self._read(route, POOLS_OF[cid], self.pools_answer, refused)
        pools = self.pools_of[cid]
        if pools is None:
            pools = [dict(POOL, vms=1 + len(self.added))]
        return self._read(route, POOLS_OF[cid], [dict(pool) for pool in pools], refused)

    def release_adds(self):
        for route, vmid in self.held_adds:
            self._add(route, vmid)
        self.held_adds = []

    def _add(self, route, vmid, cid='c1'):
        if vmid in self.refuse:
            answer = self.refuse[vmid]
            if answer == 'abort':
                return route.abort('connectionrefused')
            status, body = answer
            if not isinstance(body, dict):
                # an answer that is no JSON object, as a proxy in front of the server gives
                return route.fulfill(status=status, body=body, headers={'Content-Type': 'text/html'})
            return self._answer(route, status, body)
        self.added.append(vmid)
        self.guests_of[cid] = [guest for guest in self.guests_of[cid] if guest['vmid'] != vmid]
        self.guests = self.guests_of['c1']
        return self._answer(route, 200, {'success': True, 'message': f'VM {vmid} added to pool "pool1"'})

    def handle(self, route):
        req = route.request
        path = re.sub(r'^https?://[^/]+', '', req.url).split('?')[0]
        routes = [*POOLS_OF.values(), *LISTS.values(), *MEMBERS_OF.values()]
        parts = path.split('/')
        # the permissions of a pool, read or one of them removed
        perms = len(parts) > 6 and parts[1:3] == ['api', 'clusters'] and parts[4] == 'pools' \
            and parts[6] == 'permissions'
        if not req.url.startswith(BASE) or (path not in routes and not perms):
            return super().handle(route)
        self.calls.append((req.method, path))
        body = {}
        if req.post_data:
            try:
                body = json.loads(req.post_data)
            except Exception:
                body = {}
        if req.method != 'GET':
            self.bodies.setdefault(path, []).append(body)
        cid = parts[3]
        if req.method == 'GET' and path in POOLS_OF.values():
            if cid in self.hold_pools:
                self.held_pools.append((route, cid))
                return None
            return self._pools(route, cid)
        if req.method == 'GET' and path in LISTS.values():
            if cid in self.hold_list:
                self.held_lists.append((route, cid))
                return None
            return self._list(route, cid)
        if req.method == 'POST' and path in MEMBERS_OF.values():
            vmid = body.get('vmid')
            if vmid in self.hold:
                self.held_adds.append((route, vmid))
                return None
            return self._add(route, vmid, cid)
        if req.method == 'GET' and perms and len(parts) == 7:
            key = (cid, parts[5])
            if key in self.hold_perms:
                self.held_perms.append((route, key))
                return None
            return self._perms(route, key)
        if req.method == 'DELETE' and perms and len(parts) == 9:
            self.deleted.append((cid, parts[5], parts[7], parts[8]))
            return self._answer(route, 200, {'success': True})
        return self._answer(route, 404, {'error': 'not mocked'})


class _PoolApp(_App):
    """_App with a spy on the toasts: they live three seconds, a test reads them later."""

    def __init__(self, browser, server):
        self.server = server
        self.ctx = browser.new_context(viewport={'width': 1600, 'height': 1000})
        self.ctx.add_init_script("""try {
            for (const u of ['admin', 'viewer']) localStorage.setItem('pegaprox_sponsor_v2:' + u, String(Date.now() + 1e10));
            localStorage.setItem('pegaprox-shortcuts-hint-shown', '1');
        } catch (e) {}""")
        self.ctx.add_init_script(TOAST_SPY)
        self.page = self.ctx.new_page()
        self.errors = []
        self.loads = []
        self.page.on('pageerror', lambda e: self.errors.append(f'pageerror: {e}'))
        self.page.on('console', self._console)
        self.page.route('**/*', server.handle)
        self.page.goto(BASE + '/', wait_until='load')
        self.wait_for_app()

    def toasts(self):
        return self.page.evaluate('() => window.__toasts || []')


LABELS = {
    'en': {'permissions': 'Permissions', 'pools': 'Pool Permissions', 'manage': 'Manage Pools',
           'add': 'Add VM to pool'},
    'de': {'permissions': 'Berechtigungen', 'pools': 'Pool-Berechtigungen', 'manage': 'Pools verwalten',
           'add': 'VM zum Pool hinzufügen'},
}


def _open_dialog(page, lang='en'):
    """Settings > Permissions > Pool Permissions, the cluster picked, Manage Pools, and the
    "VM" button of pool1. In a language other than English the settings are opened here too:
    their title is translated, which open_settings() waits for."""
    said = LABELS[lang]
    if lang != 'en':
        page.locator('body').click(position={'x': 5, 'y': 400})
        page.keyboard.press('g')
        page.keyboard.press(',')
    page.get_by_role('button', name=said['permissions'], exact=True).first.click()
    page.wait_for_timeout(300)
    page.get_by_role('button', name=said['pools'], exact=True).first.click()
    page.locator('select:has(option[value="c1"])').first.select_option('c1')
    page.get_by_title(said['manage']).click()
    page.get_by_title(said['add']).first.click()
    # the dialog of Testing and of this change has the pool in its head
    page.get_by_text(f"{said['add']}: pool1").first.wait_for(timeout=5000)
    assert page.locator('[data-pool-pick-dialog="pool1"]').count() == 1, \
        'the dialog has no checkbox for a VM: there a click added one VM and closed the dialog'


@pytest.fixture
def open_pool(browser):
    apps = []

    def _open(**kw):
        app = _PoolApp(browser, _PoolServer(**kw))
        apps.append(app)
        app.open_settings()
        app.page.wait_for_timeout(600)
        _open_dialog(app.page)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def _ids(page):
    return page.locator('[data-pool-pick-row]').evaluate_all('(rows) => rows.map((r) => r.dataset.poolPickRow)')


def _ticked(page):
    return page.locator('[data-pool-pick-box]:checked').evaluate_all('(boxes) => boxes.map((b) => b.dataset.poolPickBox)')


def _box(page, vmid):
    return page.locator(f'[data-pool-pick-box="{vmid}"]')


def _close(page):
    return page.locator('[data-pool-pick-dialog]').get_by_role('button', name='Close', exact=True)


def _adds(app):
    return app.server.calls.count(('POST', MEMBERS))


def _until(page, what, seconds=8):
    deadline = time.time() + seconds
    while time.time() < deadline and not what():
        page.wait_for_timeout(50)
    assert what(), 'the page did not get there in time'


def _add_is(page, state):
    """Wait until the button of the dialog is on or off."""
    page.wait_for_function("(off) => document.querySelector('[data-pool-pick-add]')?.disabled === off",
                           arg=state == 'off', timeout=8000)


def _count(page):
    return page.locator('[data-pool-pick-count]').inner_text()


def _add_button(page):
    return page.locator('[data-pool-pick-add]')


def test_runtime_the_dialog_lists_the_vms_with_a_tick_and_adds_nothing_by_itself(open_pool):
    app = open_pool()
    page = app.page
    assert _ids(page) == ['100', '101', '102', '103']
    assert page.locator('[data-pool-pick-box]').count() == 4 and _ticked(page) == []
    assert _count(page) == '0 selected'
    add = _add_button(page)
    assert add.inner_text() == 'Add 0 to pool' and add.is_disabled()
    assert app.server.calls.count(('GET', LIST)) == 1 and _adds(app) == 0
    assert app.errors == [], app.errors


def test_runtime_the_ticked_vms_are_added_one_after_the_other_and_leave_the_list(open_pool):
    app = open_pool(hold=[100])
    page = app.page
    for vmid in ('100', '102', '103'):
        _box(page, vmid).check()
    assert sorted(_ticked(page)) == ['100', '102', '103'] and _count(page) == '3 selected'
    add = _add_button(page)
    assert add.inner_text() == 'Add 3 to pool'
    add.click()
    # the first VM is asked for, and its answer is held: no second request until it comes
    _until(page, lambda: _adds(app) == 1)
    page.wait_for_timeout(400)
    assert app.server.bodies[MEMBERS] == [{'vmid': 100}], 'the adds wait for each other'
    assert add.is_disabled(), 'no second add while one is under way'
    assert _close(page).is_disabled(), 'the dialog stays while an add is under way'
    # what the add ends with replaces the ticks: they are not to be changed meanwhile
    assert _box(page, '101').is_disabled() and _box(page, '100').is_disabled(), \
        'a tick given while an add is under way is lost when it ends'
    assert page.locator('[data-pool-pick-all]').is_disabled()
    app.server.release_adds()
    _until(page, lambda: app.server.added == [100, 102, 103])
    assert app.server.bodies[MEMBERS] == [{'vmid': 100}, {'vmid': 102}, {'vmid': 103}]
    # what went in is not ticked any more, and the list is read again: they are gone
    _until(page, lambda: _ids(page) == ['101'])
    assert _ticked(page) == [] and add.inner_text() == 'Add 0 to pool'
    assert app.server.calls.count(('GET', POOLS)) >= 2 and app.server.calls.count(('GET', LIST)) >= 2
    toasts = [toast for toast in app.toasts() if 'pool' in toast['text']]
    assert toasts == [{'text': '3 added to pool pool1', 'kind': 'success'}], app.toasts()
    assert app.errors == [], app.errors


def test_runtime_the_search_finds_by_id_and_name_and_takes_all_that_match(open_pool):
    app = open_pool()
    page = app.page
    search, every = page.locator('[data-pool-pick-search]'), page.locator('[data-pool-pick-all]')
    # a click anywhere on a row ticks it, as its checkbox does
    page.locator('[data-pool-pick-row="101"]').click()
    assert _ticked(page) == ['101'] and _count(page) == '1 selected'
    _box(page, '101').uncheck()
    search.fill('app')
    assert _ids(page) == ['102', '103'] and _count(page) == '0 selected · 2 of 4 match'
    every.check()
    assert sorted(_ticked(page)) == ['102', '103']
    search.fill('WEB')
    # the ticks of a VM the search hides are not on the page any more: the count says they are kept
    assert _ids(page) == ['100'] and _count(page) == '2 selected · 1 of 4 match', \
        'a new search leaves the ticks as they are'
    assert not every.is_checked(), 'not every VM the search shows is ticked'
    # taking "all that match" out takes out what the search shows and nothing else
    search.fill('02')
    assert _ids(page) == ['102'] and every.is_checked()
    every.uncheck()
    assert _count(page) == '1 selected · 1 of 4 match' and not every.is_checked()
    search.fill('03 app')
    assert _ids(page) == ['103'], 'one word in the id and one in the name'
    assert _ticked(page) == ['103']
    search.fill('nothing here')
    assert _ids(page) == []
    assert page.locator('[data-pool-pick-none]').inner_text() == 'No VM matches the search'
    assert every.is_disabled()
    # a VM that is ticked and hidden by the search is still added
    assert _add_button(page).inner_text() == 'Add 1 to pool'
    assert search.input_value() == 'nothing here' and _adds(app) == 0
    _add_button(page).click()
    _until(page, lambda: app.server.added == [103])
    _add_is(page, 'off')
    assert app.server.bodies[MEMBERS] == [{'vmid': 103}]
    assert search.input_value() == 'nothing here', 'the search stays what it was'
    # the list is read again: without the search it shows the rest
    search.fill('')
    _until(page, lambda: _ids(page) == ['100', '101', '102'])
    assert app.errors == [], app.errors


@pytest.mark.parametrize('answer,said', [
    ((500, {'error': 'Proxmox API error: config lock'}), 'Proxmox API error: config lock'),
    ((500, {}), 'HTTP 500'),
    ((502, '<html><body>Bad Gateway</body></html>'), 'HTTP 502'),
    ((503, 'null'), 'HTTP 503'),
    ((200, '<html><body>OK</body></html>'), 'HTTP 200'),
    ('abort', 'the server did not answer'),
], ids=['with a reason', 'a status and nothing else', 'no JSON', 'a JSON null', 'a 200 without the confirmation',
        'no answer at all'])
def test_runtime_a_vm_the_pool_did_not_take_stays_ticked_with_the_reason_and_the_others_go_in(open_pool, answer, said):
    # 100 is refused and comes first: an add that stopped at a refusal would leave 102 out
    app = open_pool(refuse={100: answer})
    page = app.page
    _box(page, '100').check()
    _box(page, '102').check()
    _add_button(page).click()
    _until(page, lambda: len(app.server.bodies[MEMBERS]) == 2)
    assert app.server.bodies[MEMBERS] == [{'vmid': 100}, {'vmid': 102}]
    _add_is(page, 'on')
    # the list is read again: 102 is gone, the refused 100 is still there, ticked, with its reason
    _until(page, lambda: _ids(page) == ['100', '101', '103'])
    assert page.locator('[data-pool-pick-error="100"]').inner_text() == f'Could not be added: {said}'
    assert page.locator('[data-pool-pick-error]').count() == 1
    # it stays ticked, for a second try, and the button says so
    assert _ticked(page) == ['100'] and _add_button(page).inner_text() == 'Add 1 to pool'
    toasts = sorted((toast['text'], toast['kind']) for toast in app.toasts() if 'pool' in toast['text'])
    assert toasts == sorted([('1 added to pool pool1', 'success'), ('1 could not be added to the pool', 'error')]), \
        app.toasts()
    # the second try asks for that VM alone
    del app.server.refuse[100]
    _add_button(page).click()
    _until(page, lambda: app.server.added == [102, 100])
    _until(page, lambda: _ids(page) == ['101', '103'])
    assert app.server.bodies[MEMBERS] == [{'vmid': 100}, {'vmid': 102}, {'vmid': 100}]
    assert page.locator('[data-pool-pick-error]').count() == 0 and _ticked(page) == []
    assert app.errors == [], app.errors


def test_runtime_the_dialog_opens_empty_for_the_next_time(open_pool):
    app = open_pool()
    page = app.page
    _box(page, '100').check()
    page.locator('[data-pool-pick-search]').fill('app')
    assert _ids(page) == ['102', '103']
    _close(page).click()
    page.locator('[data-pool-pick-dialog]').wait_for(state='detached', timeout=5000)
    page.get_by_title('Add VM to pool').first.click()
    page.locator('[data-pool-pick-dialog="pool1"]').wait_for(timeout=5000)
    assert _ids(page) == ['100', '101', '102', '103'] and _ticked(page) == []
    assert page.locator('[data-pool-pick-search]').input_value() == ''
    assert _add_button(page).is_disabled()
    assert app.errors == [], app.errors


def test_runtime_the_dialog_speaks_the_language_of_the_user(browser):
    app = _PoolApp(browser, _PoolServer(language='de'))
    try:
        _open_dialog(app.page, 'de')
        page = app.page
        assert page.locator('[data-pool-pick-search]').get_attribute('placeholder') == 'Nach ID oder Name suchen'
        _box(page, '101').check()
        assert _count(page) == '1 ausgewählt'
        assert _add_button(page).inner_text() == '1 in den Pool aufnehmen'
        page.locator('[data-pool-pick-search]').fill('Web')
        assert _ids(page) == ['100']
        assert _count(page) == '1 ausgewählt · 1 von 4 treffen zu'
        assert page.locator('[data-pool-pick-none]').count() == 0
        assert app.errors == [], app.errors
    finally:
        app.ctx.close()


def _to_the_manager(page):
    """Settings > Permissions > Pool Permissions, the cluster picked, Manage Pools: up to the
    button that opens the dialog, and no step further."""
    page.get_by_role('button', name='Permissions', exact=True).first.click()
    page.wait_for_timeout(300)
    page.get_by_role('button', name='Pool Permissions', exact=True).first.click()
    page.locator('select:has(option[value="c1"])').first.select_option('c1')
    page.get_by_title('Manage Pools').click()
    page.wait_for_timeout(500)


@pytest.mark.parametrize('answer, rows', [
    ({'error': 'the proxy in front lost the list'}, []),
    ([None, 'junk', GUESTS[0], 5, GUESTS[1]], ['100', '101']),
], ids=['an object for a list', 'rows that are no guests'])
def test_runtime_a_list_that_is_no_list_of_guests_takes_no_page_down(browser, answer, rows):
    """What the route answers is data. An answer that is not a list of guests is no list: the
    page stays up when the list is read and when the dialog opens, the manager of the pools
    stays, and the dialog shows the guests there are or says that there are none."""
    app = _PoolApp(browser, _PoolServer(list_answer=answer))
    try:
        app.open_settings()
        app.page.wait_for_timeout(600)
        page = app.page
        _to_the_manager(page)
        assert page.get_by_text('Manage Pools', exact=True).first.is_visible(), \
            'the page went blank where the list was read'
        page.get_by_title('Add VM to pool').first.click()
        page.wait_for_timeout(600)
        assert page.locator('body').inner_text().strip() != '', 'the page went blank when the dialog opened'
        assert page.locator('[data-pool-pick-dialog="pool1"]').count() == 1, \
            'the dialog has no checkbox for a VM: there a click added one VM and closed the dialog'
        assert _ids(page) == rows
        if not rows:
            said = page.locator('[data-pool-pick-dialog]').get_by_text('All VMs are already in pools')
            assert said.is_visible()
        assert _add_button(page).is_disabled() and app.errors == [], app.errors
    finally:
        app.ctx.close()


def test_runtime_nothing_closes_the_dialog_while_an_add_is_under_way(open_pool):
    """While an add is under way the dialog stays: Close is off, the Escape key does nothing
    (a layer on top of the settings holds it back, as before this change), and a click where
    the X of the manager behind it is lands on the dialog."""
    app = open_pool(hold=[100])
    page = app.page
    _box(page, '100').check()
    _box(page, '102').check()
    _add_button(page).click()
    _until(page, lambda: _adds(app) == 1)
    assert _close(page).is_disabled(), 'Close is on while an add is under way'
    page.keyboard.press('Escape')
    page.wait_for_timeout(200)
    page.mouse.click(5, 5)
    page.wait_for_timeout(200)
    # a real click where the X of the manager of the pools is
    where, on_top = page.evaluate("""() => {
        const head = [...document.querySelectorAll('h3')].find(h => h.textContent.trim() === 'Manage Pools');
        const r = head.nextElementSibling.getBoundingClientRect();
        const at = [r.x + r.width / 2, r.y + r.height / 2];
        return [at, document.elementFromPoint(at[0], at[1]).className];
    }""")
    assert 'z-[60]' in on_top and 'bg-black/60' in on_top, ('the click would reach the manager: ', on_top)
    page.mouse.click(*where)
    page.wait_for_timeout(300)
    assert page.locator('[data-pool-pick-dialog="pool1"]').count() == 1, \
        'the dialog was closed while an add was under way'
    assert page.get_by_text('Manage Pools', exact=True).first.is_visible()
    # the add goes on to its end
    app.server.release_adds()
    _until(page, lambda: app.server.added == [100, 102])
    _until(page, lambda: _ids(page) == ['101', '103'])
    assert page.locator('[data-pool-pick-dialog="pool1"]').count() == 1 and _close(page).is_enabled()
    toasts = [toast for toast in app.toasts() if 'pool' in toast['text']]
    assert toasts == [{'text': '2 added to pool pool1', 'kind': 'success'}], app.toasts()
    assert app.errors == [], app.errors



def test_runtime_an_add_that_ends_after_the_dialog_of_another_pool_opened_ticks_nothing_there(open_pool):
    """The dialog of one pool is busy with an add when the dialog of another pool is opened
    behind its layer (the buttons of the manager can still be reached by the keyboard). What
    the add ends with ticks nothing in the dialog of the other pool: a VM the first pool
    refused would be added to the second by the next click."""
    app = open_pool(pools=[dict(POOL), dict(POOL3)], hold=[100], refuse={100: (500, {'error': 'locked'})})
    page = app.page
    _box(page, '100').check()
    _add_button(page).click()
    _until(page, lambda: _adds(app) == 1)
    # the "VM" button of pool3 in the manager, as the Enter key on it gives
    page.get_by_title('Add VM to pool').nth(1).dispatch_event('click')
    page.locator('[data-pool-pick-dialog="pool3"]').wait_for(timeout=5000)
    app.server.release_adds()
    _until(page, lambda: ('1 could not be added to the pool', 'error') in
           [(toast['text'], toast['kind']) for toast in app.toasts()])
    page.wait_for_timeout(600)
    assert page.locator('[data-pool-pick-dialog="pool3"]').count() == 1
    assert _ticked(page) == [], 'the refused VM of pool1 is ticked in the dialog of pool3'
    assert page.locator('[data-pool-pick-error]').count() == 0
    assert _add_button(page).inner_text() == 'Add 0 to pool' and _add_button(page).is_disabled()
    assert app.errors == [], app.errors

def test_runtime_an_id_that_names_a_member_of_object_shows_no_reason_of_its_own(open_pool):
    """The reasons are kept by the id of the VM. An id that is the name of a member of Object
    is no reason: nothing is said of such a VM before the pool refused it."""
    guests = [dict(GUESTS[0], vmid='toString')] + GUESTS[1:]
    app = open_pool(guests=guests, refuse={'toString': (500, {'error': 'the id is no number'})})
    page = app.page
    assert _ids(page) == ['toString', '101', '102', '103']
    assert page.locator('[data-pool-pick-error]').count() == 0, 'a reason was shown where none was given'
    # another VM goes in: nothing was refused, so no row says so
    _box(page, '102').check()
    _add_button(page).click()
    _until(page, lambda: _ids(page) == ['toString', '101', '103'])
    assert page.locator('[data-pool-pick-error]').count() == 0, \
        'an id that names a member of Object read as a reason although nothing was refused'
    # the pool refuses that VM: now, and only now, its row says why
    _box(page, 'toString').check()
    _add_button(page).click()
    _until(page, lambda: page.locator('[data-pool-pick-error="toString"]').count() == 1)
    said = page.locator('[data-pool-pick-error="toString"]').inner_text()
    assert said == 'Could not be added: the id is no number'
    assert page.locator('[data-pool-pick-error]').count() == 1 and _ticked(page) == ['toString']
    assert app.errors == [], app.errors


@pytest.mark.parametrize('answer, rows', [
    ([GUESTS[0], {'vmid': 104, 'name': {'a': 1}}, {'vmid': 105, 'status': ['running']},
      {'name': 'no id'}, {'vmid': ''}, GUESTS[1]], ['100', '101']),
    ([GUESTS[0], {'vmid': 106, 'node': 'pve9'}, {'vmid': 107, 'status': 'running'}, {'vmid': '108'}],
     ['100', '106', '107', '108']),
], ids=['objects where texts are, and no id', 'a guest of a few words only'])
def test_runtime_a_guest_the_dialog_cannot_show_is_no_guest(browser, answer, rows):
    """A guest needs an id that is a number or a text, and texts where it says its name, its
    node and its state. An object where a text is expected cannot be drawn: React gives up
    and takes the whole page down. Such a guest is left out, and the others are shown."""
    app = _PoolApp(browser, _PoolServer(list_answer=answer))
    try:
        app.open_settings()
        app.page.wait_for_timeout(600)
        page = app.page
        _to_the_manager(page)
        page.get_by_title('Add VM to pool').first.click()
        page.wait_for_timeout(600)
        assert page.locator('body').inner_text().strip() != '', 'the page went blank when the dialog opened'
        assert page.locator('[data-pool-pick-dialog="pool1"]').count() == 1
        assert _ids(page) == rows
        assert app.errors == [], app.errors
    finally:
        app.ctx.close()


def _other_cluster_picked(page):
    """The manager of the pools closed, the second cluster picked in the select of the tab, and
    the manager of its pools opened again: up to the button that opens the dialog."""
    page.locator('h3:has-text("Manage Pools") + button').click()
    page.wait_for_timeout(300)
    page.locator('select:has(option[value="c1"])').first.select_option('c2')
    page.get_by_title('Manage Pools').click()
    page.wait_for_timeout(500)


def test_runtime_the_dialog_shows_no_vm_of_a_cluster_that_was_left(browser):
    """The manager of the pools was open for one cluster, closed, and another cluster was
    picked: the dialog lists the guests of the cluster picked now, and none until their list
    comes. The list of the cluster before stayed before, and a tick on it added its VMs to
    a pool of the cluster picked since."""
    app = _PoolApp(browser, _PoolServer(second=True, hold_list=['c2']))
    try:
        app.open_settings()
        page = app.page
        page.wait_for_timeout(600)
        _to_the_manager(page)
        _until(page, lambda: app.server.calls.count(('GET', LIST)) == 1)
        _other_cluster_picked(page)
        page.get_by_title('Add VM to pool').first.click()
        page.wait_for_timeout(500)
        assert page.locator('[data-pool-pick-dialog="pool2"]').count() == 1
        assert _ids(page) == [], 'the guests of the cluster before are listed under the cluster picked since'
        assert _add_button(page).is_disabled()
        app.server.release_lists()
        _until(page, lambda: _ids(page) == ['200', '201'])
        assert app.errors == [], app.errors
    finally:
        app.ctx.close()


def test_runtime_an_answer_that_comes_for_a_cluster_that_was_left_is_no_list(browser):
    """The list of the cluster before comes late, after another cluster was picked and its list
    is there: it replaces nothing."""
    app = _PoolApp(browser, _PoolServer(second=True, hold_list=['c1']))
    try:
        app.open_settings()
        page = app.page
        page.wait_for_timeout(600)
        _to_the_manager(page)
        page.wait_for_timeout(300)
        _other_cluster_picked(page)
        page.get_by_title('Add VM to pool').first.click()
        page.wait_for_timeout(500)
        assert _ids(page) == ['200', '201'], 'the guests of the cluster picked now are not listed'
        app.server.release_lists()
        page.wait_for_timeout(800)
        assert _ids(page) == ['200', '201'], 'the late list of the cluster before replaced the list of the cluster picked now'
        assert app.errors == [], app.errors
    finally:
        app.ctx.close()


def _pool_rows(page):
    return page.get_by_title('Add VM to pool').count()


def test_runtime_the_manager_shows_no_pool_of_a_cluster_that_was_left(browser):
    """The manager of the pools was open for one cluster, closed, and another cluster was
    picked: until the pools of the cluster picked now come, the manager lists none, and then
    those. Before, it listed the pools of the cluster before, and the dialog could be opened
    for a pool id of that cluster."""
    app = _PoolApp(browser, _PoolServer(second=True, hold_pools=['c2']))
    try:
        app.open_settings()
        page = app.page
        page.wait_for_timeout(600)
        _to_the_manager(page)
        _until(page, lambda: _pool_rows(page) == 1)
        _other_cluster_picked(page)
        assert _pool_rows(page) == 0, 'the pools of the cluster before are listed under the cluster picked since'
        app.server.release_pools()
        _until(page, lambda: _pool_rows(page) == 1 and page.get_by_text('second', exact=True).count() == 1)
        assert page.get_by_text('pool1', exact=True).count() == 0, 'a pool of the cluster before is still listed'
        assert app.errors == [], app.errors
    finally:
        app.ctx.close()


def test_runtime_an_answer_with_the_pools_of_a_cluster_that_was_left_is_no_list(browser):
    """The pools of the cluster before come late, after another cluster was picked and its
    pools are there: they replace nothing."""
    app = _PoolApp(browser, _PoolServer(second=True, hold_pools=['c1']))
    try:
        app.open_settings()
        page = app.page
        page.wait_for_timeout(600)
        _to_the_manager(page)
        page.wait_for_timeout(300)
        _other_cluster_picked(page)
        assert _pool_rows(page) == 1 and page.get_by_text('second', exact=True).count() == 1, 'the pools of the cluster picked now are not listed'
        app.server.release_pools()
        page.wait_for_timeout(800)
        assert page.get_by_text('second', exact=True).count() == 1 and page.get_by_text('pool1', exact=True).count() == 0, \
            'the late pools of the cluster before sat over the pools of the cluster picked now'
        assert app.errors == [], app.errors
    finally:
        app.ctx.close()



def test_runtime_pools_whose_members_cannot_be_drawn_take_no_manager_down(browser):
    """The manager of the pools draws the members of a pool. Members that are no list, a
    member that is no object, or one with an object where the manager draws a text took the
    whole page down as soon as Manage Pools was clicked. Such a pool is no pool; the others
    are listed, a pool that holds a storage among them."""
    answer = [dict(POOL, poolid='pool8', members='qemu/100'), dict(POOL, poolid='pool7', members=[None]),
              dict(POOL, poolid='pool6', members=[{'vmid': 100, 'name': {'a': 1}, 'type': 'qemu'}]),
              dict(POOL3, members=[{'id': 'storage/pve1/local', 'type': 'storage', 'node': 'pve1',
                                    'storage': 'local'}]),
              dict(POOL)]
    app = _PoolApp(browser, _PoolServer(pools_answer=answer))
    try:
        app.open_settings()
        page = app.page
        page.wait_for_timeout(600)
        _to_the_manager(page)
        assert page.get_by_text('Manage Pools', exact=True).first.is_visible(), \
            'the page went blank where the manager drew the members'
        _until(page, lambda: _pool_rows(page) == 2)
        for gone in ('pool8', 'pool7', 'pool6'):
            assert page.get_by_text(gone, exact=True).count() == 0, gone
        assert page.get_by_text('200 - old', exact=True).count() == 1
        assert app.errors == [], app.errors
    finally:
        app.ctx.close()

# --- what the lists take as they come ------------------------------------------------------------

def _to_the_tab(page):
    """Settings > Permissions > Pool Permissions, the cluster c1 picked: the tab with the list
    of its pools, and no manager and no dialog over it."""
    page.get_by_role('button', name='Permissions', exact=True).first.click()
    page.wait_for_timeout(300)
    page.get_by_role('button', name='Pool Permissions', exact=True).first.click()
    page.locator('select:has(option[value="c1"])').first.select_option('c1')
    page.wait_for_timeout(500)


def _tab_pools(page):
    """The pools the tab lists, by id."""
    return page.locator('div.max-h-64.overflow-y-auto > button').evaluate_all(
        '(pools) => pools.map((b) => b.querySelector(".font-medium").lastChild.textContent.trim())')


def _perm_rows(page):
    """Whose permissions the panel of the pool lists, in its order."""
    return page.locator('div.justify-between.p-3').evaluate_all("""(rows) => rows.map((r) => {
        const who = [...r.querySelector('.font-medium').childNodes].find((n) => n.nodeType === 3);
        return who ? who.textContent.trim() : '';
    })""")


def _pool_in_tab(page, poolid):
    return page.get_by_role('button', name=re.compile('^' + poolid + r'\b'))


NO_POOLS = 'No resource pools found in this cluster'
NO_PERMS = 'No permissions configured for this pool'


@pytest.mark.parametrize('answer, listed', [
    ({'error': 'the proxy in front lost the list'}, []),
    ([None, 'junk', 5, POOL], ['pool1']),
    ([{'poolid': 'pool9', 'comment': {'a': 1}}, {'poolid': '', 'comment': 'no id'}, {'vms': 2}, POOL], ['pool1']),
], ids=['an object for a list', 'rows that are no pools', 'a pool that cannot be drawn, and no id'])
def test_runtime_pools_that_come_as_no_list_take_no_page_down(browser, answer, listed):
    """What the route answers is data. An answer that is not a list of pools is no list, and
    a pool with an object where the tab says a text cannot be drawn: React gives up and takes
    the whole page down. The page stays up, the tab lists the pools there are or says that
    there are none, and a pool it lists can be picked."""
    app = _PoolApp(browser, _PoolServer(pools_answer=answer))
    try:
        app.open_settings()
        page = app.page
        page.wait_for_timeout(600)
        _to_the_tab(page)
        assert page.get_by_text('Pool Permissions', exact=True).first.is_visible(), \
            'the page went blank where the pools were read'
        assert _tab_pools(page) == listed, 'other pools are listed than those the answer holds'
        if listed:
            _pool_in_tab(page, listed[0]).click()
            page.wait_for_timeout(500)
            assert page.get_by_role('heading', name='Permissions for "pool1"', exact=True).is_visible()
        else:
            assert page.get_by_text(NO_POOLS).is_visible()
        assert app.errors == [], app.errors
    finally:
        app.ctx.close()


@pytest.mark.parametrize('route, line, what', [
    (POOLS, 'The pools did not come: 500', 'pools'),
    (LIST, 'The VMs without a pool did not come: 500', 'list'),
    (PERMS_OF[('c1', 'pool1')], 'The permissions of the pool did not come: 500', 'permissions'),
], ids=['the pools', 'the VMs without a pool', 'the permissions of a pool'])
def test_runtime_a_read_the_server_refused_says_so_in_the_console(browser, route, line, what):
    """One of the three reads of the pools tab answers a status that is no 200: what it fills
    stays empty, and the page says what it says when there is nothing. The console says that
    the read was refused, and with which status. Before, only a read that threw said
    anything."""
    app = _PoolApp(browser, _PoolServer(status={route: 500}))
    try:
        console = []
        app.page.on('console', lambda msg: console.append((msg.type, msg.text)))
        app.open_settings()
        page = app.page
        page.wait_for_timeout(600)
        if what == 'pools':
            _to_the_tab(page)
            assert page.get_by_text(NO_POOLS).is_visible() and _tab_pools(page) == []
        elif what == 'list':
            _to_the_manager(page)
            page.get_by_title('Add VM to pool').first.click()
            page.wait_for_timeout(600)
            assert page.locator('[data-pool-pick-dialog="pool1"]').count() == 1 and _ids(page) == []
        else:
            _to_the_tab(page)
            _pool_in_tab(page, 'pool1').click()
            page.wait_for_timeout(600)
            assert page.get_by_role('heading', name='Permissions for "pool1"', exact=True).is_visible()
            assert _perm_rows(page) == []
            # the panel says that they could not be read, and not that the pool has none
            assert page.locator('[data-pool-perms-unread]').is_visible()
            assert page.get_by_text(NO_PERMS).count() == 0, 'a refused read says that the pool has no permissions'
            # a read that comes takes the word back
            del app.server.status[route]
            _pool_in_tab(page, 'pool1').click()
            _until(page, lambda: _perm_rows(page) == ['root-pool1'])
            assert page.locator('[data-pool-perms-unread]').count() == 0
        assert ('warning', line) in console, console
        assert app.errors == [], app.errors
    finally:
        app.ctx.close()


@pytest.mark.parametrize('answer, rows, boxes', [
    ([None, 'junk', 5], [], 0),
    ({'pool_id': 'pool1', 'permissions': [None, 'junk', 5, dict(ROW, permissions='pool.view'),
                                          dict(ROW, permissions=['pool.view', None])],
      'available_permissions': {'pool.view': True}}, [], 0),
    ({'pool_id': 'pool1', 'permissions': [dict(ROW, id=9, subject_id='ops'), dict(ROW, id=10, subject_id='')],
      'available_permissions': [GIVEABLE[0], GIVEABLE[1], 7, None, {'x': 1}]}, ['ops'], 2),
], ids=['no object at all', 'rows that are no rows, and no list to give',
        'a row without a holder, and things that are no permissions'])
def test_runtime_permissions_that_come_as_no_lists_take_no_page_down(browser, answer, rows, boxes):
    """What the route answers is data: two lists, of the permissions held on the pool and of
    those that can be given. Anything else is no list and is taken as empty; a row that is no
    row, or that has no holder or no list of permissions, is left out. The page stays up when
    the permissions are read and when the dialog of a permission opens, which lists what can
    be given: there texts only."""
    app = _PoolApp(browser, _PoolServer(perms_of={('c1', 'pool1'): answer}))
    try:
        app.open_settings()
        page = app.page
        page.wait_for_timeout(600)
        _to_the_tab(page)
        _pool_in_tab(page, 'pool1').click()
        page.wait_for_timeout(600)
        assert page.get_by_role('heading', name='Permissions for "pool1"', exact=True).is_visible(), \
            'the page went blank where the permissions were read'
        assert _perm_rows(page) == rows, 'other permissions are listed than the rows the answer holds'
        # what was left out is said, and no answer of these says that the pool has none
        assert page.locator('[data-pool-perms-unread]').is_visible()
        assert page.get_by_text(NO_PERMS).count() == 0
        page.get_by_role('button', name='Add Permission', exact=True).click()
        page.wait_for_timeout(500)
        assert page.get_by_role('heading', name='Add Pool Permission', exact=True).is_visible(), \
            'the page went blank where the dialog of a permission opened'
        assert page.locator('div.z-50 input[type="checkbox"]').count() == boxes, \
            'the dialog offers other permissions than the texts the answer holds'
        assert app.errors == [], app.errors
    finally:
        app.ctx.close()


def _perms_held(app, *keys):
    """Wait until the reads of the permissions of those pools are out and held, in this order."""
    _until(app.page, lambda: [key for _, key in app.server.held_perms] == list(keys))


def test_runtime_the_permissions_of_the_pool_before_are_not_shown_under_the_pool_picked_since(browser):
    """Another pool of the cluster is picked while the permissions of the pool before are
    shown: until those of the pool picked now come, the panel lists none. Before, the rows of
    the pool before stood under the name of the pool picked since from the click on, and for
    good when the answer did not come; their buttons went to the pool picked since."""
    app = _PoolApp(browser, _PoolServer(pools=[dict(POOL), dict(POOL3)], hold_perms=[('c1', 'pool3')],
                                        perms_of={('c1', 'pool1'): dict(PERMS[('c1', 'pool1')], permissions=[ROW]),
                                                  ('c1', 'pool3'): {'pool_id': 'pool3', 'permissions': [ROW3],
                                                                    'available_permissions': GIVEABLE}}))
    try:
        app.open_settings()
        page = app.page
        page.wait_for_timeout(600)
        _to_the_tab(page)
        _pool_in_tab(page, 'pool1').click()
        _until(page, lambda: _perm_rows(page) == ['root-pool1'])
        _pool_in_tab(page, 'pool3').click()
        _perms_held(app, ('c1', 'pool3'))
        page.wait_for_timeout(300)
        assert page.get_by_role('heading', name='Permissions for "pool3"', exact=True).is_visible()
        assert _perm_rows(page) == [], 'the permissions of the pool before are listed under the pool picked since'
        assert page.get_by_text(NO_PERMS).is_visible()
        app.server.release_perms(('c1', 'pool3'))
        _until(page, lambda: _perm_rows(page) == ['ops-pool3'])
        assert page.locator('[data-pool-perms-unread]').count() == 0, 'an answer in full says that it is not'
        assert app.errors == [], app.errors
    finally:
        app.ctx.close()


@pytest.mark.parametrize('picked, row, pools2', [
    (('c1', 'pool3'), ROW3, None),
    (('c2', 'pool2'), ROW2, None),
    (('c2', 'pool1'), ROW4, [dict(POOL, comment='the same id on another cluster')]),
], ids=['for another pool of the cluster', 'for another cluster', 'for the same pool id on another cluster'])
def test_runtime_permissions_that_come_for_a_pool_that_was_left_are_not_shown(browser, picked, row, pools2):
    """The permissions of the pool picked before come late, after another pool was picked and
    its permissions are there: they replace nothing. The pool picked since has another id, or
    another cluster, or, in the third case, the id of the pool before on another cluster.
    Before, their rows stood under the name of the pool picked since, and their buttons went
    to that pool: a permission of another pool was removed by a click that meant the pool
    picked before."""
    held, who = ('c1', 'pool1'), row['subject_id']
    app = _PoolApp(browser, _PoolServer(second=True, pools=[dict(POOL), dict(POOL3)], pools2=pools2, hold_perms=[held],
                                        perms_of={held: dict(PERMS[held], permissions=[ROW]),
                                                  picked: {'pool_id': picked[1], 'permissions': [row],
                                                           'available_permissions': GIVEABLE}}))
    try:
        app.open_settings()
        page = app.page
        page.wait_for_timeout(600)
        page.on('dialog', lambda dialog: dialog.accept())
        _to_the_tab(page)
        _pool_in_tab(page, 'pool1').click()
        _perms_held(app, held)
        if picked[0] == 'c2':
            page.locator('select:has(option[value="c1"])').first.select_option('c2')
            _until(page, lambda: _tab_pools(page) == [picked[1]])
        _pool_in_tab(page, picked[1]).click()
        _until(page, lambda: _perm_rows(page) == [who])
        # the permissions of the pool before come now
        app.server.release_perms(held)
        page.wait_for_timeout(500)
        assert page.get_by_role('heading', name=f'Permissions for "{picked[1]}"', exact=True).is_visible()
        assert _perm_rows(page) == [who], \
            'the late permissions of the pool before sat over the permissions of the pool picked since'
        # the button of a row goes to the pool whose permissions are shown
        page.locator('div.justify-between.p-3:has-text("%s")' % who).get_by_role(
            'button', name='Delete', exact=True).click()
        _until(page, lambda: app.server.deleted)
        assert app.server.deleted == [(picked[0], picked[1], row['subject_type'], who)], \
            'the removal of a permission went to another pool than the one shown'
        assert app.errors == [], app.errors
    finally:
        app.ctx.close()
