"""The sections of an OCFS2 domain in Corporate Redesigned (web/src/cr_ocfs2_ops.js).

CrOcDomain mounts them for a domain PegaProx manages: the heartbeat regions, the nodes, the
heartbeat timing, the cluster network, the kernels and the guest disk hints. What they show is the
status the panel already read; a part of the look sits at the top of the domain or in the view of
the item module that made it, and a part nobody reported is said as not reported, never as fine.
Nothing reads on a timer but a support bundle while it is collected, and that stops once the
bundle ended or the dialog closed. The lock waits are read live on Explain only; the LUNs, the
cluster nodes, the guests and the kernel list when their dialog or section opens. Every change of
the nodes goes through CrOcFlow with a form that carries exactly the fields of its route; the
array of a LUN and the tested kernels are written directly, the kernels with the password. The
regions say how many sit on each array; where each of two arrays carries half, the section, the
acknowledgement and the plan name both, and on two arrays the default target says it turns into 5
or 3.

Repair regions with the domain down may take back a former heartbeat LUN and format a free one that
PegaProx picked: the plan names those (facts.regions.formats), and each is typed by its WWID as for a
LUN the admin picked; two regions a change keeps get a headline of their own.

A node that still counts a removed region as failed gets a line of its own with Add heartbeat LUN,
and Repair regions shows; while a region change runs the line offers nothing. Add heartbeat LUN
also offers a heartbeat LUN this domain had before and says that it is taken back without
formatting; the request is the one of any other LUN. A plan names the failed bits each node counts
now and after it, and a job shows the steps the server names, the new ones included.

Source checks read web/src and the bundle; the pure part of the module runs in node on top of the
pure part of cr_ocfs2.js. The runtime tests drive the built bundle in headless Chromium and skip
where Playwright is not installed. LW Dec 2026
"""
import json
import os
import re
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TAIL = '// LW Oct 2026 (#625) - the banners of a group that fails over automatically'


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _between(src, start, end):
    s = src.index(start)
    return src[s:src.index(end, s)]


@pytest.fixture(scope='module')
def mod():
    return _read('web', 'src', 'cr_ocfs2_ops.js')


@pytest.fixture(scope='module')
def core():
    return _read('web', 'src', 'cr_ocfs2.js')


def _fn(src, name):
    start = re.search(rf'\n        (?:async )?function {name}\(', src).start()
    nxt = re.search(r'\n        (?:async )?function |\n        const [A-Z_]+ = ', src[start + 10:])
    return src[start:start + 10 + nxt.start()] if nxt else src[start:]


def _js(mod, core, expr):
    """What `expr` gives over the pure part of cr_ocfs2.js and of this module."""
    if not shutil.which('node'):
        pytest.skip('needs node')
    head = core[core.index('        const CR_OC_POLL'):core.index('        // --- the parts')]
    own = mod[mod.index('        const CR_OCS_TARGETS'):mod.index('        // --- the parts')]
    code = ('const API_URL = "/api";\n'
            'const crCompare = (a, b) => (a < b ? -1 : a > b ? 1 : 0);\n'
            "const crFill = (s, vars) => Object.keys(vars).reduce((out, k) => out.split(`{${k}}`).join(vars[k]), s || '');\n"
            + head + own + '\nconst out = (' + expr + ');\nprocess.stdout.write(JSON.stringify(out));')
    run = subprocess.run(['node', '-e', code], capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr[-2000:]
    return json.loads(run.stdout)


def _keys(literal):
    """The keys of an object literal's body, shorthand ones included."""
    parts, depth, buf = [], 0, ''
    for ch in literal:
        depth += ch in '([{'
        depth -= ch in ')]}'
        if ch == ',' and depth == 0:
            parts.append(buf)
            buf = ''
        else:
            buf += ch
    parts.append(buf)
    return {p.split(':', 1)[0].strip() for p in parts if p.strip()}


def wwid(n):
    w = f'36001405c0ffee{n:019x}'
    assert len(w) == 33
    return w


# --- the writes ---------------------------------------------------------------------------------

# the fields each planned change carries in its plan's query and its route's body, besides the
# digest, the password and what was typed
FORMS = {
    'heartbeat-add': {'wwid', 'array', 'placement_ack'},
    'heartbeat-release': {'wwids', 'placement_ack'},
    'regions-apply': {'region_target', 'primary_array', 'placement_ack', 'adopt', 'absent_ok', 'offline'},
    'node-add': {'node', 'packages'},
    'datastore-rescan': {'storeid'},
    'datastore-grow': {'storeid'},
    'datastore-slots': {'storeid', 'slots', 'stop_guests'},
    'datastore-fsck': {'storeid', 'mode', 'node', 'remount'},
    'guests-recover': {'guests', 'target'},
    'kernel-qualify': {'node', 'kernel', 'soak_minutes', 'return_guests'},
}


def test_every_change_hands_the_flow_exactly_the_fields_of_its_route(mod, core):
    got = _js(mod, core, '''Object.fromEntries(Object.keys(CR_OCS_FORMS).map(op => [op, crOcsForm(op, {
        wwid: 'w', array: 'a', placement_ack: true, wwids: ['w'], region_target: 4, primary_array: '', adopt: false,
        absent_ok: false, offline: false, node: 'node1', packages: true, storeid: 'san-ds1', slots: 12, stop_guests: false, mode: 'check',
        remount: true, guests: [101], target: '', kernel: '7.0.14-26-pve', soak_minutes: 60, return_guests: true, password: 'pw',
        digest: 'ab', typed: ['x'], extra: 1 })]))''')
    assert {op: set(v) for op, v in got.items()} == FORMS
    # an op this module does not plan gets nothing, and a field left undefined stays out
    assert _js(mod, core, "[crOcsForm('domain-delete', { storeid: 'x' }), crOcsForm('datastore-grow', { storeid: undefined })]") == [{}, {}]
    # each dialog builds its form from exactly those fields
    for op, fields in FORMS.items():
        m = re.search(r'op="%s"(?:(?!<CrOcsPlanned).){0,900}?form=\{\{(.*?)\}\}' % re.escape(op), mod, re.S)
        assert m, op
        assert _keys(m.group(1)) == fields, (op, sorted(_keys(m.group(1)) ^ fields))
    # the module sends no planned write itself: CrOcFlow plans it and sends it with the digest
    assert 'CR_OC_WRITES' not in mod and 'crOcPlanParams' not in mod and '/plan' not in mod
    assert mod.count('<CrOcFlow ') == 1 and 'form={crOcsForm(op, form)}' in _fn(mod, 'CrOcsPlanned')
    # what the plan wants typed and the password are asked by the flow, never here
    # the tested kernels, the pin guard and the guest timeouts are direct writes that take the password themselves
    assert 'data-cr-oc-typed' not in mod
    assert "type=\"password\"" not in mod.replace(_fn(mod, 'CrOcKernels'), '').replace(_fn(mod, 'CrOcGuestTimeouts'), '') \
        .replace(_fn(mod, 'CrOcKernelGuard'), '')


def test_the_only_direct_writes_are_the_array_the_drive_fix_the_kernels_the_bundle_and_the_guest_timeouts(mod):
    writes = re.findall(r"crOcCall\(getAuthHeaders, (?:'(POST|PUT|DELETE)'|method), `?'?([^`',]+)", mod)
    assert sorted(writes) == sorted([
        ('PUT', '${crOcBase(clusterId)}/luns/${encodeURIComponent(wwid)}'),
        ('POST', '${crOcBase(clusterId)}/drive-fix'),
        ('POST', '${base}/support-bundles'),
        ('POST', '${crOcBase(clusterId)}/guest-timeouts'),
        ('POST', '${crOcBase(clusterId)}/domain/kernel-pin-guard'),
        ('', 'path'),
    ]), writes
    kernels = _fn(mod, 'CrOcKernels')
    assert "send('POST', '/ocfs2/kernels', { kernel: k, note, password })" in kernels
    assert "send('DELETE', `/ocfs2/kernels/${encodeURIComponent(k)}`, { password })" in kernels
    send = _between(kernels, 'const send = async (method, path, body) => {', 'const add = async')
    # no kernel goes out without the password, nor one the list would refuse
    assert send.index('if (busy || !password) return false;') < send.index('crOcCall(')
    add = _between(kernels, 'const add = async () => {', 'const remove')
    assert add.index('if (!crOcsKernelOk(k, note)) return;') < add.index("send('POST'")
    fix = _fn(mod, 'CrOcDriveFixDialog')
    assert 'const body = crOcsFixBody(fix, sel, vmids);' in fix
    go = _between(fix, 'const go = async () => {', 'const flip')
    assert go.index('if (busy || jobId || !body) return;') < go.index('crOcCall(')
    array = _fn(mod, 'CrOcArrayDialog')
    # a label is checked before it is saved; the detected array is asked for with null
    assert "onClick={() => ok && send(text.trim())}" in array and 'onClick={() => send(null)}' in array
    assert 'const ok = crOcLabel(text);' in array


def test_the_drive_fix_sends_only_guests_its_hint_names(mod, core):
    many = list(range(100, 260))
    got = _js(mod, core, '''[crOcsFixBody('discard', [101, 102, 999], [101, 102, 103]),
        crOcsFixBody('error_policy', ['103'], [101, 103]),
        crOcsFixBody('discard', [], [101]),
        crOcsFixBody('discard', [999], [101]),
        crOcsFixBody('aio', [101], [101]),
        crOcsFixBody('discard', %s, %s).guests.length]''' % (json.dumps(many), json.dumps(many)))
    # the route takes {guests, what}: what to set as a list, here the one change of the hint
    assert got[0] == {'what': ['discard'], 'guests': [{'vmid': 101}, {'vmid': 102}]}
    assert got[1] == {'what': ['error_policy'], 'guests': [{'vmid': 103}]}
    assert got[2:5] == [None, None, None]
    assert got[5] == 100


# --- who may do what ------------------------------------------------------------------------------

def _gate(**kw):
    g = {'view': True, 'admin': True, 'on': True, 'live': True, 'write': True, 'domain': False, 'scripts': False,
         'create': False, 'remove': False}
    g.update(kw)
    return g


CAN_CASES = [
    # (user role, permissions, gate) -> regions, lun, config, grow, recover, kernels, live, fix
    (('admin', [], _gate(domain=True, grow=True)), (True, True, True, True, True, True, True, True)),
    (('user', ['cluster.admin', 'storage.view'], _gate()), (False, False, False, False, False, False, True, True)),
    (('user', ['cluster.admin', 'storage.view', 'storage.config'], _gate()), (False, True, True, False, False, False, True, True)),
    (('user', ['cluster.admin', 'storage.view', 'storage.config'], _gate(grow=True)), (False, True, True, True, False, False, True, True)),
    # a recovery stops each guest and starts it on the target: vm.migrate alone is not enough
    (('user', ['cluster.admin', 'storage.view', 'vm.migrate'], _gate()), (False, False, False, False, False, False, True, True)),
    (('user', ['cluster.admin', 'storage.view', 'vm.migrate', 'vm.stop', 'vm.start'], _gate()),
     (False, False, False, False, True, False, True, True)),
    # switch off or a standby: nothing writes; the bundle and the lock reads still go on an instance that acts
    (('admin', [], _gate(domain=False, write=False, on=False, grow=True)), (False, False, False, False, False, True, True, False)),
    (('admin', [], _gate(domain=False, write=False, live=False)), (False, False, False, False, False, False, False, False)),
    (('user', ['storage.view'], _gate(admin=False, write=False)), (False, False, False, False, False, False, False, False)),
]


def test_each_action_takes_the_permission_of_its_route(mod, core):
    cases = [{'user': {'role': r, 'permissions': p}, 'gate': g} for (r, p, g), _w in CAN_CASES]
    got = _js(mod, core, '%s.map(c => crOcsCan(c.gate, c.user))' % json.dumps(cases))
    keys = ('regions', 'lun', 'config', 'grow', 'recover', 'kernels', 'live', 'fix')
    assert [tuple(g[k] for k in keys) for g in got] == [w for _c, w in CAN_CASES]
    # the node routes take the Admin role as the region routes do
    assert all(g['nodes'] == g['regions'] for g in got)
    assert _js(mod, core, 'crOcsCan(null, null)')['live'] is False
    assert not re.search(r'\buser\??\.permissions\??\.includes\(', mod)


# --- the look ---------------------------------------------------------------------------------------

REGIONS = {'count': 4, 'target': 4, 'max': 32, 'tolerance': 1, 'tolerance_design': 1, 'per_array': {'array-a': 2, 'array-b': 1},
           'verdict': 'half_on', 'primary_array': '', 'acked': False, 'as_planned': False,
           'list': [{'position': 7, 'wwid': wwid(3), 'role': 'heartbeat', 'array': 'array-c', 'array_source': 'admin', 'former_storeid': 'old-ds'},
                    {'position': 1, 'wwid': wwid(1), 'role': 'datastore', 'storeid': 'san-ds1', 'array': 'array-a', 'array_source': 'probe'},
                    {'position': 2, 'wwid': wwid(2), 'role': 'heartbeat', 'array': 'array-b', 'array_source': 'probe'},
                    {'position': 3, 'role': 'heartbeat'}],
           'candidates': [{'wwid': wwid(9), 'storeid': 'san-ds2', 'array': '', 'eligible': False, 'why': 'array unknown'}]}


def test_a_part_of_the_look_is_found_where_the_status_puts_it(mod, core):
    got = _js(mod, core, '''[crOcsPart({ regions: { count: 1 } }, 'regions'),
        crOcsPart({ views: { ocfs2_watch: { heartbeat: { nodes: {} }, network: { o2net: {} } } } }, 'network'),
        crOcsPart({ views: { ocfs2_regions: { count: 3 } } }, 'regions'),
        crOcsPart({ regions: [{ wwid: 'x' }], views: { ocfs2_regions: { count: 3 } } }, 'regions'),
        crOcsPart({ views: { ocfs2_watch: { kernels: null } } }, 'kernels'),
        crOcsPart({}, 'heartbeat'), crOcsPart(null, 'locks')]''')
    # a list at the top (the database's own regions) is not the look's view of them
    assert got == [{'count': 1}, {'o2net': {}}, {'count': 3}, {'count': 3}, None, None, None]
    # the module that keeps a part goes first: the grow view is keyed by storeid, and a datastore
    # may be called locks or regions
    got = _js(mod, core, '''[crOcsPart({ views: { ocfs2_grow: { locks: { lun_size_bytes: 1 } },
                                         ocfs2_watch: { locks: { 'san-ds1': { node1: null } } } } }, 'locks'),
        crOcsPart({ views: { ocfs2_grow: { regions: { can_grow: true } }, ocfs2_regions: { count: 3 } } }, 'regions')]''')
    assert got == [{'san-ds1': {'node1': None}}, {'count': 3}]


def test_the_regions_read_in_o2cb_order_with_every_array_named(mod, core):
    got = _js(mod, core, '''[crOcsRegions({ views: { ocfs2_regions: %s } }), crOcsRegions({}),
        crOcsRepair({ items: [{ code: 'heartbeat_region_set_differs' }] }), crOcsRepair({ items: [{ code: 'heartbeat_lun_missing' }] }),
        crOcsRepair({ items: [{ code: 'placement_one_array' }] }), crOcsAckArrays(null, 'array-b')]''' % json.dumps(REGIONS))
    r = got[0]
    # the entry without a WWID is left out; the rest goes by position
    assert [x['position'] for x in r['list']] == [1, 2, 7]
    assert r['arrays'] == ['array-a', 'array-b', 'array-c']
    # the view says half_on alone: the array is the one at half or more
    assert (r['halves'], r['asPlanned'], r['target'], r['tolerance'], r['count']) == (['array-a'], False, 4, 1, 4)
    assert got[1] is None
    assert got[2] == {'repair': True, 'differs': True} and got[3] == {'repair': True, 'differs': False}
    assert got[4] == {'repair': False, 'differs': False} and got[5] == ['array-b']


DOMAIN = {'domain': 'ppexample012', 'managed': True,
          'nodes': {'node1': {'readable': True, 'online': True}, 'node2': {'readable': False, 'online': True},
                    'node3': {'readable': True, 'online': False}, 'node4': {'readable': True}},
          'members': [{'node': 'node3', 'number': 1}, {'node': 'node1', 'number': 2}, {'node': 'node2', 'number': 3}],
          'items': [{'code': 'maint_marker_stale', 'node': 'node1', 'severity': 'warning'},
                    {'code': 'datastore_hanging', 'node': 'node1', 'severity': 'critical'},
                    {'code': 'node_left_cluster', 'node': 'node4', 'severity': 'critical'}]}


def test_the_nodes_and_what_can_be_done_with_each(mod, core):
    can = {'nodes': True, 'rejoin': True, 'recover': True}
    got = _js(mod, core, '''(() => { const d = %s, ms = crOcsMembers(d);
        return { order: ms.map(m => [m.node, m.number, m.online, m.readable]),
                 acts: ms.map(m => crOcsNodeActions(d, m, %s, ms.length)),
                 three: crOcsMembers(d).slice(0, 3).map(m => crOcsNodeActions(d, m, %s, 3).removeOk),
                 pending: crOcsMembers(d).map(m => crOcsNodeActions(Object.assign({}, d, { pending: { kind: 'add' } }), m, %s, 4)),
                 none: crOcsNodeActions(d, ms[1], { nodes: false, rejoin: false, recover: false }, 4) }; })()'''
              % (json.dumps(DOMAIN), json.dumps(can), json.dumps(can), json.dumps(can)))
    # by o2cb number, a node without one last; online only where Proxmox VE says it
    assert got['order'] == [['node3', 1, False, True], ['node1', 2, True, True], ['node2', 3, True, False], ['node4', None, None, True]]
    a = {m: act for (m, *_x), act in zip(got['order'], got['acts'])}
    assert [a[n]['removeOk'] for n in ('node3', 'node1', 'node2', 'node4')] == [True, True, False, True]
    # dead only for a node Proxmox VE has offline or the look found gone from the cluster
    assert [a[n]['dead'] for n in ('node3', 'node1', 'node2', 'node4')] == [True, False, False, True]
    assert [a[n]['rejoin'] for n in ('node3', 'node1', 'node2', 'node4')] == [False, True, False, False]
    # a recovery only where a critical item names the node and Proxmox VE neither has it offline nor
    # lost it from the cluster: its guests are stopped through Proxmox VE first
    assert [a[n]['recover'] for n in ('node3', 'node1', 'node2', 'node4')] == [False, True, False, False]
    # a domain keeps 3 nodes: at 3 nobody can be removed
    assert got['three'] == [False, False, False]
    # while a change is not finished, no node action shows
    assert all(not (x['remove'] or x['dead'] or x['rejoin']) for x in got['pending'])
    assert got['none'] == {'remove': False, 'removeOk': True, 'dead': False, 'rejoin': False, 'recover': False}


def test_the_heartbeat_share_never_reads_a_gap_as_calm(mod, core):
    full = {'nodes': {'node2': {'source': 'sample', 'dead_ms': 60000, 'quorum': 4, 'failed': [], 'margin': 2,
                                'regions': [{'uuid': 'A' * 32, 'num': 0, 'wwid': wwid(1), 'now_ms': 1800, 'peak_1h_ms': 16000,
                                             'peak_24h_ms': 31000, 'quorum': True, 'failed': False},
                                            {'uuid': 'B' * 32, 'num': 1, 'wwid': wwid(2), 'now_ms': 33000, 'quorum': False, 'failed': True}]},
                      'node1': {'source': 'watch', 'dead_ms': None, 'worst_pct': None, 'regions': [{'now_ms': 2000}]}}}
    public = {'node1': {'worst_pct': 12.5, 'margin': 1, 'failed': 0}}
    # JSON turns Infinity into null as well: a share is said as text here, null as 'none'
    got = _js(mod, core, '''({ pct: [crOcHbPct(15000, 60000), crOcHbPct(15000, 0), crOcHbPct(15000, null), crOcHbPct(null, 60000), crOcHbPct(-1, 60000)]
            .map(v => (v === null ? 'none' : String(v))),
        shares: crOcsHeartbeat({ heartbeat: %s }).map(n => [n.worst, ...n.regions.map(x => x.pct)].map(v => (v === null ? 'none' : String(v)))),
        tone: [null, 0, 24.9, 25, 49.9, 50].map(crOcsHbTone), age: [crOcAge(1849), crOcAge(12400), crOcAge(null), crOcAge(-5)],
        full: crOcsHeartbeat({ views: { ocfs2_watch: { heartbeat: %s } } }), pub: crOcsHeartbeat({ heartbeat: %s }), none: crOcsHeartbeat({}) })'''
              % (json.dumps(full), json.dumps(full), json.dumps(public)))
    assert got['pct'] == ['25', 'none', 'none', 'none', 'none']
    assert got['shares'] == [['none', 'none'], ['55', '3', '55']]
    assert got['tone'] == ['neutral', 'success', 'success', 'warning', 'warning', 'error']
    assert got['age'] == [1.8, 12, None, None]
    one, two = got['full']
    # a node without a dead time has no share, and no worst share either
    assert (one['node'], one['deadMs'], one['worst'], one['regions'][0]['pct']) == ('node1', None, None, None)
    # the worst share comes from the regions when the view does not say it; failed ones count
    assert (two['worst'], two['failed'], two['source'], two['margin']) == (55, 0, 'sample', 2)
    assert [[x['pct'], x['quorum'], x['failed']] for x in two['regions']] == [[3, True, False], [55, False, True]]
    assert got['pub'] == [{'node': 'node1', 'source': None, 'deadMs': None, 'quorum': None, 'margin': 1, 'worst': 12.5, 'failed': 0, 'regions': []}]
    assert got['none'] is None


def test_lock_waits_say_none_only_where_the_kernel_can_see_them(mod, core):
    got = _js(mod, core, '''({ s: [crOcsLockSummary(null), crOcsLockSummary({}),
            crOcsLockSummary({ node1: { stats: true, waiting: 0, oldest_ms: 0 }, node2: { stats: true, waiting: 0 } }),
            crOcsLockSummary({ node1: { stats: true, waiting: 0 }, node2: { stats: false, waiting: 0 } }),
            crOcsLockSummary({ node1: { stats: true, waiting: 2, oldest_ms: 12000 }, node2: { stats: true, waiting: 1, oldest_ms: 31000 } })],
        locks: [crOcsLocks({}, { storeid: 'a', locks: { node1: {} } }), crOcsLocks({ views: { ocfs2_watch: { locks: { a: { node2: {} } } } } }, { storeid: 'a' }),
                crOcsLocks({ views: { ocfs2_watch: { locks: { b: {} } } } }, { storeid: 'a' })],
        tone: [null, 9999, 10000, 29999, 30000].map(crOcsLockTone),
        waiters: crOcsWaiters({ waiters: [{ lock: 'M0000000000000000a1b00000001', wait_ms: 2000, holders: [{ node: 'node3', level: 'EX' }] },
                                          { lock: 'W0000000000000000a1b00000002', type: 'W', wait_ms: 9000, path: 'images/101/vm-101-disk-0.qcow2', vmid: 101,
                                            waiting_on_master: ['node2 PR', { node: 'node1', level: 'EX' }] }, 'junk'] }) })''')
    s = got['s']
    assert [x['state'] for x in s] == ['unknown', 'unknown', 'none', 'nostats', 'waiting']
    assert (s[4]['waiting'], s[4]['oldest'], s[4]['node']) == (3, 31000, 'node2')
    assert got['locks'] == [{'node1': {}}, {'node2': {}}, None]
    assert got['tone'] == ['neutral', 'info', 'warning', 'warning', 'error']
    w = got['waiters']
    assert [x['lock'][0] for x in w] == ['W', 'M']
    assert w[0]['queued'] == ['node2 PR', 'node1 EX'] and w[1]['holders'] == ['node3 EX'] and w[0]['vmid'] == 101


def test_a_path_is_fine_only_when_the_full_size_ping_came_back(mod, core):
    cases = [{'small': 0, 'large': 0}, {'small': 0, 'large': 1}, {'small': 1, 'large': 1}, {}, {'small': True, 'large': False},
             {'small': None, 'large': 1}, {'small': '-', 'large': '-'}, {'large': True}]
    got = _js(mod, core, '%s.map(crOcsPath)' % json.dumps(cases))
    assert got == ['ok', 'blocked', 'untestable', 'unknown', 'blocked', 'unknown', 'unknown', 'ok']
    net = {'o2net': {'node2': {'node1': {'mtu': 9000, 'small': 0, 'large': 1}}, 'node1': {'node2': {'mtu': 1500, 'small': 0, 'large': 0}}},
           'iscsi': {'10.0.0.5': {'node1': {'mtu': 1500, 'dev': 'ens19', 'small': 1, 'large': 1}}}}
    got = _js(mod, core, '[crOcsNetwork({ network: %s }), crOcsNetwork({})]' % json.dumps(net))
    assert got[0]['o2net'] == [{'node': 'node1', 'peer': 'node2', 'mtu': 1500, 'path': 'ok'},
                               {'node': 'node2', 'peer': 'node1', 'mtu': 9000, 'path': 'blocked'}]
    assert got[0]['iscsi'] == [{'ip': '10.0.0.5', 'node': 'node1', 'dev': 'ens19', 'mtu': 1500, 'path': 'untestable'}]
    assert got[1] is None
    # the addresses are only for a cluster admin
    assert 'const net = full ? crOcsNetwork(d) : null;' in _fn(mod, 'CrOcNetwork')


def test_kernels_are_rated_listed_and_added_as_the_server_takes_them(mod, core):
    body = {'shipped': [{'release': '7.0.14-26-pve', 'note': 'ran here'}],
            'kernels': [{'kernel': '7.0.14-26-pve', 'source': 'shipped'}, {'kernel': '7.1', 'note': 'series', 'added_by': 'root'},
                        {'kernel': '6.8.12-4-pve', 'result': 'bad', 'source': 'shipped', 'note': 'oops'}, {'note': 'no kernel'}]}
    view = {'list_version': '2026-12-01', 'nodes': {'node2': {'running': '7.0.14-26-pve', 'running_state': 'tested', 'next': '7.0.15-1-pve',
                                                              'next_state': 'patch'},
                                                    'node1': {'running': '7.2.1-1-pve', 'running_state': 'weird'}}}
    got = _js(mod, core, '''({ list: crOcsKernelList(%s), nodes: crOcsKernelNodes({ views: { ocfs2_watch: { kernels: %s } } }),
        ok: [['7.0.14-26-pve', ''], ['7.0', 'note'], ['', ''], ['pve-7', ''], ['7.0;reboot', ''], ['7.0', 'x'.repeat(201)], ['7.0', 'a\\nb']]
            .map(([k, n]) => crOcsKernelOk(k, n)),
        tone: ['tested', 'patch', 'untested', 'bad', 'unknown', 'x'].map(crOcKernelTone) })''' % (json.dumps(body), json.dumps(view)))
    # each kernel once per source; only an admin's entry is removable, a bad one says so
    assert [(r['kernel'], r['source'], r['bad']) for r in got['list']] == [
        ('7.0.14-26-pve', 'shipped', False), ('7.1', 'admin', False), ('6.8.12-4-pve', 'shipped', True)]
    assert got['list'][1]['by'] == 'root'
    assert got['nodes']['version'] == '2026-12-01'
    assert [(n['node'], n['state'], n['nextState']) for n in got['nodes']['nodes']] == [('node1', 'unknown', 'unknown'), ('node2', 'tested', 'patch')]
    assert got['ok'] == [True, True, False, False, False, False, False]
    assert got['tone'] == ['success', 'info', 'warning', 'error', 'neutral', 'neutral']
    kernels = _fn(mod, 'CrOcKernels')
    # the list is read for an administrator once, and again after a change; it holds for the whole
    # installation and goes with the managed domain only, never with one a discovery found
    assert 'const listed = can.kernels && full && d.managed === true;' in kernels
    assert 'useEffect(() => { if (listed) read(); }, [listed]);' in kernels
    assert kernels.count('can.kernels && full') == 1
    assert kernels.count("crOcCall(getAuthHeaders, 'GET', '/ocfs2/kernels'") == 1


def test_disk_hints_add_up_per_datastore_and_code(mod, core):
    items = [{'code': 'disk_cache_unsafe', 'severity': 'warning', 'storage': 'san-ds1', 'vmid': 101, 'message': 'cache=unsafe'},
             {'code': 'disk_cache_unsafe', 'severity': 'warning', 'storage': 'san-ds1', 'vmid': 102, 'message': 'cache=unsafe'},
             {'code': 'datastore_disks_without_discard', 'severity': 'info', 'storage': 'san-ds1', 'count': 3, 'vmids': [105, 104, 104]},
             {'code': 'disk_no_iothread', 'severity': 'info', 'storage': 'san-ds0', 'count': 7, 'vmids': []},
             {'code': 'disk_error_policy', 'severity': 'info', 'storage': 'san-ds0', 'count': 2, 'vmids': [110, 'x']},
             {'code': 'paths_degraded', 'severity': 'warning', 'node': 'node2'}]
    got = _js(mod, core, 'crOcsHints({ items: %s })' % json.dumps(items))
    assert [g['storage'] for g in got] == ['san-ds0', 'san-ds1']
    ds0, ds1 = ({r['code']: r for r in g['rows']} for g in got)
    assert (ds1['disk_cache_unsafe']['count'], ds1['disk_cache_unsafe']['vmids']) == (2, [101, 102])
    assert (ds1['datastore_disks_without_discard']['vmids'], ds1['datastore_disks_without_discard']['fix']) == ([104, 105], 'discard')
    assert ds0['disk_error_policy']['fix'] == 'error_policy' and ds0['disk_error_policy']['vmids'] == [110]
    assert ds0['disk_no_iothread']['fix'] == '' and ds0['disk_no_iothread']['count'] == 7
    # the warning first
    assert got[1]['rows'][0]['code'] == 'disk_cache_unsafe'


def test_a_recovery_takes_guests_picked_on_the_node_and_starts_them_elsewhere(mod, core):
    # the route moves VMs only: a container on the node is no pick
    vms = [{'vmid': 101, 'node': 'node1', 'status': 'running', 'name': 'db', 'type': 'qemu'},
           {'vmid': 102, 'node': 'node1', 'status': 'stopped', 'type': 'qemu'},
           {'vmid': 103, 'node': 'node2', 'status': 'running', 'type': 'qemu'}, {'vmid': 104, 'node': 'node1', 'status': 'paused', 'type': 'qemu'},
           {'vmid': 105, 'node': 'node1', 'status': 'running', 'template': 1, 'type': 'qemu'},
           {'vmid': 106, 'node': 'node1', 'status': 'running', 'type': 'lxc'}, {'vmid': 107, 'node': 'node1', 'status': 'running'},
           {'vmid': 'x', 'node': 'node1', 'status': 'running', 'type': 'qemu'}]
    got = _js(mod, core, '[crOcsRecoverable(%s, "node1"), crOcsTargets(%s, "node1"), crOcsRecoverable(null, "node1")]'
              % (json.dumps(vms), json.dumps(DOMAIN)))
    assert [g['vmid'] for g in got[0]] == [101, 104]
    # never the node itself, nor one that is offline or was not read
    assert got[1] == ['node4'] and got[2] == []
    rec = _fn(mod, 'CrOcRecoverDialog')
    # nothing is picked for the admin: each guest is a click
    assert 'const [sel, setSel] = useState([]);' in rec
    # the route takes no recovery without its target, nor more than 20 guests at once
    assert 'ready={picked.length > 0 && targets.includes(target)}' in rec
    assert 'list.length < CR_OCS_RECOVER_MAX' in rec and 'const CR_OCS_RECOVER_MAX = 20;' in mod
    assert '<option value="" disabled>{t(\'selectNode\')}</option>' in rec


def test_the_add_node_list_slots_and_bundle_read_strictly(mod, core):
    got = _js(mod, core, '''({ add: crOcsAddable([{ node: 'node5', status: 'online' }, { node: 'node1', status: 'online' },
            { node: 'node6', status: 'offline' }, { node: 'bad name', status: 'online' }, null], %s),
        slots: [['9', 8], ['8', 8], ['256', 8], ['12 ', 8], ['1e1', 8], ['2', null], ['1', null], ['x', 8]].map(([s, n]) => crOcsSlotsOk(s, n)),
        bundle: [crOcsBundle({ id: 'abcdef0123456789', state: 'done', sha256: 'ab'.repeat(32), size_bytes: 5,
                               nodes: { node1: { state: 'done', bytes: 4 }, node2: { cut: true } } }),
                 crOcsBundle({ id: 'ABCDEF0123456789', state: 'done' }), crOcsBundle({ id: 'abcdef0123456789', state: 'gone' }),
                 crOcsBundle({ id: 'abcdef0123456789', state: 'running', sha256: 'zz' })] })''' % json.dumps(DOMAIN))
    assert got['add'] == ['node5']
    assert got['slots'] == [True, False, False, True, False, True, False, False]
    b = got['bundle']
    assert (b[0]['sha'], b[0]['size'], [n['node'] for n in b[0]['nodes']], b[0]['nodes'][1]['cut']) == ('ab' * 32, 5, ['node1', 'node2'], True)
    assert b[1] is None and b[2] is None and b[3]['sha'] == ''


# --- what goes out when -----------------------------------------------------------------------------

def test_only_a_bundle_being_collected_is_read_on_a_timer(mod):
    timers = re.findall(r'setTimeout\(([^,]+),', mod)
    assert sorted(timers) == sorted(['poll', '() => ctrl.abort()', '() => { a.remove(); URL.revokeObjectURL(a.href); }']), timers
    assert 'setInterval' not in mod
    bundle = _fn(mod, 'CrOcBundleDialog')
    poll = _between(bundle, 'const poll = async () => {', 'poll();')
    # a bundle that ended returns before the next read is armed, so does one the server lost
    ended = poll.index("if (b.state !== 'running') return;")
    lost = poll.index('if (r.status === 404) { setGone(true); return; }')
    arm = poll.index('timer = setTimeout(poll, b ? CR_OCS_BUNDLE_POLL : CR_OCS_BUNDLE_POLL * 3);')
    assert ended < arm and lost < arm and 'if (stop) return;' in poll
    assert 'return () => { stop = true; clearTimeout(timer); };' in bundle
    assert 'if (!CR_OCS_BUNDLE_RE.test(id)) return undefined;' in bundle
    assert 'const CR_OCS_BUNDLE_POLL = 3000;' in mod
    # the file comes with the auth headers as a Blob; a bundle id the server did not give is never used
    assert "headers: getAuthHeaders(), signal: ctrl.signal" in bundle and 'URL.createObjectURL(blob)' in bundle
    assert 'if (CR_OCS_BUNDLE_RE.test(bid)) {' in bundle and "{ domain: d.domain }" in bundle


def test_the_live_reads_go_out_when_a_dialog_opens_or_on_a_click(mod):
    # the lock waits: one read on open, again on the button, never from the table cell itself
    assert mod.count('/locks?node=') == 1 and '/locks?node=' in _fn(mod, 'CrOcLocksDialog')
    assert 'useCrOcLocks' not in mod and 'crOcCall' not in _fn(mod, 'CrOcLockCell')
    locks = _fn(mod, 'CrOcLocksDialog')
    assert 'useEffect(() => { read(); }, []);' in locks and 'onClick={read}' in locks and 'CR_OC_LIVE_MS' in locks
    # Explain only for a cluster admin on an instance that acts, and only when something waits
    cell = _fn(mod, 'CrOcLockCell')
    assert "const live = !!gate && gate.admin === true && gate.live === true;" in cell
    assert "{s.state === 'waiting' && live && s.node && (" in cell
    # the LUNs of a new heartbeat LUN, the nodes of a new member, the guests of a recovery: once each
    assert mod.count('useCrOcLuns(') == 1 and 'useCrOcLuns(' in _fn(mod, 'CrOcHbAddDialog')
    assert mod.count('/nodes`') == 1 and '/nodes`' in _fn(mod, 'CrOcNodeAddDialog')
    assert mod.count('/vms`') == 1 and '/vms`' in _fn(mod, 'CrOcRecoverDialog')
    assert 'useEffect(() => { if (nodes.length) read(); }, []);' in _fn(mod, 'CrOcHbAddDialog')
    # no section reads anything when it renders, but the kernel list of an administrator
    for name in ('CrOcRegions', 'CrOcNodes', 'CrOcHeartbeat', 'CrOcNetwork', 'CrOcHints'):
        assert 'crOcCall(' not in _fn(mod, name), name


def test_a_node_dialog_opens_only_for_an_op_the_panel_plans(mod):
    nodes = _fn(mod, 'CrOcNodes')
    # remove, dead and rejoin are the panel's simple dialogs: a button shows only when the panel has one
    assert "const simple = (op) => typeof CR_OC_SIMPLE === 'object' && !!CR_OC_SIMPLE[op];" in nodes
    for op in ('maint-rejoin', 'node-remove', 'node-dead'):
        assert f"simple('{op}') && (" in nodes, op
    assert 'form={{ node: dlg.node }}' in nodes
    # Remove stays off below 3 nodes and for a node the look could not read, and says why
    # both sit in the menu of the row; the item stays off with the reason in its title
    assert 'disabled: !a.removeOk,' in nodes and "onClick: () => a.removeOk && setDlg(" in nodes
    assert "t(m.readable ? 'ocfs2NodeRemoveNeedsThree' : 'ocfs2NodeNotRead')" in nodes


def test_the_dialogs_the_panel_opens_by_kind(mod):
    assert re.search(r"const CR_OCS_DIALOGS = \['node-add', 'bundle', 'rescan', 'grow', 'slots', 'fsck', 'locks'\];", mod)
    ops = _fn(mod, 'CrOcOpsDialog')
    for kind, comp in (('node-add', 'CrOcNodeAddDialog'), ('bundle', 'CrOcBundleDialog'), ('rescan', 'CrOcRescanDialog'),
                       ('grow', 'CrOcGrowDialog'), ('slots', 'CrOcSlotsDialog'), ('fsck', 'CrOcFsckDialog'), ('locks', 'CrOcLocksDialog')):
        assert f"o.kind === '{kind}'" in ops and f'<{comp} ' in ops, kind
    # a datastore the domain does not have opens nothing, nor a node name that is none
    assert 'if (!ds) return null;' in ops and "CR_OC_NODE_RE.test(String(o.node || ''))" in ops
    # the sections all take the panel's props
    for name in ('CrOcRegions', 'CrOcKernels', 'CrOcHints'):
        assert f'function {name}({{ clusterId, d, gate, full, onChanged }})' in mod, name
    # the members section takes the header actions of the tab on top
    assert 'function CrOcNodes({ clusterId, d, gate, full, onChanged, actions })' in mod


# --- wiring, words, style -------------------------------------------------------------------------------

def test_the_module_shares_no_constant_name_with_the_panel(mod, core):
    # the files run in one scope: a const declared twice stops the whole bundle
    def consts(src):
        return set(re.findall(r'^        const ([A-Za-z_$][\w$]*) = ', src, re.M))

    def fns(src):
        return set(re.findall(r'^        (?:async )?function ([A-Za-z_$][\w$]*)\(', src, re.M))
    mine, theirs = consts(mod) | fns(mod), consts(core) | fns(core)
    assert not (mine & theirs), sorted(mine & theirs)
    assert all(n.startswith(('CR_OCS_', 'crOcs')) for n in consts(mod)), sorted(consts(mod))


def test_the_module_is_built_shipped_and_plain(mod):
    build = _read('web', 'Dev', 'build.sh')
    assert build.index('    cr_ocfs2.js\n') < build.index('    cr_ocfs2_ops.js\n') < build.index('    blueprints.js\n')
    assert 'web/src/cr_ocfs2_ops.js' in json.loads(_read('version.json'))['update_files']
    html = _read('web', 'index.html')
    assert 'function CrOcRegions(' in html and 'function CrOcOpsDialog(' in html and 'function CrOcBundleDialog(' in html
    assert '\u2014' not in mod and '\u2013' not in mod
    for bad in ('window.confirm', 'localStorage', 'sessionStorage', 'toLocale', 'new Intl.', 'dangerouslySetInnerHTML', 'innerHTML'):
        assert bad not in mod, bad
    icons = set(re.findall(r'^            ([A-Z][A-Za-z0-9]*):', _read('web', 'src', 'icons.js'), re.M))
    used = set(re.findall(r'Icons\.([A-Z][A-Za-z0-9]*)', mod))
    assert used and used <= icons, sorted(used - icons)
    html_src = _read('web', 'index.html.original')
    block = _between(html_src, '/* LW Nov 2026 - the OCFS2 datastores of Datacenter > Storage (cr_ocfs2.js) */', '/* -- 14. phones')
    styled = set(re.findall(r'\.(cr-oc-[a-z-]+)', block))
    names = re.findall(r'className=(?:"([^"]*)"|\{`([^`]*)`\})', mod)
    classes = {c for pair in names for part in pair for c in re.findall(r'(?<![\w-])cr-oc-[a-z-]+', part)}
    assert classes <= styled, sorted(classes - styled)


def _blocks():
    src = _read('web', 'src', 'translations.js')
    starts = [(m.start(), m.group(1)) for m in re.finditer(r'^ {12}([a-z]{2}): \{$', src, re.M)]
    return {lang: src[pos:(starts[i + 1][0] if i + 1 < len(starts) else len(src))] for i, (pos, lang) in enumerate(starts)}


def test_every_key_of_the_module_is_in_english_once_before_the_pinned_tail(mod):
    used = set(re.findall(r"'(ocfs2[A-Z][A-Za-z0-9]*)'", mod))
    assert len(used) > 180
    en = _blocks()['en']
    tail = en.index(TAIL)
    for key in used:
        found = list(re.finditer(rf"^ {{16}}{key}: '((?:[^'\\]|\\.)*)',$", en, re.M))
        assert len(found) == 1, key
        assert found[0].start() < tail, key
        value = found[0].group(1)
        assert value and '\u2014' not in value and '\u2013' not in value, key
    # the generic words it takes from elsewhere
    for key in re.findall(r"\bt\('([a-z][A-Za-z]*)'\)", mod):
        assert re.search(rf'^ {{16}}{key}: ', en, re.M), key


def test_the_words_say_what_the_specs_promise(mod):
    en = _blocks()['en']

    def value(key):
        return re.search(rf"^ {{16}}{key}: '((?:[^'\\]|\\.)*)',$", en, re.M).group(1)
    assert '{count}' in value('ocfs2RegionsSummary') and '{tolerance}' in value('ocfs2RegionsSummary')
    assert 'default' in value('ocfs2RegionTarget4') and '(two may stall)' in value('ocfs2RegionTarget5')
    assert '1 GiB' in value('ocfs2HbAddIntro') and 'unmap it only once the job is done' in value('ocfs2HbReleaseIntro')
    assert 'never started twice' in value('ocfs2RecoverIntro') and 'stopped' in value('ocfs2RecoverIntro')
    assert '-fn' in value('ocfs2FsckModeCheck') and '-fy' in value('ocfs2FsckModeRepair')
    assert 'one hour' in value('ocfs2BundleIntro') and 'removed' in value('ocfs2BundleIntro')
    assert 'werror=stop' in value('ocfs2ErrorPolicyFixIntro')
    # an even split over two arrays: the outage of either one fences, and two arrays get an odd count
    assert 'either {a} or {b}' in value('ocfs2PlacementAckBoth') and 'either one' in value('ocfs2VerdictHalfOnBoth')
    assert 'default' in value('ocfs2RegionTarget4Two') and ' 5 ' in value('ocfs2RegionTarget4Two') and ' 3,' in value('ocfs2RegionTarget4Two')
    assert 'odd' in value('ocfs2RegionsIntroTwo') and 'the outage of either array fences every node' in value('ocfs2RegionsIntroTwo')
    assert 'does not acknowledge the outage of the other one' in value('ocfs2PrimaryArrayEvenHint')


def test_the_o2cb_numbers_come_from_the_members_view(mod, core):
    # the status keeps the members in views.ocfs2_members; a list at the top of the domain goes first
    viewed = {k: v for k, v in DOMAIN.items() if k != 'members'}
    viewed['views'] = {'ocfs2_members': {'members': DOMAIN['members']}}
    got = _js(mod, core, '''[%s, %s].map(d => crOcsMembers(d).map(m => [m.node, m.number]))'''
              % (json.dumps(DOMAIN), json.dumps(viewed)))
    assert got[0] == got[1] == [['node3', 1], ['node1', 2], ['node2', 3], ['node4', None]]


# --- the placement over two arrays ---------------------------------------------------------------

def test_an_even_split_over_two_arrays_names_both_and_a_larger_share_one(mod, core):
    views = [
        # the status names both arrays of an even split, or the one at half or more
        dict(REGIONS, per_array={'array-a': 2, 'array-b': 2}, half_on=['array-a', 'array-b']),
        dict(REGIONS, per_array={'array-a': 3, 'array-b': 2}, half_on=['array-a']),
        # the list counts, also where the counts are not there
        dict(REGIONS, per_array={}, half_on=['array-a', 'array-b']),
        # a status without the list: they come from the counts, the primary one first
        dict(REGIONS, per_array={'array-a': 2, 'array-b': 2}),
        dict(REGIONS, per_array={'array-a': 2, 'array-b': 2}, primary_array='array-b'),
        dict(REGIONS, per_array={'array-a': 1, 'array-b': 2, 'array-c': 1}),
        dict(REGIONS, verdict='spread', per_array={'array-a': 1, 'array-b': 1, 'array-c': 1}, half_on=[]),
    ]
    got = _js(mod, core, '''%s.map(v => crOcsRegions({ views: { ocfs2_regions: v } }))
        .map(r => [r.halves, crOcsAckArrays(r, ''), crOcsAckArrays(r, 'array-c')])''' % json.dumps(views))
    assert got == [
        [['array-a', 'array-b'], ['array-a', 'array-b'], ['array-a', 'array-b']],
        [['array-a'], ['array-a'], ['array-a']],
        [['array-a', 'array-b'], ['array-a', 'array-b'], ['array-a', 'array-b']],
        [['array-a', 'array-b'], ['array-a', 'array-b'], ['array-a', 'array-b']],
        [['array-b', 'array-a'], ['array-b', 'array-a'], ['array-b', 'array-a']],
        [['array-b'], ['array-b'], ['array-b']],
        # nothing at half: the acknowledgement names the primary array picked in the dialog
        [[], [], ['array-c']],
    ]
    # on two arrays the default target of 4 says it becomes 5 or 3; an odd target stays as it is
    got = _js(mod, core, '[[3, 4, 5].map(n => crOcsTargetWord(n, 2)), [3, 4, 5].map(n => crOcsTargetWord(n, 3)), crOcsTargetWord(4, 1)]')
    assert got == [['ocfs2RegionTarget3', 'ocfs2RegionTarget4Two', 'ocfs2RegionTarget5'],
                   ['ocfs2RegionTarget3', 'ocfs2RegionTarget4', 'ocfs2RegionTarget5'], 'ocfs2RegionTarget4']
    # every dialog with the acknowledgement hands it the arrays of the look, both of an even split
    assert mod.count('<CrOcsAck ') == 3
    assert mod.count("<CrOcsAck arrays={crOcsAckArrays(r, '')} ") == 2 and mod.count('<CrOcsAck arrays={crOcsAckArrays(r, primary)} ') == 1


def test_a_plan_names_both_arrays_of_an_even_split_in_its_verdict_and_its_acknowledgement(mod, core):
    got = _js(mod, core, '''(() => {
        const t = (k) => ({ ocfs2VerdictHalfOn: 'one {array}', ocfs2VerdictHalfOnBoth: 'either {a} or {b}',
                            ocfs2PlacementAck: 'ack {array}', ocfs2PlacementAckBoth: 'ack {a} and {b}' }[k] || k);
        const plans = [{ half_on_array: 'array-a', half_on_arrays: ['array-a', 'array-b'], primary_array: '' },
                       { half_on_array: 'array-a', half_on_arrays: ['array-a'], primary_array: 'array-b' },
                       { half_on_array: 'array-a' }, { half_on_array: '', half_on_arrays: [], primary_array: 'array-b' },
                       { half_on_arrays: ['', 7] }, null];
        return [plans.map(crOcHalves),
                [crOcVerdict(t, 'half_on', ['A', 'B']), crOcVerdict(t, 'half_on', ['A']), crOcVerdict(t, 'half_on', []),
                 crOcVerdict(t, 'spread', ['A', 'B']), crOcVerdict(t, 'one_array', ['A']), crOcVerdict(t, '', [])],
                [crOcAckWord(t, ['A', 'B']), crOcAckWord(t, ['A']), crOcAckWord(t, [], 'unknown'), crOcAckWord(t, [])],
                crOcCodeKey('regions_odd_for_two_arrays')]; })()''')
    # both arrays of an even split, else the one at half or more, else the primary one picked
    assert got[0] == [['array-a', 'array-b'], ['array-a'], ['array-a'], ['array-b'], [], []]
    assert got[1] == ['either A or B', 'one A', 'one ?', 'ocfs2VerdictSpread', 'ocfs2VerdictOneArray', None]
    assert got[2] == ['ack A and B', 'ack A', 'ack unknown', 'ack ?']
    # one region more or one fewer gets a headline in the UI's language
    assert got[3] == 'ocfs2CodeRegionsOddForTwo'


# --- the failed bit a removed region leaves, and a heartbeat LUN taken back ----------------------

def _stale(node, severity='critical', **kw):
    i = {'code': 'heartbeat_failed_bit_stale', 'severity': severity, 'node': node,
         'message': f'{node} still counts 1 removed heartbeat region(s) as failed (o2hb number(s) 1).'}
    i.update(kw)
    return i


def test_a_node_that_counts_a_removed_region_as_failed_gets_a_line_and_repair(mod, core):
    items = [_stale('node2', numbers=[1], tolerance=0),
             _stale('node1', 'info', numbers=[4, 1], tolerance=-1),
             # a second item of one node, a node name that is none, and another code
             _stale('node2', numbers=[7], tolerance=3), _stale('bad node', numbers=[1]),
             {'code': 'heartbeat_region_failed', 'severity': 'critical', 'node': 'node5', 'numbers': [2]},
             # what the item does not say is not made up; a severity it does not know warns
             _stale('node3', 'bogus', numbers=['2', 3, None, 1.5]), _stale('node4', 'refusal')]
    got = _js(mod, core, '''[crOcsStaleBits({ items: %s }), crOcsStaleBits({}), crOcsStaleBits(null),
        crOcsRepair({ items: [{ code: 'heartbeat_failed_bit_stale' }] })]''' % json.dumps(items))
    assert got[0] == [
        {'node': 'node1', 'bits': [4, 1], 'margin': 0, 'severity': 'info'},
        {'node': 'node2', 'bits': [1], 'margin': 0, 'severity': 'critical'},
        {'node': 'node3', 'bits': [3], 'margin': None, 'severity': 'warning'},
        {'node': 'node4', 'bits': [], 'margin': None, 'severity': 'warning'},
    ]
    assert got[1] == [] and got[2] == []
    # Repair regions shows for it as well
    assert got[3] == {'repair': True, 'differs': False}
    sec = _fn(mod, 'CrOcRegions')
    # one callout in the worst tone of its nodes offers Add heartbeat LUN where the main button would,
    # and not while a change runs
    assert "const staleAdd = stale.some(x => x.severity !== 'info');" in sec
    assert "{mine && can.regions && staleAdd && (" in sec
    assert "onClick={() => setDlg({ kind: 'hb-add' })} disabled={r.count >= r.max}\n" in sec
    assert 'kind={CR_OC_SEV[staleSev][0]}' in sec


def test_a_former_heartbeat_lun_of_the_domain_is_offered_without_what_only_says_it_carries_the_region(mod, core):
    u = 'A2' * 16
    luns = [{'former_region': {'uuid': u, 'label': 'ppexample012-hb2', 'domain': 'ppexample012'}},
            {'former_region': {'uuid': u, 'label': 'ppother000001-hb2', 'domain': 'ppother000001'}},
            {'former_region': {'uuid': u, 'domain': 'ppexample012'}},
            {'former_region': {'label': 'ppexample012-hb2', 'domain': 'ppexample012'}},
            {'former_region': {'uuid': u, 'label': 'ppexample012-hb2'}},
            {'former_region': None}, {}, None]
    got = _js(mod, core, '''[%s.map(l => crOcsFormer(l, 'ppexample012')), crOcsFormer(%s, ''), crOcsFormer(%s, undefined)]'''
              % (json.dumps(luns), json.dumps(luns[0]), json.dumps(luns[4])))
    assert got[0] == [{'uuid': u, 'label': 'ppexample012-hb2'}, None, {'uuid': u, 'label': u}, None, None, None, None, None]
    assert got[1:] == [None, None]
    refusals = [{'code': 'lun_has_ocfs2', 'severity': 'refusal'}, {'code': 'deep_head_not_zero', 'severity': 'refusal'},
                {'code': 'deep_tail_not_zero', 'severity': 'refusal'}, {'code': 'deep_samples_not_zero', 'severity': 'refusal'},
                {'code': 'deep_signature', 'severity': 'refusal', 'types': ['ocfs2']},
                {'code': 'deep_signature', 'severity': 'refusal', 'types': ['ocfs2', 'LVM2_member']},
                {'code': 'deep_signature', 'severity': 'refusal'},
                {'code': 'lun_is_lvm_pv', 'severity': 'refusal'}, 'junk']
    got = _js(mod, core, 'crOcsFormerRefusals(%s).map(i => [i.code, i.types || null])' % json.dumps(refusals))
    # only what says it carries that region goes; another signature, or one not named, stays
    assert got == [['deep_signature', ['ocfs2', 'LVM2_member']], ['deep_signature', None], ['lun_is_lvm_pv', None]]
    dlg = _fn(mod, 'CrOcHbAddDialog')
    # the dialog lets it be picked while no refusal is left, and says it takes it back only then;
    # the form is the one of any other LUN
    assert 'const back = (l) => (crOcList(l.refusals).length ? null : crOcsFormer(l, d.domain));' in dlg
    assert 'const pickable = (l) => l.eligible === true || !!back(l);' in dlg
    assert 'const f = back(l);' in dlg
    assert 'const lun = shown.find(l => l.wwid === wwid && pickable(l)) || null;' in dlg
    assert 'disabled={!pickable(l)}' in dlg and 'l.eligible !== true' not in dlg
    assert "refusals: crOcsFormerRefusals(l.refusals)" in dlg
    assert 'form={{ wwid, array: array.trim(), placement_ack: ack }}' in dlg


def test_a_take_back_says_so_in_the_plan_and_where_its_wwid_is_typed(mod, core):
    got = _js(mod, core, '''[[{ former_region: 'A2A2' }, { former_region: '' }, { former_region: null }, { former_region: 1 }, {}, null]
        .map(crOcTakenBack), ['heartbeat_failed_bit_stale', 'failed_bit_cleared', 'failed_bit_stays',
                              'heartbeat_lun_former_region'].map(crOcCodeKey)]''')
    assert got[0] == [True, False, False, False, False, False]
    assert got[1] == ['ocfs2CodeFailedBitStale', 'ocfs2CodeFailedBitCleared', 'ocfs2CodeFailedBitStays', 'ocfs2CodeHbFormerRegion']
    flow = _fn(core, 'CrOcFlow')
    back = "if (c.lun && i < c.of.length && op === 'heartbeat-add' && crOcTakenBack(p.facts)) return crFill(t('ocfs2TypeLast8Back'),"
    assert back in flow and flow.index(back) < flow.index("return crFill(t('ocfs2TypeLast8'),")
    assert "t(crOcTakenBack(f) ? 'ocfs2FactHbTakenBack' : 'ocfs2FactHbLabel')" in _fn(core, 'CrOcFacts')
    # the plan asks for its last characters all the same: Start arms as for a LUN that gets formatted
    w = wwid(0xa2)
    plan = {'op': 'heartbeat-add', 'ok': True, 'digest': 'ab' * 32, 'refusals': [], 'facts': {'former_region': 'A2' * 16},
            'confirm': {'password': True, 'type_text': [w[-8:]]}}
    got = _js(mod, core, '''[crOcArmed('heartbeat-add', { wwid: '%s' }, %s, ['%s'], 'pw'), crOcArmed('heartbeat-add', { wwid: '%s' }, %s, [], 'pw')]'''
              % (w, json.dumps(plan), w[-8:], w, json.dumps(plan)))
    assert got == [True, False]


def test_a_repair_with_the_domain_down_asks_the_wwid_of_each_lun_it_formats(mod, core):
    w, other = wwid(0xb1), wwid(0xb2)

    def plan(formats, typed):
        return {'op': 'regions-apply', 'ok': True, 'digest': 'ab' * 32, 'refusals': [],
                'facts': {'regions': {'formats': formats}}, 'confirm': {'password': True, 'type_text': typed}}
    cases = [plan([w], [w[-8:]]), plan([], []), plan([w, other], [w[-8:]]), plan(['not a wwid!'], ['a wwid!']), plan(None, [])]
    got = _js(mod, core, '''[%s.map(p => { const c = crOcConfirm('regions-apply', {}, p); return [c.lun, c.same, c.of]; }),
        crOcArmed('regions-apply', {}, %s, ['%s'], 'pw'), crOcArmed('regions-apply', {}, %s, [], 'pw'),
        crOcCodeKey('regions_two'), crOcPlanFormats('heartbeat-add', %s)]'''
              % (json.dumps(cases), json.dumps(cases[0]), w[-8:], json.dumps(cases[0]), json.dumps(cases[0])))
    # the LUNs come from the plan; a text asked without its LUNs named is no plan this dialog starts
    assert got[0] == [[True, True, [w]], [False, True, []], [True, False, [w, other]], [True, False, []],
                      [False, True, []]]
    assert got[1:4] == [True, False, 'ocfs2CodeRegionsTwo']
    assert got[4] is None
    req = _js(mod, core, "CR_OC_WRITES['regions-apply']({ offline: true }, { digest: 'd', password: 'pw', typed: ['%s'] })" % w[-8:])
    assert req['body'] == {'digest': 'd', 'password': 'pw', 'typed': [w[-8:]], 'offline': True}
    # the offline box says what the repair keeps and takes
    sec = _fn(mod, 'CrOcRegionsDialog')
    assert "hint={`${t('ocfs2RegionsOfflineHint')} ${t('ocfs2RegionsOfflineFill')}`}" in sec


def test_the_region_moves_name_the_failed_bits_each_node_counts(core):
    moves = _fn(core, 'CrOcRegionMoves')
    assert "{ k: 'failedbits', label: t('ocfs2FailedBits'), value: bits || null, wide: true }" in moves
    # a node without any is left out; one whose bits all clear says none afterwards
    assert "(nums(fb[n].before).length || nums(fb[n].after).length)" in moves
    assert "nums(fb[n].after).length ? crFill(t('ocfs2FailedBitsOf')" in moves and "crFill(t('ocfs2FailedBitsCleared')" in moves


# --- runtime -------------------------------------------------------------------------------------

from test_ocfs2_panel_reads_the_cache_and_plans_every_write_ui import (  # noqa: E402,F401
    DIGEST, JOB_ID, OC, _domain, _job, _lun_entry, _open_ocfs2, _plan, _reads, _status, _tab, browser, open_app)

LABELS = {'array-a': {'label': 'SAN A', 'source': 'admin', 'evidence': []},
          'array-b': {'label': 'SAN B', 'source': 'admin', 'evidence': []}}


def _look(per, half_on):
    """The regions of the look, one heartbeat LUN per region, as many per array as per says."""
    arrays = [a for a in sorted(per) for _ in range(per[a])]
    return {'count': len(arrays), 'target': 4, 'max': 32, 'tolerance': 1, 'tolerance_design': 1, 'per_array': per,
            'verdict': 'half_on', 'half_on': half_on, 'primary_array': '', 'acked': False, 'as_planned': False,
            'list': [{'position': n + 1, 'wwid': wwid(n + 1), 'uuid': f'{n + 1:032x}', 'role': 'heartbeat', 'array': a,
                      'array_source': 'admin', 'nodes': {}} for n, a in enumerate(arrays)],
            'candidates': [], 'suggested': {'add': [], 'remove': []}}


def _moves(per, halves, **kw):
    """facts.regions of a plan that leaves per regions on each array."""
    arrays = [a for a in sorted(per) for _ in range(per[a])]
    after = [{'wwid': wwid(n + 1), 'uuid': f'{n + 1:032x}', 'role': 'heartbeat', 'array': a, 'position': n + 1}
             for n, a in enumerate(arrays)]
    r = {'before': after[:4], 'after': after, 'add': [x['wwid'] for x in after[4:]], 'remove': [], 'count_before': 4,
         'count_after': len(after), 'tolerance_before': 1, 'tolerance_after': (len(after) + 1) // 2 - 1,
         'per_array_after': per, 'verdict_after': 'half_on', 'half_on_array': halves[0], 'half_on_arrays': halves,
         'primary_array': '', 'arrays': LABELS, 'ack_needed': True, 'acked': False, 'pinned': False, 'spares_needed': 0,
         'outcome': 'changed'}
    r.update(kw)
    return r


def _regions_of(page):
    """The regions of the domain, on its Heartbeat tab."""
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    dom.wait_for(timeout=8000)
    _tab(dom, 'heartbeat')
    sec = page.locator('[data-cr-oc-regions="ppexample012"]')
    sec.wait_for(timeout=8000)
    return sec


def _region_action(page, sec, hook):
    """Release, move and apply sit in the Actions menu of the regions header."""
    sec.locator('[data-cr-oc-menu-open="regions:ppexample012"]').click()
    menu = page.locator('[data-cr-oc-menu-of="regions:ppexample012"]')
    menu.wait_for(timeout=5000)
    return menu.locator(f'[{hook}]')


def test_runtime_an_even_split_names_both_arrays_in_the_section_the_acknowledgement_and_the_plan(open_app):
    even = _plan('regions-apply', ok=False, facts={'regions': _moves({'array-a': 2, 'array-b': 2}, ['array-a', 'array-b'])},
                 refusals=[{'code': 'placement_needs_ack', 'severity': 'refusal', 'node': None,
                            'message': 'SAN A and SAN B would each carry 2 of 4 regions.'}])
    odd = _plan('regions-apply', facts={'regions': _moves({'array-a': 3, 'array-b': 2}, ['array-a'], acked=True)},
                infos=[{'code': 'regions_odd_for_two_arrays', 'severity': 'info', 'node': None,
                        'message': '5 regions rather than 4: with 4, SAN A and SAN B would each carry half of them.'}])
    done = dict(_job('done', 2), kind='regions-apply')
    app = open_app(extra=_reads(_status([_domain(views={'ocfs2_regions': _look({'array-a': 2, 'array-b': 2}, ['array-a', 'array-b'])})]), {
        ('GET', f'{OC}/plan'): (200, even),
        ('POST', f'{OC}/regions'): (202, {'success': True, 'job_id': JOB_ID, 'job': done}),
        ('GET', f'{OC}/jobs/{JOB_ID}'): (200, done)}))
    page = _open_ocfs2(app)
    sec = _regions_of(page)
    assert sec.get_attribute('data-cr-oc-regions-state') == 'half_on'
    # the section says the share of each array and that the outage of either one fences
    placement = sec.locator('[data-cr-nc-kv="oc-regions-placement-ppexample012"]').inner_text()
    assert 'array-a 2, array-b 2' in placement
    assert 'half on array-a and half on array-b: the outage of either one fences every node' in placement
    # how the regions work is one click away
    sec.locator('details.cr-nc-fold > summary', has_text='How the regions work').click()
    assert 'On two arrays it keeps the count odd' in sec.inner_text()
    # releasing a heartbeat LUN asks for the same word
    _region_action(page, sec, 'data-cr-oc-hb-release').click()
    rel = page.locator('[data-cr-upd-dialog="oc-heartbeat-release"]')
    assert rel.locator('[data-cr-oc-check="placement_ack"]').inner_text().strip() == \
        'I understand: an outage of either array-a or array-b fences every node of the domain'
    rel.locator('[data-cr-oc-dialog-close="heartbeat-release"]').click()
    rel.wait_for(state='detached', timeout=5000)
    _region_action(page, sec, 'data-cr-oc-regions-apply').click()
    dlg = page.locator('[data-cr-upd-dialog="oc-regions-apply"]')
    dlg.wait_for(timeout=8000)
    # the default target turns into 5 or 3 on two arrays; the primary array is the one with the larger share
    assert dlg.locator('[data-cr-oc-field="region_target"] option[value="4"]').inner_text().startswith('4 (the default): on two arrays 5')
    field = dlg.locator('[data-cr-nc-field="oc-primary-array"]')
    assert field.locator('.cr-nc-label').inner_text() == 'Array that gets the larger share of the regions'
    assert 'naming it does not acknowledge the outage of the other one' in field.locator('[data-cr-nc-hint]').inner_text()
    ack = dlg.locator('[data-cr-oc-check="placement_ack"]')
    assert ack.inner_text().strip() == 'I understand: an outage of either array-a or array-b fences every node of the domain'
    dlg.locator('[data-cr-oc-next="regions-apply"]').click()
    # the plan names both arrays by their labels, and wants the acknowledgement
    moves = dlg.locator('[data-cr-nc-kv="oc-region-moves"]')
    moves.wait_for(timeout=8000)
    assert 'half on SAN A and half on SAN B: the outage of either one fences every node' in moves.inner_text()
    assert dlg.locator('[data-cr-oc-start="regions-apply"]').is_disabled()
    assert 'placement_ack=1' not in [u for u in app.server.urls if '/plan' in u][-1]
    # ticked, the plan is asked again with it: one region more, one array at half or more
    app.server.extra[('GET', f'{OC}/plan')] = (200, odd)
    dlg.locator('[data-cr-oc-back="regions-apply"]').click()
    dlg.locator('[data-cr-oc-check="placement_ack"] input').check()
    dlg.locator('[data-cr-oc-next="regions-apply"]').click()
    dlg.locator('[data-cr-oc-password-input]').wait_for(timeout=8000)
    assert 'placement_ack=1' in [u for u in app.server.urls if '/plan' in u][-1]
    assert 'half or more on SAN A: its outage fences every node' in dlg.locator('[data-cr-nc-kv="oc-region-moves"]').inner_text()
    head = dlg.locator('[data-cr-oc-item="regions_odd_for_two_arrays"] [data-cr-oc-item-head]')
    assert head.inner_text() == 'An odd region count for two arrays'
    dlg.locator('[data-cr-oc-password-input]').fill('secret')
    dlg.locator('[data-cr-oc-start="regions-apply"]').click()
    dlg.locator('[data-cr-oc-job="done"]').wait_for(timeout=8000)
    body = app.server.bodies[f'{OC}/regions'][-1]
    assert body['placement_ack'] is True and body['digest'] == DIGEST and body['password'] == 'secret'
    assert not app.errors, app.errors


def test_runtime_one_array_at_half_or_more_is_named_alone(open_app):
    app = open_app(extra=_reads(_status([_domain(views={'ocfs2_regions': _look({'array-a': 3, 'array-b': 2}, ['array-a'])})])))
    page = _open_ocfs2(app)
    sec = _regions_of(page)
    placement = sec.locator('[data-cr-nc-kv="oc-regions-placement-ppexample012"]').inner_text()
    assert 'array-a 3, array-b 2' in placement and 'half or more on array-a: its outage fences every node' in placement
    _region_action(page, sec, 'data-cr-oc-regions-apply').click()
    dlg = page.locator('[data-cr-upd-dialog="oc-regions-apply"]')
    dlg.wait_for(timeout=8000)
    assert dlg.locator('[data-cr-nc-field="oc-primary-array"] .cr-nc-label').inner_text() == 'Array whose outage the domain does not survive'
    assert dlg.locator('[data-cr-nc-field="oc-primary-array"] [data-cr-nc-hint]').count() == 0
    ack = dlg.locator('[data-cr-oc-check="placement_ack"]')
    assert ack.inner_text().strip() == 'I understand: an outage of array-a fences every node of the domain'
    assert not app.errors, app.errors


# --- runtime: the failed bit a removed region leaves, and a heartbeat LUN taken back ------------

from test_ocfs2_panel_reads_the_cache_and_plans_every_write_ui import _gets  # noqa: E402

SPREAD = {'array-a': 1, 'array-b': 1, 'array-c': 1}
FORMER, OTHER, LEFT, FREE = wwid(0xa2), wwid(0xa3), wwid(0xa4), wwid(0xa9)
FORMER_UUID = 'A2' * 16
NO_LUNS = {'luns': [], 'nodes': {}, 'unread_clusters': [], 'unread_other_clusters': 0}


def _spread(**kw):
    look = dict(_look(SPREAD, []), verdict='spread', as_planned=True, tolerance=0)
    look.update(kw)
    return look


def _job_of(kind, steps):
    return {'id': JOB_ID, 'kind': kind, 'state': 'done', 'error': '', 'created_at': '2026-12-02T08:00:00+00:00',
            'finished_at': None, 'started_by': 'admin',
            'steps': [{'at': f'2026-12-02T08:00:0{i}+00:00', 'step': s, 'state': st, 'message': m} for i, (s, st, m) in enumerate(steps)]}


def _regions_facts(before, after, bits, **kw):
    """facts.regions of a plan: the regions before and after it and the failed bits per node."""
    reg = lambda w, n: {'wwid': w, 'uuid': f'{n:032x}', 'role': 'heartbeat', 'array': f'array-{"abcd"[n % 4]}', 'position': n}  # noqa: E731
    r = {'before': [reg(w, n) for n, w in enumerate(before, 1)], 'after': [reg(w, n) for n, w in enumerate(after, 1)],
         'add': [w for w in after if w not in before], 'remove': [w for w in before if w not in after],
         'count_before': len(before), 'count_after': len(after), 'per_array_after': {}, 'verdict_after': 'spread',
         'arrays': {}, 'ack_needed': False, 'acked': False, 'outcome': 'changed', 'failed_bits': bits}
    r.update(kw)
    return r


def test_runtime_a_node_that_counts_a_removed_region_as_failed_offers_add_heartbeat_lun(open_app):
    items = [_stale('node2', numbers=[1], tolerance=0), _stale('node1', numbers=[1], tolerance=0)]
    app = open_app(extra=_reads(_status([_domain(items=items, views={'ocfs2_regions': _spread()})]),
                                {('GET', f'{OC}/luns'): (200, NO_LUNS)}))
    page = _open_ocfs2(app)
    sec = _regions_of(page)
    # one callout names both nodes, a line each with its bits, and the way out once
    box = sec.locator('[data-cr-oc-failed-bits]')
    assert box.count() == 1 and box.get_attribute('data-cr-nc-state') == 'error' and box.get_attribute('data-cr-oc-failed-bits') == 'critical'
    assert sec.locator('[data-cr-oc-failed-bit]').evaluate_all('xs => xs.map(x => x.dataset.crOcFailedBit)') == ['node1', 'node2']
    assert box.inner_text().strip().startswith(
        'node1, node2 still count a removed region as failed: the bit counts like a failed region.')
    line = sec.locator('[data-cr-oc-failed-bit="node2"]')
    assert line.get_attribute('data-cr-oc-sev') == 'critical'
    assert ' '.join(line.inner_text().split()) == 'node2 failed bit 1 may lose 0 more region(s) before it fences'
    assert box.inner_text().count('A new heartbeat LUN takes the lowest free region number and clears the failed bit when that '
                                  'is its number; the plan says whether it does. A reboot of the node clears it too.') == 1
    # Repair regions shows for it, and the health list gives it a headline
    assert sec.locator('[data-cr-oc-regions-repair]').count() == 1
    # one line for both nodes, which it names
    row = page.locator('[data-cr-oc-items="domain-ppexample012"] [data-cr-oc-item="heartbeat_failed_bit_stale"]')
    assert row.locator('[data-cr-oc-item-head]').all_inner_texts() == ['A node counts a removed region as failed']
    assert 'node1, node2' in row.inner_text()
    # the callout opens Add heartbeat LUN once for both, which reads the LUNs only then
    assert box.locator('[data-cr-oc-failed-bit-add]').count() == 1
    add = box.locator('[data-cr-oc-failed-bit-add="node1 node2"]')
    assert add.is_enabled() and add.inner_text().strip() == 'Add heartbeat LUN'
    assert not _gets(app, '/luns')
    add.click()
    page.locator('[data-cr-upd-dialog="oc-heartbeat-add"] [data-cr-oc-ops="heartbeat-add"]').wait_for(timeout=8000)
    page.locator('[data-cr-upd-dialog="oc-heartbeat-add"] [data-cr-nc-for="oc-luns"][data-cr-nc-state="warning"]').wait_for(timeout=8000)
    assert len(_gets(app, '/luns')) == 1
    assert not app.errors, app.errors


def test_runtime_while_a_region_change_runs_the_line_is_info_and_offers_nothing(open_app):
    items = [_stale('node2', 'info', numbers=[1], tolerance=0)]
    app = open_app(extra=_reads(_status([_domain(items=items, views={'ocfs2_regions': _spread()},
                                                 pending={'kind': 'regions', 'job_running': True})])))
    page = _open_ocfs2(app)
    sec = _regions_of(page)
    box = sec.locator('[data-cr-oc-failed-bits]')
    assert box.get_attribute('data-cr-nc-state') == 'info' and box.get_attribute('data-cr-oc-failed-bits') == 'info'
    assert 'node2 still counts a removed region as failed' in box.inner_text()
    assert 'failed bit 1' in sec.locator('[data-cr-oc-failed-bit="node2"]').inner_text()
    assert box.locator('[data-cr-oc-failed-bit-add]').count() == 0
    assert not app.errors, app.errors


def test_runtime_at_the_most_regions_the_line_offers_add_heartbeat_lun_switched_off(open_app):
    items = [_stale('node2', numbers=[1, 3], tolerance=0)]
    app = open_app(extra=_reads(_status([_domain(items=items, views={'ocfs2_regions': _spread(max=3)})])))
    page = _open_ocfs2(app)
    sec = _regions_of(page)
    line = sec.locator('[data-cr-oc-failed-bit="node2"]')
    assert 'failed bit 1, 3' in line.inner_text()
    assert sec.locator('[data-cr-oc-failed-bits] [data-cr-oc-failed-bit-add="node2"]').is_disabled()
    assert sec.locator('[data-cr-oc-hb-add]').is_disabled()
    assert not app.errors, app.errors


def test_runtime_add_heartbeat_lun_takes_back_a_former_heartbeat_lun_of_the_domain(open_app):
    has_ocfs2 = lambda w, label: [{'code': 'lun_has_ocfs2', 'severity': 'refusal', 'node': 'node1',  # noqa: E731
                                   'message': f'{w} holds an OCFS2 labelled {label} on node1.'}]
    luns = dict(NO_LUNS, luns=[
        _lun_entry(FREE, 1024 ** 3, 'sf'),
        dict(_lun_entry(FORMER, 1024 ** 3, 's2', eligible=False, refusals=has_ocfs2(FORMER, 'ppexample012-hb2')),
             former_region={'uuid': FORMER_UUID, 'label': 'ppexample012-hb2', 'domain': 'ppexample012'}),
        dict(_lun_entry(OTHER, 1024 ** 3, 's3', eligible=False, refusals=has_ocfs2(OTHER, 'ppother000001-hb1')),
             former_region={'uuid': 'B3' * 16, 'label': 'ppother000001-hb1', 'domain': 'ppother000001'}),
        dict(_lun_entry(LEFT, 1024 ** 3, 's4', eligible=False, refusals=has_ocfs2(LEFT, 'ppexample012-hb4') + [
            {'code': 'lun_is_lvm_pv', 'severity': 'refusal', 'node': 'node1', 'message': f'{LEFT} is an LVM PV on node1.'}]),
             former_region={'uuid': 'A4' * 16, 'label': 'ppexample012-hb4', 'domain': 'ppexample012'})])
    three = [wwid(1), wwid(2), wwid(3)]
    take = _plan('heartbeat-add',
                 facts={'wwid': FORMER, 'label': 'ppexample012-hb2', 'size_bytes': 1024 ** 3, 'former_region': FORMER_UUID,
                        'regions': _regions_facts(three, three + [FORMER], {n: {'before': [1], 'after': [], 'cleared': [1]}
                                                                          for n in ('node1', 'node2', 'node3')},
                                                  tolerance_before=0, tolerance_after=1)},
                 infos=[{'code': 'heartbeat_lun_former_region', 'severity': 'info', 'node': None,
                         'message': f'{FORMER} carries ppexample012-hb2, the region {FORMER_UUID} this domain had before: it '
                                    f'becomes a heartbeat region of every node again as it is, nothing is formatted.'},
                        {'code': 'failed_bit_cleared', 'severity': 'info', 'node': None,
                         'message': 'A new region takes the o2hb number a removed failed region left counted as failed '
                                    '(node1: 1; node2: 1; node3: 1): afterwards no node counts a failed region it does not run.'}],
                 steps=[{'id': 'recheck', 'text': f'Check {FORMER} again on every node of the domain, right before it becomes a region'},
                        {'id': 'superblock', 'text': f'Read the region {FORMER_UUID} on it on every node'},
                        {'id': 'regions-add', 'text': f'Add the region {FORMER_UUID}, one node at a time'},
                        {'id': 'database', 'text': 'Keep the regions and the policy in the database'}],
                 confirm={'password': True, 'type_text': [FORMER[-8:]]})
    job = _job_of('heartbeat-add', [('recheck', 'ok', ''), ('superblock', 'ok', ''), ('regions-add', 'ok', ''),
                                    ('regions-verify', 'ok', '4 region(s) on node1, node2, node3'), ('database', 'ok', '4 region(s) kept')])
    app = open_app(extra=_reads(_status([_domain(views={'ocfs2_regions': _spread()})]), {
        ('GET', f'{OC}/luns'): (200, luns), ('GET', f'{OC}/plan'): (200, take),
        ('POST', f'{OC}/heartbeat-luns'): (202, {'success': True, 'job_id': JOB_ID, 'job': job}),
        ('GET', f'{OC}/jobs/{JOB_ID}'): (200, job)}))
    page = _open_ocfs2(app)
    _regions_of(page).locator('[data-cr-oc-hb-add]').click()
    dlg = page.locator('[data-cr-upd-dialog="oc-heartbeat-add"]')
    dlg.locator('[data-cr-oc-luns="hb-add"]').wait_for(timeout=8000)
    assert 'is taken back as it is, without formatting' in dlg.locator('[data-cr-oc-ops="heartbeat-add"] > p').first.inner_text()
    # the former heartbeat LUN of this domain can be picked and says what happens to it; that it
    # carries the region is no refusal here
    assert dlg.locator(f'[data-cr-oc-pick="{FORMER}"]').is_enabled()
    assert dlg.locator(f'[data-cr-oc-former="{FORMER}"]').inner_text() == \
        'Takes back ppexample012-hb2, a heartbeat LUN this domain had before, without formatting'
    assert dlg.locator(f'[data-cr-oc-lun="{FORMER}"] [data-cr-oc-item]').count() == 0
    # its line says so in a badge of its own: nothing red, no refusal, and no count of refusals it does not have
    former = dlg.locator(f'[data-cr-oc-lun="{FORMER}"]')
    assert former.locator('[data-cr-oc-lun-badge]').get_attribute('data-cr-oc-lun-badge') == 'tag'
    assert former.locator('[data-cr-oc-lun-badge]').inner_text().strip() == 'former heartbeat LUN'
    assert former.locator('.cr-badge-error').count() == 0 and 'refused' not in former.inner_text()
    assert former.locator('[data-cr-oc-lun-why]').count() == 0
    assert former.locator(f'[data-cr-oc-lun-more="{FORMER}"]').inner_text().strip() == 'Paths'
    # one of another domain is not offered, and its refusal stays said
    assert dlg.locator(f'[data-cr-oc-pick="{OTHER}"]').is_disabled()
    assert dlg.locator(f'[data-cr-oc-former="{OTHER}"]').count() == 0
    assert dlg.locator(f'[data-cr-oc-lun="{OTHER}"] [data-cr-oc-item="lun_has_ocfs2"]').count() == 1
    other = dlg.locator(f'[data-cr-oc-lun="{OTHER}"]')
    assert other.locator('[data-cr-oc-lun-badge]').get_attribute('data-cr-oc-lun-badge') == 'refused'
    assert 'cr-badge-error' in other.locator('[data-cr-oc-lun-badge] .cr-badge').get_attribute('class')
    assert other.locator(f'[data-cr-oc-lun-more="{OTHER}"]').inner_text().strip() == 'Details (1)'
    # one of this domain with a refusal left (an LVM PV as well) is refused like any other LUN: no
    # badge of its own, not offered, and nothing says it is taken back
    left = dlg.locator(f'[data-cr-oc-lun="{LEFT}"]')
    assert dlg.locator(f'[data-cr-oc-pick="{LEFT}"]').is_disabled()
    assert dlg.locator(f'[data-cr-oc-former="{LEFT}"]').count() == 0
    assert left.locator('[data-cr-oc-lun-badge]').get_attribute('data-cr-oc-lun-badge') == 'refused'
    assert left.locator('[data-cr-oc-lun-badge] .cr-badge-error').inner_text().strip() == 'refused'
    assert 'former heartbeat LUN' not in left.inner_text()
    assert left.locator('[data-cr-oc-lun-why]').inner_text().strip() == 'an LVM physical volume'
    assert left.locator(f'[data-cr-oc-lun-more="{LEFT}"]').inner_text().strip() == 'Details (1)'
    assert left.locator('[data-cr-oc-item]').evaluate_all('xs => xs.map(x => x.dataset.crOcItem)') == ['lun_is_lvm_pv']
    assert dlg.locator(f'[data-cr-oc-pick="{FREE}"]').is_enabled()
    # a free LUN: free, and a click opens its paths per node, not "Details (0)"
    free = dlg.locator(f'[data-cr-oc-lun="{FREE}"]')
    assert free.locator('[data-cr-oc-lun-badge]').get_attribute('data-cr-oc-lun-badge') == 'free'
    assert free.locator('[data-cr-oc-lun-badge]').inner_text().strip() == 'free'
    more = free.locator(f'[data-cr-oc-lun-more="{FREE}"]')
    assert more.inner_text().strip() == 'Paths' and 'Details' not in free.inner_text()
    # its title lists the paths per node, one line each
    title = more.get_attribute('title').split('\n')
    assert len(title) == 3 and title[0] == 'node1: 2 of 2 paths'
    assert not free.locator('[data-cr-oc-paths="node1"]').is_visible()
    more.click()
    assert free.locator('[data-cr-oc-paths]').count() == 3 and free.locator('[data-cr-oc-paths="node1"]').is_visible()
    assert free.locator('[data-cr-oc-paths="node1"]').inner_text().strip() == 'node1: 2 of 2 paths'
    dlg.locator(f'[data-cr-oc-pick="{FORMER}"]').check()
    dlg.locator('[data-cr-oc-field="array"]').wait_for(timeout=5000)
    dlg.locator('[data-cr-oc-next="heartbeat-add"]').click()
    start = dlg.locator('[data-cr-oc-start="heartbeat-add"]')
    start.wait_for(timeout=8000)
    # the plan is asked as for any other LUN, and says it formats nothing
    assert [u for u in app.server.urls if '/plan' in u][-1].endswith(f'/plan?op=heartbeat-add&wwid={FORMER}')
    label = dlg.locator('[data-cr-nc-kv="oc-facts-heartbeat-add"] [data-cr-nc-k="label"]').inner_text()
    assert 'Taken back without formatting' in label and 'ppexample012-hb2' in label and 'Formatted as' not in label
    assert dlg.locator('[data-cr-oc-item="heartbeat_lun_former_region"] [data-cr-oc-item-head]').inner_text() == \
        'Takes back a former heartbeat LUN without formatting'
    assert dlg.locator('[data-cr-oc-item="failed_bit_cleared"] [data-cr-oc-item-head]').inner_text() == 'A new region clears a failed bit'
    moves = dlg.locator('[data-cr-nc-kv="oc-region-moves"]')
    assert 'node1: 1 now, none afterwards; node2: 1 now, none afterwards; node3: 1 now, none afterwards' in \
        moves.locator('[data-cr-nc-k="failedbits"]').inner_text()
    assert '4 (1 may stall)' in moves.locator('[data-cr-nc-k="after"]').inner_text()
    assert dlg.locator('[data-cr-oc-plan-step]').evaluate_all('xs => xs.map(x => x.dataset.crOcPlanStep)') == \
        ['recheck', 'superblock', 'regions-add', 'database']
    assert dlg.locator('[data-cr-oc-typed="0"] > span').inner_text() == \
        f'Type the last 8 characters of {FORMER} to confirm that this LUN becomes a heartbeat region again'
    dlg.locator('[data-cr-oc-typed-input="0"]').fill(FORMER[-8:])
    dlg.locator('[data-cr-oc-password-input]').fill('secret')
    start.click()
    dlg.locator('[data-cr-oc-job="done"]').wait_for(timeout=8000)
    # the request of any other heartbeat LUN: the server knows the LUN it takes back
    assert app.server.bodies[f'{OC}/heartbeat-luns'][-1] == {'wwid': FORMER, 'digest': DIGEST, 'password': 'secret',
                                                             'typed': [FORMER[-8:]]}
    log = dlg.locator('[data-cr-oc-log-step]').evaluate_all('xs => xs.map(x => x.dataset.crOcLogStep)')
    assert log == ['recheck', 'superblock', 'regions-add', 'regions-verify', 'database']
    assert not app.errors, app.errors


def test_runtime_a_repair_names_the_failed_bits_that_stay_and_its_job_shows_the_new_steps(open_app):
    failed = '0' * 31 + '3'
    items = [{'code': 'heartbeat_region_failed', 'severity': 'critical', 'node': node, 'regions': [failed], 'numbers': [1],
              'message': f'{node} reports region 00000000 (heartbeat LUN {wwid(3)}) failed.'} for node in ('node1', 'node2', 'node3')]
    four = [wwid(1), wwid(2), wwid(3), wwid(4)]
    bits = {n: {'before': [1], 'after': [1], 'cleared': []} for n in ('node1', 'node2', 'node3')}
    bits['node4'] = {'before': [], 'after': [], 'cleared': []}
    plan = _plan('regions-apply',
                 facts={'regions': _regions_facts(four, [wwid(1), wwid(2), wwid(4)], bits, tolerance_before=0, tolerance_after=0)},
                 warnings=[{'code': 'failed_bit_stays', 'severity': 'warning', 'node': None,
                            'message': 'node1, node2, node3 still count a removed region as failed after this change (o2hb number(s) '
                                       'node1: 1; node2: 1; node3: 1): with 3 regions they may lose 0 more before they fence, not 1.'}],
                 steps=[{'id': 'regions-check', 'text': 'Read configfs, cluster.conf, mounts and failed regions on every node: exactly as now'},
                        {'id': 'regions-failed', 'text': f'Remove the region {failed}, which failed, one node at a time, before anything is added'},
                        {'id': 'database', 'text': 'Keep the regions and the policy in the database'}])
    stays = ('node1, node2, node3 still count a removed region as failed (o2hb number(s) node1: 1; node2: 1; node3: 1): a region '
             'added to the domain takes the lowest free number and clears it, Add heartbeat LUN or Rebalance regions with one region more')
    job = _job_of('regions-apply', [('regions-check', 'ok', ''), ('regions-failed', 'ok', f'region {failed[:8]} removed'),
                                    ('regions-verify', 'warning', stays), ('database', 'ok', '3 region(s) kept')])
    look = _spread(list=[dict(x, position=n) for n, x in enumerate(_look({'array-a': 2, 'array-b': 1, 'array-c': 1}, [])['list'], 1)], count=4)
    app = open_app(extra=_reads(_status([_domain(items=items, views={'ocfs2_regions': look})]), {
        ('GET', f'{OC}/plan'): (200, plan),
        ('POST', f'{OC}/regions'): (202, {'success': True, 'job_id': JOB_ID, 'job': job}),
        ('GET', f'{OC}/jobs/{JOB_ID}'): (200, job)}))
    page = _open_ocfs2(app)
    sec = _regions_of(page)
    assert sec.locator('[data-cr-oc-failed-bit]').count() == 0
    sec.locator('[data-cr-oc-regions-repair]').click()
    dlg = page.locator('[data-cr-upd-dialog="oc-regions-apply"]')
    dlg.locator('[data-cr-oc-next="regions-apply"]').click()
    dlg.locator('[data-cr-oc-password-input]').wait_for(timeout=8000)
    moves = dlg.locator('[data-cr-nc-kv="oc-region-moves"]')
    # the counts take the bit off; every node that counts one says it, the one without is left out
    assert '4 (0 may stall)' in moves.locator('[data-cr-nc-k="before"]').inner_text()
    assert moves.locator('[data-cr-nc-k="failedbits"] dd').inner_text().strip() == \
        'node1: 1 now, 1 afterwards; node2: 1 now, 1 afterwards; node3: 1 now, 1 afterwards'
    item = dlg.locator('[data-cr-oc-item="failed_bit_stays"]')
    assert item.get_attribute('data-cr-oc-sev') == 'warning'
    assert item.locator('[data-cr-oc-item-head]').inner_text() == 'A failed bit stays after this change'
    assert dlg.locator('[data-cr-oc-plan-step="regions-failed"]').inner_text() == \
        f'Remove the region {failed}, which failed, one node at a time, before anything is added'
    dlg.locator('[data-cr-oc-password-input]').fill('secret')
    dlg.locator('[data-cr-oc-start="regions-apply"]').click()
    dlg.locator('[data-cr-oc-job="done"]').wait_for(timeout=8000)
    assert app.server.bodies[f'{OC}/regions'][-1]['digest'] == DIGEST
    # the job shows the steps the server names, the new one and a step that ends with a warning
    step = dlg.locator('[data-cr-oc-log-step="regions-failed"]')
    assert step.get_attribute('data-cr-oc-log-state') == 'ok' and f'region {failed[:8]} removed' in step.inner_text()
    verify = dlg.locator('[data-cr-oc-log-step="regions-verify"]')
    assert verify.get_attribute('data-cr-oc-log-state') == 'warning'
    assert verify.locator('.cr-badge').get_attribute('class').split() == ['cr-badge', 'cr-badge-warning', 'cr-badge-plain']
    assert stays in verify.inner_text()
    assert not app.errors, app.errors


def test_runtime_a_repair_with_the_domain_down_takes_back_and_formats_with_the_wwid_typed(open_app):
    failed = '0' * 31 + '3'
    items = [{'code': 'heartbeat_region_failed', 'severity': 'critical', 'node': node, 'regions': [failed], 'numbers': [2],
              'message': f'{node} reports region 00000000 (heartbeat LUN {wwid(3)}) failed.'} for node in ('node1', 'node2', 'node3')]
    three = [wwid(1), wwid(2), wwid(3)]
    plan = _plan('regions-apply',
                 facts={'regions': _regions_facts(three, [wwid(1), wwid(2), FORMER, FREE], {}, outcome='offline',
                                                  take_back=[FORMER], formats=[FREE])},
                 infos=[{'code': 'heartbeat_lun_former_region', 'severity': 'info', 'node': None,
                         'message': f'{FORMER} carries ppexample012-hb1, the region {FORMER_UUID} this domain had before.'},
                        {'code': 'heartbeat_lun_planned', 'severity': 'info', 'node': None,
                         'message': f'{FREE} is formatted as ppexample012-hb3 and becomes a heartbeat region of every node.'}],
                 steps=[{'id': 'recheck', 'text': f'Check {FORMER}, {FREE} again on every node of the domain'},
                        {'id': 'mkfs_heartbeat', 'text': f'Format {FREE} as the heartbeat LUN ppexample012-hb3'},
                        {'id': 'superblock', 'text': 'Read the region on each of them on every node'},
                        {'id': 'hold', 'text': 'Write the maintenance marker on every node'},
                        {'id': 'regions-offline', 'text': 'Write cluster.conf and domain.conf of the new regions on every node'}],
                 confirm={'password': True, 'type_text': [FREE[-8:]]})
    two = _plan('regions-apply', facts={'regions': _regions_facts(three, [wwid(1), wwid(2)], {}, outcome='offline',
                                                                  take_back=[], formats=[])},
                warnings=[{'code': 'regions_two', 'severity': 'warning', 'node': None,
                           'message': 'Two heartbeat regions tolerate no failure, as one does.'}])
    job = _job_of('regions-apply', [('recheck', 'ok', ''), ('mkfs_heartbeat', 'ok', f'{FREE} formatted as ppexample012-hb3'),
                                    ('superblock', 'ok', ''), ('regions-offline', 'ok', ''), ('database', 'ok', '4 region(s) kept')])
    look = _spread(list=[dict(x, position=n) for n, x in enumerate(_look({'array-a': 1, 'array-b': 1, 'array-c': 1}, [])['list'], 1)],
                   count=3)
    app = open_app(extra=_reads(_status([_domain(items=items, views={'ocfs2_regions': look})]), {
        ('GET', f'{OC}/plan'): (200, two),
        ('POST', f'{OC}/regions'): (202, {'success': True, 'job_id': JOB_ID, 'job': job}),
        ('GET', f'{OC}/jobs/{JOB_ID}'): (200, job)}))
    page = _open_ocfs2(app)
    _regions_of(page).locator('[data-cr-oc-regions-repair]').click()
    dlg = page.locator('[data-cr-upd-dialog="oc-regions-apply"]')
    box = dlg.locator('[data-cr-oc-check="offline"]')
    assert 'a former heartbeat LUN of this domain is taken back as it is, else a small empty LUN is formatted once you type its ' \
        'WWID' in box.inner_text()
    box.locator('input').check()
    dlg.locator('[data-cr-oc-next="regions-apply"]').click()
    dlg.locator('[data-cr-oc-password-input]').wait_for(timeout=8000)
    assert [u for u in app.server.urls if '/plan' in u][-1].endswith('offline=1')
    # nothing to take: two regions stay two, under a headline of their own, and nothing is typed
    assert dlg.locator('[data-cr-oc-item="regions_two"] [data-cr-oc-item-head]').inner_text() == \
        'Two regions tolerate no failure, as one does'
    assert dlg.locator('[data-cr-oc-typed]').count() == 0
    # a LUN mapped meanwhile: the plan takes back one and formats the other
    app.server.extra[('GET', f'{OC}/plan')] = (200, plan)
    dlg.locator('[data-cr-oc-replan="regions-apply"]').click()
    dlg.locator('[data-cr-oc-typed="0"]').wait_for(timeout=8000)
    assert dlg.locator('[data-cr-oc-typed]').count() == 1
    assert dlg.locator('[data-cr-oc-typed="0"] > span').inner_text() == \
        f'Type the last 8 characters of {FREE} to confirm that this LUN gets formatted'
    assert dlg.locator('[data-cr-oc-other-luns]').count() == 0
    start = dlg.locator('[data-cr-oc-start="regions-apply"]')
    dlg.locator('[data-cr-oc-password-input]').fill('secret')
    assert start.is_disabled()
    dlg.locator('[data-cr-oc-typed-input="0"]').fill(FREE[-8:])
    assert start.is_enabled()
    start.click()
    dlg.locator('[data-cr-oc-job="done"]').wait_for(timeout=8000)
    assert app.server.bodies[f'{OC}/regions'][-1] == {'digest': DIGEST, 'password': 'secret', 'typed': [FREE[-8:]], 'offline': True,
                                                      'region_target': 4}
    assert not app.errors, app.errors


def test_runtime_a_heartbeat_write_that_is_in_time_again_reads_as_a_warning(open_app):
    items = [{'code': 'heartbeat_write_hung', 'severity': 'warning', 'node': 'node2', 'region': 'A' * 32, 'wwid': wwid(1),
              'message': f'region AAAAAAAA ({wwid(1)}): heartbeat writes were pending up to 31 s (52 % of the dead time of 60 s) '
                         f'only on node2: look at its paths. It writes in time again (1.2 s now).'}]
    app = open_app(extra=_reads(_status([_domain(items=items, views={'ocfs2_regions': _spread()})])))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    dom.wait_for(timeout=8000)
    assert dom.locator('[data-cr-oc-heartbeat]').get_attribute('data-cr-oc-heartbeat') == 'warning'
    it = dom.locator('[data-cr-oc-items="domain-ppexample012"] [data-cr-oc-item="heartbeat_write_hung"]')
    assert it.get_attribute('data-cr-oc-sev') == 'warning'
    assert it.locator('.cr-badge').get_attribute('class').split() == ['cr-badge', 'cr-badge-warning']
    assert 'It writes in time again' in it.inner_text()
    assert not app.errors, app.errors


# --- a node a failed region keeps live, and region numbers that differ between the nodes ----------

HELD_UUID = 'B2' * 16


def _held(node):
    return {'code': 'heartbeat_node_held', 'severity': 'critical', 'node': node, 'numbers': [3], 'regions': [HELD_UUID],
            'message': f'{node} counts node 3 (node3) as heartbeating only through the failed region B2B2B2B2.'}


def _numbers(severity='critical', repair=True):
    return {'code': 'heartbeat_region_numbers_differ', 'severity': severity, 'node': None, 'repair': repair,
            'regions': [{'uuid': f'{2:032x}', 'numbers': {'node1': 1, 'node2': 1, 'node3': 3}},
                        {'uuid': f'{9:032x}', 'numbers': {'node1': 3, 'node2': 3, 'node3': 1}}],
            'message': 'The o2hb numbers of 2 of 3 heartbeat regions differ between the nodes.'}


def test_a_held_node_offers_repair_and_region_numbers_are_read_strictly(mod, core):
    odd = dict(_numbers(), regions=[{'uuid': HELD_UUID, 'numbers': {'node1': 1, 'node3': 3, 'bad node': 2, 'node4': '2',
                                                                    'node5': 1.5}},
                                    {'uuid': '', 'numbers': {'node1': 1}}, 'x'])
    got = _js(mod, core, '''[crOcsRepair({ items: [%s] }), crOcsRepair({ items: [%s] }), crOcsRepair({ items: [%s] }),
        crOcsNumbers({ items: [%s] }), crOcsNumbers({ items: [] }), crOcsNumbers(null),
        crOcsNumbers({ items: [%s] }).severity]''' % (
        json.dumps(_held('node1')), json.dumps(_numbers(repair=False)), json.dumps(_numbers()), json.dumps(odd),
        json.dumps(dict(_numbers(), severity='refusal'))))
    # Repair regions removes the region that keeps the node: it shows. For numbers only where
    # cluster.conf has another order than the nodes number them
    assert got[0] == {'repair': True, 'differs': False}
    assert got[1] == {'repair': False, 'differs': False} and got[2] == {'repair': True, 'differs': False}
    assert got[3] == {'severity': 'critical', 'repair': True,
                      'regions': [{'uuid': HELD_UUID, 'numbers': [['node1', 1], ['node3', 3]]}]}
    assert got[4] is None and got[5] is None and got[6] == 'warning'
    for code, key in (('heartbeat_node_held', 'ocfs2CodeNodeHeld'), ('region_frees_held_node', 'ocfs2CodeFreesHeldNode'),
                      ('heartbeat_region_numbers_differ', 'ocfs2CodeRegionNumbersDiffer'),
                      ('region_order_numbers', 'ocfs2CodeRegionOrderNumbers'),
                      ('region_numbers_differ', 'ocfs2CodeRegionNumbersAfter')):
        assert f"            {code}: '{key}'," in core, code
    sec = _fn(mod, 'CrOcRegions')
    assert "{mine && can.regions && numbers.repair && numbers.severity !== 'info' && (" in sec
    assert "crFill(t('ocfs2RegionNum'), { n: v.num })" in sec


def test_every_new_key_is_in_each_language_once_before_the_pinned_tail():
    keys = ['ocfs2CodeNodeHeld', 'ocfs2CodeFreesHeldNode', 'ocfs2CodeRegionNumbersDiffer', 'ocfs2CodeRegionOrderNumbers',
            'ocfs2CodeRegionNumbersAfter', 'ocfs2RegionNumbersDiffer', 'ocfs2RegionNumbersFence', 'ocfs2RegionNumbersRepair',
            'ocfs2RegionNumbersReboot', 'ocfs2RegionNum', 'ocfs2ScriptsOtherBuild']
    blocks = _blocks()
    assert len(blocks) == 10
    for lang, text in blocks.items():
        tail = text.index(TAIL)
        for key in keys:
            found = list(re.finditer(rf"^ {{16}}{key}: '((?:[^'\\]|\\.)*)',$", text, re.M))
            assert len(found) == 1 and found[0].start() < tail, (lang, key)
            value = found[0].group(1)
            assert chr(0x2014) not in value, (lang, key)
            for ph in re.findall(r'\{[a-z]+\}', re.search(rf"^ {{16}}{key}: '((?:[^'\\]|\\.)*)',$", blocks['en'],
                                                            re.M).group(1)):
                assert ph in value, (lang, key, ph)
    # German says du, as its neighbours do: in these keys (other features after them and before
    # the tail speak for themselves)
    said = ' '.join(re.search(rf"^ {{16}}{key}: '((?:[^'\\]|\\.)*)',$", blocks['de'], re.M).group(1) for key in keys)
    assert 'Starte die abweichenden Nodes neu' in said and 'Starten Sie' not in said


def _numbered(look, nums):
    """The regions of a look with the o2hb number each node gives each of them."""
    out = dict(look)
    out['list'] = [dict(x, nodes={n: {'state': 'live', 'quorum': True, 'pinned': 0, 'elapsed_ms': 1004, 'num': k}
                                  for n, k in nums.get(x['uuid'], {}).items()}) for x in look['list']]
    return out


def test_runtime_region_numbers_that_differ_get_a_box_with_the_numbers_and_repair(open_app):
    look = _numbered(_spread(), {f'{2:032x}': {'node1': 1, 'node2': 1, 'node3': 3}})
    app = open_app(extra=_reads(_status([_domain(items=[_numbers()], views={'ocfs2_regions': look})])))
    page = _open_ocfs2(app)
    sec = _regions_of(page)
    box = sec.locator('[data-cr-oc-region-numbers]')
    assert box.get_attribute('data-cr-oc-region-numbers') == 'critical' and box.get_attribute('data-cr-nc-state') == 'error'
    text = box.inner_text()
    assert text.startswith('The o2hb numbers of 2 of 3 regions differ between the nodes: such a region gets no timeout '
                           'extension when its writes hang on every node at once, and fails after one dead time. That is '
                           'half or more of the regions: a stall of all of them together fences every node. cluster.conf '
                           'lists them in another order than the nodes number them: Repair regions writes it in their order.')
    row = box.locator(f'[data-cr-oc-region-numbers-of="{2:032x}"]')
    assert row.locator('.cr-strong').inner_text() == f'2 ({wwid(2)[-8:]})'
    assert row.locator('[data-cr-oc-region-number]').all_inner_texts() == ['node1 1', 'node2 1', 'node3 3']
    # a region the look does not list is named by the start of its UUID
    assert box.locator(f'[data-cr-oc-region-numbers-of="{9:032x}"] .cr-strong').inner_text() == f'{9:032x}'[:8]
    assert box.locator('[data-cr-oc-region-numbers-repair]').inner_text().strip() == 'Repair regions'
    assert sec.locator('[data-cr-oc-regions-repair]').count() == 1
    # each node of a region opened in the table names the number in its title
    sec.locator(f'[data-cr-oc-region="{wwid(2)}"] td').first.click()
    chip = sec.locator(f'[data-cr-row-detail="{wwid(2)}"] [data-cr-oc-region-node="node3"]')
    assert 'o2hb number 3' in chip.get_attribute('title')
    head = page.locator('[data-cr-oc-items="domain-ppexample012"] [data-cr-oc-item="heartbeat_region_numbers_differ"] '
                        '[data-cr-oc-item-head]')
    assert head.inner_text() == 'Regions run under different o2hb numbers on the nodes'
    box.locator('[data-cr-oc-region-numbers-repair]').click()
    page.locator('[data-cr-upd-dialog="oc-regions-apply"]').wait_for(timeout=8000)
    assert not app.errors, app.errors


def test_runtime_numbers_without_another_order_say_reboot_and_offer_no_repair(open_app):
    app = open_app(extra=_reads(_status([_domain(items=[_numbers('warning', repair=False)], views={'ocfs2_regions': _spread()})])))
    page = _open_ocfs2(app)
    sec = _regions_of(page)
    box = sec.locator('[data-cr-oc-region-numbers]')
    assert box.get_attribute('data-cr-nc-state') == 'warning'
    assert 'That is half or more' not in box.inner_text()
    assert box.inner_text().strip().split('\n')[0].endswith(
        'Reboot the nodes that differ, one at a time: a node that starts o2cb numbers the regions in cluster.conf order.')
    assert box.locator('[data-cr-oc-region-numbers-repair]').count() == 0
    assert sec.locator('[data-cr-oc-regions-repair]').count() == 0
    assert not app.errors, app.errors


def test_runtime_a_node_a_failed_region_keeps_live_offers_repair(open_app):
    items = [_held('node1'), _held('node2')]
    app = open_app(extra=_reads(_status([_domain(items=items, views={'ocfs2_regions': _spread()})])))
    page = _open_ocfs2(app)
    sec = _regions_of(page)
    assert sec.locator('[data-cr-oc-regions-repair]').count() == 1
    # one line for both nodes, which it names
    row = page.locator('[data-cr-oc-items="domain-ppexample012"] [data-cr-oc-item="heartbeat_node_held"]')
    assert row.locator('[data-cr-oc-item-head]').all_inner_texts() == ['A failed region keeps a node that is gone counted as live']
    assert 'node1, node2' in row.inner_text()
    assert not app.errors, app.errors


def test_runtime_the_status_is_read_again_while_a_look_after_a_job_is_due(open_app):
    import time
    app = open_app(extra=_reads(_status([_domain(refreshing=True, views={'ocfs2_regions': _spread()})])))
    page = _open_ocfs2(app)
    _regions_of(page)
    first = len(_gets(app, '/status'))
    page.wait_for_timeout(5800)
    assert len(_gets(app, '/status')) >= first + 1
    # the look is there: no read before the minute is up
    app.server.extra[('GET', f'{OC}/status')] = (200, _status([_domain(views={'ocfs2_regions': _spread()})]))
    page.wait_for_timeout(5800)
    settled = len(_gets(app, '/status'))
    t0 = time.monotonic()
    page.wait_for_timeout(6000)
    assert len(_gets(app, '/status')) == settled, time.monotonic() - t0
    assert not app.errors, app.errors
