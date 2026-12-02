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
    (('user', ['cluster.admin', 'storage.view', 'vm.migrate'], _gate()), (False, False, False, False, True, False, True, True)),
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
    assert 'disabled={!a.removeOk}' in nodes and "onClick={() => a.removeOk && setDlg(" in nodes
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
    for name in ('CrOcRegions', 'CrOcNodes', 'CrOcKernels', 'CrOcHints'):
        assert f'function {name}({{ clusterId, d, gate, full, onChanged }})' in mod, name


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


# --- runtime -------------------------------------------------------------------------------------

from test_ocfs2_panel_reads_the_cache_and_plans_every_write_ui import (  # noqa: E402,F401
    DIGEST, JOB_ID, OC, _domain, _job, _open_storage, _plan, _reads, _status, browser, open_app)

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
    sec = page.locator('[data-cr-oc-regions="ppexample012"]')
    sec.wait_for(timeout=8000)
    return sec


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
    page = _open_storage(app)
    sec = _regions_of(page)
    assert sec.get_attribute('data-cr-oc-regions-state') == 'half_on'
    # the section says the share of each array and that the outage of either one fences
    placement = sec.locator('[data-cr-nc-kv="oc-regions-placement-ppexample012"]').inner_text()
    assert 'array-a 2, array-b 2' in placement
    assert 'half on array-a and half on array-b: the outage of either one fences every node' in placement
    assert 'On two arrays it keeps the count odd' in sec.inner_text()
    # releasing a heartbeat LUN asks for the same word
    sec.locator('[data-cr-oc-hb-release]').click()
    rel = page.locator('[data-cr-upd-dialog="oc-heartbeat-release"]')
    assert rel.locator('[data-cr-oc-check="placement_ack"]').inner_text().strip() == \
        'I understand: an outage of either array-a or array-b fences every node of the domain'
    rel.locator('[data-cr-oc-dialog-close="heartbeat-release"]').click()
    rel.wait_for(state='detached', timeout=5000)
    sec.locator('[data-cr-oc-regions-apply]').click()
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
    page = _open_storage(app)
    sec = _regions_of(page)
    placement = sec.locator('[data-cr-nc-kv="oc-regions-placement-ppexample012"]').inner_text()
    assert 'array-a 3, array-b 2' in placement and 'half or more on array-a: its outage fences every node' in placement
    sec.locator('[data-cr-oc-regions-apply]').click()
    dlg = page.locator('[data-cr-upd-dialog="oc-regions-apply"]')
    dlg.wait_for(timeout=8000)
    assert dlg.locator('[data-cr-nc-field="oc-primary-array"] .cr-nc-label').inner_text() == 'Array whose outage the domain does not survive'
    assert dlg.locator('[data-cr-nc-field="oc-primary-array"] [data-cr-nc-hint]').count() == 0
    ack = dlg.locator('[data-cr-oc-check="placement_ack"]')
    assert ack.inner_text().strip() == 'I understand: an outage of array-a fences every node of the domain'
    assert not app.errors, app.errors
