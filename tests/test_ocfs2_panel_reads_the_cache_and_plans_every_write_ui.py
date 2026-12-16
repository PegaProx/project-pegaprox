"""The OCFS2 shared datastores in Corporate Redesigned (web/src/cr_ocfs2.js), Datacenter > Storage.

The panel reads GET .../ocfs2/status, the background's cache, when it opens and now and then
after; it asks GET .../ocfs2/discover, which logs in to every node, once when it opens and
otherwise only on a click. The reads that log in for the wizard and the dialogs (/preflight,
/luns, /plan) go out on clicks as well, never on a timer. Every write is planned first and sends
exactly the fields of its route, the digest of the plan on screen among them, and the write carries
what its plan was asked with. What a plan wants typed comes from its confirm.type_text; one that
formats LUNs wants the last 8 characters of each WWID, exactly the LUNs picked on screen and in
their order; the routes that ask for it want the password again; Start stays off until both are
there. A job is read every two seconds until it ends and never after; with cluster.admin the job
list is read along with the status, so a job another admin started shows too. A check of the
wizard that leaves half of the regions on each of two arrays has it name both. The wizard only
shows with the server switch on, for an administrator with cluster.admin on an instance that acts;
a caller with storage.view only gets the status, and one without it gets no panel. The other
layouts show one line that says where the datastores live.

Source checks read web/src and the bundle; the pure parts of the module are evaluated with node.
The runtime tests drive the built bundle in headless Chromium against the fake server of the
Corporate Redesigned datacenter tests and skip where Playwright is not installed.
LW Nov 2026
"""
import json
import os
import re
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, 'web', 'src')
TAIL = '// LW Oct 2026 (#625) - the banners of a group that fails over automatically'
LANGS = ('de', 'en', 'zh', 'pl', 'fr', 'es', 'pt', 'ko', 'it', 'ru')


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _between(src, start, end):
    s = src.index(start)
    return src[s:src.index(end, s)]


@pytest.fixture(scope='module')
def mod():
    return _read('web', 'src', 'cr_ocfs2.js')


def _fn(src, name):
    """The text of one top-level function of the module, up to the next one."""
    start = re.search(rf'\n        (?:async )?function {name}\(', src).start()
    nxt = re.search(r'\n        (?:async )?function |\n        const [A-Z_]+ = ', src[start + 10:])
    return src[start:start + 10 + nxt.start()] if nxt else src[start:]


# --- the pure part, run in node ---------------------------------------------------------------

def _js(mod, expr):
    """What `expr` gives over the constants and helpers of the module (all of it up to the parts)."""
    if not shutil.which('node'):
        pytest.skip('needs node')
    head = mod[mod.index('        const CR_OC_POLL'):mod.index('        // --- the parts')]
    code = (head + '\nconst out = (' + expr + ');\nprocess.stdout.write(JSON.stringify(out));')
    run = subprocess.run(['node', '-e', 'const API_URL = "/api";\n' + code], capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr[-2000:]
    return json.loads(run.stdout)


def wwid(n):
    """A made-up NAA WWID as multipath names it: 3, then 32 hex digits."""
    w = f'36001405c0ffee{n:019x}'
    assert len(w) == 33
    return w


HB = [wwid(0xa1), wwid(0xa2), wwid(0xa3)]
DATA = wwid(0xd1)
HBX = wwid(0xa9)
DIGEST = 'ab' * 32
# a new domain is its first datastore plus the heartbeat LUNs picked
DOMAIN_FORM = {'nodes': ['node1', 'node2', 'node3'], 'name': 'SAN one ', 'wwid': DATA, 'array': 'array-c ', 'storeid': 'san-ds1',
               'slots': 8, 'snapshot_mode': 'internal', 'preallocation': 'full', 'guest_trim': False, 'space_reclaim': 'daily',
               'hb': [{'wwid': HB[0], 'array': 'array-a '}, {'wwid': HB[1], 'array': 'array-b'}, {'wwid': HB[2], 'array': 'array-a'}],
               'region_target': 4, 'primary_array': '', 'placement_ack': False, 'single_region_ack': False,
               'packages': True, 'aio_autofix': True, 'ha_maintenance': False, 'plan_nodes': 3, 'dead_time': 'standard',
               'kernel_check': 'later', 'kernel_pin_guard': False}
STORE_FORM = {'wwid': DATA, 'storeid': 'san-ds1', 'slots': 8, 'snapshot_mode': 'volume-chain', 'preallocation': 'off', 'guest_trim': True,
              'space_reclaim': 'off', 'array': '', 'region_pref': 'prefer', 'placement_ack': False, 'plan_nodes': 5}
FORMS = {
    'domain-create': DOMAIN_FORM,
    'domain-delete': {},
    'datastore-create': STORE_FORM,
    # an import that leaves the allocation as the storage it takes over has it
    'datastore-import': {k: v for k, v in dict(STORE_FORM, preallocation='').items() if k != 'slots'},
    'datastore-delete': {'storeid': 'san-ds1', 'keep_as_heartbeat': False, 'placement_ack': False},
    'datastore-mount': {'storeid': 'san-ds1'},
    'scripts-update': {},
    'heartbeat-add': {'wwid': HBX, 'array': 'array-c', 'placement_ack': False},
    'heartbeat-release': {'wwids': [HB[0], HB[1]], 'placement_ack': False},
    'regions-apply': {},
    'node-add': {'node': 'node4', 'packages': False},
    'node-remove': {'node': 'node3'},
    'node-dead': {'node': 'node3'},
    'maint-leave': {'node': 'node2'},
    'maint-rejoin': {'node': 'node2'},
    'datastore-rescan': {'storeid': 'san-ds1'},
    'datastore-grow': {'storeid': 'san-ds1'},
    'datastore-slots': {'storeid': 'san-ds1', 'slots': 12, 'stop_guests': True},
    'datastore-fsck': {'storeid': 'san-ds1', 'mode': 'repair', 'node': '', 'remount': True},
    'datastore-evacuate': {'storeid': 'san-ds1'},
    'guests-recover': {'guests': [101, 102], 'target': 'node3'},
    'dead-time': {'dead_time': 'fast'},
    'kernel-qualify': {'node': 'node2', 'kernel': '7.0.14-26-pve', 'soak_minutes': 90, 'return_guests': False},
    'vm-guard': {},
}
STORE_BODY = {'wwid', 'storeid', 'snapshot_mode', 'preallocation', 'guest_trim', 'space_reclaim', 'region_pref', 'plan_nodes'}

# the write each planned op sends: method, route and the exact fields of its body; an optional
# field left empty on screen stays out, so the server takes its default for plan and write alike
WRITES = {
    'domain-create': ('POST', '/domain', {'nodes', 'name', 'packages', 'aio_autofix', 'ha_maintenance', 'wwid', 'array', 'storeid', 'slots',
                                          'snapshot_mode', 'preallocation', 'guest_trim', 'space_reclaim', 'hb', 'region_target',
                                          'plan_nodes', 'dead_time', 'kernel_check', 'kernel_pin_guard', 'digest', 'password', 'typed'}),
    'domain-delete': ('DELETE', '/domain', {'digest', 'password'}),
    'datastore-create': ('POST', '/datastores', STORE_BODY | {'slots', 'digest', 'password', 'typed'}),
    'datastore-import': ('POST', '/datastores/import', STORE_BODY - {'preallocation'} | {'digest', 'password'}),
    'datastore-delete': ('DELETE', '/datastores/san-ds1', {'digest', 'password'}),
    'datastore-mount': ('POST', '/datastores/san-ds1/mount', {'digest'}),
    'scripts-update': ('POST', '/scripts', {'digest'}),
    'heartbeat-add': ('POST', '/heartbeat-luns', {'wwid', 'array', 'digest', 'password', 'typed'}),
    'heartbeat-release': ('POST', '/heartbeat-luns/release', {'wwids', 'digest', 'password'}),
    # a repair with the domain down may format LUNs it picks: the list goes along, empty where nothing was asked
    'regions-apply': ('POST', '/regions', {'digest', 'password', 'typed'}),
    'node-add': ('POST', '/domain/nodes', {'node', 'packages', 'digest', 'password'}),
    'node-remove': ('DELETE', '/domain/nodes/node3', {'digest', 'password'}),
    'node-dead': ('POST', '/domain/nodes/node3/dead', {'digest', 'password', 'typed'}),
    'maint-rejoin': ('POST', '/domain/nodes/node2/rejoin', {'digest'}),
    'datastore-rescan': ('POST', '/datastores/san-ds1/rescan', {'digest'}),
    'datastore-grow': ('POST', '/datastores/san-ds1/grow', {'digest', 'password'}),
    'datastore-slots': ('POST', '/datastores/san-ds1/slots', {'slots', 'stop_guests', 'digest', 'password', 'typed'}),
    'datastore-fsck': ('POST', '/datastores/san-ds1/fsck', {'mode', 'remount', 'digest', 'password', 'typed'}),
    # moving the disks off takes no password (NO_PASSWORD of ocfs2_grow)
    'datastore-evacuate': ('POST', '/datastores/san-ds1/evacuate', {'digest'}),
    'guests-recover': ('POST', '/guests-recover', {'guests', 'target', 'digest', 'password'}),
    # the fast one may want its word typed: the list goes along, empty where nothing was asked
    'dead-time': ('POST', '/domain/dead-time', {'dead_time', 'digest', 'password', 'typed'}),
    'kernel-qualify': ('POST', '/kernel-qualify', {'node', 'kernel', 'soak_minutes', 'return_guests', 'digest', 'password'}),
    # the hookscript of the VM start guard on the VMs of the domain: the plan alone, with the password
    'vm-guard': ('POST', '/vm-guard', {'digest', 'password'}),
}
PLAN_PARAMS = {
    'domain-create': {'nodes', 'name', 'packages', 'aio_autofix', 'ha_maintenance', 'wwid', 'array', 'storeid', 'slots', 'snapshot_mode',
                      'preallocation', 'guest_trim', 'space_reclaim', 'hb', 'arrays', 'region_target', 'plan_nodes', 'dead_time',
                      'kernel_check', 'kernel_pin_guard'},
    'domain-delete': set(),
    'datastore-create': STORE_BODY | {'slots'},
    'datastore-import': STORE_BODY - {'preallocation'},
    'datastore-delete': {'storeid'},
    'datastore-mount': {'storeid'},
    'scripts-update': set(),
    'heartbeat-add': {'wwid', 'array'},
    'heartbeat-release': {'wwids'},
    'regions-apply': set(),
    'node-add': {'node', 'packages'},
    'node-remove': {'node'},
    'node-dead': {'node'},
    'maint-leave': {'node'},
    'maint-rejoin': {'node'},
    'datastore-rescan': {'storeid'},
    'datastore-grow': {'storeid'},
    'datastore-slots': {'storeid', 'slots', 'stop_guests'},
    'datastore-fsck': {'storeid', 'mode', 'remount'},
    'datastore-evacuate': {'storeid'},
    'guests-recover': {'guests', 'target'},
    'dead-time': {'dead_time'},
    'kernel-qualify': {'node', 'kernel', 'soak_minutes', 'return_guests'},
    'vm-guard': set(),
}
# the optional fields once they say something
OPTIONAL = {
    'domain-create': dict(DOMAIN_FORM, hb=[], primary_array='array-a', placement_ack=True, single_region_ack=True, array=''),
    'datastore-create': dict(STORE_FORM, array=' array-b ', placement_ack=True),
    'datastore-delete': {'storeid': 'san-ds1', 'keep_as_heartbeat': True, 'placement_ack': True},
    'datastore-mount': {'storeid': 'san-ds1', 'release': True},
    'regions-apply': {'region_target': 5, 'primary_array': 'array-a', 'placement_ack': True, 'adopt': True, 'absent_ok': True,
                      'offline': True},
    'datastore-fsck': {'storeid': 'san-ds1', 'mode': 'check', 'node': 'node2', 'remount': False},
    # the node the guests are stuck on is the dialog's title, never a field of the route
    'guests-recover': {'guests': [101], 'node': 'node1', 'target': 'node3'},
}
WRITE_JS = ("Object.fromEntries(Object.entries(%s).filter(([op]) => op in CR_OC_WRITES).map(([op, f]) => [op, "
            "CR_OC_WRITES[op](f, { digest: '%s', password: 'pw', typed: ['x'] })]))")
QUERY_JS = "Object.fromEntries(Object.entries(%s).map(([op, f]) => [op, crOcPlanQuery(op, crOcPlanParams(op, f))]))"


def _writes(mod, forms):
    return _js(mod, WRITE_JS % (json.dumps(forms), DIGEST))


def _queries(mod, forms):
    out = {}
    for op, q in _js(mod, QUERY_JS % json.dumps(forms)).items():
        assert q.startswith(f'?op={op}'), q
        out[op] = dict(p.split('=', 1) for p in q[1:].split('&')[1:])
    return out


def test_every_write_sends_exactly_the_fields_of_its_route(mod):
    got = _writes(mod, FORMS)
    # the leave runs inside the maintenance of the node: its plan is read, it has no write here
    assert set(got) == set(WRITES) == set(FORMS) - {'maint-leave'}
    for op, (method, path, fields) in WRITES.items():
        req = got[op]
        assert (req['method'], req['path']) == (method, path), op
        assert set(req['body']) == fields, (op, sorted(set(req['body']) ^ fields))
        assert req['body']['digest'] == DIGEST
    dom = got['domain-create']['body']
    # the heartbeat LUNs in the order picked, each {wwid, array}; texts trimmed, flags as booleans
    assert dom['hb'] == [{'wwid': HB[0], 'array': 'array-a'}, {'wwid': HB[1], 'array': 'array-b'}, {'wwid': HB[2], 'array': 'array-a'}]
    assert dom['name'] == 'SAN one' and dom['nodes'] == ['node1', 'node2', 'node3'] and dom['array'] == 'array-c'
    assert (dom['packages'], dom['aio_autofix'], dom['ha_maintenance'], dom['guest_trim']) == (True, True, False, False)
    assert (dom['wwid'], dom['storeid'], dom['slots'], dom['preallocation'], dom['region_target']) == (DATA, 'san-ds1', 8, 'full', 4)
    # the nodes the domain grows to and its dead time always go along: left out, the server takes its own
    assert (dom['plan_nodes'], dom['dead_time']) == (3, 'standard')
    assert got['datastore-create']['body']['slots'] == 8 and got['datastore-create']['body']['guest_trim'] is True
    assert got['datastore-create']['body']['plan_nodes'] == 5 and got['datastore-import']['body']['plan_nodes'] == 5
    assert got['datastore-slots']['body']['stop_guests'] is True and got['datastore-fsck']['body']['remount'] is True
    # a path names its datastore or node encoded
    odd = _writes(mod, {'node-remove': {'node': 'a b'}, 'datastore-grow': {'storeid': 'x/y'}})
    assert (odd['node-remove']['path'], odd['datastore-grow']['path']) == ('/domain/nodes/a%20b', '/datastores/x%2Fy/grow')


def test_the_optional_fields_go_out_once_they_say_something(mod):
    got = _writes(mod, OPTIONAL)
    dom = got['domain-create']['body']
    # no heartbeat LUN picked and no array named: both stay out, the acknowledgements go along
    assert 'hb' not in dom and 'array' not in dom
    assert (dom['primary_array'], dom['placement_ack'], dom['single_region_ack']) == ('array-a', True, True)
    assert got['datastore-create']['body']['array'] == 'array-b' and got['datastore-create']['body']['placement_ack'] is True
    assert got['datastore-delete']['body'] == {'digest': DIGEST, 'password': 'pw', 'keep_as_heartbeat': True, 'placement_ack': True}
    # a release of a datastore whose last check was not clean takes the password; a plain mount does not
    assert got['datastore-mount']['body'] == {'digest': DIGEST, 'release': True, 'password': 'pw'}
    assert got['regions-apply']['body'] == {'digest': DIGEST, 'password': 'pw', 'typed': ['x'], 'region_target': 5,
                                            'primary_array': 'array-a', 'placement_ack': True, 'adopt': True, 'absent_ok': True,
                                            'offline': True}
    assert got['datastore-fsck']['body'] == {'mode': 'check', 'remount': False, 'digest': DIGEST, 'password': 'pw', 'typed': ['x'],
                                             'node': 'node2'}
    q = _queries(mod, OPTIONAL)
    assert 'hb' not in q['domain-create'] and 'arrays' not in q['domain-create'] and 'array' not in q['domain-create']
    assert (q['domain-create']['placement_ack'], q['domain-create']['single_region_ack'], q['domain-create']['primary_array']) == \
        ('1', '1', 'array-a')
    assert q['datastore-delete'] == {'storeid': 'san-ds1', 'keep_as_heartbeat': '1', 'placement_ack': '1'}
    assert q['datastore-mount'] == {'storeid': 'san-ds1', 'release': '1'}
    assert q['regions-apply'] == {'region_target': '5', 'primary_array': 'array-a', 'placement_ack': '1', 'adopt': '1', 'absent_ok': '1',
                                  'offline': '1'}
    assert q['datastore-fsck'] == {'storeid': 'san-ds1', 'mode': 'check', 'remount': '0', 'node': 'node2'}
    assert q['guests-recover'] == {'guests': '101', 'target': 'node3'}
    assert got['guests-recover']['body'] == {'guests': [101], 'target': 'node3', 'digest': DIGEST, 'password': 'pw'}


def test_every_plan_is_asked_with_the_params_of_its_op(mod):
    got = _queries(mod, FORMS)
    assert set(got) == set(PLAN_PARAMS) == set(FORMS)
    for op, params in PLAN_PARAMS.items():
        assert set(got[op]) == params, (op, sorted(got[op]))
    q = got['domain-create']
    # lists comma separated, every value encoded on its own, the flags as 0 and 1
    assert q['nodes'] == 'node1,node2,node3' and q['hb'] == ','.join(HB)
    assert q['arrays'] == 'array-a,array-b,array-a' and q['name'] == 'SAN%20one' and q['array'] == 'array-c'
    assert (q['packages'], q['aio_autofix'], q['ha_maintenance'], q['guest_trim']) == ('1', '1', '0', '0')
    assert (q['wwid'], q['storeid'], q['slots'], q['preallocation'], q['region_target']) == (DATA, 'san-ds1', '8', 'full', '4')
    assert (q['plan_nodes'], q['dead_time']) == ('3', 'standard')
    assert got['datastore-create'] == {'wwid': DATA, 'storeid': 'san-ds1', 'slots': '8', 'snapshot_mode': 'volume-chain',
                                       'preallocation': 'off', 'guest_trim': '1', 'space_reclaim': 'off', 'region_pref': 'prefer',
                                       'plan_nodes': '5'}
    assert got['heartbeat-release'] == {'wwids': ','.join(HB[:2])} and got['guests-recover'] == {'guests': '101,102', 'target': 'node3'}
    assert got['datastore-slots'] == {'storeid': 'san-ds1', 'slots': '12', 'stop_guests': '1'}


def test_the_write_carries_what_its_plan_was_asked_with(mod):
    """The digest a write agrees to is the one of the plan read with the same params: every value
    of the query is in the write, a datastore or node in its path, the flags as booleans."""
    for forms in (FORMS, OPTIONAL):
        queries, writes = _queries(mod, forms), _writes(mod, forms)
        for op, q in queries.items():
            if op not in writes:
                continue
            req = writes[op]
            body = {k: v for k, v in req['body'].items() if k not in ('digest', 'password', 'typed')}
            if op == 'domain-create' and 'hb' in body:
                # the heartbeat LUNs go as {wwid, array}; the query lists both comma separated
                body['arrays'] = [h['array'] for h in body['hb']]
                body['hb'] = [h['wwid'] for h in body['hb']]
            for key in ('storeid', 'node'):
                if key in q and key not in body:
                    assert f'/{q[key]}' in req['path'], (op, key)
                    body[key] = q[key]
            text = {k: ','.join(map(str, v)) if isinstance(v, list) else ('1' if v is True else '0' if v is False else str(v))
                    for k, v in body.items()}
            text = {k: v.replace(' ', '%20') for k, v in text.items()}
            assert text == q, (op, sorted(set(text.items()) ^ set(q.items())))


def _plan(which, **kw):
    typed = {'domain-create': [DATA[-8:]] + [w[-8:] for w in HB], 'datastore-create': [DATA[-8:]], 'heartbeat-add': [HBX[-8:]],
             'node-dead': ['node3'], 'datastore-slots': ['san-ds1'], 'datastore-fsck': ['san-ds1']}
    p = {'op': which, 'ok': True, 'digest': DIGEST, 'refusals': [], 'warnings': [], 'infos': [], 'steps': [], 'facts': {},
         'confirm': {'password': which not in ('datastore-mount', 'scripts-update', 'maint-rejoin', 'maint-leave', 'datastore-rescan',
                                               'datastore-evacuate'),
                     'type_text': typed.get(which, [])}}
    p.update(kw)
    return p


DOM_TYPED = [DATA[-8:]] + [w[-8:] for w in HB]
ARMED_CASES = [
    # (op, plan changes, typed, password, armed)
    ('domain-create', {}, DOM_TYPED, 'pw', True),
    ('domain-create', {}, [], 'pw', False),                                         # nothing typed
    ('domain-create', {}, DOM_TYPED[:3], 'pw', False),                             # one LUN not confirmed
    ('domain-create', {}, [DOM_TYPED[1], DOM_TYPED[0]] + DOM_TYPED[2:], 'pw', False),  # out of order
    ('domain-create', {}, DOM_TYPED, '', False),                                   # no password
    ('domain-create', {}, [f' {w} ' for w in DOM_TYPED], 'pw', True),              # spaces around are no other text
    ('domain-create', {'ok': False}, DOM_TYPED, 'pw', False),
    ('domain-create', {'refusals': [{'code': 'x', 'severity': 'refusal', 'message': 'no', 'node': None}]}, DOM_TYPED, 'pw', False),
    ('domain-create', {'digest': ''}, DOM_TYPED, 'pw', False),
    ('domain-create', {'digest': 'AB' * 32}, DOM_TYPED, 'pw', False),
    ('domain-create', {'op': 'datastore-create'}, DOM_TYPED, 'pw', False),
    # a plan that formats other LUNs than the ones on screen, or asks for none to be typed
    ('domain-create', {'confirm': {'password': True, 'type_text': [wwid(0xee)[-8:]] + DOM_TYPED[1:]}},
     [wwid(0xee)[-8:]] + DOM_TYPED[1:], 'pw', False),
    ('domain-create', {'confirm': {'password': True, 'type_text': []}}, [], 'pw', False),
    # the heartbeat LUNs alone, as a plan of the old model asked: the datastore LUN is formatted too
    ('domain-create', {'confirm': {'password': True, 'type_text': DOM_TYPED[1:]}}, DOM_TYPED[1:], 'pw', False),
    ('datastore-create', {}, [DATA[-8:]], 'pw', True),
    ('datastore-create', {}, [DATA[-8:].upper()], 'pw', False),
    ('datastore-create', {'confirm': {'password': True}}, [], 'pw', False),
    ('datastore-create', {'confirm': {'password': False, 'type_text': [DATA[-8:]]}}, [DATA[-8:]], '', False),
    ('datastore-import', {}, [], 'pw', True),
    ('datastore-import', {}, [], '', False),
    ('datastore-delete', {}, [], '', False),
    ('datastore-delete', {}, [], 'pw', True),
    ('domain-delete', {}, [], '', False),
    ('datastore-mount', {}, [], '', True),
    ('scripts-update', {}, [], '', True),
    ('scripts-update', {'confirm': {'password': True, 'type_text': []}}, [], '', False),
    ('heartbeat-add', {}, [HBX[-8:]], 'pw', True),
    ('heartbeat-add', {'confirm': {'password': True, 'type_text': [HB[0][-8:]]}}, [HB[0][-8:]], 'pw', False),
    # what is no LUN is typed as the plan has it: a node, a datastore, whole
    ('node-dead', {}, ['node3'], 'pw', True),
    ('node-dead', {}, ['node'], 'pw', False),
    ('node-dead', {}, ['node3'], '', False),
    ('node-dead', {'confirm': {'password': True}}, [], 'pw', False),
    ('node-remove', {}, [], 'pw', True),
    ('node-remove', {'confirm': {'password': False, 'type_text': []}}, [], '', False),
    ('datastore-slots', {}, ['san-ds1'], 'pw', True),
    ('datastore-slots', {}, ['san-ds'], 'pw', False),
    ('datastore-fsck', {'confirm': {'password': True, 'type_text': []}}, [], 'pw', True),
    ('datastore-fsck', {}, ['san-ds1'], 'pw', True),
    ('datastore-fsck', {}, [], 'pw', False),
    ('maint-rejoin', {}, [], '', True),
    ('datastore-rescan', {}, [], '', True),
    ('datastore-grow', {}, [], '', False),
    ('datastore-evacuate', {'confirm': {'password': False, 'type_text': []}}, [], '', True),
    ('datastore-evacuate', {'confirm': {'password': True, 'type_text': []}}, [], '', False),
]


def test_start_wants_the_typed_texts_of_the_plan_and_the_password(mod):
    cases = [{'op': op, 'form': FORMS[op], 'plan': _plan(op, **chg), 'typed': typed, 'pw': pw} for op, chg, typed, pw, _a in ARMED_CASES]
    got = _js(mod, '%s.map(c => crOcArmed(c.op, c.form, c.plan, c.typed, c.pw))' % json.dumps(cases))
    assert got == [a for *_x, a in ARMED_CASES], [(c[0], c[1], c[2], g) for c, g in zip(ARMED_CASES, got) if g != c[4]]


def test_the_typed_texts_come_from_the_plan_and_say_what_they_stand_for(mod):
    cases = [['domain-create', DOMAIN_FORM, _plan('domain-create')], ['node-dead', FORMS['node-dead'], _plan('node-dead')],
             ['datastore-slots', FORMS['datastore-slots'], _plan('datastore-slots')],
             ['regions-apply', {}, {'op': 'regions-apply', 'confirm': {'password': False}}]]
    got = _js(mod, '%s.map(([op, f, plan]) => crOcConfirm(op, f, plan))' % json.dumps(cases))
    # a LUN that gets formatted is named whole beside the characters to type
    assert got[0]['lun'] is True and got[0]['of'] == [DATA] + HB and got[0]['asked'] == DOM_TYPED
    assert (got[1]['lun'], got[1]['of'], got[1]['asked']) == (False, ['node3'], ['node3'])
    assert (got[2]['lun'], got[2]['of'], got[2]['same']) == (False, ['san-ds1'], True)
    # an answer without the list asks for nothing it could be armed with; the route still wants the password
    assert (got[3]['same'], got[3]['asked'], got[3]['password']) == (False, [], True)
    flow = _fn(mod, 'CrOcFlow')
    assert "if (c.lun && i < c.of.length) return crFill(t('ocfs2TypeLast8'), { wwid: c.of[i] || '' });" in flow
    # a text past the LUNs is the word for the fast dead time
    assert "if (c.lun) return crFill(t('ocfs2DeadFastTyped'), { text: c.asked[i] });" in flow
    assert "const w = CR_OC_TYPE_WORD[op];" in flow
    # the plan's list is read in one place; anywhere else the module only speaks of it
    typed = _fn(mod, 'crOcTyped')
    assert 'c && Array.isArray(c.type_text) ? c.type_text.map(String) : null' in typed
    rest = mod.replace(typed, '')
    assert all(ln.strip().startswith('//') for ln in rest.split('\n') if 'type_text' in ln)


def test_the_flow_sends_nothing_before_it_is_armed(mod):
    flow = _fn(mod, 'CrOcFlow')
    start = _between(flow, 'const start = async () => {', 'if (jobId) return')
    # the check comes before anything is sent, and the body is built from the plan on screen
    assert start.index('if (sending || jobId || !armed) return;') < start.index('crOcCall(')
    assert 'CR_OC_WRITES[op](form, { digest: p.digest, password, typed:' in start
    assert "setPassword('');" in start
    assert 'disabled={!armed || sending} data-cr-oc-start={op}' in flow
    # the only writes of the module: the planned ones, the aio fix, the domain options, the
    # options of a datastore with the heartbeat preference of its LUN, and metadata for a
    # datastore whose storage makes thin disks
    writes = re.findall(r"crOcCall\(getAuthHeaders, '(POST|PUT|DELETE)', `([^`]+)`", mod)
    assert sorted(writes) == sorted([('POST', '${crOcBase(clusterId)}/aio-fix'), ('PUT', '${crOcBase(clusterId)}/domain/options'),
                                     ('PUT', '${crOcBase(clusterId)}/datastores/${encodeURIComponent(ds.storeid)}/options'),
                                     ('PUT', '${crOcBase(clusterId)}/luns/${encodeURIComponent(wwid)}'),
                                     ('PUT', '${crOcBase(clusterId)}/datastores/${encodeURIComponent(sid)}/options')])
    grow = _fn(mod, 'useCrOcThinFix')
    assert "/options`,\n                                         { preallocation: 'metadata' });" in grow
    assert mod.count('crOcCall(getAuthHeaders, req.method,') == 1
    assert "`${crOcBase(clusterId)}/domain/options`, crOcOptionsBody(edits, stored));" in _fn(mod, 'CrOcOptions')
    aio = _fn(mod, 'CrOcAioDialog')
    assert 'const guests = crOcFixBody(pending, sel);' in aio and '{ guests }' in aio
    assert 'if (busy || jobId || !guests.length) return;' in aio


def test_a_failed_or_empty_answer_is_never_taken_for_one(mod):
    call = _fn(mod, 'crOcCall')
    assert "ok: res.ok && said && !data.error" in call
    assert "const said = !!data && typeof data === 'object';" in call
    flow = _fn(mod, 'CrOcFlow')
    # a plan only counts with its op and its digest; a write only with the id of its job
    assert "if (r.ok && p.op === op && CR_OC_DIGEST_RE.test(String(p.digest || ''))) setPlan" in flow
    assert "const id = r.ok ? String(r.data.job_id || '') : '';" in flow and 'if (CR_OC_JOB_RE.test(id)) {' in flow
    # nothing on a domain reads as fine without a look that read every node
    hb = _fn(mod, 'crOcHeartbeat')
    assert "d.state === 'unknown' || d.state === 'pending' || d.stale || !nodes.length || nodes.some(n => !n || !n.readable)" in hb
    dom = _fn(mod, 'CrOcDomain')
    assert "empty={d.state === 'ok' && !d.stale ? t('ocfs2NothingToReport') : ''}" in dom
    # a domain whose nodes the status could not read asks for no LUNs over no nodes
    store = _fn(mod, 'CrOcStoreDialog')
    assert 'useEffect(() => { if (nodes.length) read(); }, []);' in store
    assert "t('ocfs2DomainNodesUnknown')" in store
    # a write answers once its job holds the claim: the job reads the plan again, not the request
    assert 'req.body);' in flow and 'req.body, CR_OC_LIVE_MS);' not in flow


def test_the_heartbeat_and_the_mounts_never_read_a_gap_as_fine(mod):
    dom = {'state': 'ok', 'nodes': {'node1': {'readable': True}, 'node2': {'readable': True}, 'node3': {'readable': True}}, 'items': []}
    cases = [dom, dict(dom, state='pending'), dict(dom, stale=True), dict(dom, nodes={}),
             dict(dom, nodes={'node1': {'readable': True}, 'node2': {'readable': False}}),
             dict(dom, items=[{'code': 'heartbeat_region_missing', 'severity': 'warning'}]),
             dict(dom, state='critical', items=[{'code': 'o2cb_not_running', 'severity': 'critical'}])]
    if not shutil.which('node'):
        pytest.skip('needs node')
    head = mod[mod.index('        const CR_OC_POLL'):mod.index('        // --- the parts')]
    code = head + _fn(mod, 'crOcHeartbeat') + _fn(mod, 'crOcMounts') + '''
const crCompare = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const cases = %s;
process.stdout.write(JSON.stringify({ hb: cases.map(crOcHeartbeat),
    mounts: [crOcMounts(cases[0], { mounted_on: ['node1', 'node3'] }), crOcMounts(cases[0], {})] }));''' % json.dumps(cases)
    run = subprocess.run(['node', '-e', 'const API_URL = "/api";\n' + code], capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr[-2000:]
    got = json.loads(run.stdout)
    assert got['hb'] == ['ok', 'unknown', 'unknown', 'unknown', 'unknown', 'warning', 'critical']
    assert got['mounts'][0] == [{'node': 'node1', 'on': True}, {'node': 'node2', 'on': False}, {'node': 'node3', 'on': True}]
    # a status without mounted_on says nothing about the mounts
    assert [m['on'] for m in got['mounts'][1]] == [None, None, None]


# aio.pending as background/ocfs2_aio.status() has it: the drives still on io_uring apart from
# those set already that wait for a stop and start
PENDING = [
    {'vmid': 101, 'name': 'db01', 'node': 'node1', 'running': True, 'drives': ['scsi0', 'scsi1'], 'waiting': [],
     'needs_restart': False, 'blocked': []},
    {'vmid': 102, 'name': 'web01', 'node': 'node2', 'running': True, 'drives': [], 'waiting': ['virtio0'],
     'needs_restart': True, 'blocked': []},
    {'vmid': 103, 'name': 'ci01', 'node': 'node3', 'running': False, 'drives': ['sata0'], 'waiting': ['scsi2'],
     'needs_restart': True, 'blocked': [{'drive': 'sata0', 'why': 'the drive string could not be read'}]},
]


def _fixed(vmid, drive, at, new='native'):
    return {'at': at, 'vmid': vmid, 'name': f'vm{vmid}', 'node': 'node1', 'drive': drive, 'old': None, 'new': new,
            'state': 'applied', 'by': 'system'}


def test_the_status_is_read_in_the_shapes_the_server_sends(mod):
    scripts = {'shipped': 4, 'nodes': {'node1': 4, 'node2': 3, 'node3': None}}
    outdated = {'code': 'scripts_outdated', 'severity': 'warning', 'message': 'node3 runs node scripts none.', 'node': 'node3'}
    drift = [{'scripts': scripts, 'items': []},
             {'scripts': scripts, 'items': [outdated]},
             {'scripts': dict(scripts, shipped=None), 'items': [outdated]},
             {'items': [outdated]},
             # the same version with other bytes is flagged as well
             {'scripts': {'shipped': 4, 'nodes': {'node1': 4}}, 'items': [dict(outdated, node='node1')]}]
    running = [{'job_id': JOB_ID, 'domains': []},
               {'job_id': None, 'domains': [{'job_id': None}, {'job_id': 'fedcba9876543210'}]},
               {'job_id': 'not-a-job', 'domains': [{'job_id': ''}]},
               {}]
    got = _js(mod, '''({
        fix: crOcFixBody(%(p)s, [101, 102, 103]),
        waiting: crOcFixBody(%(p)s, [102]),
        fixed: crOcFixedByGuest(%(f)s),
        drift: %(d)s.map(crOcDrift),
        chips: %(d)s.map(d => ['node1', 'node2', 'node3'].map(n => crOcScriptState(d, n, crOcDrift(d)))),
        labels: %(d)s.map(d => ['node1', 'node2', 'node3'].map(n => crOcScriptLabel(k => k, d, n, crOcDrift(d)))),
        running: %(r)s.map(crOcRunningId),
        options: [crOcOptionsBody({ aio_autofix: false, ha_maintenance: true }, { aio_autofix: true, ha_maintenance: true }),
                  crOcOptionsBody({ aio_autofix: false, ha_maintenance: false }, { aio_autofix: true, ha_maintenance: true }),
                  crOcOptionsBody({ aio_autofix: true, ha_maintenance: true }, { aio_autofix: true, ha_maintenance: true })],
    })''' % {'p': json.dumps(PENDING), 'f': json.dumps([_fixed(104, 'scsi1', 3), _fixed(105, 'scsi0', 2, 'threads'), _fixed(104, 'scsi0', 1),
                                     _fixed(104, 'scsi1', 0, 'threads'), _fixed(106, 'virtio0', 0, 'io_uring')]),
             'd': json.dumps(drift), 'r': json.dumps(running)})
    # the fix sends the io_uring drives only; a guest whose drives all wait has nothing to send,
    # and the server refuses a guest it does not list with an io_uring drive
    assert got['fix'] == [{'vmid': 101, 'drives': ['scsi0', 'scsi1']}, {'vmid': 103, 'drives': ['sata0']}]
    assert got['waiting'] == []
    # each drive with the aio its newest fix wrote: threads where the cache mode is not a direct
    # one; a mode the fix never writes is not shown
    assert got['fixed'] == [{'vmid': 104, 'drives': [{'drive': 'scsi1', 'mode': 'native'}, {'drive': 'scsi0', 'mode': 'native'}]},
                            {'vmid': 105, 'drives': [{'drive': 'scsi0', 'mode': 'threads'}]},
                            {'vmid': 106, 'drives': [{'drive': 'virtio0', 'mode': ''}]}]
    # null is a node the look did not read unless scripts_outdated names it; nothing drifts
    # from a shipped version that is not known
    assert got['drift'] == [['node2'], ['node2', 'node3'], [], [], ['node1']]
    # a version nobody read, or one next to a shipped version not known, is never shown as current
    assert got['chips'] == [['1', '0', ''], ['1', '0', '0'], ['', '', ''], ['', '', ''], ['0', '', '']]
    # a drifting node on the shipped number runs another build of it, not the same version twice
    assert got['labels'][0] == ['node1 4', 'node2 3', 'node3 ocfs2NotRead']
    assert got['labels'][1] == ['node1 4', 'node2 3', 'node3 none']
    assert got['labels'][4] == ['node1 4 (ocfs2ScriptsOtherBuild)', 'node2 ocfs2NotRead', 'node3 ocfs2NotRead']
    # a domain being set up runs on the cluster's claim: the status names its job at the top
    assert got['running'] == [JOB_ID, 'fedcba9876543210', '', '']
    assert got['options'] == [{'aio_autofix': False}, {'aio_autofix': False, 'ha_maintenance': False}, {}]


# --- what may go out when ---------------------------------------------------------------------

LIVE = ('/discover', '/luns', '/preflight', '/plan')


def test_the_panel_asks_discover_once_when_it_opens_and_polls_only_the_cache(mod):
    panel = _fn(mod, 'CrOcfs2')
    assert mod.count('/discover`') == 1 and '`${base}/discover`' in panel
    # discover() runs in the effect of the opening, and on the button: nowhere else
    calls = [m.start() for m in re.finditer(r'\bdiscover\(\)', panel)]
    assert len(calls) == 1
    opening = _between(panel, 'useEffect(() => {\n                alive.current = true;', '}, []);')
    assert 'discover();' in opening and 'if (gate.admin) {' in opening
    assert 'onClick={discover} disabled={disc.state === \'running\'} data-cr-oc-discover=""' in panel
    # the one timer of the panel reads the status, which is the cache
    timer = _between(panel, '// the cache again now and then', '}, []);')
    assert 'setTimeout(tick, CR_OC_STATUS_EVERY)' in timer and 'return () => clearTimeout(timer);' in timer
    tick = _between(timer, 'const tick = () => {', '};')
    assert tick.split() == ['const', 'tick', '=', '()', '=>', '{', 'readStatus();', 'if', '(adminNow.current)', 'readJobs();',
                            'timer', '=', 'setTimeout(tick,', 'CR_OC_STATUS_EVERY);']
    read = _between(panel, 'const readStatus = async () => {', 'const readJobs')
    assert '`${base}/status`' in read and not any(r in read for r in LIVE)
    assert 'setInterval' not in mod


def test_only_the_status_and_a_running_job_are_ever_read_on_a_timer(mod):
    timers = re.findall(r'setTimeout\(([^,]+),', mod)
    # the abort of a request, the status of the panel, a job while it runs, and the status
    # again while the server looks at a domain after a job
    assert sorted(timers) == sorted(['() => ctrl.abort()', 'tick', 'tick', 'poll', 'readStatus']), timers
    again = _between(mod, 'const refreshing = ', '}, [st.body]);')
    assert "some(x => x.refreshing === true)" in again and 'if (!refreshing) return undefined;' in again
    assert 'setTimeout(readStatus, CR_OC_REFRESH_MS)' in again and 'return () => clearTimeout(timer);' in again
    job = _fn(mod, 'useCrOcJob')
    assert '`${crOcBase(clusterId)}/jobs/${jobId}`' in job and not any(r in job for r in LIVE)
    # the live reads sit behind clicks and the opening of a step or dialog, each named once
    for route in ('/preflight?nodes=', '/luns?nodes='):
        assert mod.count(route) == 1, route
    assert mod.count('/plan${crOcPlanQuery(') == 2


def test_the_job_log_stops_polling_once_the_job_ended(mod):
    job = _fn(mod, 'useCrOcJob')
    body = _between(job, 'const poll = async () => {', 'poll();')
    # an ended job returns before the next read is armed, so does one the server does not know
    ended = body.index("if (r.data.state !== 'running') return;")
    lost = body.index('} else if (r.status === 404) {')
    arm = body.index('timer = setTimeout(poll, r.ok ? CR_OC_POLL : CR_OC_POLL * 3);')
    assert ended < arm and lost < arm and body[lost:arm].count('return;') == 1
    assert 'if (gone) return;' in body
    assert 'return () => { gone = true; clearTimeout(timer); };' in job
    assert 'const CR_OC_POLL = 2000;' in mod
    # a finished job is told once, with what it ended as
    view = _fn(mod, 'CrOcJob')
    assert "if (!job || job.state === 'running' || told.current) return;" in view


def _panel_jobs(mod, scenario, admin=True):
    """Runs readJobs and the timer's tick of the panel, as written, over a fetch that answers
    when the scenario says so, and returns what the scenario writes out."""
    if not shutil.which('node'):
        pytest.skip('needs node')
    head = mod[mod.index('        const CR_OC_POLL'):mod.index('        // --- the parts')]
    panel = _fn(mod, 'CrOcfs2')
    read = _between(panel, 'const readJobs = async () => {', '\n            };') + '\n};'
    tick = _between(panel, 'const tick = () => {', '\n                };') + '\n};'
    code = """
const API_URL = '/api';
%s
const pending = [], asked = [];
let statusReads = 0, timer = null, running = null, ends = 0;
globalThis.fetch = (url) => new Promise(done => { asked.push(url); pending.push(jobs => done({
    ok: true, status: 200, json: async () => ({ jobs }) })); });
const clearTimeout = () => {};
const setTimeout = () => 0;
const alive = { current: true }, jobsSeq = { current: 0 }, seenJobs = { current: null }, adminNow = { current: %s };
const toldEnd = { current: new Set() };
const onJobEnd = () => { ends += 1; };
const base = crOcBase('c1'), getAuthHeaders = () => ({});
const setRunning = (v) => { running = v; };
const readStatus = () => { statusReads += 1; };
const settle = () => new Promise(r => setImmediate(r));
// a read that never went out has nothing to answer
const answer = async (n, jobs) => { const one = pending.splice(n, 1)[0]; if (one) one(jobs); for (let i = 0; i < 5; i++) await settle(); };
const job = (state, id) => ({ id: id || '%s', kind: 'domain-create', state });
%s
%s
(async () => {
%s
})().catch(e => { console.error(e && e.stack || e); process.exit(1); });
""" % (head, 'true' if admin else 'false', JOB_ID, read, tick, scenario)
    run = subprocess.run(['node', '-e', code], capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr[-2000:]
    return json.loads(run.stdout)


def test_the_timer_asks_the_job_list_for_an_admin_until_a_job_seen_running_ended(mod):
    got = _panel_jobs(mod, """
    const out = {};
    readJobs(); await answer(0, [job('running')]);
    out.seen = running;
    // the job ends while no dialog is open: only the timer is left to notice
    tick(); out.askedOnTick = asked.length; await answer(0, [job('done')]);
    out.afterEnd = [running, ends];
    tick(); out.askedIdle = asked.length; out.statusReads = statusReads; await answer(0, []);
    // two reads crossing: the older answer, which still saw the job, comes last and is dropped
    readJobs(); readJobs();
    await answer(1, [job('done')]); await answer(0, [job('running')]);
    out.crossed = running;
    out.ends = ends;
    out.urls = [...new Set(asked)];
    process.stdout.write(JSON.stringify(out));
""")
    assert got['seen'] == {'id': JOB_ID, 'kind': 'domain-create'}
    # the end is told to the storage list around the panel, once
    assert got['askedOnTick'] == 2 and got['afterEnd'] == [None, 1]
    # nothing seen running: the job list is asked all the same, a job another admin starts shows.
    # The status is read on each tick and once more for the end
    assert got['askedIdle'] == 3 and got['statusReads'] == 3
    assert got['crossed'] is None and got['ends'] == 1
    # the job list is a read of the database: no node is logged in to for it
    assert got['urls'] == ['/api/clusters/c1/ocfs2/jobs']
    # without cluster.admin the route answers nothing, so the timer reads the status alone
    got = _panel_jobs(mod, """
    tick(); tick();
    process.stdout.write(JSON.stringify({ asked: asked.length, statusReads }));
""", admin=False)
    assert got == {'asked': 0, 'statusReads': 2}


GATE_CASES = [
    # (role, permissions, standby, switch) -> the wizard (setting up a domain), any write. The switch
    # comes as the status sends its switches
    (('admin', [], False, True), (True, True)),
    (('admin', [], False, False), (False, False)),           # switch off
    (('admin', [], True, True), (False, False)),             # a standby
    (('user', ['cluster.admin', 'storage.view'], False, True), (False, True)),   # no Admin role: datastores yes, a domain no
    (('user', ['cluster.admin'], False, True), (False, False)),  # no storage.view: the status refuses, no panel
    (('user', ['storage.view'], False, True), (False, False)),
    (('user', ['storage.create', 'storage.delete'], False, True), (False, False)),
    (('user', [], False, True), (False, False)),
]


def test_the_wizard_needs_the_switch_cluster_admin_and_an_instance_that_acts(mod):
    users = [{'user': {'role': r, 'permissions': p}, 'standby': s, 'on': {'enabled': o}} for (r, p, s, o), _w in GATE_CASES]
    got = _js(mod, '%s.map(c => crOcGate(c.user, c.standby, c.on))' % json.dumps(users))
    assert [(g['domain'], g['write']) for g in got] == [w for _c, w in GATE_CASES]
    assert [g['view'] for g in got] == [True, True, True, True, False, True, False, False]
    # the datastore buttons take storage.create and storage.delete on top of cluster.admin
    mixed = _js(mod, "crOcGate({ role: 'user', permissions: ['cluster.admin', 'storage.view', 'storage.create'] }, false, { enabled: true })")
    assert (mixed['create'], mixed['remove'], mixed['scripts']) == (True, False, False)
    panel = _fn(mod, 'CrOcfs2')
    button = _between(panel, 'const setUp = body && full && !managed.length && gate.domain && !job ? (', 'data-cr-oc-wizard-open')
    assert "setDlg({ kind: 'wizard' })" in button
    assert mod.count("kind: 'wizard'") == 1 and "dlg.kind === 'wizard' && <CrOcWizard" in panel
    # the switch is the server's word; nobody without storage.view sees the panel
    assert 'const sw = !!st.body && !!st.body.switches && st.body.switches.enabled === true;' in panel
    assert 'if (!gate.view) return null;' in panel
    assert "const full = !!st.body && st.body.full === true;" in panel
    assert 'const mine = managed && full;' in _fn(mod, 'CrOcDomain')


# --- the wiring --------------------------------------------------------------------------------

def test_the_view_has_its_own_datacenter_entry_and_the_other_layouts_say_where():
    dc = _read('web', 'src', 'datacenter.js')
    storage = _between(dc, "{activeSection === 'storage' && (", "{activeSection === 'ocfs2' && isCorpRedesigned && (")
    ocfs2 = _between(dc, "{activeSection === 'ocfs2' && isCorpRedesigned && (", "{activeSection === 'sdn' && (")
    # the Storage section mounts no view of its own any more; the other layouts keep their line there
    assert '<CrOcfs2' not in storage
    hint = storage.index('{!isCorpRedesigned && (\n                                    <p className="text-xs text-gray-400" data-ocfs2-hint="">')
    assert storage.index('{/* Multipath Easy Setup */}') < hint < storage.index('{/* Multipath Easy Setup Modal */}')
    assert '<p className="text-xs text-gray-400" data-ocfs2-hint="">{t(\'ocfs2OnlyInRedesign\')}</p>' in storage[hint:]
    assert ('<CrBoundary key={clusterId} id="dc-ocfs2">\n'
            '                                <CrOcfs2 key={clusterId} clusterId={clusterId} onJobEnd={refreshStorage} />') in ocfs2
    # its entry sits right under Storage, in the redesign only and for storage.view only; a layout
    # switch or a lost permission while it is open goes back to Storage
    assert 'const ocView = isCorpRedesigned && crOcGate(user, haReadOnly, null).view;' in dc
    sections = _between(dc, '            const sections = [', '            ].filter(Boolean);')
    assert sections.index("{ id: 'storage'") < sections.index("ocView && { id: 'ocfs2', labelKey: 'ocfs2Nav'") < sections.index("{ id: 'mappings'")
    assert "useEffect(() => { if (activeSection === 'ocfs2' && !ocView) setActiveSection('storage'); }, [ocView, activeSection]);" in dc
    # Cloud has no Datacenter tab: its storage view says it
    st = _read('web', 'src', 'storage.js')
    assert "const { isCorporate, isCorpRedesigned, isCloud } = useLayout();" in st
    assert "{isCloud && <p className=\"text-xs text-gray-400\" data-ocfs2-hint=\"\">{t('ocfs2OnlyInRedesign')}</p>}" in st


def test_the_module_is_built_shipped_and_plain(mod):
    build = _read('web', 'Dev', 'build.sh')
    assert build.index('    cr_images.js\n') < build.index('    cr_ocfs2.js\n') < build.index('    blueprints.js\n')
    assert 'web/src/cr_ocfs2.js' in json.loads(_read('version.json'))['update_files']
    html = _read('web', 'index.html')
    assert 'function CrOcfs2(' in html and 'function CrOcWizard(' in html
    assert '\u2014' not in mod
    for bad in ('window.confirm', 'localStorage', 'sessionStorage', 'toLocale', 'new Intl.', 'dangerouslySetInnerHTML'):
        assert bad not in mod, bad
    icons = set(re.findall(r'^            ([A-Z][A-Za-z0-9]*):', _read('web', 'src', 'icons.js'), re.M))
    used = set(re.findall(r'Icons\.([A-Z][A-Za-z0-9]*)', mod))
    assert used and used <= icons, sorted(used - icons)
    # the permission list is read without user.permissions.includes (test_ha_ui checks those for haReadOnly)
    assert not re.search(r'\buser\??\.permissions\??\.includes\(', mod)


def test_the_css_of_the_panel_is_scoped_to_the_redesign():
    html = _read('web', 'index.html.original')
    # up to the next section of the redesign's block
    block = _between(html, '/* LW Nov 2026 - the OCFS2 datastores of Datacenter > Storage (cr_ocfs2.js) */', '\n        /* -- ')
    rules = [ln.strip() for ln in block.split('\n')[1:] if ln.strip()]
    assert len(rules) >= 10
    for r in rules:
        assert r.startswith('body[data-layout="corporate"][data-corp-variant="redesigned"] .cr-oc-'), r
    names = re.findall(r'className=(?:"([^"]*)"|\{`([^`]*)`\})', _read('web', 'src', 'cr_ocfs2.js'))
    used = {c for pair in names for part in pair for c in re.findall(r'(?<![\w-])cr-oc-[a-z-]+', part)}
    styled = set(re.findall(r'\.(cr-oc-[a-z-]+)', block))
    assert used <= styled, sorted(used - styled)


# --- the words ---------------------------------------------------------------------------------

def _blocks():
    src = _read('web', 'src', 'translations.js')
    starts = [(m.start(), m.group(1)) for m in re.finditer(r'^ {12}([a-z]{2}): \{$', src, re.M)]
    return {lang: src[pos:(starts[i + 1][0] if i + 1 < len(starts) else len(src))] for i, (pos, lang) in enumerate(starts)}


def _value(block, key):
    m = re.search(rf"^ {{16}}{key}: '((?:[^'\\]|\\.)*)',$", block, re.M)
    return m.group(1) if m else None


def _used_keys():
    # every file of web/src that names one: the panel, its sections and the views beside it
    keys = set()
    for name in sorted(os.listdir(os.path.join(ROOT, 'web', 'src'))):
        if name.endswith('.js') and name != 'translations.js':
            keys |= set(re.findall(r"'(ocfs2[A-Z][A-Za-z0-9]*)'", _read('web', 'src', name)))
    return keys


def test_every_key_is_in_english_once_before_the_pinned_tail_and_every_english_key_is_used():
    used = _used_keys()
    assert len(used) > 150
    en = _blocks()['en']
    defined = re.findall(r'^ {16}(ocfs2[A-Z][A-Za-z0-9]*): ', en, re.M)
    assert sorted(defined) == sorted(used), sorted(set(defined) ^ used)
    tail = en.index(TAIL)
    for key in used:
        assert len(re.findall(rf'^ {{16}}{key}: ', en, re.M)) == 1, key
        assert re.search(rf'^ {{16}}{key}: ', en, re.M).start() < tail, key
        assert _value(en, key), key
        assert '\u2014' not in _value(en, key), key


def test_a_language_that_has_the_keys_has_all_of_them_with_the_same_placeholders():
    used = _used_keys()
    blocks = _blocks()
    en = blocks['en']
    for lang in LANGS:
        if lang == 'en':
            continue
        block = blocks[lang]
        have = set(re.findall(r'^ {16}(ocfs2[A-Z][A-Za-z0-9]*): ', block, re.M))
        if not have:
            continue
        assert have == used, (lang, sorted(have ^ used))
        tail = block.index(TAIL)
        for key in used:
            value = _value(block, key)
            assert value, (lang, key)
            assert sorted(re.findall(r'\{\w+\}', value)) == sorted(re.findall(r'\{\w+\}', _value(en, key))), (lang, key)
            assert re.search(rf'^ {{16}}{key}: ', block, re.M).start() < tail, (lang, key)
            assert '\u2014' not in value, (lang, key)


def test_the_snapshot_choice_says_the_measured_numbers_and_what_the_chain_needs():
    en = _blocks()['en']
    internal, chain = _value(en, 'ocfs2SnapInternalHint'), _value(en, 'ocfs2SnapChainHint')
    assert '2.0 s' in internal and '200 GiB' in internal and '1.75 s' in internal
    assert '0.3 s' in chain and 'technology preview' in chain and 'Proxmox VE 9.3' in chain and 'Proxmox VE 9 on every node' in chain
    assert 'fixed once the storage exists' in _value(en, 'ocfs2SnapBoth')
    # internal is the default, the chain an opt-in
    assert "snapshot_mode: 'internal'" in _read('web', 'src', 'cr_ocfs2.js')
    assert 'io_uring' in _value(en, 'ocfs2IoUringNote') and 'stopped and started' in _value(en, 'ocfs2IoUringNote')


# --- runtime -----------------------------------------------------------------------------------

from test_corp_redesigned_datacenter_ui import C1, LAYOUT, _DcServer, _open_dc  # noqa: E402
from test_corp_redesigned_guard_ui import DETERMINISTIC, _GuardApp  # noqa: E402

OC = f'{C1}/ocfs2'
JOB_ID = '0123456789abcdef'


@pytest.fixture(scope='module')
def browser():
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        pytest.skip('Playwright is not installed')
    try:
        pw = sync_playwright().start()
    except Exception as e:
        pytest.skip(f'Playwright does not start here: {e}')
    try:
        br = pw.chromium.launch(headless=True, args=DETERMINISTIC)
    except Exception as e:
        pw.stop()
        pytest.skip(f'no Chromium for Playwright: {e}')
    yield br
    br.close()
    pw.stop()


@pytest.fixture
def open_app(browser):
    apps = []

    def _open(**kw):
        app = _GuardApp(browser, _DcServer(layout=LAYOUT, **kw))
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.close()


def _domain(managed=True, **kw):
    d = {'cluster_id': 'c1', 'domain': 'ppexample012' if managed else 'ppfoundabc01', 'managed': managed,
         'display_name': 'SAN one' if managed else '', 'state': 'warning', 'age_s': 120, 'checked_at': 1,
         'nodes': {n: {'readable': True, 'error': None} for n in ('node1', 'node2', 'node3')},
         'items': [{'code': 'paths_degraded', 'severity': 'warning', 'message': 'A LUN runs on one path on node2.', 'node': 'node2'}],
         'unknown': [],
         'datastores': [{'storeid': 'san-ds1', 'wwid': DATA, 'storages': ['san-ds1'], 'snapshot_mode': 'internal',
                         'mounted_on': ['node1', 'node3'], 'size_bytes': 100 * 1024 ** 3, 'used_bytes': 25 * 1024 ** 3}]}
    if managed:
        d.update(options={'aio_autofix': True, 'ha_maintenance': True},
                 aio={'autofix': True,
                      'pending': [dict(PENDING[0], drives=['scsi0']), PENDING[1]],
                      'fixed_recently': [_fixed(104, 'scsi1', 3, 'threads'), _fixed(104, 'scsi0', 2)]},
                 scripts={'shipped': 3, 'nodes': {'node1': 3, 'node2': 2, 'node3': None}}, job_id=None)
    d.update(kw)
    return d


def _status(domains, on=True, full=True, job_id=None):
    return {'cluster_id': 'c1', 'full': full, 'switches': {'enabled': on, 'online_grow': False}, 'interval_s': 300,
            'domains': domains, 'cycle': {}, 'discovered_at': None, 'job_id': job_id}


def _reads(status, more=None):
    reads = {('GET', f'{OC}/status'): (200, status),
             ('GET', f'{OC}/discover'): (200, {'domains': [], 'nodes': {}, 'ocfs2_nodes': [], 'unknown': []}),
             ('GET', f'{OC}/jobs'): (200, []),
             ('GET', f'{C1}/nodes'): (200, [{'node': f'node{i}', 'status': 'online'} for i in range(1, 5)])}
    reads.update(more or {})
    return reads


def _open_ocfs2(app):
    """Datacenter > OCFS2, the view of its own in Corporate Redesigned; a domain opens on Datastores."""
    page = _open_dc(app)
    page.locator('.corp-subnav-item').filter(has_text=re.compile(r'^\s*OCFS2\s*$')).first.click()
    page.locator('[data-cr-oc]').wait_for(timeout=10000)
    return page


def _open_storage(app):
    """Datacenter > Storage: the storage.cfg list and multipath."""
    page = _open_dc(app)
    page.locator('.corp-subnav-item').filter(has_text=re.compile(r'^\s*Storage\s*$')).first.click()
    page.locator('[data-cr-table="dc-storage"]').wait_for(timeout=10000)
    return page


def _tab(dom, tab):
    """One tab of a domain: nodes, heartbeat, kernels, guests, health or settings (datastores is open)."""
    dom.locator(f'[data-cr-tab="oc-{tab}"]').click()
    dom.locator(f'[data-cr-oc-tab="oc-{tab}"]').wait_for(timeout=5000)
    return dom


def _ds(page, dom, storeid):
    """The panel of one datastore, opened from its row (its name cell holds no control)."""
    dom.locator(f'[data-cr-oc-ds="{storeid}"] td').first.click()
    panel = page.locator(f'[data-cr-oc-ds-panel="{storeid}"]')
    panel.wait_for(timeout=5000)
    return panel


# what only shows: the tabs, the tiles, sorting, the column menu, the attention line's way to Health and
# the severity filter of the Health list
SHOWS = ':not([role="tab"]):not(.cr-stat):not(.cr-th-btn):not([data-cr-colmenu]):not([data-cr-oc-attention-show]):not([data-cr-oc-health-chip])'


def _gets(app, suffix):
    return [p for m, p in app.server.calls if m == 'GET' and p.startswith(OC) and p.endswith(suffix)]


def test_runtime_the_panel_shows_both_domains_and_asks_discover_once(open_app):
    app = open_app(extra=_reads(_status([_domain(), _domain(managed=False)])))
    page = _open_ocfs2(app)
    # one domain at a time: the managed one first, the found one a pick away
    page.locator('[data-cr-oc-domain="ppfoundabc01"]').wait_for(state='attached', timeout=8000)
    managed = page.locator('[data-cr-oc-domain="ppexample012"]')
    assert managed.get_attribute('data-cr-oc-managed') == '1' and managed.is_visible()
    assert page.locator('[data-cr-oc-domain="ppfoundabc01"]').get_attribute('data-cr-oc-managed') == '0'
    # the row says how many nodes have it mounted and which one misses it, and offers the mount there
    assert ' '.join(managed.locator('[data-cr-oc-mounts="san-ds1"]').inner_text().split()) == '2 of 3 node2'
    assert managed.locator('[data-cr-oc-mount-missing="san-ds1"]').count() == 1
    # its panel lists the mount per node
    rows = _ds(page, managed, 'san-ds1').locator('[data-cr-oc-mount]')
    assert rows.evaluate_all('xs => xs.map(x => [x.dataset.crOcMount, x.dataset.on])') == [['node1', '1'], ['node2', '0'], ['node3', '1']]
    page.keyboard.press('Escape')
    _tab(managed, 'guests')
    assert managed.locator('[data-cr-oc-aio-pending="101"] [data-cr-oc-aio-drives]').inner_text() == 'scsi0'
    # a drive set already is said to wait for the stop and start, not listed as one to fix
    waiting = managed.locator('[data-cr-oc-aio-pending="102"]')
    assert waiting.locator('[data-cr-oc-aio-drives]').count() == 0
    assert 'virtio0' in waiting.locator('[data-cr-oc-aio-waiting]').inner_text()
    # one line per guest, the drives of every entry of it, each with the mode its fix wrote
    assert '104 (scsi1 aio=threads, scsi0 aio=native)' in managed.locator('[data-cr-oc-aio-fixed]').inner_text()
    # node2 runs another version; node3 was not read, which is no drift
    _tab(managed, 'nodes')
    chips = managed.locator('[data-cr-oc-script]')
    assert chips.evaluate_all('xs => xs.map(x => [x.dataset.crOcScript, x.dataset.on])') == [['node1', '1'], ['node2', '0'], ['node3', '']]
    assert managed.locator('[data-cr-oc-scripts-update]').count() == 1
    # the domain PegaProx does not manage offers nothing to change
    page.locator('[data-cr-oc-domain-pick="ppfoundabc01"]').click()
    found = page.locator('[data-cr-oc-domain="ppfoundabc01"]')
    found.wait_for(timeout=5000)
    assert not managed.is_visible()
    assert found.locator(f'button{SHOWS}').count() == 0
    page.wait_for_timeout(1500)
    assert len(_gets(app, '/discover')) == 1
    assert not [p for p in app.server.calls if any(p[1].endswith(r) for r in ('/luns', '/preflight', '/plan'))]
    # a domain is managed, so no wizard
    assert page.locator('[data-cr-oc-wizard-open]').count() == 0
    assert not app.errors, app.errors


def test_runtime_the_storage_list_has_no_plain_delete_for_a_managed_datastore_and_reads_again_after_a_job(open_app):
    stores = [{'storage': 'san-ds1', 'type': 'dir', 'path': '/mnt/pve/san-ds1', 'content': 'images', 'shared': 1},
              {'storage': 'local', 'type': 'dir', 'path': '/var/lib/vz', 'content': 'iso,vztmpl'}]
    done = dict(_job('done', 1), kind='datastore-mount')
    app = open_app(extra=_reads(_status([_domain(), _domain(managed=False, datastores=[{'storeid': 'local', 'storages': ['local']}])]), {
        ('GET', f'{C1}/datacenter/storage'): (200, stores),
        ('GET', f'{OC}/plan'): (200, _plan('datastore-mount')),
        ('POST', f'{OC}/datastores/san-ds1/mount'): (202, {'success': True, 'job_id': JOB_ID, 'job': done}),
        ('GET', f'{OC}/jobs/{JOB_ID}'): (200, done)}))
    page = _open_storage(app)
    page.locator('[data-ocfs2-managed="san-ds1"]').wait_for(timeout=8000)
    cards = page.locator('[data-cr-table="dc-storage"] tbody tr')
    managed = cards.filter(has_text='san-ds1')
    assert managed.locator('[data-cr-dc-stor-delete]').count() == 0
    assert managed.locator('[data-ocfs2-managed]').get_attribute('title') == 'A datastore of an OCFS2 domain PegaProx manages: ' \
        'it is removed under OCFS2 shared datastores in Corporate Redesigned, which unmounts it on every node first.'
    # a storage on a domain PegaProx only found keeps its Delete
    assert cards.filter(has_text='/var/lib/vz').locator('[data-cr-dc-stor-delete="local"]').count() == 1
    # the lock leads to the OCFS2 view; a job there that ended has the storage list read again
    managed.locator('[data-ocfs2-managed="san-ds1"]').click()
    page.locator('[data-cr-oc-domain="ppexample012"]').wait_for(timeout=8000)
    before = len([p for m, p in app.server.calls if m == 'GET' and p == f'{C1}/datacenter/storage'])
    page.locator('[data-cr-oc-mount-missing="san-ds1"]').click()
    dlg = page.locator('[data-cr-upd-dialog="oc-datastore-mount"]')
    dlg.locator('[data-cr-oc-start="datastore-mount"]').click()
    dlg.locator('[data-cr-oc-job="done"]').wait_for(timeout=8000)
    page.wait_for_timeout(500)
    assert len([p for m, p in app.server.calls if m == 'GET' and p == f'{C1}/datacenter/storage']) > before
    assert not app.errors, app.errors


def test_runtime_a_directory_storage_offers_no_delete_until_the_status_of_its_cluster_was_read(open_app):
    stores = [{'storage': 'san-ds1', 'type': 'dir', 'path': '/mnt/pve/san-ds1', 'content': 'images', 'shared': 1},
              {'storage': 'nfs1', 'type': 'nfs', 'path': '/mnt/pve/nfs1', 'export': '/export/iso', 'content': 'iso'}]
    app = open_app(extra=_reads(_status([_domain()]), {
        ('GET', f'{OC}/status'): (500, {'error': 'The OCFS2 domains could not be read'}),
        ('GET', f'{C1}/datacenter/storage'): (200, stores)}))
    page = _open_storage(app)
    page.locator('[data-ocfs2-unread="san-ds1"]').wait_for(timeout=8000)
    cards = page.locator('[data-cr-table="dc-storage"] tbody tr')
    unread = cards.filter(has_text='/mnt/pve/san-ds1')
    assert unread.locator('[data-cr-dc-stor-delete]').count() == 0
    assert unread.locator('[data-ocfs2-unread]').get_attribute('title') == 'Whether this storage is a datastore of an ' \
        'OCFS2 domain PegaProx manages is not read yet for this cluster: Delete waits for it. Refreshing the list reads it again.'
    # a storage of another type is never such a datastore and keeps its Delete
    assert cards.filter(has_text='/mnt/pve/nfs1').locator('[data-cr-dc-stor-delete="nfs1"]').count() == 1
    # the status answers when the list is read again: the datastore gets its lock
    app.server.extra[('GET', f'{OC}/status')] = (200, _status([_domain()]))
    page.locator('[data-cr-dc-stor-refresh]').click()
    page.locator('[data-ocfs2-managed="san-ds1"]').wait_for(timeout=8000)
    assert page.locator('[data-ocfs2-unread]').count() == 0
    assert cards.filter(has_text='/mnt/pve/nfs1').locator('[data-cr-dc-stor-delete="nfs1"]').count() == 1
    assert not app.errors, app.errors


def test_runtime_a_domain_being_set_up_shows_its_job_and_no_second_wizard(open_app):
    # domain-create runs on the cluster's claim: the status names its job at the top, no domain has it
    app = open_app(extra=_reads(_status([], job_id=JOB_ID), {('GET', f'{OC}/jobs/{JOB_ID}'): (200, _job('running', 1))}))
    page = _open_ocfs2(app)
    page.locator(f'[data-cr-oc-running="{JOB_ID}"]').wait_for(timeout=8000)
    assert page.locator('[data-cr-oc-wizard-open]').count() == 0
    # guests whose drives all wait for a stop and start leave the fix nothing to do
    app2 = open_app(extra=_reads(_status([_domain(aio={'autofix': True, 'pending': [PENDING[1]], 'fixed_recently': []})])))
    page2 = _open_ocfs2(app2)
    dom = page2.locator('[data-cr-oc-domain="ppexample012"]')
    dom.wait_for(timeout=8000)
    _tab(dom, 'guests')
    dom.locator('[data-cr-oc-aio-pending="102"]').wait_for(timeout=8000)
    assert dom.locator('[data-cr-oc-aio-fix]').count() == 0
    assert not app.errors and not app2.errors, (app.errors, app2.errors)


def test_runtime_switched_off_there_is_no_wizard_and_nothing_that_writes(open_app):
    app = open_app(extra=_reads(_status([], on=False)))
    page = _open_ocfs2(app)
    page.locator('[data-cr-oc-switch-note]').wait_for(timeout=8000)
    assert page.locator('[data-cr-oc]').get_attribute('data-cr-oc-switch') == 'off'
    assert 'ocfs2_enabled' in page.locator('[data-cr-oc-switch-note]').inner_text()
    assert page.locator('[data-cr-oc-wizard-open]').count() == 0
    app2 = open_app(extra=_reads(_status([_domain()], on=False)))
    page2 = _open_ocfs2(app2)
    dom = page2.locator('[data-cr-oc-domain="ppexample012"]')
    dom.wait_for(timeout=8000)
    for sel in ('[data-cr-oc-add]', '[data-cr-oc-import]', '[data-cr-oc-remove]', '[data-cr-oc-mount-missing]',
                '[data-cr-oc-aio-fix]', '[data-cr-oc-scripts-update]', '[data-cr-oc-options-save]'):
        assert dom.locator(sel).count() == 0, sel
    assert dom.locator('[data-cr-oc-option] input:not([disabled])').count() == 0
    assert not app.errors and not app2.errors, (app.errors, app2.errors)


def test_runtime_with_storage_view_only_the_status_shows_and_no_node_is_asked(open_app):
    public = _domain()
    for k in ('options', 'aio', 'scripts'):
        public.pop(k)
    public['datastores'] = [{'storeid': 'san-ds1', 'storages': ['san-ds1']}]
    app = open_app(admin=False, permissions=['storage.view', 'node.view', 'vm.view'],
                   extra=_reads(_status([public], full=False)))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    dom.wait_for(timeout=8000)
    assert dom.locator(f'button{SHOWS}').count() == 0
    assert page.locator('[data-cr-oc-discover], [data-cr-oc-wizard-open]').count() == 0
    # without mounted_on nothing is said about the mounts, in the row nor in its panel
    assert dom.locator('[data-cr-oc-mounts="san-ds1"] [data-cr-nc-missing]').count() == 1
    panel = _ds(page, dom, 'san-ds1')
    assert panel.locator('[data-cr-oc-mount]').evaluate_all('xs => xs.map(x => x.dataset.on)') == ['', '', '']
    assert panel.locator('button').count() == 0
    page.wait_for_timeout(1000)
    assert not _gets(app, '/discover') and not _gets(app, '/jobs')
    assert not app.errors, app.errors


def _lun_entry(w, size, serial, eligible=True, refusals=()):
    return {'wwid': w, 'size_bytes': size, 'vendor': 'EXAMPLE', 'model': 'VDISK', 'serial': serial, 'eligible': eligible,
            'refusals': list(refusals),
            'nodes': {n: {'present': True, 'dm': f'dm-{serial}', 'size_bytes': size, 'active_paths': 2, 'total_paths': 2}
                      for n in ('node1', 'node2', 'node3')}}


LUNS = {'luns': [_lun_entry(w, 1024 ** 3, f's{i}') for i, w in enumerate(HB)] + [
    _lun_entry(DATA, 100 * 1024 ** 3, 'sd'),
    _lun_entry(wwid(0xbad), 100 * 1024 ** 3, 'sx', eligible=False,
               refusals=[{'code': 'lun_is_lvm_pv', 'severity': 'refusal', 'message': 'It is an LVM physical volume on node1.', 'node': 'node1'}])],
    'nodes': {}, 'unread_clusters': [], 'unread_other_clusters': 0}
PREFLIGHT = {'ok': True, 'versions': {}, 'budget': {}, 'nodes': {},
             'items': [{'code': 'package_install_needed', 'severity': 'info', 'message': 'node2 needs ocfs2-tools.', 'node': 'node2',
                        'packages': ['ocfs2-tools'], 'consent': 'package_install'}]}
DOMAIN_PLAN = _plan('domain-create', facts={'cluster_name': 'ppexample012', 'threshold': 31, 'dead_time_s': 60, 'budget_s': 40,
                                             'numbers': {'node1': 1, 'node2': 2, 'node3': 3}},
                    warnings=[{'code': 'regions_one_array', 'severity': 'warning', 'message': 'All heartbeat regions sit on one array.',
                               'node': None}],
                    steps=[{'id': 'firewall', 'text': 'Create the IPSet and the rule for TCP 7777.'},
                           {'id': 'mkfs_data', 'text': 'Format the datastore LUN.'}])


def _job(state, steps=1):
    return {'id': JOB_ID, 'kind': 'domain-create', 'state': state, 'error': '' if state != 'failed' else 'mkfs failed',
            'created_at': '2026-11-29T08:00:00+00:00', 'finished_at': None, 'started_by': 'admin',
            'steps': [{'at': '2026-11-29T08:00:0%d+00:00' % i, 'step': f'step{i}', 'state': 'ok', 'message': ''} for i in range(steps)]}


def test_runtime_the_wizard_plans_wants_the_wwids_and_the_password_and_follows_the_job(open_app):
    app = open_app(extra=_reads(_status([]), {
        ('GET', f'{OC}/preflight'): (200, PREFLIGHT), ('GET', f'{OC}/luns'): (200, LUNS),
        ('GET', f'{OC}/plan'): (200, DOMAIN_PLAN),
        ('POST', f'{OC}/domain'): (202, {'success': True, 'job_id': JOB_ID, 'job': _job('running', 0)}),
        ('GET', f'{OC}/jobs/{JOB_ID}'): (200, _job('running', 1))}))
    page = _open_ocfs2(app)
    page.locator('[data-cr-oc-wizard-open]').click()
    wiz = page.locator('[data-cr-upd-dialog="oc-wizard"]')
    wiz.wait_for(timeout=8000)
    # nothing on the nodes is read before a click; what Proxmox VE support covers is said first
    assert not _gets(app, '/preflight') and not _gets(app, '/luns') and not _gets(app, '/plan')
    assert wiz.locator('[data-cr-oc-support]').count() == 1
    for n in ('node1', 'node2', 'node3'):
        wiz.locator(f'[data-cr-oc-node="{n}"] input').check()
    wiz.locator('[data-cr-oc-preflight]').click()
    wiz.locator('[data-cr-oc-items="preflight"]').wait_for(timeout=8000)
    assert [u for u in app.server.urls if '/preflight' in u][-1].endswith('/preflight?nodes=node1,node2,node3')
    # the packages one node lacks need the consent before Next goes
    assert wiz.locator('[data-cr-oc-next="pre"]').is_disabled()
    wiz.locator('[data-cr-oc-packages] input').check()
    wiz.locator('[data-cr-oc-next="pre"]').click()
    # the datastore LUN first, with the array it is on: PegaProx could not tell, so it is named here
    wiz.locator('[data-cr-oc-luns="data"]').wait_for(timeout=8000)
    assert wiz.locator(f'[data-cr-oc-pick="{wwid(0xbad)}"]').is_disabled()
    wiz.locator(f'[data-cr-oc-pick="{DATA}"]').check()
    assert wiz.locator('[data-cr-oc-next="lun"]').is_disabled()
    wiz.locator(f'[data-cr-oc-array-input="{DATA}"]').fill('array-c')
    wiz.locator('[data-cr-oc-next="lun"]').click()
    wiz.locator('[data-cr-oc-field="storeid"]').fill('san-ds1')
    wiz.locator('[data-cr-oc-prealloc="full"] input').check()
    wiz.locator('[data-cr-oc-io-uring]').wait_for(timeout=5000)
    wiz.locator('[data-cr-oc-next="options"]').click()
    # two small free LUNs come ticked as heartbeat LUNs; the datastore LUN is none to tick
    wiz.locator('[data-cr-oc-luns="hb"]').wait_for(timeout=8000)
    assert [wiz.locator(f'[data-cr-oc-hb="{w}"]').is_checked() for w in HB] == [True, True, False]
    assert wiz.locator(f'[data-cr-oc-hb="{DATA}"]').is_disabled()
    assert wiz.locator(f'[data-cr-oc-hb="{wwid(0xbad)}"]').is_disabled()
    assert wiz.locator('[data-cr-oc-single]').count() == 0
    wiz.locator('[data-cr-oc-field="name"]').fill('SAN one')
    wiz.locator(f'[data-cr-oc-hb="{HB[2]}"]').check()
    for w, label in zip(HB, ('array-a', 'array-b', 'array-a')):
        wiz.locator(f'[data-cr-oc-array-input="{w}"]').fill(label)
    assert wiz.locator('[data-cr-oc-next="domain"]').is_disabled()
    wiz.locator('[data-cr-oc-check]').click()
    wiz.locator('[data-cr-oc-plan="domain-create"]').wait_for(timeout=8000)
    assert '31' in wiz.locator('[data-cr-nc-kv="oc-facts-domain-create"]').inner_text()
    wiz.locator('[data-cr-oc-next="domain"]').click()
    # the plan named no kernels and no node for a check: none counts as checked, so the
    # domain goes on only with the word that the check waits
    wiz.locator('[data-cr-oc-kq-unchecked]').wait_for(timeout=8000)
    assert wiz.locator('[data-cr-oc-next="kernel"]').is_disabled()
    wiz.locator('[data-cr-oc-kq-ack] input').check()
    wiz.locator('[data-cr-oc-next="kernel"]').click()
    start = wiz.locator('[data-cr-oc-start="domain-create"]')
    start.wait_for(timeout=8000)
    plan_url = [u for u in app.server.urls if '/plan' in u][-1]
    assert f'hb={",".join(HB)}' in plan_url and 'arrays=array-a,array-b,array-a' in plan_url and 'packages=1' in plan_url
    assert f'wwid={DATA}' in plan_url and 'storeid=san-ds1' in plan_url and 'preallocation=full' in plan_url
    assert 'array=array-c' in plan_url and 'region_target=4' in plan_url
    # the four WWIDs typed, the datastore LUN first, and the password; each one missing keeps Start off
    assert start.is_disabled()
    for i, w in enumerate([DATA] + HB):
        wiz.locator(f'[data-cr-oc-typed-input="{i}"]').fill(w[-8:])
    assert start.is_disabled()
    wiz.locator('[data-cr-oc-typed-input="1"]').fill('00000000')
    wiz.locator('[data-cr-oc-password-input]').fill('secret')
    assert start.is_disabled()
    wiz.locator('[data-cr-oc-typed-input="1"]').fill(HB[0][-8:])
    assert not app.server.bodies.get(f'{OC}/domain')
    start.click()
    wiz.locator(f'[data-cr-oc-job-id="{JOB_ID}"]').wait_for(timeout=8000)
    body = app.server.bodies[f'{OC}/domain'][-1]
    assert set(body) == WRITES['domain-create'][2]
    assert body['typed'] == DOM_TYPED and body['password'] == 'secret' and body['digest'] == DIGEST
    assert body['hb'] == [{'wwid': HB[0], 'array': 'array-a'}, {'wwid': HB[1], 'array': 'array-b'}, {'wwid': HB[2], 'array': 'array-a'}]
    # three nodes, planned for no more: the slots are those nodes plus 8 spare
    assert (body['wwid'], body['array'], body['storeid'], body['slots'], body['preallocation']) == (DATA, 'array-c', 'san-ds1', 11, 'full')
    assert (body['plan_nodes'], body['dead_time']) == (3, 'standard')
    assert (body['packages'], body['aio_autofix'], body['ha_maintenance']) == (True, True, True)
    assert (body['kernel_check'], body['kernel_pin_guard']) == ('after', True)
    # read while it runs, not once after it ended
    page.wait_for_timeout(4500)
    assert len(_gets(app, f'/jobs/{JOB_ID}')) >= 2
    app.server.extra[('GET', f'{OC}/jobs/{JOB_ID}')] = (200, _job('done', 3))
    wiz.locator('[data-cr-oc-job="done"]').wait_for(timeout=8000)
    seen = len(_gets(app, f'/jobs/{JOB_ID}'))
    page.wait_for_timeout(5000)
    assert len(_gets(app, f'/jobs/{JOB_ID}')) == seen
    assert wiz.locator('[data-cr-oc-log-step]').count() == 3
    assert not app.errors, app.errors


def test_runtime_the_wizard_names_both_arrays_of_an_even_split_and_the_odd_count_of_two_arrays(open_app):
    arrays = {'array-a': {'label': 'SAN A', 'source': 'admin', 'evidence': []},
              'array-b': {'label': 'SAN B', 'source': 'admin', 'evidence': []}}
    regions = {'before': [], 'after': [], 'count_before': 0, 'count_after': 4, 'tolerance_before': 0, 'tolerance_after': 1,
               'per_array_after': {'array-a': 2, 'array-b': 2}, 'verdict_after': 'half_on', 'half_on_array': 'array-a',
               'half_on_arrays': ['array-a', 'array-b'], 'primary_array': '', 'arrays': arrays, 'ack_needed': True,
               'acked': False, 'outcome': 'none'}
    even = _plan('domain-create', ok=False, facts=dict(DOMAIN_PLAN['facts'], regions=regions),
                 refusals=[{'code': 'placement_needs_ack', 'severity': 'refusal', 'node': None,
                            'message': 'SAN A and SAN B would each carry half of the regions.'}])
    app = open_app(extra=_reads(_status([]), {
        ('GET', f'{OC}/preflight'): (200, PREFLIGHT), ('GET', f'{OC}/luns'): (200, LUNS),
        ('GET', f'{OC}/plan'): (200, even)}))
    page = _open_ocfs2(app)
    page.locator('[data-cr-oc-wizard-open]').click()
    wiz = page.locator('[data-cr-upd-dialog="oc-wizard"]')
    wiz.wait_for(timeout=8000)
    for n in ('node1', 'node2', 'node3'):
        wiz.locator(f'[data-cr-oc-node="{n}"] input').check()
    wiz.locator('[data-cr-oc-preflight]').click()
    wiz.locator('[data-cr-oc-items="preflight"]').wait_for(timeout=8000)
    wiz.locator('[data-cr-oc-packages] input').check()
    wiz.locator('[data-cr-oc-next="pre"]').click()
    wiz.locator('[data-cr-oc-luns="data"]').wait_for(timeout=8000)
    wiz.locator(f'[data-cr-oc-pick="{DATA}"]').check()
    wiz.locator(f'[data-cr-oc-array-input="{DATA}"]').fill('array-a')
    wiz.locator('[data-cr-oc-next="lun"]').click()
    wiz.locator('[data-cr-oc-field="storeid"]').fill('san-ds1')
    wiz.locator('[data-cr-oc-next="options"]').click()
    wiz.locator('[data-cr-oc-luns="hb"]').wait_for(timeout=8000)
    wiz.locator('[data-cr-oc-field="name"]').fill('SAN one')
    for w, label in zip(HB[:2], ('array-a', 'array-b')):
        wiz.locator(f'[data-cr-oc-array-input="{w}"]').fill(label)
    # before a check nothing says how many arrays there are
    target = wiz.locator('[data-cr-nc-field="oc-target"] [data-cr-nc-hint]')
    assert target.inner_text().startswith('Where the LUNs exist. With 4')
    wiz.locator('[data-cr-oc-check]').click()
    wiz.locator('[data-cr-oc-plan="domain-create"]').wait_for(timeout=8000)
    # two arrays: the default target turns into 5 or 3, and an even split names both arrays
    assert target.inner_text().startswith('Where the LUNs exist. On two arrays an even count')
    assert 'half on SAN A and half on SAN B: the outage of either one fences every node' in \
        wiz.locator('[data-cr-nc-kv="oc-region-moves"]').inner_text()
    field = wiz.locator('[data-cr-nc-field="oc-primary"]')
    assert field.locator('.cr-nc-label').inner_text() == 'Array that gets the larger share of the regions'
    assert 'naming it does not acknowledge the outage of the other one' in field.locator('[data-cr-nc-hint]').inner_text()
    ack = wiz.locator('[data-cr-oc-ack]')
    assert ack.inner_text().strip() == 'I understand: an outage of either SAN A or SAN B fences every node of the domain'
    # ticked, the next check carries it
    ack.locator('input').check()
    asked = len([u for u in app.server.urls if '/plan' in u])
    wiz.locator('[data-cr-oc-check]').click()
    wiz.locator('[data-cr-oc-plan="domain-create"]').wait_for(timeout=8000)
    plans = [u for u in app.server.urls if '/plan' in u]
    assert len(plans) == asked + 1 and 'placement_ack=1' in plans[-1]
    assert not app.errors, app.errors


def _menu(page, dom, storeid, action):
    """One action of a datastore's menu, which opens on the page body."""
    dom.locator(f'[data-cr-oc-menu-open="{storeid}"]').click()
    page.locator(f'[data-cr-oc-menu-of="{storeid}"] [data-cr-oc-action="{action}"]').click()


def test_runtime_a_refused_plan_offers_no_start_and_a_plan_for_other_luns_neither(open_app):
    refused = _plan('datastore-delete', ok=False, refusals=[{'code': 'storage_in_use', 'severity': 'refusal',
                                                             'message': 'VM 101 has a disk on san-ds1.', 'node': None}])
    app = open_app(extra=_reads(_status([_domain()]), {('GET', f'{OC}/plan'): (200, refused)}))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    _menu(page, dom, 'san-ds1', 'remove')
    dlg = page.locator('[data-cr-upd-dialog="oc-datastore-delete"]')
    dlg.locator('[data-cr-oc-items="refusals"]').wait_for(timeout=8000)
    assert dlg.locator('[data-cr-oc-start="datastore-delete"]').is_disabled()
    assert dlg.locator('[data-cr-oc-password-input]').count() == 0
    assert [u for u in app.server.urls if '/plan' in u][-1].endswith('/plan?op=datastore-delete&storeid=san-ds1')
    dlg.locator('[data-cr-oc-dialog-close="datastore-delete"]').click()
    # a plan that would format another LUN than the one picked: nothing to type, nothing to start
    other = _plan('datastore-create', confirm={'password': True, 'type_text': [wwid(0xee)[-8:]]})
    app.server.extra[('GET', f'{OC}/plan')] = (200, other)
    app.server.extra[('GET', f'{OC}/luns')] = (200, LUNS)
    page.locator('[data-cr-oc-add="ppexample012"]').click()
    dlg = page.locator('[data-cr-upd-dialog="oc-datastore-create"]')
    dlg.locator(f'[data-cr-oc-pick="{DATA}"]').check()
    dlg.locator('[data-cr-oc-next="lun"]').click()
    dlg.locator('[data-cr-oc-field="storeid"]').fill('san-ds2')
    dlg.locator('[data-cr-oc-next="options"]').click()
    dlg.locator('[data-cr-oc-other-luns]').wait_for(timeout=8000)
    assert dlg.locator('[data-cr-oc-typed-input]').count() == 0
    assert dlg.locator('[data-cr-oc-start="datastore-create"]').is_disabled()
    assert not app.server.bodies.get(f'{OC}/datastores')
    assert not app.errors, app.errors


def test_runtime_the_small_writes_send_their_bodies_and_show_their_jobs(open_app):
    done = dict(_job('done', 2), kind='aio-fix')
    app = open_app(extra=_reads(_status([_domain()]), {
        ('POST', f'{OC}/aio-fix'): (202, {'success': True, 'job_id': JOB_ID, 'job': done}),
        ('GET', f'{OC}/jobs/{JOB_ID}'): (200, done),
        ('PUT', f'{OC}/domain/options'): (200, {'success': True, 'domain': {}}),
        ('GET', f'{OC}/plan'): (200, _plan('datastore-mount')),
        ('POST', f'{OC}/datastores/san-ds1/mount'): (202, {'success': True, 'job_id': JOB_ID, 'job': done}),
        ('POST', f'{OC}/scripts'): (202, {'success': True, 'job_id': JOB_ID, 'job': done})}))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    # the one-click fix: the guests the status lists with a drive on io_uring, each with those
    # drives; the guest whose drive waits for its stop and start cannot be picked
    _tab(dom, 'guests')
    dom.locator('[data-cr-oc-aio-fix]').click()
    dlg = page.locator('[data-cr-upd-dialog="oc-aio"]')
    assert dlg.locator('[data-cr-oc-aio-guest="102"] input').is_disabled()
    assert not dlg.locator('[data-cr-oc-aio-guest="102"] input').is_checked()
    dlg.locator('[data-cr-oc-aio-go]').click()
    dlg.locator('[data-cr-oc-job="done"]').wait_for(timeout=8000)
    assert app.server.bodies[f'{OC}/aio-fix'][-1] == {'guests': [{'vmid': 101, 'drives': ['scsi0']}]}
    dlg.locator('[data-cr-oc-dialog-close="aio"]').click()
    # the domain options: only the flag that was changed goes out
    _tab(dom, 'settings')
    dom.locator('[data-cr-oc-option="aio_autofix"] input').uncheck()
    dom.locator('[data-cr-oc-options-save]').click()
    page.wait_for_function('() => !document.querySelector("[data-cr-oc-options-save]")', timeout=8000)
    assert app.server.bodies[f'{OC}/domain/options'][-1] == {'aio_autofix': False}
    # mount where missing: no typing, no password, only the digest
    _tab(dom, 'datastores')
    dom.locator('[data-cr-oc-mount-missing="san-ds1"]').click()
    dlg = page.locator('[data-cr-upd-dialog="oc-datastore-mount"]')
    dlg.locator('[data-cr-oc-start="datastore-mount"]').click()
    dlg.locator('[data-cr-oc-job="done"]').wait_for(timeout=8000)
    assert app.server.bodies[f'{OC}/datastores/san-ds1/mount'][-1] == {'digest': DIGEST}
    assert [u for u in app.server.urls if '/plan' in u][-1].endswith('/plan?op=datastore-mount&storeid=san-ds1')
    dlg.locator('[data-cr-oc-dialog-close="datastore-mount"]').click()
    app.server.extra[('GET', f'{OC}/plan')] = (200, _plan('scripts-update'))
    _tab(dom, 'nodes')
    dom.locator('[data-cr-oc-scripts-update]').click()
    dlg = page.locator('[data-cr-upd-dialog="oc-scripts-update"]')
    dlg.locator('[data-cr-oc-start="scripts-update"]').click()
    dlg.locator('[data-cr-oc-job="done"]').wait_for(timeout=8000)
    assert app.server.bodies[f'{OC}/scripts'][-1] == {'digest': DIGEST}
    dlg.locator('[data-cr-oc-dialog-close="scripts-update"]').click()
    # a domain with a datastore cannot be removed; the button only shows once it has none
    assert dom.locator('[data-cr-oc-remove-domain]').count() == 0
    app.server.extra[('GET', f'{OC}/status')] = (200, _status([_domain(datastores=[])]))
    app.server.extra[('GET', f'{OC}/plan')] = (200, _plan('domain-delete'))
    app.server.extra[('DELETE', f'{OC}/domain')] = (202, {'success': True, 'job_id': JOB_ID, 'job': done})
    page.locator('[data-cr-oc-refresh]').click()
    _tab(dom, 'settings')
    dom.locator('[data-cr-oc-remove-domain]').click()
    dlg = page.locator('[data-cr-upd-dialog="oc-domain-delete"]')
    go = dlg.locator('[data-cr-oc-start="domain-delete"]')
    go.wait_for(timeout=8000)
    assert go.is_disabled()
    dlg.locator('[data-cr-oc-password-input]').fill('secret')
    go.click()
    dlg.locator('[data-cr-oc-job="done"]').wait_for(timeout=8000)
    assert app.server.bodies[f'{OC}/domain'][-1] == {'digest': DIGEST, 'password': 'secret'}
    assert not app.errors, app.errors
