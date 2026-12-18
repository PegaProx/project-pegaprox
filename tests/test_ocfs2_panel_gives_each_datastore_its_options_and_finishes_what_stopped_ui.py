"""The datastore rows, their options and the domain around them in the OCFS2 panel (web/src/cr_ocfs2.js).

Each datastore row says what the status knows of it: locked by its fill level (counted with the
local alloc windows, as the lock counts it), offline for a check or for new slots, a heartbeat
region, its space allocation and guest TRIM. Its actions sit behind one menu on the page body.
The options dialog sends only what was changed: the fill limit also with the server switch off
(a value PegaProx keeps alone), the allocation, guest TRIM and the reclamation with it on, and
the heartbeat preference of the LUN through its own route. A datastore whose LUN o2cb holds as
a region can stay as a heartbeat LUN, which plans the removal again with that; one that leaves
half of the regions on each of two arrays asks to acknowledge the outage of either. A change of the
domain that stopped half way offers Finish and, for a node being added, Take back, and nothing
while its job still runs. The gates follow the routes: grow and rescan want their own switch,
the region routes the Admin role, the fill limit no switch. The sections and dialogs of
cr_ocfs2_ops.js are reached only through crOcPart, so the panel stands without that file.

Pure parts run in node, the logic of a component over stand-in hooks; the runtime tests drive
the built bundle in headless Chromium and skip where Playwright is not installed. LW Dec 2026
"""
import json
import os
import re

import pytest

from test_ocfs2_panel_reads_the_cache_and_plans_every_write_ui import (  # noqa: F401
    DATA, DIGEST, JOB_ID, OC, _between, _domain, _ds, _fn, _job, _js, _menu, _open_ocfs2, _plan, _reads, _read, _status,
    _tab, browser, open_app, wwid)
from test_ocfs2_panel_state_follows_the_latest_answer_ui import HOOKS, _head, _logic, _run, _store_ok


@pytest.fixture(scope='module')
def mod():
    return _read('web', 'src', 'cr_ocfs2.js')


GIB = 1024 ** 3
OPS_PARTS = ('CrOcRegions', 'CrOcNodes', 'CrOcHeartbeat', 'CrOcNetwork', 'CrOcKernels', 'CrOcHints', 'CrOcLockCell',
             'CrOcNodeAddDialog', 'CrOcHbAddDialog', 'CrOcBundleDialog', 'CrOcRescanDialog', 'CrOcGrowDialog', 'CrOcSlotsDialog',
             'CrOcFsckDialog', 'CrOcLocksDialog', 'CrOcGuestTimeouts', 'CrOcVolumesDialog')


# --- the gates ---------------------------------------------------------------------------------

def test_each_gate_follows_its_route(mod):
    users = {
        'admin': {'role': 'admin', 'permissions': []},
        'storage': {'role': 'user', 'permissions': ['storage.view', 'cluster.admin', 'storage.config']},
        'plain': {'role': 'user', 'permissions': ['storage.view', 'cluster.admin']},
        'mover': {'role': 'user', 'permissions': ['storage.view', 'cluster.admin', 'vm.migrate', 'vm.stop', 'vm.start']},
        'migrate_only': {'role': 'user', 'permissions': ['storage.view', 'cluster.admin', 'vm.migrate']},
    }
    on = {'enabled': True, 'online_grow': False, 'online_regions': True}
    cases = [('admin', False, on), ('admin', False, dict(on, online_grow=True)), ('admin', False, {'enabled': False, 'online_grow': True}),
             ('admin', True, on), ('storage', False, dict(on, online_grow=True)), ('storage', False, {'enabled': False}),
             ('plain', False, dict(on, online_grow=True)), ('mover', False, on), ('migrate_only', False, on),
             ('admin', False, None)]
    got = _js(mod, '%s.map(([u, standby, sw]) => crOcGate(%s[u], standby, sw))' % (json.dumps(cases), json.dumps(users)))
    pick = ('write', 'config', 'grow', 'fill', 'regions', 'onlineRegions', 'bundle', 'recover', 'kernels')
    rows = [tuple(g[k] for k in pick) for g in got]
    assert rows == [
        # write config grow  fill  regions online bundle recover kernels
        (True, True, False, True, True, True, True, True, True),
        (True, True, True, True, True, True, True, True, True),
        # switched off: nothing writes, the fill limit still goes; a grow switch alone opens nothing
        (False, False, False, True, False, False, True, False, True),
        # a standby writes nothing and keeps no fill limit
        (False, False, False, False, False, True, False, False, False),
        # storage.config takes grow and the fill limit; the region routes want the Admin role
        (True, True, True, True, False, True, True, False, False),
        (False, False, False, True, False, False, True, False, False),
        (True, False, False, False, False, True, True, False, False),
        (True, False, False, False, False, True, True, True, False),
        # a recovery stops and starts the guests too
        (True, False, False, False, False, True, True, False, False),
        # a status without switches is a server with everything off
        (False, False, False, True, False, False, True, False, True),
    ]


def test_the_defaults_of_the_status_are_taken_only_in_shapes_the_forms_know(mod):
    got = _js(mod, '''[crOcDefaults(null), crOcDefaults({ snapshot_mode: 'volume-chain', preallocation: 'thick', guest_trim: 'yes',
        space_reclaim: 'off', fill_limit: 99, region_target: 5, region_targets: [3, 4, 5] }),
        crOcDefaults({ region_targets: [3, 5], region_target: 4 }), crOcDefaults({ region_targets: [0, 'x'] })]''')
    assert got[0] == {'snapshot_mode': 'internal', 'preallocation': 'metadata', 'guest_trim': False, 'space_reclaim': 'daily',
                      'fill_limit': 90, 'region_targets': [3, 4, 5], 'region_target': 4, 'aio_autofix': True, 'ha_maintenance': True,
                      'dead_time': 'standard'}
    # thick is no mode at all, 99 is past the fill limit's range
    assert (got[1]['snapshot_mode'], got[1]['preallocation'], got[1]['guest_trim'], got[1]['space_reclaim'], got[1]['fill_limit'],
            got[1]['region_target']) == ('volume-chain', 'metadata', False, 'off', 90, 5)
    assert (got[2]['region_targets'], got[2]['region_target']) == ([3, 5], 3)
    assert got[3]['region_targets'] == [3, 4, 5]


# --- the datastore forms -----------------------------------------------------------------------

STORE = {'storeid': 'san-ds1', 'slots': '11', 'plan_nodes': '3', 'snapshot_mode': 'internal', 'preallocation': 'full', 'guest_trim': False,
         'space_reclaim': 'daily'}


def test_a_volume_chain_takes_no_preallocated_disks(mod):
    got = _js(mod, '''(() => {
        %s
        const s = %s;
        const chain = crOcStoreSet(s, 'snapshot_mode', 'volume-chain');
        const thin = crOcStoreSet({ ...s, preallocation: 'off' }, 'snapshot_mode', 'volume-chain');
        const back = crOcStoreSet(chain, 'snapshot_mode', 'internal');
        return { chain: chain.preallocation, thin: thin.preallocation, back: back.preallocation,
                 ok: [crOcStoreOk(s, 3, true), crOcStoreOk({ ...s, snapshot_mode: 'volume-chain' }, 3, true),
                      crOcStoreOk({ ...s, snapshot_mode: 'volume-chain', preallocation: 'falloc' }, 3, true),
                      crOcStoreOk({ ...s, snapshot_mode: 'volume-chain', preallocation: 'metadata' }, 3, true),
                      crOcStoreOk({ ...s, preallocation: 'metadata' }, 3, true),
                      crOcStoreOk({ ...s, preallocation: '' }, 3, true), crOcStoreOk({ ...s, preallocation: '' }, 3, false, true),
                      crOcStoreOk({ ...s, guest_trim: 'on' }, 3, true), crOcStoreOk({ ...s, space_reclaim: 'weekly' }, 3, true),
                      crOcStoreOk({ ...s, slots: '10' }, 3, true)] };
    })()''' % (_store_ok(mod), json.dumps(STORE)))
    assert (got['chain'], got['thin'], got['back']) == ('metadata', 'off', 'metadata')
    # falloc and full only without a chain, metadata with either; keep only on an import
    assert got['ok'] == [True, False, False, True, True, False, True, False, False, False]


def test_thin_goes_only_with_the_box_ticked_that_says_what_it_risks(mod):
    got = _js(mod, '''(() => {
        %s
        const s = %s;
        const f = { wwid: 'w', storeid: 'san-ds1', snapshot_mode: 'internal', guest_trim: false, space_reclaim: 'daily', plan_nodes: 3 };
        return { ok: [crOcStoreOk({ ...s, preallocation: 'off' }, 3, true), crOcStoreOk({ ...s, preallocation: 'off', thin_ack: true }, 3, true),
                      crOcStoreOk({ ...s, preallocation: 'off', snapshot_mode: 'volume-chain', thin_ack: true }, 3, true),
                      crOcStoreOk({ ...s, preallocation: 'metadata', thin_ack: false }, 3, true)],
                 query: [crOcStoreFields({ ...f, preallocation: 'off', thin_ack: true }, crOcFlag, false),
                         crOcStoreFields({ ...f, preallocation: 'metadata', thin_ack: true }, crOcFlag, false),
                         crOcStoreFields({ ...f, preallocation: 'off', thin_ack: false }, crOcBool, false)].map(x => x.thin_ack) };
    })()''' % (_store_ok(mod), json.dumps(STORE)))
    assert got['ok'] == [False, True, True, True]
    # the word goes along with thin alone, so another mode plans the same with or without it
    assert got['query'] == [1, None, None]
    opts = _fn(mod, 'CrOcStoreOptions')
    assert "{opt.preallocation === 'off' && <CrOcThinAck on={opt.thin_ack === true} onChange={v => set('thin_ack', v)} />}" in opts


def test_the_options_of_a_datastore_send_only_what_was_changed(mod):
    stored = {'fill_limit': 90, 'preallocation': 'off', 'guest_trim': False, 'space_reclaim': 'daily', 'subclusters': False}
    got = _js(mod, '''[{}, { fill_limit: 85 }, { fill_limit: 90 }, { fill_limit: '85' }, { preallocation: 'falloc', guest_trim: true },
        { preallocation: '' }, { guest_trim: 'yes' }, { space_reclaim: 'off', other: 1 }, { subclusters: true }, { subclusters: 'on' },
        { subclusters: false }].map(e => crOcStoreOptionsBody(e, %s))''' % json.dumps(stored))
    assert got == [{}, {'fill_limit': 85}, {}, {}, {'preallocation': 'falloc', 'guest_trim': True}, {}, {}, {'space_reclaim': 'off'},
                   {'subclusters': True}, {}, {}]


def test_a_datastore_row_reads_its_own_fields_over_what_a_module_keeps_for_it(mod):
    d = {'views': {'ocfs2_fill': {'datastores': {'san-ds1': {'effective_pct': 96.5, 'locked': True, 'reserve_bytes': 3 * GIB,
                                                              'size_bytes': 1}}},
                   'ocfs2_regions': {'datastores': [{'storeid': 'san-ds1', 'region': 2, 'region_pref': 'prefer'}, {'storeid': 'other'}]},
                   'broken': None}}
    ds = {'storeid': 'san-ds1', 'size_bytes': 100 * GIB, 'used_bytes': 90 * GIB,
          'options': {'preallocation': 'falloc', 'guest_trim': True, 'space_reclaim': 'off', 'fill_limit': 92}}
    got = _js(mod, '''(() => { const s = crOcStore(%s, %s); return { s, opts: crOcStoredOptions(s), fill: crOcFillOf(s),
        plain: crOcFillOf({ size_bytes: 100, used_bytes: 25, effective_pct: 'x', locked: 'yes' }),
        bare: crOcStoredOptions({ storeid: 'x' }) }; })()''' % (json.dumps(d), json.dumps(ds)))
    # the row's own size wins over the module's
    assert got['s']['size_bytes'] == 100 * GIB and got['s']['region'] == 2 and got['s']['region_pref'] == 'prefer'
    assert got['opts'] == {'fill_limit': 92, 'preallocation': 'falloc', 'guest_trim': True, 'space_reclaim': 'off', 'subclusters': False,
                           'overcommit_warn': None, 'write_barrier': False, 'barrier_ack': False}
    assert got['fill'] == {'pct': 96.5, 'effective': True, 'locked': True, 'limit': 92, 'reserve': 3 * GIB}
    # without the lock's own figure the meter shows df, and locked is only what the status says
    assert got['plain'] == {'pct': 25, 'effective': False, 'locked': False, 'limit': None, 'reserve': None}
    assert got['bare'] == {'fill_limit': None, 'preallocation': '', 'guest_trim': False, 'space_reclaim': 'daily', 'subclusters': False,
                           'overcommit_warn': None, 'write_barrier': False, 'barrier_ack': False}


# --- the wizard's picks ------------------------------------------------------------------------

def test_the_heartbeat_luns_a_new_domain_starts_with(mod):
    def lun(n, size, eligible=True, array=None):
        out = {'wwid': wwid(n), 'size_bytes': size, 'eligible': eligible}
        if array is not None:
            out['array'] = array
        return out
    rows = [lun(1, 8 * GIB), lun(2, GIB, array={'label': ' array-a ', 'source': 'probe'}), lun(3, GIB, eligible=False),
            lun(4, 200 * GIB), lun(5, 2 * GIB, array={'label': 'x', 'source': 'nonsense'}), lun(6, GIB / 2), lun(7, 16 * GIB)]
    got = _js(mod, '''({ two: crOcHbPick(%(r)s, %(data)s, 2), all: crOcHbPick(%(r)s, '', 9).map(h => h.wwid),
        arrays: [crOcArrayOf(%(r)s[1]), crOcArrayOf(%(r)s[4]), crOcArrayOf({}), crOcArrayOf({ array: 'a' })],
        tol: [0, 1, 2, 3, 4, 5, 32, -1, 2.5].map(crOcTolerance),
        wwids: crOcWwids(['%(one)s', { wwid: '%(two)s' }, { wwid: 7 }, 'bad wwid', null]) })''' % {
        'r': json.dumps(rows), 'data': json.dumps(wwid(6)), 'one': wwid(1), 'two': wwid(2)})
    # the smallest free ones up to 16 GiB besides the datastore LUN, each with what was detected
    assert got['two'] == [{'wwid': wwid(2), 'array': 'array-a'}, {'wwid': wwid(5), 'array': 'x'}]
    assert got['all'] == [wwid(6), wwid(2), wwid(5), wwid(1), wwid(7)]
    assert got['arrays'] == [{'label': 'array-a', 'source': 'probe'}, {'label': 'x', 'source': 'unknown'},
                             {'label': '', 'source': 'unknown'}, {'label': '', 'source': 'unknown'}]
    # o2hb fences on half: 1 and 2 regions tolerate none, 3 and 4 one, 5 two
    assert got['tol'] == [0, 0, 0, 1, 1, 2, 15, 0, 0]
    assert got['wwids'] == [wwid(1), wwid(2)]


def test_an_optional_field_goes_out_only_when_it_says_something(mod):
    got = _js(mod, '''crOcWith({ a: 0, b: false, c: '' }, { d: 0, e: false, f: '', g: [], h: null, i: undefined, j: 1, k: 'x', l: [1], m: true })''')
    # the base keeps what it has: a 0 there is a value; only the extras are dropped when empty
    assert got == {'a': 0, 'b': False, 'c': '', 'j': 1, 'k': 'x', 'l': [1], 'm': True}


# --- what stopped half way ---------------------------------------------------------------------

def test_a_change_that_stopped_half_way_offers_finish_and_for_an_add_take_back(mod):
    cases = [None, {'kind': 'add', 'node': 'node4', 'job_id': JOB_ID, 'job_running': True},
             {'kind': 'add', 'node': 'node4', 'job_id': JOB_ID, 'job_running': False},
             {'kind': 'remove', 'node': 'node3', 'job_running': False}, {'kind': 'dead', 'node': 'node3', 'job_running': None},
             {'kind': 'regions', 'job_running': False}, {'kind': 'add', 'node': 'bad node'}, {'kind': 'rename', 'node': 'node1'}]
    got = _js(mod, '%s.map(p => crOcPending({ pending: p }))' % json.dumps(cases))
    assert got[0] is None
    # while its job still runs there is nothing to finish
    assert got[1] is None
    assert got[2] == {'kind': 'add', 'node': 'node4', 'finish': {'op': 'node-add', 'form': {'node': 'node4', 'packages': False}},
                      'back': {'op': 'node-remove', 'form': {'node': 'node4'}}}
    assert got[3] == {'kind': 'remove', 'node': 'node3', 'finish': {'op': 'node-remove', 'form': {'node': 'node3'}}, 'back': None}
    assert got[4]['finish'] == {'op': 'node-dead', 'form': {'node': 'node3'}} and got[4]['back'] is None
    assert got[5] == {'kind': 'regions', 'node': '', 'finish': {'op': 'regions-apply', 'form': {}}, 'back': None}
    # a node name the panel cannot take, or a kind it does not know: said, nothing offered
    assert (got[6]['finish'], got[6]['back']) == (None, None) and (got[7]['finish'], got[7]['kind']) == (None, 'rename')
    named = _js(mod, '''crOcNamed({ items: [{ code: 'maint_node_out', node: 'node2' }, { code: 'maint_node_out', node: 'node2' },
        { code: 'maint_node_out', node: 'node1' }, { code: 'maint_node_out', node: 'bad node' }, { code: 'other', node: 'node3' }] },
        'maint_node_out')''')
    assert named == ['node1', 'node2']
    note = _fn(mod, 'CrOcPendingNote')
    assert "const may = p.kind === 'regions' ? gate.regions : gate.domain;" in note
    assert '{mine && <CrOcPendingNote d={d} gate={gate} onOpen={onOpen} />}' in _fn(mod, 'CrOcDomain')


# --- the options dialog ------------------------------------------------------------------------

def _options(mod, scenario):
    logic = _logic(mod, 'CrOcStoreOptionsDialog', '\n            const alloc = (m) => {',
                   ['body', 'changed', 'fillValid', 'draft', 'modes', 'setFill', 'edit', 'setPref', 'save', 'jobId', 'why'])
    return _run(HOOKS + _head(mod) + logic + """
const DATA = %s;
const ds = (o) => ({ storeid: 'san-ds1', wwid: DATA, snapshot_mode: 'internal', region_pref: 'auto',
                     options: { preallocation: 'off', guest_trim: false, space_reclaim: 'daily', fill_limit: 90, ...(o || {}) } });
const ON = { fill: true, config: true, on: true }, OFF = { fill: true, config: false, on: false };
let closed = 0, told = 0;
const P = (gate, s) => ({ clusterId: 'c1', d: { domain: 'pp1', views: {} }, ds: s || ds(), gate,
                          onClose: () => { closed += 1; }, onChanged: () => { told += 1; } });
const puts = () => asked.filter(a => a.method === 'PUT').map(a => [a.url, a.body]);
async function scenario() {
%s
}""" % (json.dumps(DATA), scenario))


def test_the_options_dialog_sends_what_changed_and_the_preference_through_the_lun(mod):
    got = _options(mod, """
    let v = render(CrOcStoreOptionsDialog, P(ON));
    const idle = [v.changed, v.body];
    v.setFill('97');
    v.edit('guest_trim', true);
    v = render(CrOcStoreOptionsDialog, P(ON));
    const bad = [v.fillValid, v.changed];
    v.save();
    await settle();
    const none = puts().length;
    v.setFill('85');
    v.edit('guest_trim', true);
    v.edit('preallocation', 'off');
    v.setPref('exclude');
    v = render(CrOcStoreOptionsDialog, P(ON));
    const body = v.body;
    const saving = v.save();
    await settle();
    await answer('/datastores/san-ds1/options', 200, { success: true, datastore: {} });
    await answer('/luns/', 200, { success: true, lun: {} });
    await saving;
    return { idle, bad, none, body, puts: puts(), closed, told };
""")
    assert got['idle'] == [False, {}]
    # a limit outside 80 to 95 holds back the whole save, the other change with it
    assert got['bad'] == [False, True] and got['none'] == 0
    # the allocation it already has does not go out again
    assert got['body'] == {'fill_limit': 85, 'guest_trim': True}
    assert got['puts'] == [['/api/clusters/c1/ocfs2/datastores/san-ds1/options', {'fill_limit': 85, 'guest_trim': True}],
                           [f'/api/clusters/c1/ocfs2/luns/{DATA}', {'region_pref': 'exclude'}]]
    # saved without a job: the dialog closes, which reads the status again
    assert (got['closed'], got['told']) == (1, 0)


def test_with_the_switch_off_only_the_fill_limit_goes_out(mod):
    got = _options(mod, """
    let v = render(CrOcStoreOptionsDialog, P(OFF));
    v.edit('guest_trim', true);
    v.edit('space_reclaim', 'off');
    v.setPref('prefer');
    v = render(CrOcStoreOptionsDialog, P(OFF));
    const only = [v.changed, v.body];
    v.setFill('80');
    v = render(CrOcStoreOptionsDialog, P(OFF));
    const saving = v.save();
    await settle();
    await answer('/options', 200, { success: true, datastore: {} });
    await saving;
    return { only, puts: puts() };
""")
    assert got['only'] == [False, {}]
    assert got['puts'] == [['/api/clusters/c1/ocfs2/datastores/san-ds1/options', {'fill_limit': 80}]]


def test_a_reclamation_change_runs_as_a_job_and_a_refusal_keeps_the_dialog(mod):
    got = _options(mod, """
    let v = render(CrOcStoreOptionsDialog, P(ON));
    v.edit('space_reclaim', 'off');
    v.setPref('prefer');
    v = render(CrOcStoreOptionsDialog, P(ON));
    let saving = v.save();
    await settle();
    // the server refuses the options: the preference of the LUN is not sent after it
    await answer('/options', 409, { error: 'held', code: 'claim_held' });
    await saving;
    v = render(CrOcStoreOptionsDialog, P(ON));
    const refused = { why: v.why, puts: puts().length, closed, changed: v.changed };
    saving = v.save();
    await settle();
    await answer('/options', 202, { success: true, job_id: '%s', job: {} });
    await answer('/luns/', 200, { success: true, lun: {} });
    await saving;
    v = render(CrOcStoreOptionsDialog, P(ON));
    // a datastore with qcow2 metadata shows that choice too, as it has it
    const meta = render(CrOcStoreOptionsDialog, P(ON, ds({ preallocation: 'metadata' }))).modes;
    return { refused, job: v.jobId, closed, told, meta };
""" % JOB_ID)
    assert got['refused'] == {'why': 'held', 'puts': 1, 'closed': 0, 'changed': True}
    assert got['job'] == JOB_ID and got['closed'] == 0 and got['told'] == 1
    assert got['meta'] == ['metadata', 'falloc', 'full', 'off']


def test_a_change_to_thin_goes_out_only_with_the_word_for_it(mod):
    logic = _logic(mod, 'CrOcStoreOptionsDialog', '\n            const alloc = (m) => {',
                   ['body', 'changed', 'ackOk', 'edit', 'setThinAck', 'save'])
    got = _run(HOOKS + _head(mod) + logic + """
const ds = { storeid: 'san-ds1', wwid: '', snapshot_mode: 'internal', region_pref: 'auto',
             options: { preallocation: 'metadata', guest_trim: false, space_reclaim: 'daily', fill_limit: 90 } };
const P = { clusterId: 'c1', d: { domain: 'pp1', views: {} }, ds, gate: { fill: true, config: true, on: true },
            onClose: () => {}, onChanged: () => {} };
const puts = () => asked.filter(a => a.method === 'PUT').map(a => a.body);
async function scenario() {
    let v = render(CrOcStoreOptionsDialog, P);
    v.edit('preallocation', 'off');
    v = render(CrOcStoreOptionsDialog, P);
    const held = [v.body, v.changed, v.ackOk];
    await v.save();
    const none = puts().length;
    v.setThinAck(true);
    v = render(CrOcStoreOptionsDialog, P);
    const acked = [v.body, v.ackOk];
    const saving = v.save();
    await settle();
    await answer('/options', 200, { success: true, datastore: {} });
    await saving;
    return { held, none, acked, puts: puts() };
}""")
    assert got['held'] == [{'preallocation': 'off'}, True, False] and got['none'] == 0
    assert got['acked'] == [{'preallocation': 'off', 'thin_ack': True}, True]
    assert got['puts'] == [{'preallocation': 'off', 'thin_ack': True}]


# --- what stands without cr_ocfs2_ops.js ------------------------------------------------------

def test_the_sections_and_dialogs_of_the_other_file_are_reached_only_through_crocpart(mod):
    part = _fn(mod, 'crOcPart')
    for name in OPS_PARTS:
        assert f"{name}: typeof {name} === 'function' && {name}," in part, name
        # outside crOcPart the module names them only as text, never as an element or a call
        rest = mod.replace(part, '')
        assert not re.search(rf'<{name}\b|\b{name}\(', rest), name
    # a section gets the props every section of the other file takes
    dom = _fn(mod, 'CrOcDomain')
    assert 'const part = { clusterId, d, gate, full, onChanged };' in dom
    for name in ('Regions', 'Heartbeat', 'Kernels', 'Hints', 'Network', 'Timeouts'):
        assert f'{{{name} && <{name} {{...part}} />}}' in dom, name
    # the members table takes Add node into its header
    assert '{Nodes && <Nodes {...part} actions={addNode} />}' in dom
    # where the members table is not there a read table lists the nodes; it brings its own Rejoin
    assert '{!Nodes && (' in dom and '<CrTable id="oc-nodes-read" columns={readCols} rows={nodes}' in dom
    assert '{mine && !Nodes && stale.map(n => (' in dom
    assert "onClick={() => onOpen({ kind: 'simple', op: 'maint-rejoin', form: { node: n }, label: n })}" in dom
    panel = _fn(mod, 'CrOcfs2')
    assert "const Ops = dlg && dlg.kind === 'ops' ? crOcPart(dlg.part) : null;" in panel
    assert 'gate={gate} full={full} onClose={close} onChanged={ended} />' in panel


def test_the_row_menu_opens_on_the_page_body_and_closes_on_a_scroll(mod):
    menu = _fn(mod, 'CrOcMenu')
    assert 'ReactDOM.createPortal(' in menu and 'document.body' in menu
    assert "window.addEventListener('scroll', shut, true);" in menu and "window.addEventListener('resize', shut);" in menu
    assert "window.removeEventListener('scroll', shut, true); window.removeEventListener('resize', shut);" in menu
    assert '<div className="cr-click-away" onClick={() => setAt(null)} />' in menu
    # a click in the menu, which React carries up through its portal, stays off the row
    assert '<span className="cr-menu-anchor" data-cr-oc-menu={id} {...crOcCellStop}>' in menu
    row = _fn(mod, 'crOcStoreView')
    gates = dict(re.findall(r"act\('([a-z]+)', ([^,]+), Icons\.", row))
    assert gates == {'options': 'gate.fill', 'rescan': 'gate.grow', 'grow': 'gate.grow && ds.can_grow === true', 'slots': 'gate.config',
                     'fsck': 'gate.config && !(off && off.running)', 'evacuate': 'gate.config', 'remove': 'gate.remove',
                     # write barriers on where the look names a node without them
                     'barrier': 'gate.config && (!!barrier || (opts.write_barrier === true && lacking.length > 0))'}
    assert 'const menu = mine ? [' in row
    # a release of a datastore not checked clean needs storage.config, which its route asks for
    assert 'const again = !!off && !off.running && gate.write && (!release || gate.config);' in row
    assert '{gate.write && missing && !off && (' in _fn(mod, 'CrOcStoreActs')


def test_the_guide_and_what_support_covers_are_said(mod):
    panel = _fn(mod, 'CrOcfs2')
    assert ('<p className="cr-muted cr-oc-guide" data-cr-oc-guide="">{t(\'ocfs2GuideHint\')} <a href={CR_OC_GUIDE} target="_blank" '
            'rel="noopener noreferrer">{t(\'ocfs2GuideLink\')}</a></p>') in panel
    assert "const CR_OC_GUIDE = 'https://github.com/PegaProx/project-pegaprox/blob/main/docs/ocfs2.md';" in mod
    wizard = _fn(mod, 'CrOcWizard')
    pre = _between(wizard, "{step === 'pre' && (", "{step === 'lun' && (")
    assert pre.index("t('ocfs2PreIntro')") < pre.index('<CrNcState id="oc-support" kind="info" data-cr-oc-support="">{t(\'ocfs2SupportNote\')}</CrNcState>')
    assert "const CR_OC_WIZARD = ['pre', 'lun', 'options', 'domain', 'kernel', 'plan', 'job'];" in mod


# --- runtime -----------------------------------------------------------------------------------

def _store(**kw):
    ds = dict(_domain()['datastores'][0], region_pref='auto',
              options={'preallocation': 'off', 'guest_trim': False, 'space_reclaim': 'daily', 'fill_limit': 90})
    ds.update(kw)
    return ds


def _ops_dialogs():
    """The dialogs of cr_ocfs2_ops.js the bundle has: the menu offers an entry only with its dialog."""
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'web', 'src', 'cr_ocfs2_ops.js')
    src = open(path, encoding='utf-8').read() if os.path.exists(path) else ''
    return {name for name in OPS_PARTS if re.search(rf'\n        function {name}\(', src)}


def _actions(page, dom, storeid):
    dom.locator(f'[data-cr-oc-menu-open="{storeid}"]').click()
    menu = page.locator(f'[data-cr-oc-menu-of="{storeid}"]')
    menu.wait_for(timeout=5000)
    return menu, menu.locator('[data-cr-oc-action]').evaluate_all('xs => xs.map(x => x.dataset.crOcAction)')


def test_runtime_the_row_says_the_lock_the_hold_the_region_and_the_allocation_and_its_panel_the_upkeep(open_app):
    ds = _store(offline={'reason': 'fsck', 'mode': 'repair', 'node': 'node2', 'since': 1764590000, 'running': False, 'rc': 4,
                         'ended_at': 1764590900, 'remount': False, 'log': '/var/log/x', 'clean': False, 'differs': False, 'id': 'ab' * 8},
                mounted_on=[], lun_size_bytes=150 * GIB, can_grow=True,
                options={'preallocation': 'full', 'guest_trim': False, 'space_reclaim': 'off', 'fill_limit': 90},
                trim={'last_at': 1764500000, 'last_by': 'node1', 'last_bytes': GIB, 'result': 'trimmed'})
    # the lock's own figures come from the module of the look that keeps them
    dom = _domain(datastores=[ds], views={'ocfs2_fill': {'datastores': {'san-ds1': {'effective_pct': 96.0, 'locked': True,
                                                                                     'reserve_bytes': 2 * GIB}}},
                                          'ocfs2_regions': {'datastores': {'san-ds1': {'region': 1}}}})
    release = _plan('datastore-mount', confirm={'password': True, 'type_text': []})
    app = open_app(extra=_reads(_status([dom]), {('GET', f'{OC}/plan'): (200, release)}))
    page = _open_ocfs2(app)
    row = page.locator('[data-cr-oc-ds="san-ds1"]')
    row.wait_for(timeout=8000)
    # the State cell shows the worst state and how many more, the words of the others in its title
    badges = row.locator('[data-cr-oc-badge]').evaluate_all('xs => xs.map(x => x.dataset.crOcBadge)')
    assert badges == ['locked', 'prealloc']
    more = row.locator('[data-cr-oc-badge-more]')
    assert more.get_attribute('data-cr-oc-badge-more') == 'offline region' and more.inner_text().strip() == '+2'
    assert more.locator('.cr-badge').get_attribute('title') == 'offline for a filesystem check\nheartbeat region'
    assert row.get_attribute('data-cr-oc-locked') == '1'
    assert row.locator('[data-cr-oc-badge="prealloc"]').inner_text().strip() == 'Eager zeroed'
    # the upkeep is in the panel of the datastore
    panel = _ds(page, page.locator('[data-cr-oc-domain="ppexample012"]'), 'san-ds1')
    assert 'node2' in panel.locator('[data-cr-oc-fsck-ended]').inner_text()
    grown = panel.locator('[data-cr-oc-grown]').inner_text()
    assert grown.startswith('50') and grown.endswith(' more on the LUN'), grown
    assert panel.locator('[data-cr-oc-grow-off]').count() == 1
    assert panel.locator('[data-cr-oc-reclaim]').inner_text() == 'Daily reclamation is off'
    page.keyboard.press('Escape')
    panel.wait_for(state='detached', timeout=5000)
    # held offline: no plain mount, a release that warns and asks for the password
    assert row.locator('[data-cr-oc-mount-missing]').count() == 0
    again = row.locator('[data-cr-oc-mount-again="san-ds1"]')
    assert again.get_attribute('data-cr-oc-release') == '1'
    again.click()
    dlg = page.locator('[data-cr-upd-dialog="oc-datastore-mount"]')
    dlg.locator('[data-cr-oc-password-input]').wait_for(timeout=8000)
    assert dlg.locator('[data-cr-nc-for="oc-warn-datastore-mount"]').count() == 1
    assert [u for u in app.server.urls if '/plan' in u][-1].endswith('/plan?op=datastore-mount&storeid=san-ds1&release=1')
    assert not app.errors, app.errors


def test_runtime_the_menu_sits_on_the_page_and_offers_what_the_bundle_has(open_app):
    app = open_app(extra=_reads(_status([_domain(datastores=[_store()])])))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    menu, actions = _actions(page, dom, 'san-ds1')
    have = _ops_dialogs()
    want = ['options'] + [k for k, part in (('slots', 'CrOcSlotsDialog'), ('fsck', 'CrOcFsckDialog')) if part in have] + ['evacuate', 'remove']
    # online grow is off: no rescan, no grow
    assert actions == want
    assert menu.evaluate('el => el.parentElement === document.body')
    page.evaluate("window.dispatchEvent(new Event('scroll'))")
    menu.wait_for(state='detached', timeout=5000)
    # the guide is one link, read on a click only
    link = page.locator('[data-cr-oc-guide] a')
    assert (link.get_attribute('target'), link.get_attribute('rel')) == ('_blank', 'noopener noreferrer')
    assert link.get_attribute('href').endswith('/docs/ocfs2.md')
    assert not app.errors, app.errors


def test_runtime_the_options_dialog_saves_what_changed(open_app):
    app = open_app(extra=_reads(_status([_domain(datastores=[_store()])]), {
        ('PUT', f'{OC}/datastores/san-ds1/options'): (200, {'success': True, 'datastore': {}}),
        ('PUT', f'{OC}/luns/{DATA}'): (200, {'success': True, 'lun': {}})}))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    _menu(page, dom, 'san-ds1', 'options')
    dlg = page.locator('[data-cr-upd-dialog="oc-ds-options"]')
    save = dlg.locator('[data-cr-oc-ds-options-save]')
    save.wait_for(timeout=5000)
    assert save.is_disabled()
    dlg.locator('[data-cr-oc-field="fill_limit"]').fill('97')
    assert save.is_disabled()
    dlg.locator('[data-cr-oc-field="fill_limit"]').fill('85')
    dlg.locator('[data-cr-oc-field="guest_trim"] input').check()
    dlg.locator('[data-cr-oc-field="region_pref"]').select_option('exclude')
    save.click()
    dlg.wait_for(state='detached', timeout=8000)
    assert app.server.bodies[f'{OC}/datastores/san-ds1/options'][-1] == {'fill_limit': 85, 'guest_trim': True}
    assert app.server.bodies[f'{OC}/luns/{DATA}'][-1] == {'region_pref': 'exclude'}
    assert not app.errors, app.errors


def test_runtime_switched_off_the_options_dialog_keeps_only_the_fill_limit(open_app):
    app = open_app(extra=_reads(_status([_domain(datastores=[_store()])], on=False), {
        ('PUT', f'{OC}/datastores/san-ds1/options'): (200, {'success': True, 'datastore': {}})}))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    menu, actions = _actions(page, dom, 'san-ds1')
    assert actions == ['options']
    menu.locator('[data-cr-oc-action="options"]').click()
    dlg = page.locator('[data-cr-upd-dialog="oc-ds-options"]')
    dlg.locator('[data-cr-oc-ds-options-fill-only]').wait_for(timeout=5000)
    assert dlg.locator('[data-cr-oc-ds-prealloc] input:not([disabled])').count() == 0
    assert dlg.locator('[data-cr-oc-field="guest_trim"] input').is_disabled()
    assert dlg.locator('[data-cr-oc-field="region_pref"]').is_disabled()
    dlg.locator('[data-cr-oc-field="fill_limit"]').fill('82')
    dlg.locator('[data-cr-oc-ds-options-save]').click()
    dlg.wait_for(state='detached', timeout=8000)
    assert app.server.bodies[f'{OC}/datastores/san-ds1/options'][-1] == {'fill_limit': 82}
    assert not app.errors, app.errors


def test_runtime_a_region_lun_o2cb_holds_can_stay_as_a_heartbeat_lun(open_app):
    pinned = _plan('datastore-delete', ok=False, facts={'region_outcome': 'none', 'regions': {'spares_needed': 1}},
                   refusals=[{'code': 'region_pinned', 'severity': 'refusal', 'node': None,
                              'message': 'san-ds1 carries one of 3 heartbeat regions and datastores are mounted.'}])
    kept = _plan('datastore-delete', facts={'region_outcome': 'kept'})
    done = dict(_job('done', 2), kind='datastore-delete')
    app = open_app(extra=_reads(_status([_domain()]), {
        ('GET', f'{OC}/plan'): (200, pinned),
        ('DELETE', f'{OC}/datastores/san-ds1'): (202, {'success': True, 'job_id': JOB_ID, 'job': done}),
        ('GET', f'{OC}/jobs/{JOB_ID}'): (200, done)}))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    _menu(page, dom, 'san-ds1', 'remove')
    dlg = page.locator('[data-cr-upd-dialog="oc-datastore-delete"]')
    dlg.locator('[data-cr-oc-pinned]').wait_for(timeout=8000)
    assert '1 heartbeat LUN(s)' in dlg.locator('[data-cr-oc-pinned]').inner_text()
    assert dlg.locator('[data-cr-oc-start="datastore-delete"]').is_disabled()
    # keeping the LUN is another plan: it is read again with it
    app.server.extra[('GET', f'{OC}/plan')] = (200, kept)
    dlg.locator('[data-cr-oc-keep] input').check()
    # the refused plan asked for no password; the one with the LUN kept does
    dlg.locator('[data-cr-oc-password-input]').wait_for(timeout=8000)
    assert dlg.locator('[data-cr-oc-plan-ok="1"]').count() == 1
    assert [u for u in app.server.urls if '/plan' in u][-1].endswith('/plan?op=datastore-delete&storeid=san-ds1&keep_as_heartbeat=1')
    assert dlg.locator('[data-cr-oc-keep] input').is_checked()
    dlg.locator('[data-cr-oc-password-input]').fill('secret')
    dlg.locator('[data-cr-oc-start="datastore-delete"]').click()
    dlg.locator('[data-cr-oc-job="done"]').wait_for(timeout=8000)
    assert app.server.bodies[f'{OC}/datastores/san-ds1'][-1] == {'digest': DIGEST, 'password': 'secret', 'keep_as_heartbeat': True}
    assert not app.errors, app.errors


def test_runtime_a_removal_that_leaves_half_on_each_of_two_arrays_asks_to_acknowledge_both(open_app):
    arrays = {'array-a': {'label': 'SAN A', 'source': 'admin', 'evidence': []},
              'array-b': {'label': 'SAN B', 'source': 'probe', 'evidence': []}}

    def regions(halves, acked):
        return {'count_before': 5, 'count_after': 4, 'per_array_after': {'array-a': 2, 'array-b': 2}, 'verdict_after': 'half_on',
                'half_on_array': halves[0], 'half_on_arrays': halves, 'primary_array': '', 'arrays': arrays,
                'ack_needed': True, 'acked': acked, 'outcome': 'removed'}
    even = _plan('datastore-delete', ok=False, facts={'region_outcome': 'removed', 'regions': regions(['array-a', 'array-b'], False)},
                 refusals=[{'code': 'placement_needs_ack', 'severity': 'refusal', 'node': None,
                            'message': 'SAN A and SAN B would each carry half of the regions.'}])
    acked = _plan('datastore-delete', facts={'region_outcome': 'removed', 'regions': regions(['array-a', 'array-b'], True)})
    done = dict(_job('done', 2), kind='datastore-delete')
    app = open_app(extra=_reads(_status([_domain()]), {
        ('GET', f'{OC}/plan'): (200, even),
        ('DELETE', f'{OC}/datastores/san-ds1'): (202, {'success': True, 'job_id': JOB_ID, 'job': done}),
        ('GET', f'{OC}/jobs/{JOB_ID}'): (200, done)}))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    _menu(page, dom, 'san-ds1', 'remove')
    dlg = page.locator('[data-cr-upd-dialog="oc-datastore-delete"]')
    ack = dlg.locator('[data-cr-oc-ack]')
    ack.wait_for(timeout=8000)
    # both arrays by their labels: the outage of either one fences every node
    assert ack.inner_text().strip() == 'I understand: an outage of either SAN A or SAN B fences every node of the domain'
    assert 'half on SAN A and half on SAN B: the outage of either one fences every node' in \
        dlg.locator('[data-cr-nc-kv="oc-region-moves"]').inner_text()
    assert dlg.locator('[data-cr-oc-start="datastore-delete"]').is_disabled()
    # ticked, the plan is asked again with it, and the removal sends it along
    app.server.extra[('GET', f'{OC}/plan')] = (200, acked)
    ack.locator('input').check()
    dlg.locator('[data-cr-oc-password-input]').wait_for(timeout=8000)
    assert [u for u in app.server.urls if '/plan' in u][-1].endswith('/plan?op=datastore-delete&storeid=san-ds1&placement_ack=1')
    assert dlg.locator('[data-cr-oc-ack] input').is_checked()
    assert 'either SAN A or SAN B' in dlg.locator('[data-cr-oc-ack]').inner_text()
    dlg.locator('[data-cr-oc-password-input]').fill('secret')
    dlg.locator('[data-cr-oc-start="datastore-delete"]').click()
    dlg.locator('[data-cr-oc-job="done"]').wait_for(timeout=8000)
    assert app.server.bodies[f'{OC}/datastores/san-ds1'][-1] == {'digest': DIGEST, 'password': 'secret', 'placement_ack': True}
    assert not app.errors, app.errors


def test_runtime_a_node_add_that_stopped_offers_finish_and_take_back(open_app):
    stopped = {'kind': 'add', 'node': 'node4', 'job_id': JOB_ID, 'job_running': False}
    app = open_app(extra=_reads(_status([_domain(pending=stopped)]), {('GET', f'{OC}/plan'): (200, _plan('node-remove'))}))
    page = _open_ocfs2(app)
    note = page.locator('[data-cr-oc-pending="add"]')
    note.wait_for(timeout=8000)
    assert 'adding node4' in note.inner_text()
    assert note.locator('[data-cr-oc-pending-finish="node-add"]').count() == 1
    # while a change is open no node is added on top of it
    assert page.locator('[data-cr-oc-add-node]').count() == 0
    note.locator('[data-cr-oc-pending-back="node-remove"]').click()
    dlg = page.locator('[data-cr-upd-dialog="oc-node-remove"]')
    dlg.locator('[data-cr-oc-password-input]').wait_for(timeout=8000)
    assert [u for u in app.server.urls if '/plan' in u][-1].endswith('/plan?op=node-remove&node=node4')
    assert 'node4' in dlg.locator('.cr-sp-title').inner_text()
    # the same change while its job still runs: nothing to finish
    app2 = open_app(extra=_reads(_status([_domain(pending=dict(stopped, job_running=True))])))
    page2 = _open_ocfs2(app2)
    page2.locator('[data-cr-oc-domain="ppexample012"]').wait_for(timeout=8000)
    assert page2.locator('[data-cr-oc-pending]').count() == 0
    assert not app.errors and not app2.errors, (app.errors, app2.errors)


# --- disks that grow at their end ----------------------------------------------------------------

def test_a_thin_datastore_gets_its_fix_in_its_panel_and_the_images_that_grow_are_named(mod):
    logic = _logic(mod, 'CrOcGrowing', '\n            return (\n                <div', ['thin', 'grow', 'shown', 'busy', 'why'])
    got = _run(HOOKS + _head(mod) + _fn(mod, 'useCrOcThinFix') + logic + """
const items = [{ code: 'preallocation_exposes_writes', severity: 'critical', storage: 'san-ds1' },
               { code: 'images_growing', severity: 'critical', storage: 'san-ds1', count: 2,
                 guests: [{ vmid: 101, name: 'web1', running: true }],
                 volumes: ['san-ds1:101/vm-101-disk-0.qcow2', 'san-ds1:107/vm-107-disk-1.qcow2'] },
               { code: 'images_growing', severity: 'warning', storage: 'other', count: 1 }];
let told = 0;
const P = (its, fixing) => ({ d: { domain: 'pp1', items: its }, sid: 'san-ds1', may: true, fixing, onFix: () => {} });
const puts = () => asked.filter(a => a.method === 'PUT').map(a => [a.url, a.body]);
// every PUT still waiting gets the answer, so a second one asked by mistake ends as well and the
// count says so instead of the scenario waiting for ever
const answerAll = async (status, body) => {
    while (asked.some(a => a.method === 'PUT' && !a.answered)) await answer('/datastores/san-ds1/options', status, body);
};
// the fix lives with the domain: rendered here on its own, as the domain renders it again
const Fix = () => useCrOcThinFix('c1', () => { told += 1; });
async function scenario() {
    const none = render(CrOcGrowing, P([items[2]]));
    const v = render(CrOcGrowing, P(items));
    const seen = [!!v.thin, v.grow.count, v.shown];
    let f = render(Fix, {});
    const fixing = f.fix('san-ds1');
    await settle();
    f = render(Fix, {});
    const running = f.of('san-ds1');
    // a second click while it runs asks nothing more
    const twice = f.fix('san-ds1');
    await settle();
    const once = puts().length;
    // the panel that was clicked in plays no part in the answer: it counts and reads the status again
    await answerAll(200, { success: true, datastore: {} });
    await Promise.all([fixing, twice]);
    f = render(Fix, {});
    const done = [f.of('san-ds1'), told];
    // a refusal waits with the domain for the panel to show it
    const again = f.fix('san-ds1');
    await settle();
    await answerAll(500, { error: 'The storage could not be written.' });
    await again;
    f = render(Fix, {});
    const refused = f.of('san-ds1');
    const shown = render(CrOcGrowing, P(items, refused));
    // without the guests (images no guest uses) the volumes are named
    const vols = render(CrOcGrowing, P([{ ...items[1], guests: [] }])).shown;
    return { none, seen, running, once, puts: puts(), done, refused, why: shown.why, busy: shown.busy, told, vols, other: f.of('other') };
}""")
    assert got['none'] is None
    assert got['seen'] == [True, 2, ['101 web1']]
    assert got['running'] == {'busy': True, 'why': ''}
    assert got['once'] == 1, 'a second click while the fix runs asked again'
    assert got['done'] == [{'busy': False, 'why': ''}, 1]
    assert got['puts'] == [['/api/clusters/c1/ocfs2/datastores/san-ds1/options', {'preallocation': 'metadata'}]] * 2
    assert got['refused'] == {'busy': False, 'why': 'The storage could not be written.'}
    assert got['why'] == 'The storage could not be written.' and got['busy'] is False
    # a refusal reads nothing again
    assert got['told'] == 1
    assert got['other'] == {'busy': False, 'why': ''}
    assert got['vols'] == ['vm-101-disk-0.qcow2', 'vm-107-disk-1.qcow2']
    # the button only for who may change the options of a datastore PegaProx manages, in its panel; the
    # state of the fix comes from the domain, which stays mounted while the panel closes
    row = _fn(mod, 'CrOcDsPanel')
    assert '<CrOcGrowing d={d} sid={sid} may={mine && gate.config} fixing={thin.of(sid)} onFix={() => thin.fix(sid)} />' in row
    assert '{may && (' in _fn(mod, 'CrOcGrowing')
    assert 'crOcCall(' not in _fn(mod, 'CrOcGrowing') and 'alive' not in _fn(mod, 'CrOcGrowing')
    domain = _fn(mod, 'CrOcDomain')
    assert 'const thinFix = useCrOcThinFix(clusterId, onChanged);' in domain and 'thin={thinFix}' in domain
    assert mod.count('useCrOcThinFix(') == 2


def test_runtime_a_thin_datastore_is_set_to_metadata_from_its_panel(open_app):
    items = [{'code': 'preallocation_exposes_writes', 'severity': 'critical', 'storage': 'san-ds1',
              'message': 'The storage san-ds1 makes new disks thin (preallocation off).'},
             {'code': 'images_growing', 'severity': 'critical', 'storage': 'san-ds1', 'count': 2,
              'message': '2 disk image(s) on san-ds1 are shorter than their virtual size.',
              'guests': [{'vmid': 101, 'name': 'web1', 'running': True}],
              'volumes': ['san-ds1:101/vm-101-disk-0.qcow2', 'san-ds1:107/vm-107-disk-1.qcow2']}]
    app = open_app(extra=_reads(_status([_domain(datastores=[_store()], items=items)]), {
        ('PUT', f'{OC}/datastores/san-ds1/options'): (200, {'success': True, 'datastore': {}})}))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    dom.locator('[data-cr-oc-ds="san-ds1"]').wait_for(timeout=8000)
    # the row says it in a badge, the panel what it is and the fix
    badge = dom.locator('[data-cr-oc-ds="san-ds1"] [data-cr-oc-badge="thin"] .cr-badge')
    assert badge.inner_text().strip() == 'disks still grow' and 'cr-badge-error' in badge.get_attribute('class')
    row = _ds(page, dom, 'san-ds1')
    assert 'New disks on san-ds1 are thin' in row.locator('[data-cr-oc-thin="san-ds1"]').inner_text()
    grow = row.locator('[data-cr-oc-images-growing="san-ds1"]')
    assert grow.get_attribute('data-cr-oc-sev') == 'critical'
    assert grow.inner_text().startswith('2 disk image(s) still grow at their end: 101 web1.')
    # the headlines of the health list name both codes
    heads = page.locator('[data-cr-oc-item="images_growing"] [data-cr-oc-item-head]').inner_text()
    assert heads == 'Disk images still grow at their end'
    row.locator('[data-cr-oc-thin-fix="san-ds1"]').click()
    page.wait_for_timeout(500)
    assert app.server.bodies[f'{OC}/datastores/san-ds1/options'][-1] == {'preallocation': 'metadata'}
    assert not app.errors, app.errors


def _until(page, cond, ms=8000):
    for _ in range(ms // 100):
        if cond():
            return True
        page.wait_for_timeout(100)
    return cond()


def test_runtime_the_thin_fix_ends_and_says_so_after_its_panel_closed(open_app):
    thin = [{'code': 'preallocation_exposes_writes', 'severity': 'critical', 'storage': 'san-ds1',
             'message': 'The storage san-ds1 makes new disks thin (preallocation off).'}]
    put = ('PUT', f'{OC}/datastores/san-ds1/options')
    app = open_app(hold=[put], extra=_reads(_status([_domain(datastores=[_store()], items=thin)]), {
        put: (200, {'success': True, 'datastore': {}})}))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    dom.locator('[data-cr-oc-ds="san-ds1"]').wait_for(timeout=8000)
    reads = lambda: len([p for m, p in app.server.calls if m == 'GET' and p == f'{OC}/status'])  # noqa: E731
    panel = _ds(page, dom, 'san-ds1')
    panel.locator('[data-cr-oc-thin-fix="san-ds1"]').click()
    assert _until(page, lambda: app.server.held)
    assert panel.locator('[data-cr-oc-thin-fix="san-ds1"]').is_disabled()
    # closed and opened again while it runs: still running, no second click to be had
    page.keyboard.press('Escape')
    panel.wait_for(state='detached', timeout=5000)
    panel = _ds(page, dom, 'san-ds1')
    assert panel.locator('[data-cr-oc-thin-fix="san-ds1"]').is_disabled()
    page.keyboard.press('Escape')
    panel.wait_for(state='detached', timeout=5000)
    # the answer comes with the panel closed: the status is read again, and it has no thin disks left
    before = reads()
    app.server.extra[('GET', f'{OC}/status')] = (200, _status([_domain(datastores=[_store(options=dict(_store()['options'], preallocation='metadata'))],
                                                                       items=[])]))
    app.server.release()
    assert _until(page, lambda: reads() > before), 'the status was not read again after the fix'
    panel = _ds(page, dom, 'san-ds1')
    # the read is recorded before its answer is drawn: wait for the drawing
    assert _until(page, lambda: panel.locator('[data-cr-oc-thin]').count() == 0), 'the thin disks still show'
    # held requests are counted in calls only: one PUT, the click on the reopened panel was not to be had
    assert app.server.calls.count(put) == 1
    page.keyboard.press('Escape')
    panel.wait_for(state='detached', timeout=5000)
    # a refusal that comes with the panel closed waits for it to open again
    app.server.extra[('GET', f'{OC}/status')] = (200, _status([_domain(datastores=[_store()], items=thin)]))
    page.locator('[data-cr-oc-refresh]').click()
    panel = _ds(page, dom, 'san-ds1')
    panel.locator('[data-cr-oc-thin-fix="san-ds1"]').wait_for(timeout=8000)
    app.server.hold = {put}
    app.server.extra[put] = (500, {'error': 'The storage could not be written.'})
    panel.locator('[data-cr-oc-thin-fix="san-ds1"]').click()
    assert _until(page, lambda: app.server.held)
    page.keyboard.press('Escape')
    panel.wait_for(state='detached', timeout=5000)
    before = reads()
    app.server.release()
    page.wait_for_timeout(600)
    assert reads() == before
    panel = _ds(page, dom, 'san-ds1')
    err = panel.locator('[data-cr-nc-for="oc-thin-san-ds1"]')
    err.wait_for(timeout=5000)
    assert err.get_attribute('data-cr-nc-state') == 'error' and 'The storage could not be written.' in err.inner_text()
    assert panel.locator('[data-cr-oc-thin-fix="san-ds1"]').is_enabled()
    assert app.server.calls.count(put) == 2
    assert not app.errors, app.errors


def test_runtime_vms_with_internal_snapshots_get_their_headline_and_the_hints_say_what_was_measured(open_app):
    items = [{'code': 'snapshots_expose_writes', 'severity': 'critical', 'storage': 'san-ds1', 'count': 1,
              'message': '1 VM(s) with internal snapshots have qcow2 disks on san-ds1: VM 101 (web1, running, '
                         'snapshot s1).',
              'guests': [{'vmid': 101, 'name': 'web1', 'running': True, 'snapshot': 's1'}]}]
    store = _store(options={'preallocation': 'metadata', 'guest_trim': False, 'space_reclaim': 'daily', 'fill_limit': 90})
    app = open_app(extra=_reads(_status([_domain(datastores=[store], items=items)]), {}))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    dom.wait_for(timeout=8000)
    _tab(dom, 'health')
    hit = page.locator('[data-cr-oc-item="snapshots_expose_writes"]')
    hit.wait_for(timeout=8000)
    assert hit.locator('[data-cr-oc-item-head]').inner_text() == 'Internal snapshots make disk images grow at their end again'
    assert 'VM 101 (web1, running, snapshot s1)' in hit.inner_text()
    _tab(dom, 'datastores')
    _menu(page, dom, 'san-ds1', 'options')
    dlg = page.locator('[data-cr-upd-dialog="oc-ds-options"]')
    dlg.locator('[data-cr-oc-ds-prealloc="metadata"]').wait_for(timeout=5000)
    # the card says it in one line; the measured numbers are its title and in the fold under the choices
    card = dlg.locator('[data-cr-oc-ds-prealloc="metadata"]')
    meta = card.get_attribute('title')
    assert '17.8 to 19.0 s instead of 13.6 to 14.8 s thin' in meta and 'Subclusters do not make it faster' in meta
    assert '126.5' not in meta
    fold = dlg.locator('[data-cr-oc-field="preallocation"] details.cr-nc-fold')
    fold.locator('summary').click()
    assert '17.8 to 19.0 s instead of 13.6 to 14.8 s thin' in fold.inner_text()
    # the box says it in one line, the measured numbers are its title
    sub = dlg.locator('[data-cr-oc-field="subclusters"]')
    assert sub.inner_text().strip().endswith('Faster first writes of thin disks; off by default')
    assert 'speeds up first writes of thin disks' in sub.get_attribute('title') and 'were no faster with them' in sub.get_attribute('title')
    assert not app.errors, app.errors


def test_runtime_thin_in_the_options_dialog_waits_for_the_box(open_app):
    store = _store(options={'preallocation': 'metadata', 'guest_trim': False, 'space_reclaim': 'daily', 'fill_limit': 90})
    app = open_app(extra=_reads(_status([_domain(datastores=[store])]), {
        ('PUT', f'{OC}/datastores/san-ds1/options'): (200, {'success': True, 'datastore': {}})}))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    _menu(page, dom, 'san-ds1', 'options')
    dlg = page.locator('[data-cr-upd-dialog="oc-ds-options"]')
    dlg.locator('[data-cr-oc-ds-prealloc="off"] input').wait_for(timeout=5000)
    order = dlg.locator('[data-cr-oc-ds-prealloc]').evaluate_all('xs => xs.map(x => x.dataset.crOcDsPrealloc)')
    assert order == ['metadata', 'falloc', 'full', 'off']
    assert dlg.locator('[data-cr-oc-thin-ack]').count() == 0
    dlg.locator('[data-cr-oc-ds-prealloc="off"] input').check()
    save = dlg.locator('[data-cr-oc-ds-options-save]')
    assert dlg.locator('[data-cr-oc-thin-ack]').count() == 1 and save.is_disabled()
    dlg.locator('[data-cr-oc-thin-ack] input').check()
    save.click()
    dlg.wait_for(state='detached', timeout=8000)
    assert app.server.bodies[f'{OC}/datastores/san-ds1/options'][-1] == {'preallocation': 'off', 'thin_ack': True}
    assert not app.errors, app.errors


def test_runtime_an_emptied_fill_limit_goes_back_to_the_default(open_app):
    """The route takes a number only: the field emptied left the limit stored as it was, while the
    placeholder said the default. The default goes out now."""
    status = dict(_status([_domain(datastores=[_store(options=dict(_store()['options'], fill_limit=80))])]),
                  defaults={'fill_limit': 90})
    app = open_app(extra=_reads(status, {('PUT', f'{OC}/datastores/san-ds1/options'): (200, {'success': True, 'datastore': {}})}))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    _menu(page, dom, 'san-ds1', 'options')
    dlg = page.locator('[data-cr-upd-dialog="oc-ds-options"]')
    fill = dlg.locator('[data-cr-oc-field="fill_limit"]')
    fill.wait_for(timeout=5000)
    assert fill.input_value() == '80'
    fill.fill('')
    assert fill.get_attribute('placeholder') and '90' in fill.get_attribute('placeholder')
    dlg.locator('[data-cr-oc-ds-options-save]').click()
    dlg.wait_for(state='detached', timeout=8000)
    assert app.server.bodies[f'{OC}/datastores/san-ds1/options'][-1] == {'fill_limit': 90}
    assert not app.errors, app.errors


def test_runtime_on_a_phone_the_options_dialog_opens_above_the_datastore_panel(open_app):
    app = open_app(extra=_reads(_status([_domain(datastores=[_store()])])))
    page = _open_ocfs2(app)
    panel = _ds(page, page.locator('[data-cr-oc-domain="ppexample012"]'), 'san-ds1')
    # the panel covers the whole width up to 820 px (headless Chromium keeps about 500 px at least)
    page.set_viewport_size({'width': 700, 'height': 900})
    page.wait_for_timeout(300)
    assert panel.evaluate('p => getComputedStyle(p.closest(".cr-sidepanel")).zIndex') == '55'
    panel.locator('[data-cr-oc-ds-edit="san-ds1"]').click()
    dlg = page.locator('[data-cr-upd-dialog="oc-ds-options"]')
    dlg.wait_for(timeout=5000)
    on_top = dlg.evaluate('''d => { const r = d.getBoundingClientRect();
        const hit = document.elementFromPoint(r.left + r.width / 2, r.top + Math.min(40, r.height / 2));
        return !!hit && d.contains(hit); }''')
    assert on_top, 'the datastore panel covers the dialog'
    assert not app.errors, app.errors
