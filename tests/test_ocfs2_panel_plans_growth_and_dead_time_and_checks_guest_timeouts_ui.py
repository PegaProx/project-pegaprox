"""What a node crash costs, as the OCFS2 panel lets an admin plan for it (web/src/cr_ocfs2.js, cr_ocfs2_ops.js).

A new domain says how many nodes it will grow to: its datastores get slots for them plus 8, at
least twice the nodes of today, and the wizard says what the journals of that take and whether the
LUN holds them. The dead time is picked with the domain, standard or fast, and a fast one may want
one word typed after the LUNs. The domain shows its dead time and whether a fast one would be safe.
A datastore can give the disks PegaProx creates subclusters. The guest disk timeouts are read
through the guest agent on a click only, and set with the password in the guests picked among
those found short. The codes of plans and refusals that have no sentence of the UI's own get a
headline, the server's sentence after it.

Pure parts run in node, the logic of a component over stand-in hooks; the runtime tests drive the
built bundle in headless Chromium and skip where Playwright is not installed. LW Dec 2026
"""
import json
import os
import re
import shutil
import subprocess

import pytest

from test_ocfs2_panel_reads_the_cache_and_plans_every_write_ui import (  # noqa: F401
    DATA, DIGEST, DOM_TYPED, DOMAIN_FORM, HB, JOB_ID, LUNS, OC, PREFLIGHT, STORE_FORM, _blocks, _domain, _fn, _job, _js, _menu,
    _open_ocfs2, _plan, _read, _reads, _status, _tab, _value, browser, open_app, wwid)
from test_ocfs2_panel_state_follows_the_latest_answer_ui import HOOKS, _big, _head, _logic, _lun, _run, _store_ok
from test_ocfs2_panel_gives_each_datastore_its_options_and_finishes_what_stopped_ui import _options

GIB = 1024 ** 3
MIB = 1024 ** 2
TAIL = '// LW Oct 2026 (#625) - the banners of a group that fails over automatically'


@pytest.fixture(scope='module')
def mod():
    return _read('web', 'src', 'cr_ocfs2.js')


@pytest.fixture(scope='module')
def ops():
    return _read('web', 'src', 'cr_ocfs2_ops.js')


def _ops_js(core, ops, expr):
    """What `expr` gives over the pure parts of both files."""
    if not shutil.which('node'):
        pytest.skip('needs node')
    head = core[core.index('        const CR_OC_POLL'):core.index('        // --- the parts')]
    own = ops[ops.index('        const CR_OCS_TARGETS'):ops.index('        // --- the parts')]
    code = ('const API_URL = "/api";\n'
            'const crCompare = (a, b) => (a < b ? -1 : a > b ? 1 : 0);\n'
            "const crFill = (s, vars) => Object.keys(vars).reduce((out, k) => out.split(`{${k}}`).join(vars[k]), s || '');\n"
            + head + own + '\nconst out = (' + expr + ');\nprocess.stdout.write(JSON.stringify(out));')
    run = subprocess.run(['node', '-e', code], capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr[-2000:]
    return json.loads(run.stdout)


# --- the nodes a domain grows to ---------------------------------------------------------------

def test_the_slots_follow_the_nodes_the_domain_grows_to(mod):
    got = _js(mod, '''({
        plan: [['3', 3], [3, 3], ['2', 3], ['32', 3], ['33', 3], ['', 3], ['4.5', 3], [' 8 ', 3], [null, 3], ['8', 0], [undefined, 3],
               ['0', 0], [true, 3], ['1e1', 3]].map(([v, n]) => crOcPlanOf(v, n)),
        slots: [[3, 3], [3, 32], [8, 8], [3, null], [200, 200], [4, 5]].map(([n, p]) => crOcSlotsFor(n, p)),
        journal: crOcJournal(11) })''')
    # a whole number from the nodes of today up to 32; anything else is no plan
    assert got['plan'] == [3, 3, None, 32, None, None, None, 8, None, 8, None, None, None, None]
    # twice the nodes or the planned ones plus 8, whichever is more, never past 255
    assert got['slots'] == [11, 40, 16, 11, 255, 13]
    # 128 MiB of journal per slot, at most 5 % of the LUN, 1 GiB for the allocator on top
    assert got['journal'] == {'journal': 11 * 128 * MIB, 'min': 11 * 128 * MIB * 20 + GIB}


def test_a_datastore_form_wants_planned_nodes_and_the_slots_they_need(mod):
    base = {'storeid': 'san-ds1', 'slots': '11', 'plan_nodes': '3', 'snapshot_mode': 'internal', 'preallocation': 'metadata',
            'guest_trim': False, 'space_reclaim': 'daily'}
    cases = [(base, True, False), (dict(base, slots='10'), True, False), (dict(base, plan_nodes='8'), True, False),
             (dict(base, plan_nodes='8', slots='16'), True, False), (dict(base, plan_nodes='2'), True, False),
             (dict(base, plan_nodes=''), True, False), (dict(base, plan_nodes='33', slots='41'), True, False),
             (dict(base, slots='255'), True, False),
             # an import formats nothing: it has no slots of its own here, but a plan all the same
             ({k: v for k, v in dict(base, preallocation='').items() if k != 'slots'}, False, True),
             ({k: v for k, v in dict(base, preallocation='', plan_nodes='').items() if k != 'slots'}, False, True)]
    got = _js(mod, '(() => { %s\n return %s.map(([o, slots, keep]) => crOcStoreOk(o, 3, slots, keep)); })()' % (
        _store_ok(mod), json.dumps(cases)))
    assert got == [True, False, False, True, False, False, False, True, True, False]
    # the field and the slots under it say the same floor as the check
    opts = _fn(mod, 'CrOcStoreOptions')
    assert 'const min = crOcSlotsFor(nodes, plan);' in opts
    assert "if (withSlots && p !== null) set('slots', String(crOcSlotsFor(nodes, p)));" in opts
    assert 'slots >= crOcSlotsFor(nodes, plan)' in _store_ok(mod) and 'plan !== null' in _store_ok(mod)


def test_a_new_plan_takes_the_slots_it_needs_and_says_what_the_journals_take(mod):
    logic = _logic(mod, 'CrOcStoreOptions', '\n            const mode = (', ['plan', 'min', 'slotsBad', 'cost', 'small', 'planTo'])
    got = _run(HOOKS + _head(mod) + logic + """
const crBytes = (n) => String(n);
let opt = { storeid: 'san-ds1', slots: '11', plan_nodes: '3', snapshot_mode: 'internal', preallocation: 'off',
            guest_trim: false, space_reclaim: 'daily' };
const set = (k, v) => { opt = { ...opt, [k]: v }; };
const P = (lunSize, withSlots) => ({ opt, set, nodes: 3, withSlots, keep: !withSlots, lunSize });
async function scenario() {
    let o = render(CrOcStoreOptions, P(100 * %(gib)d, true));
    const first = [o.plan, o.min, o.slotsBad, o.cost, o.small];
    o.planTo('16');
    o = render(CrOcStoreOptions, P(100 * %(gib)d, true));
    const sixteen = [opt.slots, o.min, o.slotsBad, o.small];
    // a plan the LUN cannot hold the journals of is said, Next still waits for the plan of the server
    o.planTo('32');
    o = render(CrOcStoreOptions, P(100 * %(gib)d, true));
    const full = [opt.slots, o.small];
    // slots raised by hand stay what was typed until the plan changes again
    set('slots', '60');
    o = render(CrOcStoreOptions, P(100 * %(gib)d, true));
    const raised = [o.slotsBad, opt.slots];
    o.planTo('x');
    o = render(CrOcStoreOptions, P(100 * %(gib)d, true));
    const bad = [o.plan, opt.slots, o.min];
    // an import keeps the slots of its filesystem: the plan goes, the slots stay as they are
    const before = opt.slots;
    o = render(CrOcStoreOptions, P(undefined, false));
    o.planTo('5');
    o = render(CrOcStoreOptions, P(undefined, false));
    return { first, sixteen, full, raised, bad, keep: [opt.plan_nodes, opt.slots === before, o.cost] };
}""" % {'gib': GIB})
    journal = 11 * 128 * MIB
    assert got['first'] == [3, 11, False, {'journal': journal, 'min': journal * 20 + GIB}, False]
    assert got['sixteen'] == ['24', 24, False, False]
    # 40 slots want 101 GiB, the LUN has 100
    assert got['full'] == ['40', True]
    assert got['raised'] == [False, '60']
    assert got['bad'] == [None, '60', 11]
    assert got['keep'] == ['5', True, None]


def test_the_wizard_starts_the_plan_at_the_nodes_picked_and_never_below(mod):
    logic = _logic(mod, 'CrOcWizard', '\n            return (', ['step', 'next', 'opt', 'set', 'checkKey', 'setLunArray', 'setStep',
                                                                    'setPick', 'setName', 'setDead', 'pickLun', 'runPre', 'go'])
    got = _run(HOOKS + _head(mod) + _fn(mod, 'useCrOcLuns') + _store_ok(mod) + "const CR_OC_WIZARD = [];\n" + logic + """
const P = { clusterId: 'c1', onClose: () => {}, onChanged: () => {} };
let w;
const again = () => { w = render(CrOcWizard, P); };
async function pick(nodes) {
    nodes.forEach(n => w.setPick(list => (list.includes(n) ? list : [...list, n])));
    again();
    w.runPre();
    await answer('/preflight', 200, { ok: true, items: [] });
    again();
    w.go('lun');
    again();
    await answer('/luns', 200, { luns: [%(data)s] });
    again();
    w.pickLun(%(DATA)s);
    w.setLunArray('array-c');
    again();
    w.go('options');
    again();
}
async function scenario() {
    again();
    await answer('/clusters/c1/nodes', 200, ['node1', 'node2', 'node3', 'node4'].map(node => ({ node, status: 'online' })));
    again();
    await pick(['node1', 'node2', 'node3']);
    const start = [w.opt.plan_nodes, w.opt.slots];
    w.set('storeid', 'san-ds1');
    again();
    const ready = w.next;
    w.set('plan_nodes', '2');
    again();
    const below = w.next;
    w.set('plan_nodes', '8');
    w.set('slots', '16');
    again();
    const eight = [w.next, JSON.parse(w.checkKey).plan_nodes, JSON.parse(w.checkKey).slots, JSON.parse(w.checkKey).dead_time];
    // the dead time is part of the plan: picking another one asks for a new check
    w.setDead('fast');
    again();
    const fast = JSON.parse(w.checkKey).dead_time;
    // back to the nodes, a fourth one picked: a plan of 3 would be below them now
    w.set('plan_nodes', '3');
    w.setStep('pre');
    again();
    await pick(['node4']);
    return { start, ready, below, eight, fast, four: [w.opt.plan_nodes, w.opt.slots] };
}""" % {'data': json.dumps(_big(DATA)), 'DATA': json.dumps(DATA)})
    assert got['start'] == ['3', '11']
    assert got['ready'] == 'domain' and not got['below']
    assert got['eight'] == ['domain', 8, 16, 'standard'] and got['fast'] == 'fast'
    assert got['four'] == ['4', '12']


def test_a_datastore_starts_at_the_nodes_its_domain_was_planned_for(mod):
    logic = _logic(mod, 'CrOcStoreDialog', '\n            return (', ['opt', 'form'])
    got = _run(HOOKS + _head(mod) + _fn(mod, 'useCrOcLuns') + _store_ok(mod) + logic + """
const nodes = { node1: { readable: true }, node2: { readable: true }, node3: { readable: true } };
const one = (d, mode) => { H.state = []; H.refs = []; H.effects = []; const s = render(CrOcStoreDialog, { clusterId: 'c1', d, mode,
    onClose: () => {}, onChanged: () => {} }); return [s.opt.plan_nodes, s.opt.slots || null, s.form.plan_nodes]; };
async function scenario() {
    return [one({ domain: 'pp1', nodes, plan_nodes: 8 }, 'create'), one({ domain: 'pp1', nodes, options: { plan_nodes: 16 } }, 'create'),
            one({ domain: 'pp1', nodes, plan_nodes: 2 }, 'create'), one({ domain: 'pp1', nodes }, 'create'),
            one({ domain: 'pp1', nodes, plan_nodes: 99 }, 'import')];
}""")
    # the stored plan, never below the nodes of today, never past 32; without one the nodes of today
    assert got == [['8', '16', 8], ['16', '24', 16], ['3', '11', 3], ['3', '11', 3], ['32', '40', 32]]


def test_a_new_domain_and_a_datastore_send_the_planned_nodes_and_the_dead_time(mod):
    form = dict(DOMAIN_FORM, plan_nodes=16, slots=24, dead_time='fast')
    got = _js(mod, '''({ q: crOcPlanQuery('domain-create', crOcPlanParams('domain-create', %(f)s)),
        w: CR_OC_WRITES['domain-create'](%(f)s, { digest: 'd', password: 'p', typed: [] }).body,
        s: crOcPlanQuery('datastore-create', crOcPlanParams('datastore-create', %(s)s)),
        i: CR_OC_WRITES['datastore-import'](%(s)s, { digest: 'd', password: 'p' }).body })''' % {
        'f': json.dumps(form), 's': json.dumps(dict(STORE_FORM, plan_nodes=12))})
    assert '&plan_nodes=16&' in got['q'] + '&' and '&dead_time=fast' in got['q'] and '&slots=24&' in got['q']
    assert (got['w']['plan_nodes'], got['w']['dead_time'], got['w']['slots']) == (16, 'fast', 24)
    assert '&plan_nodes=12' in got['s'] and got['i']['plan_nodes'] == 12


# --- the dead time ---------------------------------------------------------------------------

FAST = dict(DOMAIN_FORM, dead_time='fast')
FAST_CASES = [
    # (form, plan's type_text, typed, armed)
    (FAST, DOM_TYPED + ['fast'], DOM_TYPED + ['fast'], True),
    (FAST, DOM_TYPED, DOM_TYPED, True),
    (FAST, DOM_TYPED + ['fast'], DOM_TYPED + [''], False),
    (FAST, DOM_TYPED + ['fast'], DOM_TYPED + ['Fast'], False),
    # one word more at most, after the LUNs and never in place of one
    (FAST, DOM_TYPED + ['fast', 'more'], DOM_TYPED + ['fast', 'more'], False),
    (FAST, ['fast'] + DOM_TYPED, ['fast'] + DOM_TYPED, False),
    (FAST, DOM_TYPED[:3] + ['fast'], DOM_TYPED[:3] + ['fast'], False),
    # the standard dead time wants the LUNs and nothing else
    (DOMAIN_FORM, DOM_TYPED + ['fast'], DOM_TYPED + ['fast'], False),
]


def test_the_fast_dead_time_may_ask_for_one_word_more_after_the_luns(mod):
    cases = [{'form': f, 'plan': _plan('domain-create', confirm={'password': True, 'type_text': tt}), 'typed': ty}
             for f, tt, ty, _a in FAST_CASES]
    got = _js(mod, "%s.map(c => crOcArmed('domain-create', c.form, c.plan, c.typed, 'pw'))" % json.dumps(cases))
    assert got == [a for *_x, a in FAST_CASES]
    # a datastore formats one LUN and asks for nothing more
    one = _js(mod, "crOcArmed('datastore-create', %s, %s, ['%s', 'fast'], 'pw')" % (
        json.dumps(STORE_FORM), json.dumps(_plan('datastore-create', confirm={'password': True, 'type_text': [DATA[-8:], 'fast']})), DATA[-8:]))
    assert one is False


def test_the_dead_time_is_read_where_the_status_keeps_it(mod):
    full = {'mode': 'fast', 'threshold': 16, 'seconds': 30, 'fast_allowed': True, 'fast_why': ' spread ', 'budget_s': 22,
            'fast_seconds': 30, 'fast_ack': False, 'standard_seconds': 60}
    got = _js(mod, '''({ one: [%(full)s, { mode: 'standard', threshold: 31.5, seconds: -1, fast_allowed: 'yes', budget_s: null },
            { mode: 'quick' }, null, [], 'fast'].map(crOcDeadTime),
        top: crOcDeadTimeOf({ dead_time: %(full)s, views: { a: { dead_time: { mode: 'standard' } } } }),
        view: crOcDeadTimeOf({ views: { b: null, a: { dead_time: { mode: 'standard', seconds: 60, threshold: 31 } } } }),
        none: crOcDeadTimeOf({ views: { a: { dead_time: { mode: 'other' } } } }),
        stored: [[{ plan_nodes: 8 }, 3], [{ options: { plan_nodes: 12 } }, 3], [{ plan_nodes: 2 }, 3], [{ plan_nodes: '8' }, 3],
                 [{ plan_nodes: 40 }, 3], [null, 4]].map(([d, n]) => crOcPlanStored(d, n)) })''' % {'full': json.dumps(full)})
    assert got['one'][0] == {'mode': 'fast', 'threshold': 16, 'seconds': 30, 'fast': True, 'why': 'spread', 'budget': 22,
                             'fastSeconds': 30}
    # only what the server said in a shape the panel knows; fast is true or false only where it was said
    assert got['one'][1] == {'mode': 'standard', 'threshold': None, 'seconds': None, 'fast': None, 'why': '', 'budget': None,
                             'fastSeconds': None}
    assert got['one'][2:] == [None, None, None, None]
    assert got['top']['mode'] == 'fast' and got['view']['seconds'] == 60 and got['none'] is None
    assert got['stored'] == [8, 12, 3, 3, 32, 4]


def test_the_domain_says_its_dead_time_and_whether_a_fast_one_is_safe(mod):
    dom = _fn(mod, 'CrOcDomain')
    assert 'const dead = crOcDeadTimeOf(d);' in dom
    assert "dead && { k: 'deadtime', label: t('ocfs2DeadTimeMode')" in dom
    assert "dead && dead.fast !== null && { k: 'fast'" in dom
    assert "<span data-cr-oc-dead-fast={dead.fast ? '1' : '0'}>{crOcFastLine(t, dead)}</span>" in dom
    # another one is a planned change of the Admin role
    assert "{mine && gate.domain && (" in dom and "onClick={() => onOpen({ kind: 'dead-time', d })}" in dom
    # the plan of a new domain says the same, and its flat numbers go first
    facts = _fn(mod, 'CrOcFacts')
    assert 'const dt = crOcDeadTime(f.dead_time);' in facts
    assert "value: secs(first(num(f.dead_time_s), dt && dt.seconds))" in facts
    # picked in the wizard, standard unless the status says otherwise
    wizard = _fn(mod, 'CrOcWizard')
    assert 'const [dead, setDead] = useState(dflt.dead_time);' in wizard
    assert 'plan_nodes: crOcPlanOf(opt.plan_nodes, nodes.length), dead_time: dead,' in wizard
    assert "const CR_OC_DEAD_TIMES = ['standard', 'fast'];" in mod
    assert _js(mod, "[crOcDefaults({ dead_time: 'fast' }).dead_time, crOcDefaults({ dead_time: 'turbo' }).dead_time]") == ['fast', 'standard']


def test_why_a_fast_dead_time_is_possible_is_said_in_the_ui_words(mod, ops):
    # the reason in the UI words where the server names one it knows, else as given
    lines = _ops_js(mod, ops, """(() => { const t = (k) => ({ ocfs2DeadFastAllowed: 'yes {seconds} s: {why}', ocfs2DeadFastNot: 'no: {why}' }[k] || `<${k}>`);
        return [['spread', true, 24], ['not_spread', false, null], ['measured', true, 30], ['something new', false, 20], ['', false, 20],
                ['hasOwnProperty', false, 20], ['budget_assumed', false, null]].map(([why, fast, fs]) => crOcFastLine(t, { why, fast, fastSeconds: fs })); })()""")
    assert lines == ['yes 24 s: <ocfs2FastWhySpread>', 'no: <ocfs2FastWhyNotSpread>', 'yes 30 s: <ocfs2FastWhyMeasured>',
                     'no: something new', 'no: ?', 'no: hasOwnProperty', 'no: <ocfs2FastWhyBudgetAssumed>']
    # every reason the server can give has its words in every language
    for lang, block in _blocks().items():
        for key in _js(mod, 'Object.values(CR_OC_FAST_WHY)'):
            assert _value(block, key), (lang, key)


def test_another_dead_time_is_a_planned_change_with_the_password_and_the_word(mod):
    cases = [({'dead_time': 'fast'}, ['dead time 30 s'], ['dead time 30 s'], 'pw', True),
             ({'dead_time': 'fast'}, ['dead time 30 s'], ['dead time 20 s'], 'pw', False),
             ({'dead_time': 'fast'}, ['dead time 30 s'], ['dead time 30 s'], '', False),
             ({'dead_time': 'standard'}, [], [], 'pw', True),
             ({'dead_time': 'standard'}, [], [], '', False)]
    got = _js(mod, "%s.map(([f, tt, ty, pw]) => crOcArmed('dead-time', f, { op: 'dead-time', ok: true, digest: '%s', refusals: [], "
                   "confirm: { password: true, type_text: tt } }, ty, pw))" % (json.dumps(cases), DIGEST))
    assert got == [c[4] for c in cases]
    # the route wants the password whatever the plan says of it
    quiet = _js(mod, "crOcArmed('dead-time', { dead_time: 'standard' }, { op: 'dead-time', ok: true, digest: '%s', refusals: [], "
                     "confirm: { password: false, type_text: [] } }, [], '')" % DIGEST)
    assert quiet is False
    # its word is labelled as the acceptance it is
    assert _js(mod, "CR_OC_TYPE_WORD['dead-time']") == ['ocfs2DeadFastTyped', 'text']
    dlg = _fn(mod, 'CrOcDeadTimeDialog')
    # the other mode is offered first; a new pick is a new plan
    assert "useState(now && now.mode === 'fast' ? 'standard' : 'fast')" in dlg
    assert '<CrOcFlow key={mode} clusterId={clusterId} op="dead-time" form={{ dead_time: mode }}' in dlg
    assert "{dlg && dlg.kind === 'dead-time' && <CrOcDeadTimeDialog " in _fn(mod, 'CrOcfs2')


def test_the_wizard_says_what_limits_a_stall_where_a_datastore_is_laid_out(mod):
    opts = _fn(mod, 'CrOcStoreOptions')
    stall = opts[opts.index('{!keep && ('):]
    assert "<p>{t('ocfs2StallSmaller')}</p>" in stall and "<p>{t('ocfs2StallThick')}</p>" in stall
    en = _blocks()['en']
    assert 'Several smaller datastores' in _value(en, 'ocfs2StallSmaller')
    assert 'Eager zeroed' in _value(en, 'ocfs2StallThick') and 'dead time' in _value(en, 'ocfs2StallThick')
    assert '60 s' in _value(en, 'ocfs2DeadStandardHint') and '31' in _value(en, 'ocfs2DeadStandardHint')
    fast = _value(en, 'ocfs2DeadFastHint')
    assert 'spread' in fast and 'typed acknowledgement' in fast and 'measured path budget' in fast
    assert '128 KiB' in _value(en, 'ocfs2SubclustersHint') and 'Off by default' in _value(en, 'ocfs2SubclustersHint')


# --- subclusters ---------------------------------------------------------------------------

def test_subclusters_go_out_only_when_changed_and_with_the_switch_on(mod):
    got = _options(mod, """
    let v = render(CrOcStoreOptionsDialog, P(ON));
    const off = v.draft.subclusters;
    v.edit('subclusters', true);
    v = render(CrOcStoreOptionsDialog, P(ON));
    const on = v.body;
    const saving = v.save();
    await settle();
    await answer('/options', 200, { success: true, datastore: {} });
    await saving;
    // switched off the box is no change of the datastore at all
    const fresh = () => { H.state = []; H.refs = []; H.effects = []; };
    fresh();
    let x = render(CrOcStoreOptionsDialog, P(OFF));
    x.edit('subclusters', true);
    x = render(CrOcStoreOptionsDialog, P(OFF));
    const switched = [x.changed, x.body];
    // a datastore that has them: unticking is the change
    fresh();
    let y = render(CrOcStoreOptionsDialog, P(ON, ds({ subclusters: true })));
    const had = y.draft.subclusters;
    y.edit('subclusters', false);
    y = render(CrOcStoreOptionsDialog, P(ON, ds({ subclusters: true })));
    return { off, on, puts: puts(), switched, had, untick: y.body };
""")
    assert got['off'] is False and got['on'] == {'subclusters': True}
    assert got['puts'] == [['/api/clusters/c1/ocfs2/datastores/san-ds1/options', {'subclusters': True}]]
    assert got['switched'] == [False, {}]
    assert got['had'] is True and got['untick'] == {'subclusters': False}
    dlg = _fn(mod, 'CrOcStoreOptionsDialog')
    assert 'checked={draft.subclusters === true} disabled={!gate.config || busy}' in dlg


# --- the codes --------------------------------------------------------------------------------

def test_a_code_of_ours_gets_its_headline_and_keeps_the_server_sentence(mod):
    got = _js(mod, '''(() => { const t = (k) => `<${k}>`; return [
        crOcWhy(t, { code: 'guest_permission', error: 'VM 101: vm.config is missing', status: 403 }),
        crOcWhy(t, { code: 'guest_permission', error: '', status: 403 }),
        crOcWhy(t, { code: 'constructor', error: 'odd', status: 400 }),
        crOcWhy(t, { code: 'other', error: 'said', status: 409 }),
        crOcWhy(t, { code: 'switched_off', error: 'off', status: 403 }),
        crOcCodeKey('toString'), crOcCodeKey(null), crOcCodeKey('regions_pending_taken')]; })()''')
    assert got[0] == '<ocfs2CodeGuestPermission>: VM 101: vm.config is missing'
    assert got[1] == '<ocfs2CodeGuestPermission>'
    # a code that is no own key of the table, or none of ours, keeps the server's sentence alone
    assert got[2:5] == ['odd', 'said', 'off']
    assert got[5:] == ['', '', 'ocfs2CodeRegionsPendingTaken']
    items = _fn(mod, 'CrOcItems')
    assert ('{crOcCodeKey(i.code) && <span className="cr-strong" data-cr-oc-item-head="">{t(crOcCodeKey(i.code))}</span>}'
            in items)
    assert items.index('crOcCodeKey(i.code) &&') < items.index("String(i.message || i.code || '')")


def test_the_codes_that_had_no_words_are_real_codes_of_the_server(mod):
    table = _js(mod, 'CR_OC_CODES')
    backend = ''
    for root, _dirs, files in os.walk(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'pegaprox')):
        backend += ''.join(open(os.path.join(root, f), encoding='utf-8').read() for f in files if f.endswith('.py'))
    for code in ('guest_permission', 'regions_pending_taken', 'region_files_rewritten'):
        assert code in table, code
        assert f"'{code}'" in backend, code
    en = _blocks()['en']
    for key in table.values():
        assert key.startswith('ocfs2Code') and _value(en, key), key


# --- the guest disk timeouts -------------------------------------------------------------------

ANSWER = {'recommended_s': 180, 'checked': [
    {'vmid': 102, 'node': 'node2', 'name': 'web01', 'os': 'windows', 'disks': [{'dev': 'TimeOutValue', 'seconds': 60, 'kind': 'registry'}],
     'ok': False, 'reason': 'TimeOutValue is 60 s, below 180 s', 'min_s': 60},
    {'vmid': 101, 'node': 'node1', 'name': 'db01', 'os': 'linux',
     'disks': [{'dev': 'sda', 'seconds': 30, 'kind': 'scsi'}, {'dev': 'vda', 'seconds': None, 'kind': 'virtio'}],
     'ok': False, 'reason': '1 of 1 disk(s) give up after 30 s, below 180 s', 'min_s': 30},
    {'vmid': 103, 'node': 'node3', 'name': 'ok01', 'os': 'l26', 'disks': [{'dev': 'sda', 'seconds': 180, 'kind': 'scsi'}], 'ok': True,
     'reason': None, 'min_s': 180},
    {'vmid': 104, 'node': 'node3', 'name': 'bsd', 'os': 'other', 'disks': [], 'ok': False, 'reason': 'not Linux or Windows'},
    {'vmid': 'x', 'node': 'node3', 'os': 'linux', 'disks': [], 'ok': False}],
    'unchecked': [{'vmid': 105, 'code': 'agent_off', 'reason': 'the QEMU guest agent is not enabled in its options'},
                  {'vmid': 107, 'code': 'over_limit', 'reason': 'more than 50 running guests: name it in another call'},
                  {'vmid': 106, 'code': 'over_limit', 'reason': 'more than 50 running guests: name it in another call'},
                  {'vmid': True, 'reason': 'odd'}],
    'unchecked_more': 0, 'domain': 'ppexample012',
    'basis': {'dead_time_s': 60, 'budget_s': 40, 'budget_measured': True, 'stall_s': 100}}


def test_a_check_answer_is_taken_only_whole(mod, ops):
    got = _ops_js(mod, ops, '''[%(a)s, { ...%(a)s, recommended_s: 0 }, { ...%(a)s, recommended_s: '180' }, { ...%(a)s, checked: null },
        { recommended_s: 180, checked: [] }, null].map(crOcsTimeouts)''' % {'a': json.dumps(ANSWER)})
    v = got[0]
    assert v['recommended'] == 180
    assert [g['vmid'] for g in v['checked']] == [101, 102, 103, 104]
    assert [g['os'] for g in v['checked']] == ['linux', 'windows', 'linux', '']
    # a disk without a SCSI timeout says so; a guest without ok is no guest whose timeout is fine
    assert v['checked'][0]['disks'] == [{'dev': 'sda', 'seconds': 30}, {'dev': 'vda', 'seconds': None}]
    assert [g['ok'] for g in v['checked']] == [False, False, True, False]
    assert v['unchecked'] == [{'vmid': 105, 'code': 'agent_off', 'reason': 'the QEMU guest agent is not enabled in its options'},
                              {'vmid': 106, 'code': 'over_limit', 'reason': 'more than 50 running guests: name it in another call'},
                              {'vmid': 107, 'code': 'over_limit', 'reason': 'more than 50 running guests: name it in another call'}]
    assert (v['more'], v['stall'], v['dead'], v['budget']) == (0, 100, 60, 40)
    # a guest the answer does not call fine is not fine
    bare = _ops_js(mod, ops, "crOcsTimeouts({ recommended_s: 180, checked: [{ vmid: 5, os: 'linux', disks: [] }, "
                             "{ vmid: 6, os: 'linux', disks: [], ok: 'yes' }], unchecked: [] }).checked.map(g => g.ok)")
    assert bare == [False, False]
    assert got[1:] == [None, None, None, None, None]
    # the guests one check left over are the next check's (the section asks fifty of them at a time)
    rest = _ops_js(mod, ops, '''[crOcsTimeoutPending([], null, crOcsTimeouts(%s)), crOcsTimeoutPending([1, 2], null, null),
        crOcsTimeoutPending([], null, { unchecked: Array.from({ length: 70 }, (_, i) => ({ vmid: 400 + i, code: 'over_limit' })) }).length]''' % json.dumps(ANSWER))
    assert rest == [[106, 107], [], 70]


def test_the_fix_takes_only_guests_found_short_and_the_password(mod, ops):
    got = _ops_js(mod, ops, '''(() => {
        const v = crOcsTimeouts(%(a)s);
        const fixable = v.checked.filter(crOcsTimeoutFixable);
        const many = Array.from({ length: 60 }, (_, i) => ({ vmid: 200 + i, os: 'linux', ok: false }));
        return { fixable: fixable.map(g => g.vmid),
                 body: [crOcsTimeoutBody('pp1', [102, 101, 101, 103, 104, 999], fixable, 'pw'), crOcsTimeoutBody('pp1', [101], fixable, ''),
                        crOcsTimeoutBody('pp1', [], fixable, 'pw'), crOcsTimeoutBody('', [101], fixable, 'pw'),
                        crOcsTimeoutBody('pp1', [101], [{ vmid: 101, os: 'linux', ok: true }], 'pw')],
                 many: crOcsTimeoutBody('pp1', many.map(g => g.vmid), many, 'pw').guests.length,
                 result: [{ done: [101, '102', 'x', 0], failed: [{ vmid: 104, code: 'no_time', reason: 'agent timed out' }, { vmid: null }],
                            restart_needed: [102], unchanged: 'x' },
                          { job_id: '%(job)s' }, { job_id: 'nope', done: [] }, { done: [] }, null].map(crOcsTimeoutResult),
                 why: [crOcsGuestWhy((k) => `<${k}>`, 'agent_off', 'not enabled'), crOcsGuestWhy((k) => `<${k}>`, 'constructor', 'odd'),
                       crOcsGuestWhy((k) => `<${k}>`, 'not_running', ''), crOcsGuestWhy((k) => `<${k}>`, '', '')] };
    })()''' % {'a': json.dumps(ANSWER), 'job': JOB_ID})
    # read and short, Linux or Windows: 103 is fine, 104 no system the agent can set
    assert got['fixable'] == [101, 102]
    assert got['body'][0] == {'domain': 'pp1', 'guests': [101, 102], 'password': 'pw'}
    assert got['body'][1:] == [None, None, None, None]
    assert got['many'] == 50
    assert got['result'][0] == {'job': '', 'done': [101, 102], 'restart': [102], 'unchanged': [],
                                'failed': [{'vmid': 104, 'code': 'no_time', 'reason': 'agent timed out'}]}
    assert got['result'][1] == {'job': JOB_ID, 'done': [], 'failed': [], 'restart': [], 'unchanged': []}
    assert got['result'][2:] == [None, None, None]
    assert got['why'] == ['<ocfs2GuestCodeAgentOff>: not enabled', 'odd', '<ocfs2GuestCodeNotRunning>', '<ocfs2GuestTimeoutNoReason>']


def test_reading_takes_vm_config_and_setting_the_switch_too(mod, ops):
    def gate(**kw):
        g = {'admin': True, 'live': True, 'write': True, 'domain': True, 'grow': False}
        g.update(kw)
        return g
    both = ['cluster.admin', 'storage.view', 'vm.config', 'vm.console']
    cases = [('admin', [], gate()), ('user', ['cluster.admin', 'storage.view'], gate()),
             ('user', ['cluster.admin', 'storage.view', 'vm.config'], gate()), ('user', both, gate()),
             ('user', both, gate(write=False)), ('admin', [], gate(write=False, live=False)), ('admin', [], gate(admin=False, write=False))]
    got = _ops_js(mod, ops, '%s.map(([r, p, g]) => crOcsCan(g, { role: r, permissions: p }))' % json.dumps(cases))
    # the read takes vm.config; the write as root in the guest a console's worth on top, and the switch
    assert [(c['timeouts'], c['timeoutsFix']) for c in got] == [(True, True), (False, False), (True, False), (True, True), (True, False),
                                                                (False, False), (False, False)]


def _timeouts(core, ops, scenario):
    pure = ops[ops.index('        const CR_OCS_TARGETS'):ops.index('        // --- the parts')]
    logic = _logic(ops, 'CrOcGuestTimeouts', '\n            if (d.managed !== true || !full || !can.timeouts) return null;',
                   ['check', 'sel', 'body', 'read', 'fix', 'flip', 'result', 'why', 'setPassword', 'fixable', 'can', 'busy'])
    return _run(HOOKS + _head(core) + pure + logic + """
const d = { domain: 'pp1', managed: true };
const GATE = { admin: true, live: true, write: true, domain: true };
let told = 0;
const P = (gate) => ({ clusterId: 'c1', d, gate: gate || GATE, full: true, onChanged: () => { told += 1; } });
const ANSWER = %s;
const posts = () => asked.filter(a => a.method === 'POST').map(a => [a.url, a.body]);
async function scenario() {
%s
}""" % (json.dumps(ANSWER), scenario))


def test_the_timeouts_are_read_on_a_click_and_set_with_the_password(mod, ops):
    got = _timeouts(mod, ops, """
    let v = render(CrOcGuestTimeouts, P());
    // nothing is read when the section renders
    const before = asked.length;
    v.read();
    v = render(CrOcGuestTimeouts, P());
    const loading = v.check.state;
    await answer('/guest-timeouts', 200, ANSWER);
    v = render(CrOcGuestTimeouts, P());
    const url = asked[0].url;
    const picked = v.sel.slice();
    const nopw = v.body;
    v.fix();
    await settle();
    const early = posts().length;
    v.flip(102, false);
    v.setPassword('secret');
    v = render(CrOcGuestTimeouts, P());
    const body = v.body;
    const sending = v.fix();
    await settle();
    await answer('/guest-timeouts', 200, { done: [101], failed: [] });
    await sending;
    v = render(CrOcGuestTimeouts, P());
    const result = v.result;
    // the guests the check left over are read on their own
    v.read([106, 107]);
    await answer('/guest-timeouts', 200, ANSWER);
    return { before, loading, url, picked, nopw, early, body, posts: posts(), result, told,
             rest: asked.filter(a => a.method === 'GET').map(a => a.url)[1] };
""")
    assert got['before'] == 0 and got['loading'] == 'loading'
    assert got['url'] == '/api/clusters/c1/ocfs2/guest-timeouts?domain=pp1'
    # the guests found short come picked; nothing goes out without the password
    assert got['picked'] == [101, 102] and got['nopw'] is None and got['early'] == 0
    assert got['body'] == {'domain': 'pp1', 'guests': [101], 'password': 'secret'}
    assert got['posts'] == [['/api/clusters/c1/ocfs2/guest-timeouts', {'domain': 'pp1', 'guests': [101], 'password': 'secret'}]]
    assert got['result'] == {'job': '', 'done': [101], 'failed': [], 'restart': [], 'unchanged': []} and got['told'] == 1
    assert got['rest'] == '/api/clusters/c1/ocfs2/guest-timeouts?domain=pp1&guests=106,107'


def test_a_check_that_says_too_little_or_a_fix_without_the_right_sends_nothing(mod, ops):
    got = _timeouts(mod, ops, """
    let v = render(CrOcGuestTimeouts, P());
    v.read();
    await answer('/guest-timeouts', 200, { recommended_s: 180, checked: [] });
    v = render(CrOcGuestTimeouts, P());
    const short = [v.check.state, v.check.why, v.fixable.length];
    v.read();
    await answer('/guest-timeouts', 403, { error: 'VM 101: no vm.config', code: 'guest_permission' });
    v = render(CrOcGuestTimeouts, P());
    const refused = [v.check.state, v.check.why];
    // with the switch off the section still reads, but the fix sends nothing
    const OFF = { admin: true, live: true, write: false, domain: false };
    v = render(CrOcGuestTimeouts, P(OFF));
    v.read();
    await answer('/guest-timeouts', 200, ANSWER);
    v = render(CrOcGuestTimeouts, P(OFF));
    v.setPassword('pw');
    v = render(CrOcGuestTimeouts, P(OFF));
    const off = [v.can.timeouts, v.can.timeoutsFix, !!v.body];
    v.fix();
    await settle();
    const offPosts = posts().length;
    // a fix the server answers with less than both lists is no result
    v = render(CrOcGuestTimeouts, P());
    v.setPassword('pw');
    v = render(CrOcGuestTimeouts, P());
    const sending = v.fix();
    await settle();
    await answer('/guest-timeouts', 200, { done: [101] });
    await sending;
    v = render(CrOcGuestTimeouts, P());
    return { short, refused, off, offPosts, posts: posts().length, after: [v.result, v.why], told };
""")
    assert got['short'] == ['error', 'ocfs2AnswerIncomplete', 0]
    assert got['refused'] == ['error', 'ocfs2CodeGuestPermission: VM 101: no vm.config']
    assert got['off'] == [True, False, True] and got['offPosts'] == 0
    assert got['posts'] == 1
    assert got['after'] == [None, 'ocfs2AnswerIncomplete'] and got['told'] == 0


def test_the_section_reads_only_on_a_click_and_shows_only_where_it_may(mod, ops):
    sec = _fn(ops, 'CrOcGuestTimeouts')
    # one read and one write, both from a click; no effect asks the guests
    assert sec.count('crOcCall(') == 2 and 'useEffect(() => { read' not in sec and 'useEffect(read' not in sec
    assert "`${crOcBase(clusterId)}/guest-timeouts?domain=${encodeURIComponent(d.domain)}${only}`" in sec
    assert "const asked = Array.isArray(rest) && rest.length ? rest.slice(0, CR_OCS_TIMEOUT_MAX) : null;" in sec
    assert "const only = asked ? `&guests=${asked.join(',')}` : '';" in sec
    assert "crOcCall(getAuthHeaders, 'POST', `${crOcBase(clusterId)}/guest-timeouts`, body, CR_OC_LIVE_MS)" in sec
    assert 'if (busy || !body || !can.timeoutsFix || check.state !== \'ok\') return;' in sec
    assert 'if (d.managed !== true || !full || !can.timeouts) return null;' in sec
    assert 'const CR_OCS_TIMEOUT_MAX = 50;' in ops
    # mounted for a domain PegaProx manages, through crOcPart
    dom = _fn(mod, 'CrOcDomain')
    assert "const Timeouts = mine ? crOcPart('CrOcGuestTimeouts') : null;" in dom
    assert '{Timeouts && <Timeouts {...part} />}' in dom
    assert 'function CrOcGuestTimeouts({ clusterId, d, gate, full, onChanged })' in ops


def test_every_new_word_is_english_once_before_the_tail_without_a_dash(mod, ops):
    en = _blocks()['en']
    tail = en.index(TAIL)
    keys = set(re.findall(r"'(ocfs2(?:Dead|Plan|Journal|Stall|Subclusters|GuestTimeout|GuestOs|GuestCol|GuestDisks|Code)[A-Za-z0-9]*)'",
                          mod + ops))
    assert len(keys) > 45
    for key in keys:
        found = list(re.finditer(rf"^ {{16}}{key}: '((?:[^'\\]|\\.)*)',$", en, re.M))
        assert len(found) == 1 and found[0].start() < tail, key
        assert '\u2014' not in found[0].group(1) and '\u2013' not in found[0].group(1), key
    icons = set(re.findall(r'^            ([A-Z][A-Za-z0-9]*):', _read('web', 'src', 'icons.js'), re.M))
    assert set(re.findall(r'Icons\.([A-Z][A-Za-z0-9]*)', _fn(ops, 'CrOcGuestTimeouts'))) <= icons


# --- runtime -----------------------------------------------------------------------------------

def test_runtime_the_wizard_plans_the_growth_and_the_fast_dead_time(open_app):
    # the datastore LUN and the two heartbeat LUNs the wizard ticks, then the word for the fast dead time
    plan = _plan('domain-create', confirm={'password': True, 'type_text': DOM_TYPED[:3] + ['dead time 30 s']},
                 facts={'cluster_name': 'ppexample012', 'threshold': 16, 'dead_time_s': 30, 'budget_s': 22, 'plan_nodes': 8,
                        'dead_time': {'mode': 'fast', 'threshold': 16, 'seconds': 30, 'fast_allowed': True, 'fast_ack': True,
                                      'fast_why': 'measured', 'budget_s': 22, 'fast_seconds': 30, 'standard_seconds': 60},
                        'numbers': {'node1': 1, 'node2': 2, 'node3': 3}})
    app = open_app(extra=_reads(_status([]), {
        ('GET', f'{OC}/preflight'): (200, PREFLIGHT), ('GET', f'{OC}/luns'): (200, LUNS), ('GET', f'{OC}/plan'): (200, plan),
        ('POST', f'{OC}/domain'): (202, {'success': True, 'job_id': JOB_ID, 'job': _job('running', 0)}),
        ('GET', f'{OC}/jobs/{JOB_ID}'): (200, _job('running', 1))}))
    page = _open_ocfs2(app)
    page.locator('[data-cr-oc-wizard-open]').click()
    wiz = page.locator('[data-cr-upd-dialog="oc-wizard"]')
    for n in ('node1', 'node2', 'node3'):
        wiz.locator(f'[data-cr-oc-node="{n}"] input').check()
    wiz.locator('[data-cr-oc-preflight]').click()
    wiz.locator('[data-cr-oc-packages] input').check()
    wiz.locator('[data-cr-oc-next="pre"]').click()
    wiz.locator(f'[data-cr-oc-pick="{DATA}"]').check()
    wiz.locator(f'[data-cr-oc-array-input="{DATA}"]').fill('array-c')
    wiz.locator('[data-cr-oc-next="lun"]').click()
    plan_nodes = wiz.locator('[data-cr-oc-field="plan_nodes"]')
    plan_nodes.wait_for(timeout=8000)
    assert (plan_nodes.input_value(), wiz.locator('[data-cr-oc-field="slots"]').input_value()) == ('3', '11')
    assert wiz.locator('[data-cr-oc-journal="fits"]').count() == 1
    assert wiz.locator('[data-cr-oc-stall]').count() == 1
    # 32 nodes want 40 slots: their journals do not fit the 100 GiB LUN
    plan_nodes.fill('32')
    assert wiz.locator('[data-cr-oc-field="slots"]').input_value() == '40'
    wiz.locator('[data-cr-oc-journal="small"]').wait_for(timeout=5000)
    plan_nodes.fill('8')
    assert wiz.locator('[data-cr-oc-field="slots"]').input_value() == '16'
    wiz.locator('[data-cr-oc-field="storeid"]').fill('san-ds1')
    wiz.locator('[data-cr-oc-next="options"]').click()
    wiz.locator('[data-cr-oc-field="name"]').fill('SAN one')
    for w in HB[:2]:
        wiz.locator(f'[data-cr-oc-array-input="{w}"]').fill('array-a')
    assert wiz.locator('[data-cr-oc-dead="standard"] input').is_checked()
    wiz.locator('[data-cr-oc-dead="fast"] input').check()
    wiz.locator('[data-cr-oc-check]').click()
    facts = wiz.locator('[data-cr-nc-kv="oc-facts-domain-create"]')
    facts.wait_for(timeout=8000)
    assert 'every node told the timeout of every path' in facts.inner_text()
    wiz.locator('[data-cr-oc-next="domain"]').click()
    # no node named for a check right after setup: the word that it waits
    wiz.locator('[data-cr-oc-kq-ack] input').check()
    wiz.locator('[data-cr-oc-next="kernel"]').click()
    start = wiz.locator('[data-cr-oc-start="domain-create"]')
    start.wait_for(timeout=8000)
    plan_url = [u for u in app.server.urls if '/plan' in u][-1]
    assert 'plan_nodes=8' in plan_url and 'slots=16' in plan_url and 'dead_time=fast' in plan_url
    # the LUNs and then the word for the fast dead time
    assert wiz.locator('[data-cr-oc-typed-input]').count() == len(DOM_TYPED[:3]) + 1
    for i, w in enumerate(DOM_TYPED[:3]):
        wiz.locator(f'[data-cr-oc-typed-input="{i}"]').fill(w)
    wiz.locator('[data-cr-oc-password-input]').fill('secret')
    assert start.is_disabled()
    assert wiz.locator('[data-cr-oc-typed="3"]').inner_text().strip().endswith('type: dead time 30 s')
    wiz.locator('[data-cr-oc-typed-input="3"]').fill('dead time 30 s')
    start.click()
    wiz.locator(f'[data-cr-oc-job-id="{JOB_ID}"]').wait_for(timeout=8000)
    body = app.server.bodies[f'{OC}/domain'][-1]
    assert (body['plan_nodes'], body['slots'], body['dead_time']) == (8, 16, 'fast')
    assert body['typed'] == DOM_TYPED[:3] + ['dead time 30 s']
    assert not app.errors, app.errors


def test_runtime_the_domain_shows_its_dead_time_and_sets_guest_timeouts(open_app):
    dead = {'mode': 'standard', 'threshold': 31, 'seconds': 60, 'fast_allowed': False, 'fast_why': 'not_spread', 'fast_ack': False,
            'budget_s': 40, 'fast_seconds': 24, 'standard_seconds': 60}
    ds = dict(_domain()['datastores'][0], options={'preallocation': 'off', 'guest_trim': False, 'space_reclaim': 'daily',
                                                    'fill_limit': 90, 'subclusters': False})
    other = dict(ds, storeid='san-ds2', storages=['san-ds2'], options=dict(ds['options'], subclusters=True))
    app = open_app(extra=_reads(_status([_domain(dead_time=dead, datastores=[ds, other])]), {
        ('GET', f'{OC}/guest-timeouts'): (200, ANSWER),
        ('POST', f'{OC}/guest-timeouts'): (200, {'domain': 'ppexample012', 'recommended_s': 180, 'done': [101], 'restart_needed': [],
                                                  'unchanged': [], 'failed': [{'vmid': 102, 'code': 'no_time', 'reason': 'no answer in time'}]}),
        ('PUT', f'{OC}/datastores/san-ds1/options'): (200, {'success': True, 'datastore': {}}),
        ('GET', f'{OC}/plan'): (200, _plan('dead-time', ok=False, refusals=[{
            'code': 'window_guests_running', 'severity': 'refusal', 'node': None,
            'message': "Guest(s) 101 with a disk on the domain's datastores do not stand stopped: shut them down first."}],
            facts={'mode_before': 'standard', 'dead_time_s_before': 60, 'threshold_before': 31, 'threshold': 13,
                   'dead_time': dict(dead, mode='fast', threshold=13, seconds=24, fast_allowed=True, fast_why='spread')}))}))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    dom.locator('[data-cr-oc-ds="san-ds2"]').wait_for(timeout=8000)
    row = dom.locator('[data-cr-oc-dead-time="standard"]')
    # a datastore whose new disks get subclusters says so in its row
    assert dom.locator('[data-cr-oc-ds="san-ds2"] [data-cr-oc-badge="subclusters"]').count() == 1
    assert dom.locator('[data-cr-oc-ds="san-ds1"] [data-cr-oc-badge="subclusters"]').count() == 0
    _tab(dom, 'heartbeat')
    assert '60 s' in row.inner_text() and '31' in row.inner_text() and '40 s' in row.inner_text()
    assert dom.locator('[data-cr-oc-dead-fast="0"]').inner_text().startswith('not possible: an array carries half or more')
    # the guests are asked on a click only
    _tab(dom, 'guests')
    sec = dom.locator('[data-cr-oc-timeouts="ppexample012"]')
    sec.wait_for(timeout=5000)
    page.wait_for_timeout(800)
    assert not [p for m, p in app.server.calls if p.endswith('/guest-timeouts')]
    sec.locator('[data-cr-oc-timeouts-check]').click()
    sec.locator('[data-cr-oc-timeouts-read="180"]').wait_for(timeout=8000)
    assert 'up to 100 s' in sec.locator('[data-cr-oc-timeouts-read]').inner_text()
    assert sec.locator('[data-cr-oc-timeouts-rest="2"]').count() == 1
    assert [u for u in app.server.urls if '/guest-timeouts' in u][-1].endswith('/guest-timeouts?domain=ppexample012')
    assert sec.locator('[data-cr-oc-timeout]').evaluate_all('xs => xs.map(x => [x.dataset.crOcTimeout, x.dataset.crOcTimeoutOk])') == \
        [['101', '0'], ['102', '0'], ['103', '1'], ['104', '0']]
    assert sec.locator('[data-cr-oc-timeout-pick]').evaluate_all('xs => xs.map(x => [x.dataset.crOcTimeoutPick, x.checked])') == \
        [['101', True], ['102', True]]
    assert 'no SCSI timeout' in sec.locator('[data-cr-oc-timeout="101"]').inner_text()
    assert sec.locator('[data-cr-oc-timeout-unchecked="105"]').inner_text().endswith(
        'Guest agent off: the QEMU guest agent is not enabled in its options')
    # the fix asks for the password in its dialog, which closes once the result is in
    sec.locator('[data-cr-oc-timeouts-open]').click()
    td = page.locator('[data-cr-upd-dialog="oc-timeouts-set"]')
    go = td.locator('[data-cr-oc-timeouts-go]')
    assert go.is_disabled()
    td.locator('[data-cr-oc-timeouts-password]').fill('secret')
    go.click()
    sec.locator('[data-cr-oc-timeouts-result]').wait_for(timeout=8000)
    td.wait_for(state='detached', timeout=5000)
    assert app.server.bodies[f'{OC}/guest-timeouts'][-1] == {'domain': 'ppexample012', 'guests': [101, 102], 'password': 'secret'}
    assert sec.locator('[data-cr-oc-timeout-failed="102"]').inner_text().endswith('No answer in time: no answer in time')
    # another dead time goes through its plan
    _tab(dom, 'heartbeat')
    dom.locator('[data-cr-oc-dead-change="ppexample012"]').click()
    dd = page.locator('[data-cr-upd-dialog="oc-dead-time"]')
    dd.locator('[data-cr-oc-plan="dead-time"]').wait_for(timeout=8000)
    assert [u for u in app.server.urls if '/plan' in u][-1].endswith('/plan?op=dead-time&dead_time=fast')
    refusal = dd.locator('[data-cr-oc-items="refusals"]').inner_text()
    assert 'Guests still run on the datastores' in refusal and 'shut them down first' in refusal
    facts = dd.locator('[data-cr-nc-kv="oc-facts-dead-time"]').inner_text()
    assert 'Standard (default), 60 s (heartbeat threshold 31)' in facts and 'Fast, 24 s (heartbeat threshold 13)' in facts
    assert dd.locator('[data-cr-oc-start="dead-time"]').is_disabled()
    dd.locator('[data-cr-oc-dialog-close="dead-time"]').click()
    dd.wait_for(state='detached', timeout=5000)
    # the options of a datastore give new disks subclusters. The menu closes on a scroll, so the
    # page is made tall enough that its entries need none
    page.set_viewport_size({'width': 1400, 'height': 3000})
    _tab(dom, 'datastores')
    dom.locator('[data-cr-oc-ds="san-ds1"]').scroll_into_view_if_needed()
    _menu(page, dom, 'san-ds1', 'options')
    dlg = page.locator('[data-cr-upd-dialog="oc-ds-options"]')
    dlg.locator('[data-cr-oc-field="subclusters"] input').check()
    dlg.locator('[data-cr-oc-ds-options-save]').click()
    dlg.wait_for(state='detached', timeout=8000)
    assert app.server.bodies[f'{OC}/datastores/san-ds1/options'][-1] == {'subclusters': True}
    assert not app.errors, app.errors


def test_only_the_latest_check_lands_and_at_most_fifty_guests_are_picked(mod, ops):
    many = dict(ANSWER, recommended_s=240,
                checked=[{'vmid': 300 + i, 'node': 'node1', 'os': 'linux', 'disks': [{'dev': 'sda', 'seconds': 30}], 'ok': False}
                         for i in range(60)])
    got = _timeouts(mod, ops, """
    const MANY = %s;
    let v = render(CrOcGuestTimeouts, P());
    v.read();
    v = render(CrOcGuestTimeouts, P());
    v.read();
    // the second check answers first; the first one's late answer is not taken over it
    asked[1].done({ ok: true, status: 200, json: async () => MANY });
    await settle();
    asked[0].done({ ok: true, status: 200, json: async () => ANSWER });
    await settle();
    v = render(CrOcGuestTimeouts, P());
    const kept = [v.check.body.recommended, v.sel.length];
    // past fifty nothing more is ticked; one unticked makes room for another
    v.flip(358, true);
    v = render(CrOcGuestTimeouts, P());
    const full = v.sel.includes(358);
    v.flip(300, false);
    v.flip(359, true);
    v.flip(358, true);
    v = render(CrOcGuestTimeouts, P());
    return { kept, full, after: v.sel.length, has: [v.sel.includes(359), v.sel.includes(358), v.sel.includes(300)] };
""" % json.dumps(many))
    assert got['kept'] == [240, 50] and got['full'] is False
    assert got['after'] == 50 and got['has'] == [True, False, False]
