"""What the OCFS2 panel (web/src/cr_ocfs2.js) keeps on screen when answers and edits cross.

The domain options save only the flag the admin changed and show every other flag as the
latest status read has it, also right after a save. A LUN pick only counts while the last LUN
read offers it; the wizard starts with two small free LUNs ticked for the heartbeat beside the
datastore LUN, never the datastore LUN itself, and a domain on one region waits for the admin's
word and a check that carries it; the acknowledgement of the placement names both arrays where
the last check left half of the regions on each of two. An answer for the nodes picked before
never lands under the nodes picked now. A response body that stalls
until the request timer aborts it is a timeout. A node whose mounts the look did not read is
not shown as "not mounted". The panel needs storage.view, the route of the status, even for an
account with cluster.admin, and with cluster.admin it reads the job list on its timer, so an
aio fix another admin started shows. A job that ended has the storage list around the panel
read again, once per job, also a job another session started that the job list saw running,
or that started and ended between two reads of it, whether the dialog or the job list sees the
end first; an aio fix adds no storage, so its end reads only the status again. That list offers
no plain Delete for a datastore of a managed domain, nor for a directory storage while the status
of the cluster shown is unread, and an answer older than the one it shows never lands. The aio
labels name threads wherever they name native.

The logic of the components is run in node over a few stand-in hooks; the JSX after it is
cut off, so only node is needed. LW Nov 2026
"""
import json
import os
import re
import shutil
import subprocess
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LANGS = ('de', 'en', 'zh', 'pl', 'fr', 'es', 'pt', 'ko', 'it', 'ru')
TAIL = '// LW Oct 2026 (#625) - the banners of a group that fails over automatically'


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


@pytest.fixture(scope='module')
def mod():
    return _read('web', 'src', 'cr_ocfs2.js')


def _fn(src, name):
    """The text of one top-level function of the module, up to the next one."""
    start = re.search(rf'\n        (?:async )?function {name}\(', src).start()
    nxt = re.search(r'\n        (?:async )?function |\n        const [A-Z_]+ = ', src[start + 10:])
    return src[start:start + 10 + nxt.start()] if nxt else src[start:]


def _logic(src, name, cut, names):
    """A component up to `cut` (where its JSX starts), returning `names` instead."""
    text = _fn(src, name)
    return text[:text.index(cut)] + '\n            return { %s };\n        }\n' % ', '.join(names)


def _head(src):
    return src[src.index('        const CR_OC_POLL'):src.index('        // --- the parts')]


def _store_ok(src):
    start = src.index('        const crOcStoreOk = ')
    return src[start:src.index('\n        };\n', start) + 12]


HOOKS = r"""
const API_URL = '/api';
// the hooks of one component, run again by render()
const H = { state: [], refs: [], effects: [], queue: [], i: 0, r: 0, e: 0 };
function useState(init) {
    const k = H.i++;
    if (!(k in H.state)) H.state[k] = typeof init === 'function' ? init() : init;
    return [H.state[k], (v) => { H.state[k] = typeof v === 'function' ? v(H.state[k]) : v; }];
}
function useRef(init) { const k = H.r++; if (!(k in H.refs)) H.refs[k] = { current: init }; return H.refs[k]; }
function useMemo(fn) { return fn(); }
function useEffect(fn, deps) {
    const k = H.e++;
    const prev = H.effects[k];
    if (prev && deps && prev.deps && deps.length === prev.deps.length && deps.every((x, n) => Object.is(x, prev.deps[n]))) return;
    const slot = { deps, cleanup: prev && prev.cleanup };
    H.effects[k] = slot;
    H.queue.push(() => { if (slot.cleanup) slot.cleanup(); slot.cleanup = fn(); });
}
// a component renders again after its effects set state: twice is what React ends up showing
function render(component, props) {
    let out;
    for (let n = 0; n < 2; n++) {
        H.i = H.r = H.e = 0;
        out = component(props);
        H.queue.splice(0).forEach(f => f());
    }
    return out;
}
const AUTH = { getAuthHeaders: () => ({}), user: { role: 'admin', permissions: [] }, haReadOnly: false };
const useAuth = () => AUTH;
const useTranslation = () => ({ t: (k) => k });
const crCompare = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const crFill = (s) => s;
// every request waits until the scenario answers it; the panel's timer is kept, not armed
const asked = [], ticks = [];
const realSetTimeout = setTimeout;
globalThis.setTimeout = (fn, ms) => (fn && fn.name === 'tick' ? (ticks.push(fn), 0) : realSetTimeout(fn, ms));
globalThis.fetch = (url, opts) => new Promise(done => asked.push({ url, method: (opts && opts.method) || 'GET',
    body: opts && opts.body ? JSON.parse(opts.body) : undefined, done }));
const settle = async () => { for (let n = 0; n < 10; n++) await new Promise(r => setImmediate(r)); };
const answer = async (part, status, body) => {
    const a = asked.find(x => !x.answered && x.url.includes(part));
    if (!a) throw new Error('nothing asked for ' + part + ': ' + asked.map(x => x.url).join(' '));
    a.answered = true;
    a.done({ ok: status >= 200 && status < 300, status, json: async () => body });
    await settle();
};
const urls = (part) => asked.filter(x => x.url.includes(part)).length;
"""


def _run(code):
    if not shutil.which('node'):
        pytest.skip('needs node')
    # a file rather than node -e: the module parts of a scenario come close to the 128 KiB one
    # argument may hold on Linux
    with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False, encoding='utf-8') as f:
        f.write(code + """
(async () => { const out = await scenario(); process.stdout.write(JSON.stringify(out)); process.exit(0); })()
    .catch(e => { console.error(e && e.stack || e); process.exit(1); });
""")
    try:
        run = subprocess.run(['node', f.name], capture_output=True, text=True, timeout=60)
    finally:
        os.unlink(f.name)
    assert run.returncode == 0, run.stderr[-3000:]
    return json.loads(run.stdout)


def wwid(n):
    return f'36001405c0ffee{n:019x}'


HB = [wwid(0xa1), wwid(0xa2), wwid(0xa3)]
DATA = wwid(0xd1)
OTHER = wwid(0xd2)
DIGEST = 'ab' * 32


def _lun(w, eligible=True):
    return {'wwid': w, 'size_bytes': 1024 ** 3, 'vendor': 'EXAMPLE', 'model': 'VDISK', 'eligible': eligible,
            'refusals': [] if eligible else [{'code': 'lun_is_lvm_pv', 'severity': 'refusal', 'message': 'no', 'node': 'node1'}],
            'nodes': {n: {'present': True, 'active_paths': 2, 'total_paths': 2} for n in ('node1', 'node2', 'node3')}}


# --- the domain options --------------------------------------------------------------------

def _options(mod, scenario):
    logic = _logic(mod, 'CrOcOptions', '\n            const box = (', ['draft', 'changed', 'flip', 'save'])
    return _run(HOOKS + _head(mod) + logic + """
const dom = (aio, ha) => ({ domain: 'pp1', options: { aio_autofix: aio, ha_maintenance: ha, ha_expected: true, pause_on_error: false } });
const P = (d) => ({ clusterId: 'c1', d, canWrite: true, onJob: null, onChanged: () => {} });
async function scenario() {
%s
}""" % scenario)


def test_a_save_sends_only_the_flag_changed_here_and_shows_the_others_as_stored(mod):
    got = _options(mod, """
    let v = render(CrOcOptions, P(dom(true, true)));
    v.flip('aio_autofix', false);
    v = render(CrOcOptions, P(dom(true, true)));
    // another admin turns HA maintenance off meanwhile; the next status read says so
    v = render(CrOcOptions, P(dom(true, false)));
    const shown = { ...v.draft }, changed = v.changed;
    v.save();
    await settle();
    const put = asked.filter(a => a.method === 'PUT');
    return { shown, changed, sent: put.map(a => a.body), url: put.map(a => a.url) };
""")
    assert got['shown'] == {'aio_autofix': False, 'ha_maintenance': False, 'ha_expected': True, 'pause_on_error': False}
    assert got['changed'] is True
    # the other admin's change stays: the flag nobody touched here does not go out
    assert got['sent'] == [{'aio_autofix': False}]
    assert got['url'] == ['/api/clusters/c1/ocfs2/domain/options']


def test_after_a_save_the_boxes_show_the_latest_status_read(mod):
    got = _options(mod, """
    let v = render(CrOcOptions, P(dom(true, true)));
    v.flip('aio_autofix', false);
    v = render(CrOcOptions, P(dom(true, true)));
    const saving = v.save();
    await settle();
    // the status read that brings the new value comes in before the answer to the PUT
    v = render(CrOcOptions, P(dom(false, true)));
    await answer('/domain/options', 200, { success: true, domain: {} });
    await saving;
    v = render(CrOcOptions, P(dom(false, true)));
    const after = { draft: { ...v.draft }, changed: v.changed };
    // nothing of the saved edit is left behind: another admin turning it back shows as such
    v = render(CrOcOptions, P(dom(true, true)));
    const later = { draft: { ...v.draft }, changed: v.changed };
    v = render(CrOcOptions, P(dom(false, true)));
    // a failed save keeps the edit for another try
    v.flip('ha_maintenance', false);
    v = render(CrOcOptions, P(dom(false, true)));
    const again = v.save();
    await settle();
    await answer('/domain/options', 409, { error: 'held' });
    await again;
    v = render(CrOcOptions, P(dom(false, true)));
    return { after, later, failed: { draft: { ...v.draft }, changed: v.changed } };
""")
    flags = {'ha_expected': True, 'pause_on_error': False}
    assert got['after'] == {'draft': {'aio_autofix': False, 'ha_maintenance': True, **flags}, 'changed': False}
    assert got['later'] == {'draft': {'aio_autofix': True, 'ha_maintenance': True, **flags}, 'changed': False}
    assert got['failed'] == {'draft': {'aio_autofix': False, 'ha_maintenance': False, **flags}, 'changed': True}


def test_the_options_body_takes_only_flags_that_were_changed(mod):
    got = _run(HOOKS + _head(mod) + """
async function scenario() {
    const stored = { aio_autofix: true, ha_maintenance: false, ha_expected: true, pause_on_error: false };
    return [crOcOptionsBody({}, stored), crOcOptionsBody({ aio_autofix: false }, stored),
            crOcOptionsBody({ aio_autofix: true }, stored), crOcOptionsBody({ ha_maintenance: 'yes' }, stored),
            crOcOptionsBody({ aio_autofix: false, ha_maintenance: true }, stored),
            crOcOptionsBody({ ha_expected: false, pause_on_error: true, other: true }, stored)];
}""")
    assert got == [{}, {'aio_autofix': False}, {}, {}, {'aio_autofix': False, 'ha_maintenance': True},
                   {'ha_expected': False, 'pause_on_error': True}]


# --- the LUN picks -------------------------------------------------------------------------

def test_an_answer_for_the_nodes_picked_before_never_lands_under_the_nodes_picked_now(mod):
    got = _run(HOOKS + _head(mod) + _fn(mod, 'useCrOcLuns') + """
const Luns = (p) => useCrOcLuns('c1', p.nodes);
async function scenario() {
    let l = render(Luns, { nodes: ['node1', 'node2', 'node3'] });
    l.read();
    // Back, another node picked, the Domain step again: a second read while the first runs
    l = render(Luns, { nodes: ['node1', 'node2', 'node4'] });
    l.read();
    await answer('nodes=node1,node2,node4', 200, { luns: [%s] });
    await answer('nodes=node1,node2,node3', 200, { luns: [%s] });
    l = render(Luns, { nodes: ['node1', 'node2', 'node4'] });
    return { state: l.luns.state, key: l.luns.key, rows: l.luns.rows.map(r => r.wwid), fresh: l.fresh };
}""" % (json.dumps(_lun(OTHER)), json.dumps(_lun(DATA))))
    assert got == {'state': 'ok', 'key': 'node1,node2,node4', 'rows': [OTHER], 'fresh': True}


def _wizard(mod, scenario, luns, more=()):
    logic = _logic(mod, 'CrOcWizard', '\n            return (',
                   ['step', 'next', 'lun', 'hb', 'few', 'checkKey', 'set', 'setLunArray', 'setStep', 'setPick', 'setName', 'setSingle',
                    'setAck', 'toggleHb', 'labelHb', 'pickLun', 'runPre', 'runCheck', 'go', *more])
    plan = {'op': 'domain-create', 'ok': True, 'digest': DIGEST, 'refusals': [], 'warnings': [], 'infos': [], 'steps': [],
            'facts': {}, 'confirm': {'password': True, 'type_text': []}}
    return _run(HOOKS + _head(mod) + _fn(mod, 'useCrOcLuns') + _store_ok(mod) + "const CR_OC_WIZARD = [];\n" + logic + """
const P = { clusterId: 'c1', onClose: () => {}, onChanged: () => {} };
const HB = %s, DATA = %s, OTHER = %s, LUNS = %s, PLAN = %s;
let w;
const again = () => { w = render(CrOcWizard, P); };
// the nodes picked and checked, the LUN step opened: its one read of the LUNs answered
async function toLuns() {
    again();
    await answer('/clusters/c1/nodes', 200, ['node1', 'node2', 'node3'].map(node => ({ node, status: 'online' })));
    again();
    ['node1', 'node2', 'node3'].forEach(n => w.setPick(list => [...list, n]));
    again();
    w.runPre();
    await answer('/preflight', 200, { ok: true, items: [] });
    again();
    w.go('lun');
    again();
    await answer('/luns', 200, { luns: LUNS });
    again();
}
async function check() {
    w.runCheck();
    await answer('/plan', 200, PLAN);
    again();
}
async function scenario() {
%s
}""" % (json.dumps(HB), json.dumps(DATA), json.dumps(OTHER), json.dumps(luns), json.dumps(plan), scenario))


def _big(w):
    return dict(_lun(w), size_bytes=100 * 1024 ** 3)


def test_the_wizard_starts_with_two_small_heartbeat_luns_beside_the_datastore_lun(mod):
    got = _wizard(mod, """
    await toLuns();
    w.pickLun(DATA);
    again();
    // PegaProx could not tell the array of the LUN: Next waits for a name
    const unnamed = w.next;
    w.setLunArray('array-c');
    again();
    const named = w.next;
    w.go('options');
    again();
    w.set('storeid', 'san-ds1');
    again();
    const options = w.next;
    w.go('domain');
    again();
    // the two smallest free LUNs up to 16 GiB, never the datastore LUN or a big one
    const ticked = w.hb.map(h => h.wwid);
    const before = w.next;
    w.hb.forEach(h => w.labelHb(h.wwid, 'array-a'));
    w.setName('SAN one');
    again();
    await check();
    const checked = w.next;
    return { unnamed, named, options, ticked, before, checked, few: w.few };
""", [_lun(HB[2]), _big(OTHER), _big(DATA), _lun(HB[0]), _lun(HB[1])])
    assert not got['unnamed'] and got['named'] == 'options' and got['options'] == 'domain'
    assert got['ticked'] == HB[:2]
    assert not got['before'] and got['checked'] == 'kernel' and got['few'] is False


def test_one_region_needs_the_admins_word_and_a_new_check(mod):
    got = _wizard(mod, """
    await toLuns();
    w.pickLun(DATA);
    w.setLunArray('array-c');
    again();
    w.go('options');
    again();
    w.set('storeid', 'san-ds1');
    again();
    w.go('domain');
    again();
    // nothing small is free: no heartbeat LUN comes ticked, and one region is all there is
    const ticked = w.hb.length;
    w.setName('SAN one');
    again();
    await check();
    const without = [w.few, w.next];
    w.setSingle(true);
    again();
    // the word is part of the plan: it is asked again with it
    const stale = w.next;
    const key = JSON.parse(w.checkKey);
    await check();
    const acked = w.next;
    // a heartbeat LUN ticked after all: two LUNs still make one region
    w.toggleHb(OTHER, true);
    w.labelHb(OTHER, 'array-b');
    again();
    await check();
    const two = [w.few, w.next, JSON.parse(w.checkKey).single_region_ack];
    return { ticked, without, stale, key, acked, two };
""", [_big(OTHER), _big(DATA)])
    assert got['ticked'] == 0
    assert got['without'] == [True, False]
    assert not got['stale'] and got['key']['single_region_ack'] == 1 and got['acked'] == 'kernel'
    assert got['two'] == [True, 'kernel', 1]


def test_the_acknowledgement_of_the_wizard_names_both_arrays_of_an_even_split(mod):
    arrays = {'array-a': {'label': 'SAN A', 'source': 'admin', 'evidence': []},
              'array-b': {'label': 'SAN B', 'source': 'admin', 'evidence': []}}

    def regions(halves, **kw):
        return dict({'verdict_after': 'half_on', 'half_on_array': halves[0] if halves else '', 'half_on_arrays': halves,
                     'primary_array': '', 'arrays': arrays, 'ack_needed': True}, **kw)
    checks = [regions(['array-a', 'array-b']), regions(['array-a']),
              # a server without the list names the one array; nothing at half names the primary one
              {k: v for k, v in regions(['array-b']).items() if k != 'half_on_arrays'},
              regions([], verdict_after='spread', primary_array='array-b', ack_needed=False)]
    got = _wizard(mod, """
    await toLuns();
    w.pickLun(DATA);
    w.setLunArray('array-a');
    again();
    w.go('options');
    again();
    w.set('storeid', 'san-ds1');
    again();
    w.go('domain');
    again();
    w.hb.forEach((h, n) => w.labelHb(h.wwid, n ? 'array-b' : 'array-a'));
    w.setName('SAN one');
    again();
    const seen = [[w.ackNames, w.even, w.arrayKeys]];
    for (const regions of %s) {
        w.runCheck();
        await answer('/plan', 200, Object.assign({}, PLAN, { facts: { regions } }));
        again();
        seen.push([w.ackNames, w.even, w.arrayKeys]);
    }
    return seen;
""" % json.dumps(checks), [_lun(HB[0]), _lun(HB[1]), _big(DATA)], more=('ackNames', 'even', 'arrayKeys'))
    both = ['array-a', 'array-b']
    assert got == [[[], False, []], [['SAN A', 'SAN B'], True, both], [['SAN A'], False, both], [['SAN B'], False, both],
                   [['SAN B'], False, both]]


def test_a_heartbeat_lun_picked_for_the_datastore_leaves_the_heartbeat_set(mod):
    got = _wizard(mod, """
    await toLuns();
    w.pickLun(DATA);
    w.setLunArray('array-c');
    again();
    w.go('options');
    again();
    w.set('storeid', 'san-ds1');
    again();
    w.go('domain');
    again();
    const ticked = w.hb.map(h => h.wwid);
    // Back to the LUN step: a heartbeat LUN becomes the datastore LUN
    w.setStep('lun');
    w.pickLun(HB[0]);
    again();
    const after = [w.lun, w.hb.map(h => h.wwid)];
    // the datastore LUN is ticked by hand as a heartbeat LUN: that is no heartbeat LUN
    w.setStep('domain');
    w.toggleHb(HB[0], true);
    w.labelHb(HB[0], 'array-a');
    w.setName('SAN one');
    again();
    w.hb.forEach(h => w.labelHb(h.wwid, 'array-a'));
    again();
    await check();
    const stray = w.next;
    w.toggleHb(HB[0], false);
    w.toggleHb(HB[2], true);
    w.labelHb(HB[2], 'array-b');
    again();
    await check();
    return { ticked, after, stray, fixed: w.next };
""", [_lun(HB[0]), _lun(HB[1]), _big(DATA), _big(HB[2])])
    assert got['ticked'] == HB[:2]
    assert got['after'] == [HB[0], [HB[1]]]
    assert not got['stray'] and got['fixed'] == 'kernel'


def test_a_lun_a_read_again_no_longer_offers_is_no_pick_in_the_wizard(mod):
    got = _wizard(mod, """
    await toLuns();
    w.pickLun(DATA);
    w.setLunArray('array-c');
    again();
    const first = w.next;
    // Back to the nodes, other nodes, the LUN step again: what was picked on the old nodes is gone
    w.setStep('pre');
    w.setPick(list => [...list, 'node4']);
    again();
    w.runPre();
    await answer('/preflight', 200, { ok: true, items: [] });
    again();
    w.go('lun');
    again();
    const reading = [w.lun, w.next];
    await answer('/luns', 200, { luns: [%s] });
    again();
    return { first, reading, after: [w.lun, w.next] };
""" % json.dumps(_lun(OTHER)), [_big(DATA)])
    assert got['first'] == 'options'
    assert got['reading'] == ['', False] and got['after'] == ['', False]


def test_a_lun_a_read_again_no_longer_offers_is_no_pick_in_the_datastore_dialog(mod):
    logic = _logic(mod, 'CrOcStoreDialog', '\n            return (', ['step', 'next', 'lun', 'set', 'setLun', 'setStep', 'read'])
    got = _run(HOOKS + _head(mod) + _fn(mod, 'useCrOcLuns') + _store_ok(mod) + logic + """
const d = { domain: 'pp1', display_name: 'SAN one', nodes: { node1: { readable: true }, node2: { readable: true }, node3: { readable: true } } };
const P = { clusterId: 'c1', d, mode: 'create', onClose: () => {}, onChanged: () => {} };
async function scenario() {
    let s = render(CrOcStoreDialog, P);
    await answer('/luns', 200, { luns: [%(data)s, %(other)s] });
    s = render(CrOcStoreDialog, P);
    s.setLun(%(DATA)s);
    s = render(CrOcStoreDialog, P);
    const first = s.next;
    s.read();
    await answer('/luns', 200, { luns: [%(other)s] });
    s = render(CrOcStoreDialog, P);
    const gone = s.next;
    s.read();
    await answer('/luns', 200, { luns: [%(refused)s, %(other)s] });
    s = render(CrOcStoreDialog, P);
    const refused = s.next;
    s.read();
    s = render(CrOcStoreDialog, P);
    const reading = s.next;
    await answer('/luns', 200, { luns: [%(data)s] });
    s = render(CrOcStoreDialog, P);
    const back = s.next;
    s.setStep('options');
    s.set('storeid', 'san-ds2');
    s = render(CrOcStoreDialog, P);
    const filled = s.next;
    // the options page of a pick the read took away does not lead to a plan either
    s.read();
    await answer('/luns', 200, { luns: [%(other)s] });
    s = render(CrOcStoreDialog, P);
    return { first, gone, refused, reading, back, filled, options: s.next };
}""" % {'data': json.dumps(_lun(DATA)), 'other': json.dumps(_lun(OTHER)), 'refused': json.dumps(_lun(DATA, False)),
        'DATA': json.dumps(DATA)})
    assert got['first'] == 'options' and got['back'] == 'options' and got['filled'] == 'plan'
    assert not got['gone'] and not got['refused'] and not got['reading'] and not got['options']


# --- the answers ---------------------------------------------------------------------------

def test_a_body_that_stalls_until_the_timer_aborts_it_is_a_timeout(mod):
    got = _run(HOOKS + _head(mod) + """
const aborted = () => Object.assign(new Error('The operation was aborted.'), { name: 'AbortError' });
async function scenario() {
    const t = (k) => k;
    // the headers came, the body never does
    globalThis.fetch = async (url, opts) => ({ ok: true, status: 200,
        json: () => new Promise((_, no) => opts.signal.addEventListener('abort', () => no(aborted()))) });
    const stalled = await crOcCall(() => ({}), 'GET', '/x', undefined, 50);
    // a page that is no JSON stays an answer without one
    globalThis.fetch = async () => ({ ok: true, status: 200, json: async () => { throw new SyntaxError('Unexpected token <'); } });
    const html = await crOcCall(() => ({}), 'GET', '/x', undefined, 5000);
    return { stalled: [stalled.ok, stalled.timedOut, crOcWhy(t, stalled)], html: [html.ok, !!html.timedOut, crOcWhy(t, html)] };
}""")
    assert got['stalled'] == [False, True, 'ocfs2TimedOut']
    assert got['html'] == [False, False, 'HTTP 200']


def test_a_node_whose_mounts_were_not_read_is_not_shown_as_not_mounted(mod):
    got = _run(HOOKS + _head(mod) + _fn(mod, 'crOcMounts') + """
async function scenario() {
    const nodes = { node1: { readable: true }, node2: { readable: true }, node3: { readable: true } };
    const ds = { mounted_on: ['node1'] };
    return [crOcMounts({ nodes }, ds),
            crOcMounts({ nodes: { ...nodes, node2: { readable: false } } }, ds),
            crOcMounts({ nodes }, { ...ds, mounts_unread: ['node3'] }),
            crOcMounts({ nodes: { ...nodes, node1: { readable: false } } }, ds),
            crOcMounts({ nodes }, {})].map(list => list.map(m => m.on));
}""")
    assert got[0] == [True, False, False]
    # a node the look could not read, or whose mounts it did not read, is not known
    assert got[1] == [True, None, False]
    assert got[2] == [True, False, None]
    # a node read with the datastore mounted stays mounted
    assert got[3] == [True, False, False]
    assert got[4] == [None, None, None]


# --- the panel -----------------------------------------------------------------------------

def _panel(mod, scenario):
    logic = _logic(mod, 'CrOcfs2', '\n            if (!gate.view) return null;',
                   ['running', 'gate', 'changed', "ended: typeof ended === 'function' ? ended : null"])
    return _run(HOOKS + _head(mod) + logic + """
const STATUS = { cluster_id: 'c1', full: true, switches: { enabled: true }, domains: [], job_id: null };
async function scenario() {
%s
}""" % scenario)


def test_the_panel_needs_storage_view_even_with_cluster_admin(mod):
    got = _panel(mod, """
    AUTH.user = { role: 'user', permissions: ['cluster.admin'] };
    let p = render(CrOcfs2, { clusterId: 'c1' });
    const without = { view: p.gate.view, admin: p.gate.admin, write: p.gate.write, discover: urls('/discover'), jobs: urls('/jobs') };
    return { without, gate: crOcGate({ role: 'user', permissions: ['cluster.admin', 'storage.view'] }, false, { enabled: true }) };
""")
    # the status is storage.view: no panel, no login on every node, no job list
    assert got['without'] == {'view': False, 'admin': False, 'write': False, 'discover': 0, 'jobs': 0}
    assert (got['gate']['view'], got['gate']['admin'], got['gate']['write']) == (True, True, True)


def test_the_timer_reads_the_job_list_so_an_aio_fix_another_admin_started_shows(mod):
    got = _panel(mod, """
    const P = { clusterId: 'c1' };
    let p = render(CrOcfs2, P);
    await answer('/status', 200, STATUS);
    await answer('/discover', 200, { domains: [], nodes: {} });
    await answer('/jobs', 200, []);
    p = render(CrOcfs2, P);
    const idle = p.running;
    // another admin starts the one-click fix: its claim is none the status names
    ticks[0]();
    await answer('/status', 200, STATUS);
    const asked = urls('/jobs');
    await answer('/jobs', 200, [{ id: '0123456789abcdef', kind: 'aio-fix', state: 'running' }]);
    p = render(CrOcfs2, P);
    return { idle, asked, running: p.running, discover: urls('/discover'), ticks: ticks.length };
""")
    assert got['idle'] is None
    assert got['asked'] == 2
    assert got['running'] == {'id': '0123456789abcdef', 'kind': 'aio-fix'}
    # the timer logs in nowhere, and the tick arms the next one
    assert got['discover'] == 1 and got['ticks'] == 2


def test_without_cluster_admin_the_timer_leaves_the_job_list_alone(mod):
    got = _panel(mod, """
    AUTH.user = { role: 'user', permissions: ['storage.view'] };
    let p = render(CrOcfs2, { clusterId: 'c1' });
    await answer('/status', 200, { ...STATUS, full: false });
    ticks[0]();
    await answer('/status', 200, { ...STATUS, full: false });
    return { jobs: urls('/jobs'), discover: urls('/discover'), status: urls('/status') };
""")
    assert got == {'jobs': 0, 'discover': 0, 'status': 2}


def test_refresh_reads_the_job_list_too_and_a_job_that_ended_reads_the_storage_list_again(mod):
    panel = _fn(mod, 'CrOcfs2')
    assert 'onClick={changed} data-cr-oc-refresh=""' in panel
    # the dialogs whose jobs add or remove a Proxmox VE storage tell the storage list around
    for dlg in ('CrOcWizard', 'CrOcStoreDialog', 'CrOcSimpleDialog', 'CrOcJobDialog'):
        tag = panel[panel.index(f'<{dlg} '):]
        assert tag[:tag.index('/>')].rstrip().endswith('onChanged={ended}'), dlg
    got = _panel(mod, """
    let told = 0;
    const P = { clusterId: 'c1', onJobEnd: () => { told += 1; } };
    let p = render(CrOcfs2, P);
    await answer('/status', 200, STATUS);
    await answer('/discover', 200, { domains: [], nodes: {} });
    await answer('/jobs', 200, []);
    p = render(CrOcfs2, P);
    p.ended();
    await settle();
    return { told, status: urls('/status'), jobs: urls('/jobs') };
""")
    # the opening read, the one after discover, and the one of the job's end
    assert got == {'told': 1, 'status': 3, 'jobs': 2}
    dc = _read('web', 'src', 'datacenter.js')
    assert '<CrOcfs2 key={clusterId} clusterId={clusterId} onJobEnd={refreshStorage} />' in dc



def test_a_job_another_session_started_reads_the_storage_list_again_once_when_it_ends(mod):
    got = _panel(mod, """
    let told = 0;
    const P = { clusterId: 'c1', onJobEnd: () => { told += 1; } };
    const X = '0123456789abcdef', Y = 'fedcba9876543210';
    const job = (id, state) => ({ id, kind: 'datastore-create', state });
    const out = {};
    let p = render(CrOcfs2, P);
    await answer('/status', 200, STATUS);
    await answer('/discover', 200, { domains: [], nodes: {} });
    // the list the panel opens with and one without a running job end nothing
    await answer('/jobs', 200, { jobs: [job(Y, 'done')] });
    ticks[0]();
    await answer('/status', 200, STATUS);
    await answer('/jobs', 200, { jobs: [job(Y, 'done')] });
    out.idle = told;
    // another session creates a datastore: the timer sees its job running
    ticks[1]();
    await answer('/status', 200, STATUS);
    await answer('/jobs', 200, { jobs: [job(X, 'running'), job(Y, 'done')] });
    p = render(CrOcfs2, P);
    out.seen = [told, p.running && p.running.id];
    // a read that failed and an answer without a list are no end
    ticks[2]();
    await answer('/status', 200, STATUS);
    await answer('/jobs', 500, { error: 'The OCFS2 jobs could not be read' });
    ticks[3]();
    await answer('/status', 200, STATUS);
    await answer('/jobs', 200, { count: 2 });
    p = render(CrOcfs2, P);
    out.unread = [told, p.running && p.running.id];
    const before = urls('/status');
    ticks[4]();
    await answer('/status', 200, STATUS);
    await answer('/jobs', 200, { jobs: [job(X, 'done'), job(Y, 'done')] });
    p = render(CrOcfs2, P);
    out.ended = [told, p.running, urls('/status') - before];
    // the same end is told once
    ticks[5]();
    await answer('/status', 200, STATUS);
    await answer('/jobs', 200, { jobs: [job(X, 'done'), job(Y, 'done')] });
    out.again = told;
    return out;
""")
    assert got['idle'] == 0
    assert got['seen'] == [0, '0123456789abcdef']
    assert got['unread'] == [0, '0123456789abcdef']
    # the storage list and the panel's own status are read again
    assert got['ended'] == [1, None, 2]
    assert got['again'] == 1


def test_a_job_another_session_ran_between_two_reads_of_the_job_list_ends_once(mod):
    got = _panel(mod, """
    let told = 0;
    const P = { clusterId: 'c1', onJobEnd: () => { told += 1; } };
    const X = '0123456789abcdef', Y = 'fedcba9876543210', A = '00112233445566ff', Z = 'aabbccddeeff0011';
    const job = (id, state, kind) => ({ id, kind: kind || 'datastore-create', state });
    const out = {};
    let p = render(CrOcfs2, P);
    await answer('/status', 200, STATUS);
    await answer('/discover', 200, { domains: [], nodes: {} });
    // the list the panel opens with names a job that is over already: nothing ends with it
    await answer('/jobs', 200, { jobs: [job(Y, 'done')] });
    out.opening = told;
    // another session creates a datastore, and the job ends before the next tick reads the list
    let before = urls('/status');
    ticks[0]();
    await answer('/status', 200, STATUS);
    await answer('/jobs', 200, { jobs: [job(X, 'done'), job(Y, 'done')] });
    out.between = [told, urls('/status') - before];
    ticks[1]();
    await answer('/status', 200, STATUS);
    await answer('/jobs', 200, { jobs: [job(X, 'done'), job(Y, 'done')] });
    out.again = told;
    // an aio fix that ran in between reads the status again, not the storage list
    before = urls('/status');
    ticks[2]();
    await answer('/status', 200, STATUS);
    await answer('/jobs', 200, { jobs: [job(A, 'done', 'aio-fix'), job(X, 'done'), job(Y, 'done')] });
    out.fix = [told, urls('/status') - before];
    // a job whose dialog told the end first is not told again by the list that names it next
    p = render(CrOcfs2, P);
    p.ended(job(Z, 'failed'));
    await settle();
    await answer('/status', 200, STATUS);
    await answer('/jobs', 200, { jobs: [job(Z, 'failed'), job(A, 'done', 'aio-fix'), job(X, 'done'), job(Y, 'done')] });
    out.dialog = told;
    return out;
""")
    assert got['opening'] == 0
    # the tick's own status read and the one of the end
    assert got['between'] == [1, 2]
    assert got['again'] == 1
    assert got['fix'] == [1, 2]
    assert got['dialog'] == 2


def test_a_job_whose_end_the_panel_was_told_is_not_told_again_by_the_job_list(mod):
    got = _panel(mod, """
    let told = 0;
    const P = { clusterId: 'c1', onJobEnd: () => { told += 1; } };
    const X = '0123456789abcdef';
    let p = render(CrOcfs2, P);
    await answer('/status', 200, STATUS);
    await answer('/discover', 200, { domains: [], nodes: {} });
    await answer('/jobs', 200, [{ id: X, kind: 'datastore-delete', state: 'running' }]);
    p = render(CrOcfs2, P);
    // its job dialog says it ended, then the job list read along with it comes in
    p.ended();
    await settle();
    await answer('/jobs', 200, [{ id: X, kind: 'datastore-delete', state: 'done' }]);
    return { told, jobs: urls('/jobs') };
""")
    assert got == {'told': 1, 'jobs': 2}


def test_a_job_ending_in_its_dialog_leaves_the_other_jobs_watched(mod):
    got = _panel(mod, """
    let told = 0;
    const P = { clusterId: 'c1', onJobEnd: () => { told += 1; } };
    const X = '0123456789abcdef', Y = 'fedcba9876543210';
    const job = (id, state, kind) => ({ id, kind, state });
    const out = {};
    let p = render(CrOcfs2, P);
    await answer('/status', 200, STATUS);
    await answer('/discover', 200, { domains: [], nodes: {} });
    // the delete this panel started and a create another session started both run
    await answer('/jobs', 200, { jobs: [job(X, 'running', 'datastore-delete'), job(Y, 'running', 'datastore-create')] });
    p = render(CrOcfs2, P);
    // the delete ends in its dialog; the job list read along with it fails
    p.ended(job(X, 'done', 'datastore-delete'));
    await settle();
    out.own = told;
    await answer('/jobs', 500, { error: 'The OCFS2 jobs could not be read' });
    // the create ends before the next tick
    ticks[0]();
    await answer('/jobs', 200, { jobs: [job(X, 'done', 'datastore-delete'), job(Y, 'done', 'datastore-create')] });
    out.other = told;
    ticks[1]();
    await answer('/jobs', 200, { jobs: [job(X, 'done', 'datastore-delete'), job(Y, 'done', 'datastore-create')] });
    out.again = told;
    return out;
""")
    assert got == {'own': 1, 'other': 2, 'again': 2}


def test_an_end_the_job_list_told_first_is_not_told_again_by_the_dialog(mod):
    got = _panel(mod, """
    let told = 0;
    const P = { clusterId: 'c1', onJobEnd: () => { told += 1; } };
    const X = '0123456789abcdef';
    const job = (state) => ({ id: X, kind: 'datastore-create', state });
    let p = render(CrOcfs2, P);
    await answer('/status', 200, STATUS);
    await answer('/discover', 200, { domains: [], nodes: {} });
    await answer('/jobs', 200, [job('running')]);
    // the timer's job list comes in before the dialog's own poll does
    ticks[0]();
    await answer('/jobs', 200, [job('done')]);
    const list = told;
    p = render(CrOcfs2, P);
    const status = urls('/status'), jobs = urls('/jobs');
    p.ended(job('done'));
    await settle();
    return { list, dialog: told, status: urls('/status') - status, jobs: urls('/jobs') - jobs };
""")
    # the dialog still has the status and the job list read again, the storage list once
    assert got == {'list': 1, 'dialog': 1, 'status': 1, 'jobs': 1}


def test_the_end_of_an_aio_fix_reads_the_status_again_and_not_the_storage_list(mod):
    got = _panel(mod, """
    let told = 0;
    const P = { clusterId: 'c1', onJobEnd: () => { told += 1; } };
    const A = '0123456789abcdef';
    let p = render(CrOcfs2, P);
    await answer('/status', 200, STATUS);
    await answer('/discover', 200, { domains: [], nodes: {} });
    await answer('/jobs', 200, [{ id: A, kind: 'aio-fix', state: 'running' }]);
    const status = urls('/status');
    ticks[0]();
    await answer('/jobs', 200, [{ id: A, kind: 'aio-fix', state: 'done' }]);
    // the tick's own status read and the one of the end
    return { told, status: urls('/status') - status };
""")
    assert got == {'told': 0, 'status': 2}


def test_every_dialog_whose_end_tells_the_panel_hands_it_the_job(mod):
    forward = 'onEnd={(j) => { if (onChanged) onChanged(j); }}'
    for name in ('CrOcStoreDialog', 'CrOcSimpleDialog', 'CrOcJobDialog'):
        assert _fn(mod, name).count(forward) == 1, name
    # the wizard's one job sets up the domain with its first datastore
    for name in ('CrOcWizard', 'CrOcRemoveStoreDialog'):
        assert _fn(mod, name).count(forward) == 1, name
    assert 'onChanged={(' not in _fn(mod, 'CrOcfs2')

# --- the storage list ----------------------------------------------------------------------

def test_the_storage_list_offers_no_plain_delete_for_a_datastore_of_a_managed_domain(mod):
    got = _run(HOOKS + _head(mod) + """
async function scenario() {
    const ds = (storeid) => ({ storeid, storages: [storeid] });
    return [crOcManagedStores({ domains: [
                { domain: 'pp1', managed: true, datastores: [ds('san-ds2'), ds('san-ds1'), { storeid: '' }] },
                { domain: 'pp2', managed: true, datastores: [ds('san-ds1')] },
                { domain: 'ppfound', managed: false, datastores: [ds('found1')] }] }),
            crOcManagedStores({}), crOcManagedStores(null), crOcManagedStores({ domains: [{ managed: true }] })];
}""")
    # a domain PegaProx only found is not its to remove: those keep the plain Delete
    assert got == [['san-ds1', 'san-ds2'], [], [], []]
    dc = _read('web', 'src', 'datacenter.js')
    section = dc[dc.index("{activeSection === 'storage' && ("):dc.index("{activeSection === 'sdn' && (")]
    deletes = [m.start() for m in re.finditer(r'onClick=\{\(\) => deleteStorage\(s\.storage\)\}', section)]
    gates = [m.start() for m in re.finditer(r'\{ocfs2Managed\(s\.storage\) \? \(', section)]
    # every Delete of the list (the Corporate cards and the table) sits in the last branch, after the
    # lock of a managed datastore and the mark of a storage whose state is not read yet
    assert len(deletes) == 2 and len(gates) == 2
    for at in deletes:
        before = section[:at]
        branch = before[before.rindex('{ocfs2Managed(s.storage) ? ('):]
        assert '</button>' not in branch, section[at - 300:at]
        assert branch.index(') : ocfs2Unread(s.storage) ? (') < branch.rindex(') : (')
    assert section.count("title={t('ocfs2DeleteInPanel')} data-ocfs2-managed={s.storage}") == 2
    assert section.count("title={t('ocfs2DeleteUnread')} data-ocfs2-unread={s.storage}") == 2
    delete = dc[dc.index('const deleteStorage = async (storageId) => {'):]
    assert delete.index('if (ocfs2Managed(storageId) || ocfs2Unread(storageId)) return;') < delete.index('confirm(')
    # per cluster, from the status (the background's cache), when the section opens and with every
    # read of the storage list
    assert "const ocfs2Managed = (sid) => ocfs2Stores.cid === clusterId && ocfs2Stores.ids.includes(sid);" in dc
    read = dc[dc.index('const readOcfs2Stores = async () => {'):]
    read = read[:read.index('\n            };')]
    assert "crOcCall(getAuthHeaders, 'GET', `${crOcBase(cid)}/status`, undefined, 30000)" in read
    assert "if (my < ocfs2Shown.current || !r.ok || !Array.isArray(r.data.domains)) return;" in read
    assert read.rstrip().endswith("setOcfs2Stores({ cid, ids: crOcManagedStores(r.data) });")
    assert "if (activeSection === 'storage') readOcfs2Stores();" in dc
    refresh = dc[dc.index('const refreshStorage = async () => {'):]
    assert refresh.index('readOcfs2Stores();') < refresh.index('\n            };')



def test_only_the_last_read_of_the_managed_datastores_counts(mod):
    dc = _read('web', 'src', 'datacenter.js')
    state = dc[dc.index('            const [ocfs2Stores, setOcfs2Stores]'):dc.index('            const [showAddStorage')]
    read = dc[dc.index('            const readOcfs2Stores = async () => {'):]
    read = read[:read.index('\n            };') + len('\n            };')]
    got = _run(HOOKS + _head(mod) + """
function Dc(props) {
    const clusterId = props.clusterId;
    const getAuthHeaders = () => ({});
%s
%s
    return { readOcfs2Stores, ocfs2Managed };
}
const managed = (storeid) => ({ full: true, switches: { enabled: true }, job_id: null,
    domains: [{ domain: 'pp1', managed: true, datastores: storeid ? [{ storeid, storages: [storeid] }] : [] }] });
const reply = async (n, status, body) => {
    asked[n].answered = true;
    asked[n].done({ ok: status >= 200 && status < 300, status, json: async () => body });
    await settle();
};
async function scenario() {
    const out = {};
    let p = render(Dc, { clusterId: 'c1' });
    // one read went out before a datastore job ended, one after it; the older answer comes last
    p.readOcfs2Stores();
    p.readOcfs2Stores();
    await reply(1, 200, managed('san-ds1'));
    await reply(0, 200, managed(''));
    p = render(Dc, { clusterId: 'c1' });
    out.same = p.ocfs2Managed('san-ds1');
    // the cluster shown before answers after the one shown now
    p.readOcfs2Stores();
    p = render(Dc, { clusterId: 'c2' });
    p.readOcfs2Stores();
    await reply(3, 200, managed('san-ds2'));
    await reply(2, 200, managed('san-ds1'));
    p = render(Dc, { clusterId: 'c2' });
    out.other = [p.ocfs2Managed('san-ds2'), p.ocfs2Managed('san-ds1')];
    // a last read that failed changes nothing: the one before it, newer than what is shown, lands
    p.readOcfs2Stores();
    p.readOcfs2Stores();
    await reply(5, 500, { error: 'no' });
    await reply(4, 200, managed('san-ds3'));
    p = render(Dc, { clusterId: 'c2' });
    out.failed = [p.ocfs2Managed('san-ds3'), p.ocfs2Managed('san-ds2')];
    // and once it landed, a failed read that answers last takes nothing away
    p.readOcfs2Stores();
    p.readOcfs2Stores();
    await reply(6, 200, managed('san-ds4'));
    await reply(7, 503, { error: 'standby' });
    p = render(Dc, { clusterId: 'c2' });
    out.kept = p.ocfs2Managed('san-ds4');
    out.urls = asked.map(a => a.url);
    return out;
}""" % (state, read))
    assert got['same'] is True
    assert got['other'] == [True, False]
    assert got['failed'] == [True, False]
    assert got['kept'] is True
    assert got['urls'] == ['/api/clusters/c1/ocfs2/status'] * 3 + ['/api/clusters/c2/ocfs2/status'] * 5


def test_a_directory_storage_offers_no_delete_while_the_status_of_its_cluster_is_unread(mod):
    dc = _read('web', 'src', 'datacenter.js')
    state = dc[dc.index('            const [ocfs2Stores, setOcfs2Stores]'):dc.index('            const [showAddStorage')]
    read = dc[dc.index('            const readOcfs2Stores = async () => {'):]
    read = read[:read.index('\n            };') + len('\n            };')]
    delete = dc[dc.index('            const deleteStorage = async (storageId) => {'):]
    delete = delete[:delete.index('\n            };') + len('\n            };')]
    got = _run(HOOKS + _head(mod) + """
function Dc(props) {
    const clusterId = props.clusterId;
    const getAuthHeaders = () => ({});
    const authHeaders = {};
    const t = (k) => k;
    const [storage, setStorage] = useState(props.storage);
%s
%s
%s
    return { readOcfs2Stores, ocfs2Managed, ocfs2Unread, deleteStorage };
}
const confirms = [];
globalThis.confirm = (m) => { confirms.push(m); return false; };
const STORES = [{ storage: 'san-ds1', type: 'dir' }, { storage: 'nfs1', type: 'nfs' }, { storage: 'local', type: 'dir' }];
const managed = (storeid) => ({ full: true, switches: { enabled: true }, job_id: null,
    domains: [{ domain: 'pp1', managed: true, datastores: [{ storeid, storages: [storeid] }] }] });
const reply = async (n, status, body) => {
    asked[n].answered = true;
    asked[n].done({ ok: status >= 200 && status < 300, status, json: async () => body });
    await settle();
};
const look = (p) => {
    const ids = ['san-ds1', 'nfs1', 'local', 'gone'];
    return { unread: ids.filter(p.ocfs2Unread), managed: ids.filter(p.ocfs2Managed) };
};
// whether a delete got as far as its confirmation
const asks = async (p, sid) => { const n = confirms.length; await p.deleteStorage(sid); return confirms.length > n; };
async function scenario() {
    const out = {};
    let p = render(Dc, { clusterId: 'c1', storage: STORES });
    // the section opened and its read has not answered
    p.readOcfs2Stores();
    out.opening = look(p);
    out.openingAsks = [await asks(p, 'san-ds1'), await asks(p, 'nfs1')];
    await reply(0, 200, managed('san-ds1'));
    p = render(Dc, { clusterId: 'c1', storage: STORES });
    out.read = look(p);
    out.readAsks = [await asks(p, 'san-ds1'), await asks(p, 'local')];
    // the next cluster's read fails: what the one before answered says nothing about it
    p = render(Dc, { clusterId: 'c2', storage: STORES });
    p.readOcfs2Stores();
    await reply(1, 500, { error: 'The OCFS2 domains could not be read' });
    p = render(Dc, { clusterId: 'c2', storage: STORES });
    out.failed = look(p);
    out.failedAsks = [await asks(p, 'local'), await asks(p, 'nfs1')];
    // a refresh whose read answers
    p.readOcfs2Stores();
    await reply(2, 200, managed('san-other'));
    p = render(Dc, { clusterId: 'c2', storage: STORES });
    out.again = look(p);
    out.againAsks = [await asks(p, 'local')];
    out.deletes = asked.filter(a => a.method === 'DELETE').length;
    return out;
}""" % (state, read, delete))
    # a directory storage, and one the list does not have, wait for the read; the other types keep Delete
    assert got['opening'] == {'unread': ['san-ds1', 'local', 'gone'], 'managed': []}
    assert got['openingAsks'] == [False, True]
    assert got['read'] == {'unread': [], 'managed': ['san-ds1']}
    assert got['readAsks'] == [False, True]
    assert got['failed'] == {'unread': ['san-ds1', 'local', 'gone'], 'managed': []}
    assert got['failedAsks'] == [False, True]
    assert got['again'] == {'unread': [], 'managed': []}
    assert got['againAsks'] == [True]
    assert got['deletes'] == 0

# --- the words -----------------------------------------------------------------------------

def _blocks():
    src = _read('web', 'src', 'translations.js')
    starts = [(m.start(), m.group(1)) for m in re.finditer(r'^ {12}([a-z]{2}): \{$', src, re.M)]
    return {lang: src[pos:(starts[i + 1][0] if i + 1 < len(starts) else len(src))] for i, (pos, lang) in enumerate(starts)}


def _value(block, key):
    m = re.search(rf"^ {{16}}{key}: '((?:[^'\\]|\\.)*)',$", block, re.M)
    return m.group(1) if m else None


# the word for "existing" in the auto-fix label and for "reserved" in the local alloc line
EXISTING = {'en': 'existing', 'de': 'vorhandene', 'zh': '已有', 'pl': 'istniejące', 'fr': 'existants', 'es': 'existentes',
            'pt': 'existentes', 'ko': '기존', 'it': 'esistenti', 'ru': 'существующие'}
RESERVED = {'en': 'reserved', 'de': 'reserviert', 'zh': '预留', 'pl': 'zarezerwowane', 'fr': 'réservés', 'es': 'reservados',
            'pt': 'reservados', 'ko': '예약', 'it': 'riservati', 'ru': 'зарезервировано'}


def test_the_words_say_what_the_auto_fix_changes_and_what_local_alloc_keeps():
    blocks = _blocks()
    for lang in LANGS:
        block = blocks[lang]
        # the auto-fix changes the io_uring disks there are as well, not only new ones
        auto = _value(block, 'ocfs2AioAuto')
        assert EXISTING[lang] in auto and 'io_uring' in auto, (lang, auto)
        # the local alloc windows keep that space from the free space
        assert RESERVED[lang] in _value(block, 'ocfs2LocalAllocValue'), lang
        # threads is said once, not undone by "aio=native on every disk" after it
        assert _value(block, 'ocfs2IoUringNote').count('aio=native') == 1, lang
        assert _value(block, 'ocfs2DeleteInPanel'), lang
        assert block.index('ocfs2DeleteInPanel: ') < block.index(TAIL), lang
    en = blocks['en']
    assert 'stopped and started' in _value(en, 'ocfs2AioAutoHint')
    assert 'kept free' not in _value(en, 'ocfs2LocalAllocValue')
    assert 'pozostaje wolne' not in _value(blocks['pl'], 'ocfs2LocalAllocValue')


# the labels that say what the one-click fix and the auto-fix set
AIO_LABELS = ('ocfs2AioFix', 'ocfs2AioTitle', 'ocfs2AioAuto', 'ocfs2AioFixed')


def test_the_aio_labels_name_threads_wherever_they_name_native(mod):
    blocks = _blocks()
    for lang in LANGS:
        for key in AIO_LABELS:
            value = _value(blocks[lang], key)
            assert value and ('aio=native' not in value or 'threads' in value), (lang, key, value)
            assert blocks[lang].index(f'{key}: ') < blocks[lang].index(TAIL), (lang, key)
        # the list of recent fixes says the mode per drive, so the sentence around it names none
        fixed = _value(blocks[lang], 'ocfs2AioFixed')
        assert 'aio=' not in fixed and fixed.count('{list}') == 1, (lang, fixed)
    # each entry of that list starts with a VM id: the English label does not call it a disk
    fixed = _value(blocks['en'], 'ocfs2AioFixed')
    assert fixed == 'Recently switched from io_uring: {list}', fixed
    assert 'sortis' not in _value(blocks['fr'], 'ocfs2AioFixed')
    panel = _fn(mod, 'CrOcDomain')
    assert "g.drives.map(x => (x.mode ? `${x.drive} aio=${x.mode}` : x.drive)).join(', ')" in panel
