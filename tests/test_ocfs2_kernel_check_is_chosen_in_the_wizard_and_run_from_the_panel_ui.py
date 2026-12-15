"""The kernel check of an OCFS2 node in Corporate Redesigned (web/src/cr_ocfs2.js, cr_ocfs2_ops.js).

A new domain has a Kernel step: the kernel each node runs and boots next, with state and source,
the notice that OCFS2 gets fixes only and Proxmox does not support it, and for a kernel nobody
checked here what a check does and the way out through the boot menu. The check runs right after
setup unless the admin picks later, which takes their word; the pin guard is on unless switched
off. Both go out in the plan and in the write, each always. The panel offers a check per node and
kernel nobody checked here (a whole release only), plans it like every node change and shows the
run of its job: steps, the soak counting down, each check, the result and a pin a failure left.
The pin guard is switched with the password, only once changed. Checks of another cluster are
left out of the list, a failed one here is cleared for this cluster alone. The codes a check
answers with get a headline; one this panel does not know keeps the server's sentence.

Pure parts run in node, the logic of a component over stand-in hooks; the runtime tests drive the
built bundle in headless Chromium and skip where Playwright is not installed. LW Dec 2026
"""
import json
import re

import pytest

from test_corp_redesigned_guard_ui import FIXED
from test_ocfs2_panel_reads_the_cache_and_plans_every_write_ui import (  # noqa: F401
    DATA, DIGEST, DOM_TYPED, DOMAIN_FORM, DOMAIN_PLAN, HB, JOB_ID, LUNS, OC, PREFLIGHT, TAIL, _between, _blocks, _domain, _fn, _job, _js,
    _open_ocfs2, _plan, _read, _reads, _status, _tab, _value, browser, open_app)
from test_ocfs2_panel_sections_show_the_look_and_plan_each_change_ui import _js as _ops_js
from test_ocfs2_panel_state_follows_the_latest_answer_ui import HOOKS, _big, _head, _logic, _lun, _run, _store_ok

REL = '7.0.14-26-pve'
NEW = '7.0.19-1-pve'
NOTICE = ('OCFS2 is part of the mainline Linux kernel and gets fixes, but no new features. Proxmox does not support it. '
          'PegaProx lets a node boot a new kernel only after checking OCFS2 on it.')


@pytest.fixture(scope='module')
def mod():
    return _read('web', 'src', 'cr_ocfs2.js')


@pytest.fixture(scope='module')
def ops():
    return _read('web', 'src', 'cr_ocfs2_ops.js')


def _ops_head(ops):
    return ops[ops.index('        const CR_OCS_TARGETS'):ops.index('        // --- the parts')]


def _node(running, state, nxt=None, nstate=None, source=None, pin=None):
    return {'running': running, 'running_state': state, 'running_source': source, 'next_boot': nxt or running,
            'next_state': nstate or state, 'next_source': 'newest', 'pin': pin}


# --- what goes out ----------------------------------------------------------------------------------

def test_a_new_domain_sends_its_kernel_choice_in_every_plan_and_its_write(mod):
    forms = [dict(DOMAIN_FORM, kernel_check='later', kernel_pin_guard=False),
             {k: v for k, v in DOMAIN_FORM.items() if k not in ('kernel_check', 'kernel_pin_guard')},
             dict(DOMAIN_FORM, kernel_check='never', kernel_pin_guard=0)]
    got = _js(mod, '''%s.map(f => [crOcPlanQuery('domain-create', crOcPlanParams('domain-create', f)),
        CR_OC_WRITES['domain-create'](f, { digest: '%s', password: 'pw', typed: [] }).body])''' % (json.dumps(forms), DIGEST))
    q = [dict(p.split('=', 1) for p in query[1:].split('&')) for query, _b in got]
    body = [b for _q, b in got]
    assert (q[0]['kernel_check'], q[0]['kernel_pin_guard'], body[0]['kernel_check'], body[0]['kernel_pin_guard']) == ('later', '0', 'later', False)
    # left out, each goes as the server takes it unsaid: a check after setup, the guard on, so
    # plan and write never differ
    assert (q[1]['kernel_check'], q[1]['kernel_pin_guard'], body[1]['kernel_check'], body[1]['kernel_pin_guard']) == ('after', '1', 'after', True)
    # a word the server does not take is no later; only false switches the guard off
    assert (q[2]['kernel_check'], q[2]['kernel_pin_guard'], body[2]['kernel_check'], body[2]['kernel_pin_guard']) == ('after', '1', 'after', True)


def test_a_kernel_check_is_planned_and_started_with_the_fields_of_its_route(mod):
    form = {'node': 'node2', 'kernel': NEW, 'soak_minutes': 60}
    got = _js(mod, '''[crOcPlanQuery('kernel-qualify', crOcPlanParams('kernel-qualify', %(f)s)),
        crOcPlanQuery('kernel-qualify', crOcPlanParams('kernel-qualify', { ...%(f)s, return_guests: false })),
        CR_OC_WRITES['kernel-qualify'](%(f)s, { digest: '%(d)s', password: 'pw', typed: ['x'] }),
        CR_OC_WRITES['kernel-qualify']({ ...%(f)s, return_guests: false }, { digest: '%(d)s', password: 'pw' }).body.return_guests,
        crOcConfirm('kernel-qualify', %(f)s, { confirm: { password: false, type_text: [] } })]''' % {'f': json.dumps(form), 'd': DIGEST})
    assert got[0] == f'?op=kernel-qualify&node=node2&kernel={NEW}&soak_minutes=60&return_guests=1'
    assert got[1].endswith('&return_guests=0')
    assert got[2] == {'method': 'POST', 'path': '/kernel-qualify', 'body': {'node': 'node2', 'kernel': NEW, 'soak_minutes': 60,
                                                                            'return_guests': True, 'digest': DIGEST, 'password': 'pw'}}
    assert got[3] is False
    # it takes a node out and reboots it: the password goes along whatever the plan says
    assert got[4]['password'] is True and got[4]['same'] is True


def test_a_check_takes_a_soak_from_15_minutes_to_a_day(mod, ops):
    cases = ['60', '15', '1440', '14', '1441', ' 30 ', '3.5', '', '0060', '12345', 90, None, True, '1e2']
    got = _js(mod, '%s.map(crOcSoakOf)' % json.dumps(cases))
    assert got == [60, 15, 1440, None, None, 30, None, None, 60, None, 90, None, None, None]
    dlg = _fn(ops, 'CrOcKqDialog')
    # Next waits for a soak the route takes; the form is the route's fields and nothing else
    assert 'ready={minutes !== null}' in dlg
    assert 'form={{ node, kernel, soak_minutes: minutes, return_guests: back }}' in dlg
    assert "const [back, setBack] = useState(true);" in dlg and 'useState(String(CR_OC_SOAK_DEFAULT))' in dlg
    assert _js(mod, '[CR_OC_SOAK, CR_OC_SOAK_DEFAULT]') == [[15, 1440], 60]


# --- what the status says ---------------------------------------------------------------------------

def test_the_kernels_of_a_node_read_the_status_and_the_watch_alike(mod, ops):
    status = {'node1': _node(REL, 'tested', source='cluster', pin={'kernel': REL, 'next_boot_kernel': NEW, 'by': 'pegaprox',
                                                                     'reason': ' failed '}),
              'node2': _node(REL, 'patch', NEW, 'not_ready'), 'bad name!': _node(REL, 'tested'), 'node4': None}
    view = {'list_version': '2026-12-01', 'nodes': {'node2': {'running': REL, 'running_state': 'tested', 'next': '6.8.1-1-pve',
                                                              'next_state': 'bad', 'next_source': 'grub', 'note': 'oops'},
                                                    'node3': {'running': REL, 'running_state': 'weird', 'next': None}}}
    got = _ops_js(ops, mod, '''[crOcsKernelNodes({ kernels: %(s)s, views: { ocfs2_watch: { kernels: %(v)s } } }),
        crOcsKernelNodes({ views: { ocfs2_watch: { kernels: %(v)s } } }), crOcsKernelNodes({ kernels: %(s)s }), crOcsKernelNodes({}),
        crOcPin({ kernel: '', by: 'pegaprox' }), crOcPin({ kernel: '%(r)s', by: 'someone' }), crOcPin({ kernel: null, next_boot_kernel: '%(r)s' }),
        crOcPin({ kernel: 7 })]''' % {
        's': json.dumps(status), 'v': json.dumps(view), 'r': REL})
    both = {n['node']: n for n in got[0]['nodes']}
    # a name that is no node name stays out; a node either side names is a row, one nothing is known of
    # (node4) too, where it shows as not reported
    assert sorted(both) == ['node1', 'node2', 'node3', 'node4']
    assert (both['node4']['running'], both['node4']['state']) == ('', 'unknown')
    assert got[0]['version'] == '2026-12-01'
    one, two, three = both['node1'], both['node2'], both['node3']
    assert (one['state'], one['source'], one['next'], one['pin']) == ('tested', 'cluster', REL,
                                                                     {'kernel': REL, 'once': NEW, 'by': 'pegaprox', 'reason': 'failed'})
    # the status goes over what the watch rated, field by field; the watch keeps what the status does not say
    assert (two['state'], two['next'], two['nextState'], two['nextSource'], two['note']) == ('patch', NEW, 'not_ready', 'newest', 'oops')
    assert (three['state'], three['next'], three['nextState'], three['pin']) == ('unknown', '', 'unknown', None)
    assert [n['node'] for n in got[1]['nodes']] == ['node2', 'node3'] and got[1]['nodes'][0]['nextSource'] == 'grub'
    assert got[2]['version'] == '' and [n['node'] for n in got[2]['nodes']] == ['node1', 'node2', 'node4']
    assert got[3] is None
    assert got[4] is None and got[5]['by'] == ''
    # a one-time pin alone is a pin too; a kernel that is no text is none
    assert got[6] == {'kernel': '', 'once': REL, 'by': '', 'reason': ''} and got[7] is None


def test_a_pin_says_who_set_it_and_why(mod, ops):
    words = {'ocfs2KqPinAdmin': 'A {kernel}', 'ocfs2KqPinOurs': 'O {kernel}', 'ocfs2KqPinFailed': 'F {kernel}', 'ocfs2KqPinGuard': 'G {kernel}',
             'ocfs2KqPinned': 'P {kernel}', 'ocfs2KqPinOnce': 'once {kernel}'}
    why = f'pinned to {REL} because {NEW} failed modules'
    pins = [{'kernel': REL, 'by': 'admin', 'reason': 'failed'},
            {'kernel': REL, 'by': 'pegaprox', 'reason': 'failed'},
            {'kernel': REL, 'by': 'pegaprox', 'reason': 'guard'},
            {'kernel': REL, 'by': 'pegaprox', 'reason': why},
            {'kernel': REL, 'by': 'pegaprox', 'reason': 'constructor'},
            {'kernel': REL, 'by': 'pegaprox'},
            {'kernel': REL, 'reason': why},
            {'kernel': REL, 'next_boot_kernel': NEW, 'by': 'pegaprox', 'reason': 'failed'},
            {'kernel': None, 'next_boot_kernel': NEW, 'by': None}, None]
    got = _ops_js(ops, mod, '%s.map(p => crOcPinLine(k => (%s)[k] || k, crOcPin(p)))' % (json.dumps(pins), json.dumps(words)))
    # an administrator's pin is theirs whatever reason it carries; PegaProx says why it set its own,
    # by its code or with the server's sentence after the headline
    assert got == [f'A {REL}', f'F {REL}', f'G {REL}', f'O {REL}: {why}', f'O {REL}: constructor', f'O {REL}', f'P {REL}',
                   f'F {REL}; once {NEW}', f'once {NEW}', '']


def test_a_check_is_offered_for_a_whole_release_nobody_checked_here(mod, ops):
    rows = [{'running': REL, 'state': 'untested', 'next': NEW, 'nextState': 'patch'},
            {'running': REL, 'state': 'tested', 'next': NEW, 'nextState': 'untested'},
            {'running': REL, 'state': 'patch', 'next': REL, 'nextState': 'patch'},
            {'running': REL, 'state': 'bad', 'next': NEW, 'nextState': 'not_ready'},
            {'running': '7.1', 'state': 'untested', 'next': '7.0.x-pve', 'nextState': 'untested'},
            {'running': REL, 'state': 'unknown', 'next': '', 'nextState': 'unknown'},
            {'running': REL + ';reboot', 'state': 'untested', 'next': NEW, 'nextState': 'tested'}]
    got = _ops_js(ops, mod, '%s.map(crOcsKqOffers)' % json.dumps(rows))
    assert got == [[{'kernel': REL, 'variant': 'running'}, {'kernel': NEW, 'variant': 'candidate'}],
                   [{'kernel': NEW, 'variant': 'candidate'}],
                   # the next boot is the running kernel: one check of it
                   [{'kernel': REL, 'variant': 'running'}],
                   [], [], [], []]
    kernels = _fn(ops, 'CrOcKernels')
    # the Admin role with the switch on, on a domain PegaProx manages; offered beside the kernel it checks
    assert 'const checks = can.qualify && full && d.managed === true;' in kernels
    assert "crOcsKqOffers(r).filter(o => o.kernel === k)" in kernels
    assert 'extra={checks ? offer : undefined}' in kernels
    got = _ops_js(ops, mod, '''[crOcsCan({ domain: true, admin: true, live: true, write: true }, { role: 'admin' }).qualify,
        crOcsCan({ domain: false, admin: true, live: true, write: true }, { role: 'admin' }).qualify,
        crOcsCan({ domain: true }, { role: 'user', permissions: ['cluster.admin'] }).qualify, crOcsCan(null, null).qualify]''')
    assert got == [True, False, True, False]


def test_checks_of_another_cluster_are_left_out_and_a_failed_one_here_is_cleared_here(mod, ops):
    body = {'shipped': [], 'kernels': [
        {'kernel': REL, 'source': 'cluster', 'result': 'ok', 'cluster_id': 'c1', 'node': 'node2', 'soak_minutes': 60,
         'checks': ['mount', 'reboot', 'soak', 7], 'added_by': 'root', 'added_at': '2026-12-01T10:00:00Z', 'note': ''},
        {'kernel': NEW, 'source': 'cluster', 'result': 'bad', 'cluster_id': 'c1', 'node': 'node3', 'soak_minutes': 15,
         'checks': ['modules'], 'added_by': 'root', 'note': 'o2cb did not come online'},
        {'kernel': NEW, 'source': 'cluster', 'result': 'ok', 'cluster_id': 'c2', 'node': 'node1', 'soak_minutes': 60},
        {'kernel': '7.1', 'source': 'admin', 'result': 'ok', 'cluster_id': None, 'added_by': 'root'}]}
    got = _ops_js(ops, mod, 'crOcsKernelList(%s, "c1")' % json.dumps(body))
    assert [(r['kernel'], r['source'], r['bad'], r['cluster']) for r in got] == [
        (REL, 'cluster', False, 'c1'), (NEW, 'cluster', True, 'c1'), ('7.1', 'admin', False, '')]
    assert (got[0]['node'], got[0]['soak'], got[0]['checks'], got[0]['by']) == ('node2', 60, ['mount', 'reboot', 'soak'], 'root')
    assert got[1]['note'] == 'o2cb did not come online'
    # without a cluster no check counts at all
    assert [r['source'] for r in _ops_js(ops, mod, 'crOcsKernelList(%s)' % json.dumps(body))] == ['admin']
    kernels = _fn(ops, 'CrOcKernels')
    assert ("const clear = (k) => send('DELETE', `/ocfs2/kernels/${encodeURIComponent(k)}?cluster=${encodeURIComponent(clusterId)}`, "
            "{ password });") in kernels
    # only a failed check is cleared, with the password like every change of the list
    assert "{k.source === 'cluster' && k.bad && (" in kernels
    # Clear opens a dialog; its button sends with the password only, and the dialog closes once it went through
    assert "onClick={() => setListDlg({ mode: 'clear', kernel: k.kernel })}" in kernels
    assert 'disabled={busy || !password} data-cr-oc-kernel-confirm={listDlg.kernel}' in kernels
    assert "if (await (mode === 'clear' ? clear : remove)(listDlg.kernel)) setListDlg(null);" in kernels
    assert 'rows: crOcsKernelList(r.data, clusterId)' in kernels


# --- the wizard -------------------------------------------------------------------------------------

def _wizard(mod, scenario):
    logic = _logic(mod, 'CrOcWizard', '\n            return (',
                   ['step', 'next', 'checkKey', 'kRows', 'kNode', 'kWhy', 'unchecked', 'set', 'setLunArray', 'setStep', 'setPick',
                    'setName', 'labelHb', 'pickLun', 'runPre', 'runCheck', 'go', 'hb', 'setKcheck', 'setKAck', 'setGuard'])
    return _run(HOOKS + _head(mod) + _fn(mod, 'useCrOcLuns') + _store_ok(mod) + "const CR_OC_WIZARD = [];\n" + logic + """
const P = { clusterId: 'c1', onClose: () => {}, onChanged: () => {} };
const DATA = %(data)s;
let w;
const again = () => { w = render(CrOcWizard, P); };
const plan = (facts) => ({ op: 'domain-create', ok: true, digest: '%(digest)s', refusals: [], warnings: [], infos: [], steps: [], facts,
                           confirm: { password: true, type_text: [] } });
// a new domain on three nodes up to its kernel step, the plan of the domain step answered with facts
async function toKernel(facts) {
    H.state = []; H.refs = []; H.effects = [];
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
    await answer('/luns', 200, { luns: %(luns)s });
    again();
    w.pickLun(DATA);
    w.setLunArray('array-c');
    again();
    w.go('options');
    again();
    w.set('storeid', 'san-ds1');
    again();
    w.go('domain');
    again();
    w.hb.forEach(h => w.labelHb(h.wwid, 'array-a'));
    w.setName('SAN one');
    again();
    w.runCheck();
    await answer('/plan', 200, plan(facts));
    again();
    const from = w.next;
    w.go('kernel');
    again();
    return from;
}
async function scenario() {
%(scenario)s
}""" % {'data': json.dumps(DATA), 'digest': DIGEST, 'luns': json.dumps([_lun(HB[0]), _lun(HB[1]), _big(DATA)]), 'scenario': scenario})


def test_the_wizard_goes_on_from_a_kernel_nobody_checked_only_with_a_check_or_the_word(mod):
    nodes = {'node1': _node(REL, 'tested', source='cluster'), 'node2': _node(REL, 'untested'), 'node3': _node(REL, 'patch', NEW, 'untested')}
    tested = {n: _node(REL, 'tested', source='shipped') for n in ('node1', 'node2', 'node3')}
    got = _wizard(mod, """
    const from = await toKernel({ kernels: %(nodes)s, kernel_check_node: 'node2' });
    const first = [w.step, w.next, w.unchecked, w.kNode, w.kRows.map(r => [r.node, r.state, r.next])];
    const key = JSON.parse(w.checkKey);
    w.setKcheck('later');
    again();
    const later = [w.next, JSON.parse(w.checkKey).kernel_check];
    w.setKAck(true);
    again();
    const acked = w.next;
    w.setGuard(false);
    again();
    const guard = [w.next, JSON.parse(w.checkKey).kernel_pin_guard];
    // the choice is part of the plan: the domain step wants its check again
    w.setStep('domain');
    again();
    const stale = w.next;
    // every node on a tested kernel: later needs no word
    await toKernel({ kernels: %(tested)s, kernel_check_node: null, kernel_check_reason: 'kernel_tested' });
    w.setKcheck('later');
    again();
    const calm = [w.unchecked, w.next, w.kNode, w.kWhy];
    // a plan that names no kernels says nothing of them: nothing counts as checked
    await toKernel({ kernel_check_node: 'node9!' });
    const blind = [w.unchecked, w.kRows.length, w.kNode, w.next];
    w.setKcheck('later');
    again();
    blind.push(w.next);
    // a reason the panel has no words for is said as the server named it
    await toKernel({ kernels: %(nodes)s, kernel_check_node: null, kernel_check_reason: 'no node can be emptied' });
    const odd = w.kWhy;
    // a node the plan could not read is no tested one
    await toKernel({ kernels: { node1: %(one)s, node2: %(one)s, node3: null }, kernel_check_node: null, kernel_check_reason: 'no_node' });
    const unread = [w.unchecked, w.kRows.map(r => [r.node, r.state]), w.kWhy, w.next];
    // with no node for it, a check after setup is none: going on takes the word as for later
    w.setKAck(true);
    again();
    unread.push(w.next);
    return { from, first, key, later, acked, guard, stale, calm, blind, odd, unread };
""" % {'nodes': json.dumps(nodes), 'tested': json.dumps(tested), 'one': json.dumps(_node(REL, 'tested', source='cluster'))})
    assert got['from'] == 'kernel'
    assert got['first'] == ['kernel', 'plan', True, {'node': 'node2', 'why': ''},
                            [['node1', 'tested', REL], ['node2', 'untested', REL], ['node3', 'patch', NEW]]]
    assert (got['key']['kernel_check'], got['key']['kernel_pin_guard']) == ('after', 1)
    assert got['later'] == [False, 'later'] and got['acked'] == 'plan'
    assert got['guard'] == ['plan', 0] and got['stale'] is False
    assert got['calm'] == [False, 'plan', {'node': '', 'why': 'kernel_tested'}, 'ocfs2KqWhyTested']
    assert got['blind'] == [True, 0, {'node': '', 'why': ''}, False, False]
    assert got['odd'] == 'no node can be emptied'
    assert got['unread'] == [True, [['node1', 'tested'], ['node2', 'tested'], ['node3', 'unknown']], 'ocfs2KqWhyNoNode', False,
                             'plan']


def test_the_kernel_step_shows_the_notice_always_and_the_way_out_with_the_check(mod):
    wizard = _fn(mod, 'CrOcWizard')
    step = _between(wizard, "{step === 'kernel' && (", "{(step === 'plan' || step === 'job') && (")
    # the notice in warning tone stands before anything that depends on the kernels
    notice = '<CrNcState id="oc-kq-notice" kind="warning" data-cr-oc-kq-notice="">{t(\'ocfs2KqNotice\')}</CrNcState>'
    assert step.index(notice) < step.index('{unchecked ? (')
    unchecked = _between(step, '{unchecked ? (', ') : <p className="cr-muted" data-cr-oc-kq-checked="">')
    # what a check does and the way out, then the choice; later, or a check after setup with no
    # node to take it, shows its acknowledgement
    assert unchecked.index('<CrOcKqHow />') < unchecked.index('data-cr-oc-field="kernel_check"')
    assert '{!kAfter && (' in unchecked and 'checked={kAck}' in unchecked
    assert "const kAfter = kcheck === 'after' && !!kNode.node;" in wizard
    assert 'const kernelOk = !!seen && (!unchecked || kAfter || kAck);' in wizard
    # the guard shows whatever the kernels are, with its line on the boot configuration
    assert step.index('data-cr-oc-field="kernel_pin_guard"') > step.index('data-cr-oc-kq-checked=""')
    assert "t('ocfs2KqGuardHint')" in step
    how = _fn(mod, 'CrOcKqHow')
    assert [m for m in re.findall(r"t\('(ocfs2KqHow\w+|ocfs2KqWayOut)'\)", how)] == ['ocfs2KqHowMaint', 'ocfs2KqHowReboot', 'ocfs2KqHowSoak',
                                                                                     'ocfs2KqWayOut']
    en = _blocks()['en']
    assert _value(en, 'ocfs2KqNotice') == NOTICE
    assert '"Advanced options"' in _value(en, 'ocfs2KqWayOut') and 'boot menu' in _value(en, 'ocfs2KqWayOut')
    assert 'boot configuration of every member' in _value(en, 'ocfs2KqGuardHint')
    assert [_value(en, k) for k in ('ocfs2KqHowMaint', 'ocfs2KqHowReboot', 'ocfs2KqHowSoak')] == [
        'One node goes into maintenance and its guests move to other nodes.', 'It reboots once and runs the checks.',
        'It stays under watch for the soak time.']
    # what a check on a cluster covers, and that crash, path loss and fencing are not among it
    covers = _value(en, 'ocfs2KqCovers')
    for word in ('mounting', 'reboot', 'mixed kernels', 'I/O', 'locks', 'reflink', 'discard', 'soak', 'crash', 'path', 'fencing'):
        assert word in covers, word
    assert "const CR_OC_WIZARD = ['pre', 'lun', 'options', 'domain', 'kernel', 'plan', 'job'];" in mod


# --- the pin guard ----------------------------------------------------------------------------------

def _guard(mod, ops, scenario):
    logic = _logic(ops, 'CrOcKernelGuard', '\n            return (', ['on', 'changed', 'save', 'setWant', 'setPassword', 'why'])
    return _run(HOOKS + _head(mod) + _ops_head(ops) + logic + """
let told = 0, g;
const P = (stored, canWrite) => ({ clusterId: 'c1', d: { domain: 'pp1', kernel_pin_guard: stored }, canWrite, onChanged: () => { told += 1; } });
async function scenario() {
%s
}""" % scenario)


def test_the_pin_guard_goes_out_only_changed_with_the_password(mod, ops):
    got = _guard(mod, ops, """
    // the password typed, the box as the server holds it (untouched, or ticked back): nothing to send
    g = render(CrOcKernelGuard, P(true, true));
    g.setPassword('pw');
    g = render(CrOcKernelGuard, P(true, true));
    await g.save();
    g.setWant(true);
    g = render(CrOcKernelGuard, P(true, true));
    await g.save();
    const unchanged = [g.on, g.changed, asked.length];
    g.setPassword('');
    g.setWant(false);
    g = render(CrOcKernelGuard, P(true, true));
    await g.save();
    const nopw = [g.on, g.changed, asked.length];
    g.setPassword('pw');
    g = render(CrOcKernelGuard, P(true, false));
    await g.save();
    const readonly = asked.length;
    g = render(CrOcKernelGuard, P(true, true));
    g.save();
    await settle();
    const sent = asked.map(a => [a.method, a.url, a.body]);
    // an answer that says another state than asked for is no answer
    await answer('/kernel-pin-guard', 200, { success: true, kernel_pin_guard: true });
    g = render(CrOcKernelGuard, P(true, true));
    const odd = [g.changed, g.why, told];
    g.setPassword('pw');
    g = render(CrOcKernelGuard, P(true, true));
    g.save();
    await settle();
    await answer('/kernel-pin-guard', 200, { success: true, kernel_pin_guard: false });
    g = render(CrOcKernelGuard, P(true, true));
    return { unchanged, nopw, readonly, sent, odd, done: [g.changed, g.on, told, g.why] };
""")
    assert got['unchanged'] == [True, False, 0]
    assert got['nopw'] == [False, True, 0]
    assert got['readonly'] == 0
    assert got['sent'] == [['POST', '/api/clusters/c1/ocfs2/domain/kernel-pin-guard', {'enabled': False, 'password': 'pw'}]]
    assert got['odd'] == [True, 'ocfs2AnswerIncomplete', 0]
    # once the server holds it the box shows the status again, and the status is read
    assert got['done'] == [False, True, 1, '']
    kernels = _fn(ops, 'CrOcKernels')
    # the guard shows where the status reports it, and changes for whoever may change the tested list: the
    # Admin role on an instance that acts, also with the server switch off (it acts only while that is on)
    assert "const guarded = typeof d.kernel_pin_guard === 'boolean';" in kernels
    assert '{guarded && <CrOcKernelGuard clusterId={clusterId} d={d} canWrite={listed} onChanged={onChanged} />}' in kernels


# --- the run ----------------------------------------------------------------------------------------

def test_the_run_of_a_check_reads_its_checks_result_and_pin_strictly(mod):
    kq = {'node': 'node2', 'kernel': NEW, 'variant': 'candidate', 'step': 'soak', 'soak_until': 1764590000,
          'checks': [{'name': 'soak', 'ok': None}, {'name': 'mount', 'ok': True, 'detail': '2 datastores'}, {'name': 'brand_new', 'ok': False},
                     {'name': 'modules', 'ok': 1}, {'name': '', 'ok': True}, {'ok': True}, 'x'],
          'result': None, 'pinned': {'kernel': REL, 'reason': ' o2cb did not come online '}}
    got = _js(mod, '''[crOcKq({ kq: %s }), crOcKq({ kq: { variant: 'running', result: 'great', soak_until: -1, pinned: { kernel: '' } } }),
        crOcKq({ id: 'x' }), crOcKq(null), crOcKq({ kq: [] }),
        [0, 59, 61, 3600, 3725, -5, NaN, 59.9].map(crOcLeft)]''' % json.dumps(kq))
    a = got[0]
    # in the order the checks go, one the panel does not know at the end; ok only where the server said true or false
    assert [(c['name'], c['ok']) for c in a['checks']] == [('modules', None), ('mount', True), ('soak', None), ('brand_new', False)]
    assert a['checks'][1]['detail'] == '2 datastores'
    assert (a['node'], a['kernel'], a['variant'], a['step'], a['soakUntil'], a['result']) == ('node2', NEW, 'candidate', 'soak', 1764590000, None)
    assert a['pinned'] == {'kernel': REL, 'reason': 'o2cb did not come online'}
    b = got[1]
    assert (b['variant'], b['result'], b['soakUntil'], b['pinned'], b['checks']) == ('running', None, None, None, [])
    assert got[2] is None and got[3] is None and got[4] is None
    assert got[5] == ['0:00', '0:59', '1:01', '1:00:00', '1:02:05', '0:00', '0:00', '0:59']


def _kq_run(mod, ops, cases):
    logic = _logic(ops, 'CrOcKqRun', '\n            return (', ['steps', 'at', 'soaking', 'outcome'])
    return _run(HOOKS + _head(mod) + _ops_head(ops) + logic + """
Date.now = () => 1000 * 1000;
async function scenario() {
    return %s.map(([kq, state]) => { H.state = []; H.refs = []; H.effects = []; return render(CrOcKqRun, { kq: crOcKq({ kq }), state }); });
}""" % json.dumps(cases))


def test_the_run_shows_its_steps_and_counts_the_soak_down_while_it_runs(mod, ops):
    cases = [[{'step': 'checks'}, 'running'],
             [{'variant': 'running', 'step': 'reboot'}, 'running'],
             [{'step': 'soak', 'soak_until': 1600}, 'running'],
             [{'step': 'soak', 'soak_until': 900}, 'running'],
             [{'step': 'soak', 'soak_until': 1600}, 'failed'],
             [{'step': 'done', 'result': 'tested'}, 'done'],
             [{'step': 'failed', 'result': 'bad'}, 'running'],
             [{'step': 'done', 'result': 'bad'}, 'failed'],
             [{'step': 'finish', 'result': 'tested'}, 'running'],
             [{'step': 'not_back'}, 'failed'],
             [{'step': 'did_not_boot'}, 'running']]
    got = _kq_run(mod, ops, cases)
    full = ['maintenance', 'leave', 'pin', 'reboot', 'checks', 'soak', 'finish']
    assert got[0] == {'steps': full, 'at': 4, 'soaking': False, 'outcome': ''}
    # the running kernel is pinned for good as well, so the reboot comes back on it: the same steps
    assert got[1] == {'steps': full, 'at': 3, 'soaking': False, 'outcome': ''}
    # the countdown only while the job runs and the soak is not over
    assert [g['soaking'] for g in got[2:5]] == [True, False, False]
    # a check that passed went through every step; the way back, and its end, are no step of the list
    assert [g['at'] for g in got[5:9]] == [7, -1, -1, 6]
    # not back and back on the old kernel are said with their codes
    assert [g['outcome'] for g in got[8:]] == ['', 'not_back', 'did_not_boot']
    run = _fn(ops, 'CrOcKqRun')
    # no clock of its own: the job is read every two seconds while it runs
    assert 'setInterval' not in ops and 'setTimeout' not in run
    assert "crFill(t('ocfs2KqPinnedBecause'), { kernel: kq.pinned.kernel, failed: kq.kernel || '?' })" in run
    assert "{kq.result === 'bad' && (" in run and "{kq.result === 'tested' && (" in run
    job = _fn(mod, 'CrOcJob')
    # the job log shows the run of a kernel check above its steps; the part comes through crOcPart
    assert "const KqRun = kq ? crOcPart('CrOcKqRun') : null;" in job
    assert job.index('{KqRun && <KqRun kq={kq} state={job.state} />}') < job.index('data-cr-oc-log=""')
    assert "CrOcKqRun: typeof CrOcKqRun === 'function' && CrOcKqRun," in _fn(mod, 'crOcPart')


def test_a_job_that_failed_is_read_as_failed_and_no_longer_polled(mod):
    # the view of a failed job carries its error, which a plain answer would be refused for
    got = _run(HOOKS + _head(mod) + _fn(mod, 'useCrOcJob') + """
const ID = '0123456789abcdef';
const Job = () => useCrOcJob(() => ({}), 'c1', ID);
async function scenario() {
    let v = render(Job, {});
    await answer('/jobs/' + ID, 200, { id: ID, kind: 'kernel-qualify', state: 'failed', error: 'o2cb did not come online', steps: [] });
    v = render(Job, {});
    const failed = [v.job && v.job.state, v.job && v.job.error, v.stale, v.lost, asked.length];
    // a refusal is still none: another job, or an error without a job
    H.state = []; H.refs = []; H.effects = [];
    v = render(Job, {});
    await answer('/jobs/' + ID, 200, { id: 'ffffffffffffffff', state: 'running', error: '' });
    v = render(Job, {});
    const other = [v.job, v.stale];
    H.state = []; H.refs = []; H.effects = [];
    v = render(Job, {});
    await answer('/jobs/' + ID, 403, { error: 'Permission denied', id: ID, state: 'failed' });
    v = render(Job, {});
    return { failed, other, refused: [v.job, v.stale] };
}""")
    # shown with its state and why, and not read again once it ended
    assert got['failed'] == ['failed', 'o2cb did not come online', False, False, 1]
    assert got['other'] == [None, True]
    assert got['refused'] == [None, True]


# --- the codes and the texts ------------------------------------------------------------------------

# what a kernel check plan refuses or notes, what the plan of a new domain says of its kernels, what
# the status says of checks and pins, and how a run ends
KQ_CODES = ('kq_node_not_healthy', 'kq_too_few_members', 'kq_node_in_maintenance', 'kq_job_running', 'kq_kernel_unknown',
            'kq_kernel_not_installed', 'kq_kernel_not_ready', 'kq_kernel_bad', 'kq_kernel_tested', 'kq_next_boot_pinned',
            'kq_pin_unreadable', 'kq_capacity', 'kq_support_note', 'kq_way_out', 'kq_after_setup', 'kq_later', 'kq_running',
            'kq_not_back', 'kq_interrupted', 'kernel_check_pending', 'kernels_unreadable', 'jobs_unreadable', 'kernel_pin_guard_on',
            'kernel_pin_guard_off', 'kernel_pin_guard_due', 'kernel_pin_guard_pinned', 'kernel_pin_guard_nothing', 'kernel_pin_failed',
            'kernel_pin_admin', 'guard_changed', 'did_not_boot', 'not_back')


def test_the_codes_of_a_check_get_a_headline_and_an_unknown_one_keeps_the_server_sentence(mod):
    got = _js(mod, '''[%s.map(crOcCodeKey), crOcWhy(k => k, { code: 'not_back', error: 'node2 is not back after 20 min', status: 409 }),
        crOcWhy(k => k, { code: 'kq_something_new', error: 'node2 holds a lock', status: 409 }),
        crOcWhy(k => k, { code: 'did_not_boot', error: '', status: 409 })]''' % json.dumps(KQ_CODES))
    assert all(got[0]), [c for c, k in zip(KQ_CODES, got[0]) if not k]
    en = _blocks()['en']
    assert all(_value(en, k) for k in got[0])
    assert got[1] == 'ocfs2CodeKqNotBack: node2 is not back after 20 min'
    assert got[2] == 'node2 holds a lock'
    assert got[3] == 'ocfs2CodeKqDidNotBoot'
    assert 'Advanced options' in _value(en, 'ocfs2CodeKqNotBack')
    # the item of a node that is not back and the end of its run say the same, the way out with it
    assert _js(mod, "[crOcCodeKey('kq_not_back'), crOcCodeKey('not_back')]") == ['ocfs2CodeKqNotBack'] * 2


def test_the_texts_of_the_check_are_english_once_before_the_tail(mod, ops):
    src = mod + ops
    keys = sorted(set(re.findall(r"'(ocfs2(?:Kq|CodeKq|KernelSrc)[A-Za-z0-9]*|ocfs2KernelNotReady|ocfs2StepKernel)'", src)))
    assert len(keys) > 90
    en = _blocks()['en']
    tail = en.index(TAIL)
    for key in keys:
        assert len(re.findall(rf'^ {{16}}{key}: ', en, re.M)) == 1, key
        assert re.search(rf'^ {{16}}{key}: ', en, re.M).start() < tail, key
        value = _value(en, key)
        assert value and '\u2014' not in value and '\u2013' not in value, key
    # the next boot has a column of its own: its old line is gone from every block
    assert all(not re.search(r'^ {16}ocfs2KernelNext: ', b, re.M) for b in _blocks().values())
    icons = _read('web', 'src', 'icons.js')
    for name in sorted(set(re.findall(r'Icons\.([A-Za-z0-9]+)', _fn(ops, 'CrOcKernels') + _fn(ops, 'CrOcKernelGuard')))):
        assert re.search(rf'^\s+{name}:', icons, re.M), name


# --- runtime ----------------------------------------------------------------------------------------

KERNELS = {'node1': _node(REL, 'tested', source='cluster'),
           'node2': _node(REL, 'untested', NEW, 'untested'),
           'node3': _node(REL, 'tested', source='shipped', pin={'kernel': REL, 'next_boot_kernel': None, 'by': 'pegaprox',
                                                                 'reason': f'pinned to {REL} because {NEW} failed modules'})}


def test_runtime_the_kernel_step_takes_a_check_or_the_word_and_sends_both_choices(open_app):
    plan = dict(DOMAIN_PLAN, facts=dict(DOMAIN_PLAN['facts'], kernels=KERNELS, kernel_check_node='node2'))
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
    wiz.locator('[data-cr-oc-field="storeid"]').fill('san-ds1')
    wiz.locator('[data-cr-oc-next="options"]').click()
    wiz.locator('[data-cr-oc-field="name"]').fill('SAN one')
    wiz.locator(f'[data-cr-oc-hb="{HB[2]}"]').check()
    for w, label in zip(HB, ('array-a', 'array-b', 'array-a')):
        wiz.locator(f'[data-cr-oc-array-input="{w}"]').fill(label)
    wiz.locator('[data-cr-oc-check]').click()
    wiz.locator('[data-cr-oc-plan="domain-create"]').wait_for(timeout=8000)
    wiz.locator('[data-cr-oc-next="domain"]').click()
    step = wiz.locator('[data-cr-oc-kernel-step]')
    step.wait_for(timeout=8000)
    # each node with its kernels, the notice always, and for a kernel nobody checked here the way of a check
    assert step.locator('[data-cr-oc-kernel-table="wizard"] [data-cr-oc-kernel-node]').count() == 3
    assert ' '.join(step.locator('[data-cr-oc-kq-notice]').inner_text().split()) == NOTICE
    assert step.locator('[data-cr-oc-kq-how] li').count() == 3 and 'Advanced options' in step.locator('[data-cr-oc-kq-way-out]').inner_text()
    assert REL in step.locator('[data-cr-oc-kernel-node="node3"]').inner_text()
    # the pin shows the kernel it holds, and why in its title
    pin = step.locator('[data-cr-oc-kernel-node="node3"] [data-cr-oc-kernel-pin]')
    assert pin.inner_text().strip() == REL and f'because {NEW} failed' in pin.get_attribute('title')
    assert 'node2' in step.locator('[data-cr-oc-kq-when="after"]').inner_text()
    nxt = wiz.locator('[data-cr-oc-next="kernel"]')
    assert step.locator('[data-cr-oc-kq-when="after"] input').is_checked() and not nxt.is_disabled()
    # later takes the admin's word
    step.locator('[data-cr-oc-kq-when="later"] input').check()
    assert nxt.is_disabled()
    step.locator('[data-cr-oc-kq-ack] input').check()
    assert not nxt.is_disabled()
    guard = step.locator('[data-cr-oc-field="kernel_pin_guard"] input')
    assert guard.is_checked()
    guard.uncheck()
    nxt.click()
    start = wiz.locator('[data-cr-oc-start="domain-create"]')
    start.wait_for(timeout=8000)
    plan_url = [u for u in app.server.urls if '/plan' in u][-1]
    assert 'kernel_check=later' in plan_url and 'kernel_pin_guard=0' in plan_url
    for i, w in enumerate(DOM_TYPED):
        wiz.locator(f'[data-cr-oc-typed-input="{i}"]').fill(w)
    wiz.locator('[data-cr-oc-password-input]').fill('secret')
    start.click()
    wiz.locator(f'[data-cr-oc-job-id="{JOB_ID}"]').wait_for(timeout=8000)
    body = app.server.bodies[f'{OC}/domain'][-1]
    assert (body['kernel_check'], body['kernel_pin_guard']) == ('later', False)
    assert not app.errors, app.errors


def _kq_job(state, **kq):
    run = {'node': 'node2', 'kernel': NEW, 'variant': 'candidate', 'step': 'soak', 'soak_until': FIXED + 600, 'result': None, 'pinned': None,
           'checks': [{'name': n, 'ok': True, 'detail': ''} for n in ('modules', 'o2cb', 'regions', 'mount')] + [{'name': 'soak', 'ok': None}]}
    run.update(kq)
    return dict(_job(state, 2), kind='kernel-qualify', kq=run)


def test_runtime_the_panel_checks_a_kernel_shows_the_run_and_switches_the_guard(open_app):
    listing = {'shipped': [], 'list_version': '2026-12-01', 'kernels': [
        {'kernel': NEW, 'kind': 'release', 'source': 'cluster', 'result': 'bad', 'note': 'o2cb did not come online', 'checks': ['modules'],
         'added_by': 'root', 'added_at': '2026-11-30T10:00:00Z', 'cluster_id': 'c1', 'node': 'node3', 'soak_minutes': 60},
        {'kernel': '7.0.20-1-pve', 'kind': 'release', 'source': 'cluster', 'result': 'ok', 'note': '', 'checks': ['mount'],
         'added_by': 'root', 'added_at': '', 'cluster_id': 'c2', 'node': 'node1', 'soak_minutes': 60}]}
    facts = {'node': 'node2', 'kernel': NEW, 'running': REL, 'variant': 'candidate', 'soak_minutes': 30, 'return_guests': True, 'guests': 2,
             'others': ['node1', 'node3'], 'checks': ['modules', 'o2cb', 'mount', 'soak']}
    app = open_app(extra=_reads(_status([_domain(kernels=KERNELS, kernel_pin_guard=True)]), {
        ('GET', '/api/ocfs2/kernels'): (200, listing),
        ('DELETE', f'/api/ocfs2/kernels/{NEW}'): (200, dict(listing, success=True)),
        ('GET', f'{OC}/plan'): (200, _plan('kernel-qualify', facts=facts)),
        ('POST', f'{OC}/kernel-qualify'): (202, {'success': True, 'job_id': JOB_ID, 'job': _kq_job('running')}),
        ('GET', f'{OC}/jobs/{JOB_ID}'): (200, _kq_job('running')),
        ('POST', f'{OC}/domain/kernel-pin-guard'): (200, {'success': True, 'kernel_pin_guard': False})}))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    dom.wait_for(timeout=8000)
    _tab(dom, 'kernels')
    sec = page.locator('[data-cr-oc-kernels="ppexample012"]')
    sec.wait_for(timeout=8000)
    assert sec.locator('[data-cr-oc-kernel-node]').count() == 3
    # the pin cell shows the pinned kernel in full; who pinned it and why is its title
    pin = sec.locator('[data-cr-oc-kernel-node="node3"] [data-cr-oc-kernel-pin]')
    assert pin.inner_text().strip() == REL and pin.locator('.cr-mono').inner_text() == REL
    assert pin.get_attribute('title').startswith(f'Pinned to {REL} by PegaProx: ') and f'because {NEW} failed' in pin.get_attribute('title')
    assert pin.evaluate('e => { const td = e.closest("td"); return td.scrollWidth <= td.clientWidth; }')
    assert 'does not test a node crash' in sec.locator('[data-cr-oc-kq-covers]').inner_text()
    # a check beside each kernel nobody checked here: both kernels of node2, none of the tested ones
    assert sec.locator('[data-cr-oc-kq-open]').evaluate_all('xs => xs.map(x => x.dataset.crOcKqOpen)') == [f'node2:{REL}', f'node2:{NEW}']
    # the failed check here is listed and cleared for this cluster; the one of another cluster is not
    sec.locator(f'[data-cr-oc-kernel-row="{NEW}"][data-cr-oc-kernel-source="cluster"]').wait_for(timeout=8000)
    assert sec.locator('[data-cr-oc-kernel-row="7.0.20-1-pve"]').count() == 0
    # its source is a tag like the others of the column, and Clear is a bin that says its words in title and label
    row = sec.locator(f'[data-cr-oc-kernel-row="{NEW}"]')
    assert 'cr-badge-plain' in row.locator('.cr-badge').first.get_attribute('class')
    opener = row.locator(f'[data-cr-oc-kernel-clear="{NEW}"]')
    assert opener.inner_text().strip() == '' and 'cr-icon-btn' in opener.get_attribute('class')
    assert opener.get_attribute('title') == 'Clear...' and opener.get_attribute('aria-label') == f'Clear {NEW}'
    # Clear opens its dialog: the button there waits for the password, and the dialog goes once it went through
    opener.click()
    cd = page.locator('[data-cr-upd-dialog="oc-kernel-clear"]')
    clear = cd.locator(f'[data-cr-oc-kernel-confirm="{NEW}"]')
    assert clear.is_disabled()
    cd.locator('[data-cr-oc-kernel-password]').fill('secret')
    clear.click()
    cd.wait_for(state='detached', timeout=8000)
    assert [u for u in app.server.urls if '/api/ocfs2/kernels/' in u][-1].endswith(f'/api/ocfs2/kernels/{NEW}?cluster=c1')
    assert app.server.bodies[f'/api/ocfs2/kernels/{NEW}'][-1] == {'password': 'secret'}
    # the password went with the request: the next dialog of the list opens with the field empty again
    sec.locator('[data-cr-oc-kernel-mark]').click()
    md = page.locator('[data-cr-upd-dialog="oc-kernel-mark"]')
    md.locator('[data-cr-oc-kernel-password]').wait_for(timeout=8000)
    page.wait_for_function('() => document.querySelector(\'[data-cr-upd-dialog="oc-kernel-mark"] [data-cr-oc-kernel-password]\').value === ""',
                           timeout=8000)
    assert md.locator('[data-cr-oc-kernel-password]').input_value() == ''
    # its labels take one line each, so the kernel and the note start on one line
    kernel, note = md.locator('[data-cr-oc-field="kernel"]'), md.locator('[data-cr-oc-field="note"]')
    assert md.locator('label[for="cr-nc-oc-kernel"]').inner_text().strip() == 'Kernel release or series'
    assert kernel.bounding_box()['y'] == note.bounding_box()['y']
    md.locator('[data-cr-oc-dialog-close="kernel-mark"]').click()
    md.wait_for(state='detached', timeout=8000)
    # the guard is a switch: Turn off opens its dialog, which waits for the password, then it goes out alone
    switch = sec.locator('[data-cr-oc-kq-guard="on"] [data-cr-oc-field="kernel_pin_guard"]')
    assert switch.locator('input[role="switch"]').is_checked()
    switch.click()
    gd = page.locator('[data-cr-upd-dialog="oc-kq-guard"]')
    save = gd.locator('[data-cr-oc-kq-guard-save]')
    assert save.is_disabled()
    gd.locator('[data-cr-oc-kq-guard-password] input').fill('secret')
    save.click()
    page.wait_for_function('() => !document.querySelector("[data-cr-oc-kq-guard-save]")', timeout=8000)
    assert app.server.bodies[f'{OC}/domain/kernel-pin-guard'][-1] == {'enabled': False, 'password': 'secret'}
    # the check of the next kernel of node2: soak and guests first, then the plan, the password and Start
    sec.locator(f'[data-cr-oc-kq-open="node2:{NEW}"]').click()
    dlg = page.locator('[data-cr-upd-dialog="oc-kernel-qualify"]')
    dlg.wait_for(timeout=8000)
    assert 'Advanced options' in dlg.inner_text()
    soak = dlg.locator('[data-cr-oc-field="soak_minutes"]')
    assert soak.input_value() == '60'
    soak.fill('10')
    assert dlg.locator('[data-cr-oc-next="kernel-qualify"]').is_disabled()
    soak.fill('30')
    dlg.locator('[data-cr-oc-next="kernel-qualify"]').click()
    start = dlg.locator('[data-cr-oc-start="kernel-qualify"]')
    start.wait_for(timeout=8000)
    plan_url = [u for u in app.server.urls if '/plan' in u][-1]
    assert plan_url.endswith(f'/plan?op=kernel-qualify&node=node2&kernel={NEW}&soak_minutes=30&return_guests=1')
    assert 'node1, node3' in dlg.locator('[data-cr-nc-kv="oc-facts-kernel-qualify"]').inner_text()
    assert start.is_disabled()
    dlg.locator('[data-cr-oc-password-input]').fill('secret')
    start.click()
    run = dlg.locator('[data-cr-oc-kq-run]')
    run.wait_for(timeout=8000)
    assert app.server.bodies[f'{OC}/kernel-qualify'][-1] == {'node': 'node2', 'kernel': NEW, 'soak_minutes': 30, 'return_guests': True,
                                                            'digest': DIGEST, 'password': 'secret'}
    # the run: where it stands, the soak counting down from soak_until, each check
    assert run.locator('[data-cr-oc-kq-step="soak"]').get_attribute('data-state') == 'current'
    assert '10:00' in run.locator('[data-cr-oc-kq-soak-left]').inner_text()
    assert run.locator('[data-cr-oc-kq-ok="1"]').count() == 4 and run.locator('[data-cr-oc-kq-ok=""]').count() == 1
    # it fails: the pin that holds the node says why
    app.server.extra[('GET', f'{OC}/jobs/{JOB_ID}')] = (200, _kq_job('failed', step='done', result='bad',
                                                                     pinned={'kernel': REL, 'reason': 'o2cb did not come online'}))
    dlg.locator('[data-cr-oc-kq-result="bad"]').wait_for(timeout=8000)
    assert f'Pinned to {REL} because {NEW} failed' in dlg.locator(f'[data-cr-oc-kq-pinned="{REL}"]').inner_text()
    assert run.locator('[data-cr-oc-kq-soak-left]').count() == 0
    assert not app.errors, app.errors
