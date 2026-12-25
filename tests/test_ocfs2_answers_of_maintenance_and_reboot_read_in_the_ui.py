"""What the node handlers make of the OCFS2 answers of maintenance, reboot and the fill lock.

Leaving maintenance on a node of an OCFS2 domain answers 202: a job mounts the datastores again
and ends maintenance after that, before HA takes guests back. The handler (dashboard.js
handleMaintenanceToggle, which every layout calls) said "Maintenance mode exited" for any 2xx,
for a node that had not left yet. It now says what runs instead, with the server's message.

The codes PegaProx answers with (OCFS2_FILL_LOCKED, OCFS2_MAINTENANCE_REFUSED, OCFS2_REBOOT_HELD,
OCFS2_REJOIN_STARTED, OCFS2_REJOIN_FAILED) get a headline in the UI's language from
PegaProxApiErrors.coded (api_errors.js), followed by the server's own sentence, which names the
node or datastore. A code outside that list shows the sentence as it did.

The helper and the handlers are run in node with stand-ins for the dashboard around them.
LW Dec 2026
"""
import json
import os
import re
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TAIL = '// LW Oct 2026 (#625) - the banners of a group that fails over automatically'
CODES = {'OCFS2_FILL_LOCKED': 'apiErrOcfs2FillLocked', 'OCFS2_MAINTENANCE_REFUSED': 'apiErrOcfs2MaintRefused',
         'OCFS2_REBOOT_HELD': 'apiErrOcfs2RebootHeld', 'OCFS2_REJOIN_STARTED': 'apiErrOcfs2RejoinStarted',
         'OCFS2_REJOIN_FAILED': 'apiErrOcfs2RejoinFailed'}


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _handler(src, head):
    start = src.index(head)
    return src[start:src.index('\n            };', start) + len('\n            };')]


def _node(code):
    if not shutil.which('node'):
        pytest.skip('needs node')
    run = subprocess.run(['node', '-'], input=code, capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr[-2000:]
    return json.loads(run.stdout)


# the words, read from the English block: t() as the page has it for English
def _en():
    src = _read('web', 'src', 'translations.js')
    start = src.index('\n            en: {')
    end = re.compile(r'^ {12}[a-z]{2}: \{$', re.M).search(src, start + 10).start()
    return src[start:end]


def _t_js():
    words = {}
    for m in re.finditer(r"^ {16}(\w+): '((?:[^'\\]|\\.)*)',$", _en(), re.M):
        words[m.group(1)] = m.group(2).replace("\\'", "'")
    return 'const WORDS = ' + json.dumps(words) + ';\nconst t = (k) => WORDS[k] || k;\n'


# --- PegaProxApiErrors.coded -------------------------------------------------------------------

def _coded(cases):
    code = (_read('web', 'src', 'api_errors.js') + '\n' + _t_js()
            + 'const out = ' + json.dumps(cases) + '.map(([body, fb]) => PegaProxApiErrors.coded(body, t, fb));\n'
            + 'process.stdout.write(JSON.stringify(out));')
    return _node(code)


def test_a_known_code_gets_its_headline_and_keeps_what_the_server_said():
    out = _coded([[{'error': 'node2 holds san-ds1 open', 'code': 'OCFS2_REBOOT_HELD'}, 'x'],
                  [{'message': 'maintenance ends through the OCFS2 rejoin job 0123456789abcdef', 'code': 'OCFS2_REJOIN_STARTED',
                    'job_id': '0123456789abcdef'}, 'x'],
                  [{'error': 'san-ds1 is at 93 %, its limit is 90 %', 'code': 'OCFS2_FILL_LOCKED'}, 'x'],
                  [{'code': 'OCFS2_MAINTENANCE_REFUSED'}, 'x'],
                  [{'error': 'not mounted on node3', 'code': 'OCFS2_REJOIN_FAILED'}, 'x']])
    assert out == ['The reboot is held for the OCFS2 domain: node2 holds san-ds1 open',
                   'The OCFS2 datastores are mounted again first: maintenance ends through the OCFS2 rejoin job 0123456789abcdef',
                   'The OCFS2 datastore is over its fill limit: san-ds1 is at 93 %, its limit is 90 %',
                   'The OCFS2 domain cannot spare this node now',
                   'The OCFS2 datastores of the node are not mounted: not mounted on node3']


def test_anything_else_shows_the_server_sentence_or_the_fallback():
    out = _coded([[{'error': 'Node not found', 'code': 'NOT_FOUND'}, 'fallback'],
                  [{'error': {'dport': 'invalid'}}, 'fallback'],
                  [None, 'fallback'],
                  [{}, 'fallback'],
                  # a code from the prototype of an object is no code of ours
                  [{'error': 'x', 'code': 'toString'}, 'fallback'],
                  [{'code': 'constructor'}, 'fallback']])
    assert out == ['Node not found', 'dport: invalid', 'fallback', 'fallback', 'x', 'fallback']


def test_every_code_has_its_english_words_before_the_pinned_tail():
    src = _read('web', 'src', 'api_errors.js')
    block = src[src.index('CODES: {'):src.index('},', src.index('CODES: {'))]
    assert dict(re.findall(r"(OCFS2_[A-Z_]+): '(\w+)'", block)) == CODES
    en = _en()
    tail = en.index(TAIL)
    for key in CODES.values():
        assert len(re.findall(rf'^ {{16}}{key}: ', en, re.M)) == 1, key
        assert re.search(rf'^ {{16}}{key}: ', en, re.M).start() < tail, key


# --- the maintenance handler --------------------------------------------------------------------

def _toggle(enable, status, body):
    dash = _read('web', 'src', 'dashboard.js')
    fn = _handler(dash, 'const handleMaintenanceToggle = async (nodeName, enable, options, forCluster) => {')
    code = (_read('web', 'src', 'api_errors.js') + '\n' + _t_js() + """
const toasts = [], calls = [], refreshed = [];
const API_URL = '/api';
const selectedCluster = { id: 'cluster1' };
// LW Dec 2026 - phase 3a (A6): the handler asks the kind of the cluster, an Incus member goes its own way (#542)
const allClusters = [selectedCluster], clusterKind = (c) => (c ? (c.cluster_type || 'proxmox') : '');
const haReadOnly = false, haRefusedRef = { current: null };
const setMaintDialog = () => calls.push('dialog');
const confirm = () => true;
const addToast = (m, type = 'success') => toasts.push([m, type]);
const fetchClusterMetrics = async (cid) => refreshed.push(cid);
const fetchSidebarClusterData = () => {};
const authFetch = async (url, opts) => {
    calls.push([opts.method, url]);
    return { status: STATUS, ok: STATUS >= 200 && STATUS < 300, json: async () => BODY };
};
const STATUS = """ + json.dumps(status) + ', BODY = ' + json.dumps(body) + ';\n' + fn + """
(async () => {
    await handleMaintenanceToggle('node2', """ + json.dumps(enable) + """, {});
    process.stdout.write(JSON.stringify({ toasts, calls, refreshed }));
})().catch(e => { console.error(e); process.exit(3); });
""")
    return _node(code)


def test_leaving_maintenance_while_the_rejoin_runs_is_not_reported_as_left():
    msg = 'maintenance ends through the OCFS2 rejoin job 0123456789abcdef'
    out = _toggle(False, 202, {'message': msg, 'job_id': '0123456789abcdef', 'code': 'OCFS2_REJOIN_STARTED'})
    assert out['calls'] == [['DELETE', '/api/clusters/cluster1/nodes/node2/maintenance']]
    assert out['toasts'] == [[f'The OCFS2 datastores are mounted again first: {msg}', 'info']]
    assert not any('exited' in m for m, _ in out['toasts'])
    assert out['refreshed'] == ['cluster1']
    # a 202 without a readable body still does not say it is over
    out = _toggle(False, 202, None)
    assert out['toasts'] == [['The OCFS2 datastores are mounted again first: node2', 'info']]


def test_a_plain_exit_still_says_exited_and_a_refusal_says_why():
    assert _toggle(False, 200, {'success': True})['toasts'] == [['Maintenance mode exited: node2', 'success']]
    out = _toggle(False, 409, {'error': 'san-ds1 is not mounted on node2', 'code': 'OCFS2_REJOIN_FAILED'})
    assert out['toasts'] == [['The OCFS2 datastores of the node are not mounted: san-ds1 is not mounted on node2', 'error']]
    assert out['refreshed'] == []
    out = _toggle(True, 409, {'error': 'node3 is out already', 'code': 'OCFS2_MAINTENANCE_REFUSED'})
    assert out['toasts'][-1] == ['The OCFS2 domain cannot spare this node now: node3 is out already', 'error']
    # without a code nothing changes
    assert _toggle(False, 500, {'error': 'boom'})['toasts'] == [['boom', 'error']]


def _enter(answers, typed):
    """handleMaintenanceToggle entering maintenance, the server answering each PUT in turn and
    prompt() answering typed (None: the admin cancels)."""
    dash = _read('web', 'src', 'dashboard.js')
    fn = _handler(dash, 'const handleMaintenanceToggle = async (nodeName, enable, options, forCluster) => {')
    code = (_read('web', 'src', 'api_errors.js') + '\n' + _t_js() + """
const toasts = [], bodies = [], asked = [];
const API_URL = '/api';
const selectedCluster = { id: 'cluster1' };
// LW Dec 2026 - phase 3a (A6): the handler asks the kind of the cluster, an Incus member goes its own way (#542)
const allClusters = [selectedCluster], clusterKind = (c) => (c ? (c.cluster_type || 'proxmox') : '');
const haReadOnly = false, haRefusedRef = { current: null };
const setMaintDialog = () => {};
const confirm = () => true;
const prompt = (text) => { asked.push(text); return TYPED; };
const addToast = (m, type = 'success') => toasts.push([m, type]);
const fetchClusterMetrics = async () => {};
const fetchSidebarClusterData = () => {};
const ANSWERS = """ + json.dumps(answers) + ', TYPED = ' + json.dumps(typed) + """;
const authFetch = async (url, opts) => {
    bodies.push(JSON.parse(opts.body));
    const [status, body] = ANSWERS[bodies.length - 1];
    return { status, ok: status >= 200 && status < 300, json: async () => body };
};
""" + fn + """
(async () => {
    await handleMaintenanceToggle('node2', true, {});
    process.stdout.write(JSON.stringify({ toasts, bodies, asked }));
})().catch(e => { console.error(e); process.exit(3); });
""")
    return _node(code)


SMALL = {'error': 'The OCFS2 domain pp1 has 2 node(s): with node2 out, one is left to carry its datastores. Type the node '
                  'name to take node2 out all the same.', 'code': 'OCFS2_MAINTENANCE_REFUSED', 'reason': 'ocfs2_domain_small',
         'typed': 'node2'}


def test_a_domain_below_three_nodes_spares_the_node_only_with_its_name_typed():
    out = _enter([[409, SMALL], [200, {'message': 'ok'}]], ' node2 ')
    # the refusal is asked with its headline and the server's words, then sent again with the name
    assert len(out['asked']) == 1 and out['asked'][0].startswith('The OCFS2 domain cannot spare this node now: The OCFS2 domain pp1')
    assert 'Type node2 to go on' in out['asked'][0]
    assert [b.get('accept_small_domain') for b in out['bodies']] == [None, 'node2']
    assert out['toasts'][-1] == ['Maintenance mode enabled: node2', 'success']
    # another name sends nothing more and says why; a cancel says nothing more
    out = _enter([[409, SMALL]], 'node3')
    assert len(out['bodies']) == 1 and out['toasts'][-1][1] == 'error'
    out = _enter([[409, SMALL]], None)
    assert len(out['bodies']) == 1 and all(kind == 'info' for _m, kind in out['toasts'])
    # a refusal without typed asks nothing: no word of the admin's goes past it
    out = _enter([[409, dict(SMALL, typed=None, reason='ocfs2_busy')]], 'node2')
    assert out['asked'] == [] and len(out['bodies']) == 1 and out['toasts'][-1][1] == 'error'


def test_a_held_reboot_names_its_reason():
    dash = _read('web', 'src', 'dashboard.js')
    fn = _handler(dash, 'const handleNodeAction = async (nodeName, action) => {')
    code = (_read('web', 'src', 'api_errors.js') + '\n' + _t_js() + """
const toasts = [];
const API_URL = '/api';
const selectedCluster = { id: 'cluster1' };
const haReadOnly = false, haRefusedRef = { current: null };
const confirm = () => true;
const addToast = (m, type = 'success') => toasts.push([m, type]);
const fetchClusterMetrics = async () => {};
const authFetch = async () => ({ status: 409, ok: false,
    json: async () => ({ error: 'the next boot kernel 7.0.99-1-pve is not on the tested list', code: 'OCFS2_REBOOT_HELD' }) });
""" + fn + """
(async () => {
    await handleNodeAction('node2', 'reboot');
    process.stdout.write(JSON.stringify(toasts));
})().catch(e => { console.error(e); process.exit(3); });
""")
    out = _node(code)
    assert out[-1] == ['The reboot is held for the OCFS2 domain: the next boot kernel 7.0.99-1-pve is not on the tested list', 'error']


def test_the_bundle_carries_it():
    bundle = _read('web', 'index.html')
    assert 'OCFS2_REJOIN_STARTED' in bundle and 'apiErrOcfs2RejoinStarted' in bundle
    assert 'PegaProxApiErrors.coded(' in bundle
    added = _read('web', 'src', 'api_errors.js')
    assert '\u2014' not in added[added.index('// LW Dec 2026'):added.index('// LW Oct 2026 (#1142)')]
