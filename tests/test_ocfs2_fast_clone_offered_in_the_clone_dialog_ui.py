"""Fast clone by reflink in the clone dialog (vm_modals.js CloneVmModal, dashboard.js handleCloneVm).

A stopped VM whose disks sit on one OCFS2 datastore can be cloned by reflink in seconds. The
dialog of a VM on a cluster of this site asks GET .../ocfs2/fast-clone?node=&vmid= once when it
opens. Where the answer is eligible it offers the fast clone, ticked, for a full clone on the
storage the disks are on: picking another storage unticks it. Where the guest is on OCFS2 but
the clone cannot be done there, one line says the first reason; a guest elsewhere, a refused
or failed check, gets nothing. The POST carries method reflink only for a fast clone (copy for
the plain clone offered after a refusal, nothing otherwise). Its 202 names a job, which the
dashboard reads every 2 s for up to 10 minutes, after the dialog closed as well; a job it may
not read or that is gone ends the watch at once, a failed read is tried again. A 409 with a
code keeps the dialog open with the reason and "Clone normally".

The pure part and the handlers run in node with stand-ins around them; the runtime tests drive
the built bundle in headless Chromium against the fake server of tests/test_ha_ui.py and skip
where Playwright is not installed.
LW Dec 2026
"""
import json
import os
import re
import shutil
import subprocess

import pytest

from test_ha_ui import CLUSTER, NODE_METRICS, SSE_TOKEN, VM, browser, _App, _FakeServer  # noqa: F401

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TAIL = '// LW Oct 2026 (#625) - the banners of a group that fails over automatically'
JOB = '0123456789abcdef'
KEYS = ('fastCloneLabel', 'fastCloneHint', 'fastCloneNotHere', 'fastCloneChecking', 'fastCloneStarted', 'fastCloneDone',
        'fastCloneFailed', 'fastCloneCloneNormally', 'fastCloneLost', 'fastCloneNoEnd', 'fastCloneNoJob')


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


def _en():
    src = _read('web', 'src', 'translations.js')
    start = src.index('\n            en: {')
    end = re.compile(r'^ {12}[a-z]{2}: \{$', re.M).search(src, start + 10).start()
    return src[start:end]


def _t_js():
    words = {m.group(1): m.group(2).replace("\\'", "'")
             for m in re.finditer(r"^ {16}(\w+): '((?:[^'\\]|\\.)*)',$", _en(), re.M)}
    return 'const WORDS = ' + json.dumps(words) + ';\nconst t = (k) => WORDS[k] || k;\n'


@pytest.fixture(scope='module')
def modals():
    return _read('web', 'src', 'vm_modals.js')


@pytest.fixture(scope='module')
def dash():
    return _read('web', 'src', 'dashboard.js')


# --- what the dialog makes of the check -------------------------------------------------------

def test_the_dialog_offers_it_only_on_an_eligible_answer_and_names_the_first_reason_otherwise(modals):
    head = modals[modals.index('        const FAST_CLONE_POLL_MS'):modals.index('        // Clone VM Modal')]
    eligible = {'eligible': True, 'datastore': 'san-ds1', 'storage': 'san-ds1', 'refusals': [],
                'disks': [{'key': 'scsi0', 'volume': 'san-ds1:100/vm-100-disk-0.qcow2', 'size_bytes': 34359738368}],
                'features_known': True}
    refused = {'eligible': False, 'datastore': 'san-ds1', 'storage': 'san-ds1', 'features_known': True,
               'refusals': [{'code': 'vm_not_stopped', 'severity': 'refusal', 'message': 'VM 100 is running', 'node': None},
                            {'code': 'vm_has_snapshots', 'severity': 'refusal', 'message': 'it has snapshots', 'node': None}]}
    cases = [eligible, refused,
             # not on OCFS2 at all: nothing to say
             {'eligible': False, 'datastore': None, 'storage': None, 'refusals': [{'code': 'disk_elsewhere', 'message': 'x'}]},
             # eligible without a storage to clone onto is no offer
             {'eligible': True, 'datastore': 'san-ds1', 'storage': None, 'refusals': []},
             {'eligible': 'yes', 'datastore': 'san-ds1', 'storage': 'san-ds1', 'refusals': []},
             {'eligible': False, 'datastore': 'san-ds1', 'refusals': [None, {'code': 'domain_busy'}]},
             None, [], 'eligible', {}]
    code = head + '\nprocess.stdout.write(JSON.stringify(' + json.dumps(cases) + '.map(fastCloneOffer)));'
    out = _node(code)
    assert out[0] == {'offer': True, 'storage': 'san-ds1', 'why': ''}
    assert out[1] == {'offer': False, 'storage': '', 'why': 'VM 100 is running'}
    assert out[2] == {'offer': False, 'storage': '', 'why': ''}
    assert out[3] == out[4] == {'offer': False, 'storage': '', 'why': ''}
    assert out[5] == {'offer': False, 'storage': '', 'why': 'domain_busy'}
    assert all(o == {'offer': False, 'storage': '', 'why': ''} for o in out[6:])
    assert 'const FAST_CLONE_POLL_MS = 2000;' in head and 'const FAST_CLONE_FOLLOW_MS = 600000;' in head


def test_the_dialog_asks_once_for_a_vm_of_this_site_and_sends_reflink_only_while_ticked(modals):
    dlg = modals[modals.index('function CloneVmModal('):modals.index('// VM Detail Modal Component')]
    # once, when it opens, with the node and the vmid; never for a cluster of another site
    assert dlg.count('/ocfs2/fast-clone?') == 1
    assert "`${API_URL}/clusters/${clusterId}/ocfs2/fast-clone?node=${encodeURIComponent(vm.node)}&vmid=${encodeURIComponent(vm.vmid)}`" in dlg
    assert "const askFast = isQemu && !!clusterId && !String(clusterId).includes('~');" in dlg
    effect = dlg[dlg.index('if (!askFast) return;'):]
    assert effect.index('}, []);') < effect.index('const fastView')
    # a full clone, ticked, on an eligible answer
    assert 'const fastOn = fastView.offer && useFast && cloneConfig.full;' in dlg
    assert "onClick={() => handleClone(fastOn ? 'reflink' : undefined)}" in dlg
    assert "onClick={() => handleClone('copy')}" in dlg
    assert 'onChange={(e) => pickStorage(e.target.value)}' in dlg
    assert 'if (name && name !== fastView.storage) setUseFast(false);' in dlg
    # only a plain true closes it: a refusal is an object and keeps it open with the reason
    assert 'if (ok === true) onClose();' in dlg
    assert 'else if (ok && ok.refused) { setFastRefused(ok.refused); setUseFast(false); }' in dlg
    assert 'onClick={handleClone}' not in dlg


# --- the handler and the watch of the job ------------------------------------------------------

def _clone(dash, method, status, body):
    fn = _handler(dash, 'const handleCloneVm = async (vm, cloneConfig) => {')
    cfg = {'newid': '201', 'name': 'web-clone', 'full': True, 'target_node': 'node1', 'target_storage': '',
           'description': '', 'ciuser': '', 'cipassword': '', 'sshkeys': '', 'ipconfig0': '', 'nameserver': '', 'searchdomain': ''}
    if method:
        cfg['method'] = method
    code = (_read('web', 'src', 'api_errors.js') + '\n' + _t_js() + """
const toasts = [], sent = [], followed = [], closed = [];
const API_URL = '/api';
const selectedCluster = { id: 'cluster1' };
const addToast = (m, type = 'success') => toasts.push([m, type]);
const setDashCloneVm = (v) => closed.push(v);
const fetchClusterResources = () => {};
const followFastClone = (...a) => followed.push(a);
const setTimeout = () => 0;
const authFetch = async (url, opts) => {
    sent.push([url, JSON.parse(opts.body)]);
    return { status: STATUS, ok: STATUS >= 200 && STATUS < 300, json: async () => BODY };
};
const STATUS = """ + json.dumps(status) + ', BODY = ' + json.dumps(body) + ';\n' + fn + """
(async () => {
    const back = await handleCloneVm({ vmid: 100, node: 'node1', type: 'qemu', _clusterId: 'cluster1' }, """ + json.dumps(cfg) + """);
    process.stdout.write(JSON.stringify({ back: back === undefined ? null : back, toasts, sent, followed, closed }));
})().catch(e => { console.error(e); process.exit(3); });
""")
    return _node(code)


def test_a_fast_clone_posts_reflink_and_watches_the_job_it_got(dash):
    out = _clone(dash, 'reflink', 202, {'success': True, 'method': 'reflink', 'newid': 201, 'job_id': JOB})
    assert out['back'] is True and out['closed'] == [None]
    (url, body), = out['sent']
    assert url == '/api/clusters/cluster1/vms/node1/qemu/100/clone' and body['method'] == 'reflink' and body['newid'] == 201
    assert out['toasts'] == [['Fast clone of 100 started', 'info']]
    assert out['followed'] == [['cluster1', JOB, 201]]
    # a 202 that names no job cannot be watched, and says so
    out = _clone(dash, 'reflink', 202, {'success': True, 'method': 'reflink', 'newid': 201})
    assert out['back'] is True and out['followed'] == []
    assert out['toasts'][-1] == ['The fast clone to VM 201 could not be followed to its end (the server named no job). '
                                 'Check the VM in Proxmox VE before you delete anything.', 'error']


def test_a_plain_clone_sends_no_method_and_the_plain_one_after_a_refusal_sends_copy(dash):
    out = _clone(dash, None, 200, {'success': True, 'message': 'Clone started'})
    assert 'method' not in out['sent'][0][1] and out['back'] is True and out['followed'] == []
    out = _clone(dash, 'copy', 200, {'success': True, 'message': 'Clone started'})
    assert out['sent'][0][1]['method'] == 'copy' and out['back'] is True
    # anything else the dialog might hold goes out as no method at all
    out = _clone(dash, 'snapshot', 200, {'success': True})
    assert 'method' not in out['sent'][0][1]


def test_a_refused_fast_clone_goes_back_to_the_dialog_and_nothing_else_does(dash):
    refusal = {'error': 'VM 100 is running', 'code': 'vm_not_stopped'}
    out = _clone(dash, 'reflink', 409, refusal)
    assert out['back'] == {'refused': {'code': 'vm_not_stopped', 'error': 'VM 100 is running'}}
    assert out['toasts'] == [] and out['closed'] == []
    # the plain clone refused, a 409 without a code, or another status: a toast as before
    for method, status, body in (('copy', 409, refusal), ('reflink', 409, {'error': 'busy'}),
                                 ('reflink', 403, {'error': 'relayed', 'code': 'relayed'})):
        out = _clone(dash, method, status, body)
        assert out['back'] is None and out['toasts'] == [[body['error'], 'error']], (method, status)
    # a server that does not know the method clones as it always did
    out = _clone(dash, 'reflink', 200, {'success': True, 'message': 'Clone started'})
    assert out['back'] is True and out['followed'] == [] and out['toasts'][0] == ['Clone started', 'success']


def _follow(dash, answers, follow_ms=400):
    fn = _handler(dash, 'const followFastClone = async (cId, jobId, newid) => {')
    code = (_read('web', 'src', 'api_errors.js') + '\n' + _t_js() + """
const FAST_CLONE_POLL_MS = 1, FAST_CLONE_FOLLOW_MS = """ + str(follow_ms) + """;
const toasts = [], asked = [], refreshed = [];
const API_URL = '/api';
const ANSWERS = """ + json.dumps(answers) + """;
const addToast = (m, type = 'success') => toasts.push([m, type]);
const fetchClusterResources = (cid) => refreshed.push(cid);
const authFetch = async (url) => {
    asked.push(url);
    const a = ANSWERS[Math.min(asked.length - 1, ANSWERS.length - 1)];
    if (a === null) return null;
    return { status: a[0], ok: a[0] >= 200 && a[0] < 300, json: async () => a[1] };
};
""" + fn + """
(async () => {
    await followFastClone('cluster1', '""" + JOB + """', 201);
    process.stdout.write(JSON.stringify({ toasts, asked: asked.length, url: asked[0], refreshed }));
})().catch(e => { console.error(e); process.exit(3); });
""")
    return _node(code)


def test_the_watch_tells_the_end_of_the_job_once(dash):
    running = [200, {'id': JOB, 'state': 'running', 'newid': 201, 'steps': []}]
    out = _follow(dash, [running, running, [200, {'id': JOB, 'state': 'done', 'newid': 201}]])
    assert out['url'] == f'/api/clusters/cluster1/ocfs2/fast-clone/{JOB}'
    assert out['asked'] == 3 and out['toasts'] == [['VM 201 is ready', 'success']] and out['refreshed'] == ['cluster1']
    out = _follow(dash, [running, [200, {'id': JOB, 'state': 'failed', 'error': 'the files exist already'}]])
    assert out['toasts'] == [['Fast clone failed: the files exist already', 'error']]
    partial = 'VM 201 may exist with the volumes san-ds1:201/vm-201-disk-0.qcow2; check it in Proxmox VE before you delete anything'
    out = _follow(dash, [[200, {'id': JOB, 'state': 'partial', 'error': partial}]])
    assert out['toasts'] == [[f'Fast clone failed: {partial}', 'error']] and out['asked'] == 1
    out = _follow(dash, [[200, {'id': JOB, 'state': 'interrupted'}]])
    assert out['toasts'] == [['Fast clone failed: interrupted', 'error']]


def test_a_failed_read_is_tried_again_and_a_gone_job_ends_the_watch(dash):
    done = [200, {'id': JOB, 'state': 'done', 'newid': 201}]
    out = _follow(dash, [None, [500, {'error': 'x'}], [503, {'code': 'HA_ACTIVE_UNREACHABLE'}], [200, None], [200, {'state': 7}], done])
    assert out['asked'] == 6 and out['toasts'] == [['VM 201 is ready', 'success']]
    for status, said in ((404, 'The job is not known'), (403, 'not yours'), (401, 'Unauthorized')):
        out = _follow(dash, [[status, {'error': said}], done])
        assert out['asked'] == 1, status
        assert out['toasts'] == [[f'The fast clone to VM 201 could not be followed to its end ({said}). '
                                  'Check the VM in Proxmox VE before you delete anything.', 'error']], status
    # never ending: stops when the time is up
    out = _follow(dash, [[200, {'id': JOB, 'state': 'running'}]], follow_ms=60)
    assert 1 <= out['asked'] and out['toasts'] == [['The fast clone to VM 201 could not be followed to its end '
                                                    '(it did not end within 10 minutes). Check the VM in Proxmox VE '
                                                    'before you delete anything.', 'error']]


def test_the_words_are_english_once_before_the_pinned_tail_and_in_the_bundle():
    en = _en()
    tail = en.index(TAIL)
    bundle = _read('web', 'index.html')
    for key in KEYS:
        assert len(re.findall(rf'^ {{16}}{key}: ', en, re.M)) == 1, key
        assert re.search(rf'^ {{16}}{key}: ', en, re.M).start() < tail, key
        assert key in bundle, key
    assert 'function fastCloneOffer(' in bundle and '/ocfs2/fast-clone/' in bundle


# --- runtime ------------------------------------------------------------------------------------

CLONE = '/api/clusters/c1/vms/node1/qemu/100/clone'
CHECK = '/api/clusters/c1/ocfs2/fast-clone'
STOPPED = dict(VM, status='stopped', node='node1')
METRICS = {'node1': next(iter(NODE_METRICS.values()))}
ELIGIBLE = {'eligible': True, 'datastore': 'san-ds1', 'storage': 'san-ds1', 'refusals': [], 'features_known': True,
            'disks': [{'key': 'scsi0', 'volume': 'san-ds1:100/vm-100-disk-0.qcow2', 'size_bytes': 34359738368}]}
DATASTORES = {'shared': [{'storage': 'san-ds1', 'type': 'dir', 'content': 'images', 'avail': 10 * 2**30, 'shared': 1},
                         {'storage': 'nfs-shared', 'type': 'nfs', 'content': 'images,rootdir', 'avail': 10 * 2**30, 'shared': 1}],
              'local': {}, 'nodes': ['node1']}


def _dialog(browser, check, clone):  # noqa: F811
    app = _App(browser, _FakeServer(role='standalone', layout='modern', clusters=[CLUSTER], resources=[STOPPED],
                                    metrics=METRICS, extra={
        **SSE_TOKEN, ('GET', CHECK): check, ('POST', CLONE): clone, ('GET', '/api/clusters/c1/nextid'): (200, {'vmid': 201}),
        ('GET', '/api/clusters/c1/datastores'): (200, DATASTORES),
        ('GET', f'{CHECK}/{JOB}'): (200, {'id': JOB, 'state': 'running', 'newid': 201, 'steps': []})}))
    page = app.page
    page.get_by_text('Testi').first.click()
    page.locator('button', has_text='Resources').first.click()
    page.get_by_text('web01').first.wait_for(timeout=5000)
    page.wait_for_timeout(500)
    page.locator('button[title="More Actions"]').first.click()
    page.wait_for_timeout(300)
    page.locator('button', has_text='Clone').first.click()
    modal = page.locator('div.fixed', has_text='Target Node').last
    modal.wait_for(timeout=5000)
    return app, page, modal


def _asked(app):
    return [u for u in app.server.urls if '/ocfs2/fast-clone?' in u]


def test_runtime_an_eligible_vm_is_offered_the_fast_clone_and_followed_to_its_end(browser):  # noqa: F811
    app, page, modal = _dialog(browser, (200, ELIGIBLE), (202, {'success': True, 'method': 'reflink', 'newid': 201, 'job_id': JOB}))
    try:
        offer = modal.locator('[data-fast-clone="offer"]')
        offer.wait_for(timeout=5000)
        assert offer.locator('input[type="checkbox"]').is_checked()
        assert len(_asked(app)) == 1 and 'node=node1' in _asked(app)[0] and 'vmid=100' in _asked(app)[0]
        # another storage unticks it, ticking it again goes back to the source storage
        storage = modal.locator('select').nth(1)
        storage.select_option('nfs-shared')
        assert not offer.locator('input[type="checkbox"]').is_checked()
        offer.locator('input[type="checkbox"]').check()
        assert storage.input_value() == ''
        modal.locator('button', has_text='Clone').last.click()
        page.wait_for_function('() => !Array.from(document.querySelectorAll("div.fixed")).some(d => d.innerText.includes("Target Node"))', timeout=5000)
        body = [b for b in app.server.bodies.get(CLONE, []) if b][-1]
        assert body['method'] == 'reflink' and body['target_storage'] == '', body
        page.locator('.toast-enter', has_text='Fast clone of 100 started').first.wait_for(timeout=3000)
        app.server.extra[('GET', f'{CHECK}/{JOB}')] = (200, {'id': JOB, 'state': 'done', 'newid': 201, 'steps': []})
        page.locator('.toast-enter', has_text='VM 201 is ready').first.wait_for(timeout=8000)
        assert len(_asked(app)) == 1
        assert not app.errors, app.errors
    finally:
        app.ctx.close()


def test_runtime_a_refusal_keeps_the_dialog_and_clones_normally_on_request(browser):  # noqa: F811
    app, page, modal = _dialog(browser, (200, ELIGIBLE), (409, {'error': 'VM 100 has snapshots', 'code': 'vm_has_snapshots'}))
    try:
        modal.locator('[data-fast-clone="offer"]').wait_for(timeout=5000)
        modal.locator('button', has_text='Clone').last.click()
        refused = modal.locator('[data-fast-clone="refused"]')
        refused.wait_for(timeout=5000)
        assert 'Fast clone failed: VM 100 has snapshots' in refused.inner_text()
        assert not modal.locator('[data-fast-clone="offer"] input').is_checked()
        app.server.extra[('POST', CLONE)] = (200, {'success': True, 'message': 'Clone started'})
        refused.locator('[data-fast-clone="normally"]').click()
        page.wait_for_function('() => !Array.from(document.querySelectorAll("div.fixed")).some(d => d.innerText.includes("Target Node"))', timeout=5000)
        bodies = [b for b in app.server.bodies.get(CLONE, []) if b]
        assert [b.get('method') for b in bodies] == ['reflink', 'copy'], bodies
        assert not app.errors, app.errors
    finally:
        app.ctx.close()


def test_runtime_a_vm_that_cannot_be_cloned_fast_says_why_and_clones_as_before(browser):  # noqa: F811
    refused = {'eligible': False, 'datastore': 'san-ds1', 'storage': 'san-ds1', 'features_known': True,
               'refusals': [{'code': 'vm_not_stopped', 'severity': 'refusal', 'message': 'VM 100 is running', 'node': None}]}
    app, page, modal = _dialog(browser, (200, refused), (200, {'success': True, 'message': 'Clone started'}))
    try:
        line = modal.locator('[data-fast-clone="not-here"]')
        line.wait_for(timeout=5000)
        assert line.inner_text() == 'No fast clone here: VM 100 is running'
        assert modal.locator('[data-fast-clone="offer"]').count() == 0
        modal.locator('button', has_text='Clone').last.click()
        page.wait_for_timeout(800)
        body = [b for b in app.server.bodies.get(CLONE, []) if b][-1]
        assert 'method' not in body, body
        assert not app.errors, app.errors
    finally:
        app.ctx.close()
