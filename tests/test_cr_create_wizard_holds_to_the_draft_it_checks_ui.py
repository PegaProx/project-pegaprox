"""The create wizard of Corporate Redesigned (web/src/cr_create.js) goes by the draft on screen and the
cluster it was opened on: an answer that comes back for a draft that changed meanwhile lands nowhere,
a refused VM ID is asked again on Next, a create on its way locks the draft, a storage list the caller
may not read leaves local-lvm typed in, the shares are checked only when they are sent, the preview
has a deadline over its body too, and a storage named like a property of Object groups its ISOs as any
other.

The pure parts run with node; the runtime tests drive the built bundle in headless Chromium against
tests/_cr_create_rig.py, with requests held back where the order of the answers matters, and skip
where Playwright is not installed. MK Dec 2026
"""
import json
import os
import re
import shutil
import subprocess
from urllib.parse import parse_qs, urlsplit

import pytest

from _cr_create_rig import (DIALOG, NODE, OTHER_ISO, VIRTIO_ISO, CrApp, CrWizardServer, browser, error_of, field,  # noqa: F401
                            next_step, open_cr, previews, step_id, to_step, wait_preview)
from _create_wizard_rig import VM
from test_ha_ui import CLUSTER

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as f:
        return f.read()


def _node(code):
    """What node prints for code run after the pure head of cr_create.js (up to its parts)."""
    if not shutil.which('node'):
        pytest.skip('needs node')
    src = _read('web', 'src', 'cr_create.js')
    head = src[:src.index('        // --- small parts')]
    stub = "const API_URL = '/api'; const PegaProxApiErrors = { said: () => '' }; const crVcT = (t, k) => k;\n"
    run = subprocess.run(['node', '-e', stub + head + '\n' + code], capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr[-2000:]
    return json.loads(run.stdout)


# --- the pure part ----------------------------------------------------------------------------

def test_the_shares_are_checked_only_when_they_go_out():
    got = _node("""
        const base = { ...crCwVmStart('pve1'), memory: '2048', shares: '50001' };
        process.stdout.write(JSON.stringify([
            crCwCheckVm('memory', { ...base, ballooning: false, min_memory: '' }, {}),
            crCwCheckVm('memory', { ...base, ballooning: false, min_memory: '1024' }, {}),
            crCwCheckVm('memory', { ...base, ballooning: true, min_memory: '' }, {}),
            crCwCheckVm('memory', { ...base, ballooning: true, min_memory: '1024' }, {}),
            crCwVmBody({ ...base, ballooning: false, min_memory: '1024' }, { storages: [] }).shares === undefined,
        ]));""")
    # ballooning off, or no minimum: the field is off and nothing is sent, so nothing to refuse
    assert got[0] == [] and got[1] == [] and got[2] == [], got
    # a minimum below the memory sends them: then the range holds
    assert got[3] == [{'field': 'shares', 'msg': 'crCwWholeRange', 'args': {'min': 0, 'max': 50000}}], got
    assert got[4] is True


def test_a_preview_whose_body_stalls_runs_into_its_deadline():
    got = _node("""
        // the answer comes, its body never does: only the abort ends it
        globalThis.fetch = (url, o) => Promise.resolve({ ok: true, status: 200,
            json: () => new Promise((_, no) => o.signal.addEventListener('abort', () => {
                const e = new Error('aborted'); e.name = 'AbortError'; no(e); })) });
        (async () => {
            const t0 = Date.now();
            const r = await crCwCall(() => ({}), 'POST', '/x', {}, { ms: 300 });
            process.stdout.write(JSON.stringify({ ok: r.ok, timedOut: r.timedOut, ms: Date.now() - t0 }));
        })();""")
    assert got['ok'] is False and got['timedOut'] is True, got
    assert got['ms'] < 5000, got
    src = _read('web', 'src', 'cr_create.js')
    run = src[src.index('const runPreview = () => {'):src.index('const firstPreview = useRef(true);')]
    # the preview asks with that deadline, and a refusal by it says so (Retry is on the note)
    assert '{ ctrl, ms: CR_CW_PREVIEW_MS }' in run
    assert "r.timedOut ? t('crCwPreviewTimedOut')" in src


def test_the_create_goes_to_the_cluster_the_wizard_was_opened_on():
    dash = _read('web', 'src', 'dashboard.js')
    mount = dash[dash.index('<CrCreateGuest'):dash.index('<CreateVmModal', dash.index('<CrCreateGuest'))]
    # another cluster selected meanwhile opens a wizard of its own, and the create names its cluster
    assert 'key={`${selectedCluster.id}|${showCreateVm}`}' in mount
    assert 'onCreate={(type, node, body, cid) => handleCreateVm(type, node, body, { coded: true, clusterId: cid })}' in mount
    handler = dash[dash.index('const handleCreateVm = async'):dash.index('const handleDeleteVm = async')]
    assert 'const cid = clusterId || selectedCluster.id;' in handler
    assert '`${API_URL}/clusters/${cid}/nodes/${node}/${endpoint}`' in handler
    src = _read('web', 'src', 'cr_create.js')
    assert 'await onCreate(kind, f.node, body, clusterId);' in src


# --- runtime ----------------------------------------------------------------------------------

class HoldServer(CrWizardServer):
    """The wizard's fake server, which holds back the requests a test names: hold(method, pattern)
    keeps every request whose path and query match until release() answers them as it would have.
    storage_status: the answer of the node's disk storage list, a refusal when set."""

    def __init__(self, storage_status=None, **kw):
        super().__init__(**kw)
        self.holds = []
        self.held = []
        self.storage_status = storage_status

    def hold(self, method, pattern):
        self.holds.append((method, re.compile(pattern)))

    def release(self, answer=None):
        held, self.held, self.holds = self.held, [], []
        for route in held:
            try:
                if answer:
                    route.fulfill(status=answer[0], body=json.dumps(answer[1]), headers={'Content-Type': 'application/json'})
                else:
                    super().handle(route)
            except Exception:
                # the page cancelled it meanwhile
                pass

    def handle(self, route):
        req = route.request
        parts = urlsplit(req.url)
        here = parts.path + (f'?{parts.query}' if parts.query else '')
        if any(m == req.method and p.search(here) for m, p in self.holds):
            self.held.append(route)
            return None
        content = (parse_qs(parts.query).get('content') or [''])[0]
        if self.storage_status and req.method == 'GET' and parts.path == f'{NODE}/storage' and content in ('images', 'rootdir'):
            self.calls.append(('GET', parts.path))
            return route.fulfill(status=self.storage_status, body=json.dumps({'error': 'Permission denied: storage.view'}),
                                 headers={'Content-Type': 'application/json'})
        return super().handle(route)


@pytest.fixture
def hold_app(browser):  # noqa: F811
    apps = []

    def _open(**kw):
        kw.setdefault('role', 'standalone')
        server = HoldServer(layout='corporate-redesigned', clusters=[CLUSTER], metrics={}, resources=[VM], **kw)
        app = CrApp(browser, server)
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def _wait(page, ms=400):
    page.wait_for_timeout(ms)


def test_runtime_an_iso_on_a_storage_named_constructor_is_listed_under_it(hold_app):
    iso = 'constructor:iso/install.iso'
    app = hold_app(isos=[iso, OTHER_ISO, VIRTIO_ISO])
    page = open_cr(app)
    to_step(page, 'os')
    groups = field(page, 'iso').locator('optgroup').evaluate_all('gs => gs.map(g => g.label)')
    assert 'constructor' in groups and 'local' in groups, groups
    field(page, 'iso').select_option(iso)
    to_step(page, 'confirm')
    wait_preview(page)
    assert previews(app)[-1]['iso'] == iso
    assert not app.errors, app.errors


def test_runtime_a_storage_list_the_caller_may_not_read_leaves_local_lvm_typed_in(hold_app):
    app = hold_app(storage_status=403)
    page = open_cr(app)
    to_step(page, 'os')
    field(page, 'iso').select_option(OTHER_ISO)
    to_step(page, 'disks')
    typed = page.locator(f'{DIALOG} [data-cr-cw-storage-typed]').first
    assert typed.input_value() == 'local-lvm'
    # the read error stays said, with its Retry
    assert page.locator(f'{DIALOG} [data-cr-nc-for="storages"][data-cr-nc-state="error"]').count() == 1
    to_step(page, 'confirm')
    wait_preview(page)
    assert previews(app)[-1]['storage'] == 'local-lvm', previews(app)[-1]
    # and another one typed in goes instead; an empty one is refused before the server
    page.locator(f'{DIALOG} [data-cr-cw-edit="disks"]').click()
    typed = page.locator(f'{DIALOG} [data-cr-cw-storage-typed]').first
    typed.fill('')
    next_step(page)
    assert step_id(page) == 'disks'
    typed.fill('fastpool')
    to_step(page, 'confirm')
    wait_preview(page)
    assert previews(app)[-1]['storage'] == 'fastpool'
    assert not app.errors, app.errors


def test_runtime_a_refused_vm_id_is_asked_again_on_next(hold_app):
    app = hold_app(taken={106})
    page = open_cr(app)
    field(page, 'vmid').fill('106')
    next_step(page)
    assert step_id(page) == 'general'
    assert error_of(page, 'vmid').inner_text() == 'ID 106 is in use on this cluster'
    # the guest that held it is gone: Next alone goes on, the field needs no edit
    app.server.taken.discard(106)
    next_step(page)
    _wait(page)
    assert step_id(page) == 'os'
    asked = [u for u in app.server.urls if u.endswith('nextid?vmid=106')]
    assert len(asked) == 2, asked
    assert not app.errors, app.errors


def test_runtime_a_lookup_answer_for_an_id_changed_meanwhile_moves_no_step(hold_app):
    app = hold_app()
    page = open_cr(app)
    field(page, 'vmid').fill('107')
    app.server.hold('GET', r'/nextid\?vmid=')
    page.locator(f'{DIALOG} [data-cr-cw-next]').click()
    _wait(page, 300)
    assert app.server.held, 'the lookup is held'
    # another ID while the lookup of 107 is out, one the general step refuses
    field(page, 'vmid').fill('99')
    app.server.release()
    _wait(page)
    assert step_id(page) == 'general'
    # Next checks the ID of the moment
    next_step(page)
    assert error_of(page, 'vmid').inner_text() == 'An ID is a whole number from 100 to 999999999'
    assert not app.errors, app.errors


def test_runtime_a_create_on_its_way_locks_the_draft(hold_app):
    app = hold_app()
    page = open_cr(app)
    to_step(page, 'os')
    field(page, 'iso').select_option(OTHER_ISO)
    to_step(page, 'confirm')
    wait_preview(page)
    assert page.locator(f'{DIALOG} .cr-steps-btn').count() > 0
    app.server.hold('POST', rf'^{re.escape(NODE)}/qemu$')
    page.locator(f'{DIALOG} [data-cr-cw-create]').click()
    _wait(page, 300)
    assert app.server.held, 'the create is held'
    # no step to jump to, no Edit, no start switch: the body on its way is the one on screen
    assert page.locator(f'{DIALOG} .cr-steps-btn').count() == 0
    edits = page.locator(f'{DIALOG} [data-cr-cw-edit]')
    assert edits.count() > 0 and all(edits.nth(i).is_disabled() for i in range(edits.count()))
    assert field(page, 'start').is_disabled()
    # a refusal gives the draft back
    app.server.release((400, {'error': 'refused for the test', 'field': ''}))
    _wait(page)
    assert page.locator(f'{DIALOG} .cr-steps-btn').count() > 0
    assert not field(page, 'start').is_disabled()
    assert not app.errors, app.errors


def test_runtime_a_refusal_of_a_preview_left_behind_lands_nowhere(hold_app):
    app = hold_app()
    page = open_cr(app)
    to_step(page, 'os')
    field(page, 'iso').select_option(OTHER_ISO)
    app.server.hold('POST', r'/qemu/preview$')
    to_step(page, 'confirm')
    _wait(page, 300)
    assert app.server.held, 'the preview is held'
    # Confirm left while the preview is out; then it comes back refused for want of root@pam
    page.locator(f'{DIALOG} [data-cr-cw-back]').click()
    _wait(page, 200)
    app.server.release((403, {'error': 'Proxmox lets only root@pam set the CPU affinity', 'code': 'PVE_ROOT_REQUIRED',
                              'reason': 'not_root', 'field': 'cpu_affinity'}))
    _wait(page)
    # back on Confirm: a fresh preview, and nothing of the old refusal holds Create back
    to_step(page, 'confirm')
    wait_preview(page)
    assert page.locator(f'{DIALOG} [data-cr-cw-create]').is_enabled()
    assert page.locator(f'{DIALOG} [data-cr-cw-why]').inner_text().strip() == ''
    assert not app.errors, app.errors
