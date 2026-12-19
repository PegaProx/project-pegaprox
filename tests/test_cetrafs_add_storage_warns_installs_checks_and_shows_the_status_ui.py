"""cetrafs in the UI (web/src/datacenter.js, cr_datacenter.js, cr_datastore.js, storage.js, cloud.js).

Add Storage offers CetraFS with an Experimental badge. Picking it shows the red warning, a link
to the guide and an acknowledgement that has to be ticked before Add, the install and the CAW
check go out; the device field takes only the stable paths the server takes (the same check as
core/cetrafs.py), the other source is a LUN of an iSCSI storage. The install asks for the
acknowledgement once more and says every node's result in words, a code it does not know as it
came. The CAW check says yes, no (one node only) or unknown with the probe's lines.

Datacenter > Storage lists a cetrafs storage with the badge and shows a CetraFS block that reads
the status only when asked: every item code in words, per node kernel, module, plugin and the
mounts with their stop reason and corruptions, what could not be read. The answer without
cluster.admin (public_view) renders as well. The datastore lists mark a cetrafs storage too.

The answers are built by the backend's own functions. The runtime tests drive the built bundle
in headless Chromium and skip without Playwright.
LW Dec 2026
"""
import json
import os
import re
import shutil
import subprocess

import pytest

from pegaprox.core import cetrafs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LANGS = ('de', 'en', 'zh', 'pl', 'fr', 'es', 'pt', 'ko', 'it', 'ru')
DEVICE = '/dev/disk/by-id/wwn-0x6001405c0ffee0001'


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _blocks():
    """{lang: {key: value}} of web/src/translations.js, the plain one-line entries."""
    lines = _read('web', 'src', 'translations.js').split('\n')
    starts = [(i, m.group(1)) for i, ln in enumerate(lines) if (m := re.match(r'^ {12}([a-z][a-z]): \{', ln))]
    out = {}
    for n, (at, lang) in enumerate(starts):
        end = starts[n + 1][0] if n + 1 < len(starts) else len(lines)
        block = {}
        for ln in lines[at + 1:end]:
            m = re.match(r"^ {16}(\w+): '((?:[^'\\]|\\.)*)',$", ln)
            if m:
                block[m.group(1)] = m.group(2).replace("\\'", "'")
        out[lang] = block
    return out


EN = _blocks()['en']


def _js_map(src, name):
    """The keys and values (the first of a pair) of a one-level object literal const."""
    body = src[src.index(f'const {name} = {{'):]
    body = body[:body.index('};')]
    return dict(re.findall(r"""['"]?([\w.-]+)['"]?: \[?['"](\w+)['"]""", body))


# --- the source ------------------------------------------------------------------------------

def test_the_device_and_base_checks_are_the_servers():
    if not shutil.which('node'):
        pytest.skip('needs node')
    dc = _read('web', 'src', 'datacenter.js')
    part = dc[dc.index('        const CETRA_DEV_BYID'):dc.index('        // the key of what keeps the form')]
    samples = [DEVICE, '/dev/disk/by-id/scsi-36001405abc', '/dev/disk/by-id/dm-uuid-mpath-36001405abc',
               '/dev/disk/by-id/dm-name-san1', '/dev/mapper/san1', '/dev/mapper/mpatha', '/dev/sdb', '/dev/dm-3',
               '/dev/mapper/control', '/dev/disk/by-id/ata-WDC_1234', '/dev/disk/by-id/wwn-', '/dev/mapper/../sda',
               '/dev/disk/by-id/wwn-0x1..2', '/dev/mapper/a b', '/dev/mapper/a;id', '/dev/disk/by-id/wwn-0x1\n',
               '/dev/mapper/' + 'x' * 128, '/dev/mapper/' + 'x' * 129, ' /dev/mapper/san1', '', 'san:0.0.1.scsi-3600',
               'iscsi1:0.0.0.scsi-36001405abc', 'iscsi1:', ':0.0.1', '1scsi:0.0.1', 'san:../x', 'san:0.0.1 x']
    code = part + """
const out = %s.map(v => [cetraDeviceOk(v), cetraBaseOk(v)]);
process.stdout.write(JSON.stringify(out));
""" % json.dumps(samples)
    run = subprocess.run(['node', '-e', code], capture_output=True, text=True, timeout=30)
    assert run.returncode == 0, run.stderr
    got = json.loads(run.stdout)

    def py(fn, v):
        try:
            fn(v)
            return True
        except ValueError:
            return False
    want = [[py(cetrafs.check_device, v), py(cetrafs.check_base, v)] for v in samples]
    assert got == want, [(s, g, w) for s, g, w in zip(samples, got, want) if g != w]
    assert got[0] == [True, False] and got[6] == [False, False]


def test_every_code_the_server_can_send_has_words():
    dc = _read('web', 'src', 'datacenter.js')
    api = _read('pegaprox', 'api', 'cetrafs.py')
    route = set(re.findall(r"'error_code': '([a-z_]+)'", api)) - {'cetrafs_experimental_needs_ack', 'cetrafs_read_busy',
                                                                  'cetrafs_install_busy', 'cetrafs_caw_busy'}
    assert route == {'offline', 'no_login', 'timeout', 'not_started'}
    install = _js_map(dc, 'CETRA_INSTALL_ERR')
    assert set(install) == set(cetrafs._INSTALL_ERRORS) | route | {'unexpected'}
    caw = _js_map(dc, 'CETRA_CAW_ERR')
    assert set(caw) == set(cetrafs._CAW_ERRORS) | {'probe-timeout', 'unexpected'}
    assert set(_js_map(dc, 'CETRA_WHY')) == set(cetrafs.STOP_REASONS)
    core = _read('pegaprox', 'core', 'cetrafs.py')
    whats = set(re.findall(r"unk\([^,()]+, '([a-z.]+)'", core))
    assert whats and whats == set(_js_map(dc, 'CETRA_WHAT'))
    items = dc[dc.index('function cetraItemText('):dc.index('function cetraUnknownText(')]
    assert set(re.findall(r"case '(cetrafs_\w+)'", items)) == set(cetrafs.ITEMS)
    assert set(_js_map(dc, 'CETRA_STATE')) == {'ok', 'critical', 'warning', 'unknown', 'unused'}
    assert set(_js_map(dc, 'CETRA_SEV')) == set(cetrafs.ITEMS.values())
    for key in list(install.values()) + list(caw.values()):
        assert key in EN, key


def test_every_cetrafs_key_is_said_in_every_language_with_its_placeholders():
    blocks = _blocks()
    src = ''.join(_read('web', 'src', f) for f in ('datacenter.js', 'cr_datacenter.js', 'cr_datastore.js', 'storage.js', 'cloud.js'))
    used = set(re.findall(r"['\"](cetra[A-Z]\w*)['\"]", src))
    assert len(used) > 100
    keys = {k for k in EN if k.startswith('cetra')}
    assert used <= keys, sorted(used - keys)
    for lang in LANGS:
        b = blocks[lang]
        assert keys <= set(b), (lang, sorted(keys - set(b)))
        for k in keys:
            v = b[k]
            assert sorted(re.findall(r'\{\w+\}', v)) == sorted(re.findall(r'\{\w+\}', EN[k])), (lang, k)
            assert '\u2014' not in v and '\u2013' not in v, (lang, k)
    # the words the task asks for
    assert EN['cetraBannerTitle'] == 'Highly experimental - not recommended for production use'
    assert EN['cetraAck'] == 'I understand that cetrafs is highly experimental and not recommended for production use'


def test_cetrafs_counts_as_shared_file_storage_where_the_ui_sorts_types():
    dc, crdc, crds, modals = (_read('web', 'src', f) for f in ('datacenter.js', 'cr_datacenter.js', 'cr_datastore.js', 'vm_modals.js'))
    assert "'starlvm', 'cetrafs']" in crdc[crdc.index('const CR_DC_SHARED_TYPES'):][:120]
    assert "'btrfs', 'cetrafs']" in modals[modals.index('const MIG_SNAP_FILE_STORAGES'):][:120]
    # a cetrafs volume has no rescan: PVE has none for it
    assert 'cetrafs' not in crds[crds.index('const CR_DS_RESCAN'):][:120]
    assert "{ id: 'cetrafs', label: 'CetraFS'" in dc


def test_the_bundle_carries_it():
    bundle = _read('web', 'index.html')
    for needle in ('data-cetra-banner', 'data-cetra-install-confirm', 'data-cetra-caw-result', 'data-cr-dc-cetrafs',
                   'data-cetra-status', 'function CrDcCetrafs', 'function CetrafsStorageFields', 'storage/cetrafs/status'):
        assert needle in bundle, needle


# --- the answers, as the routes build them -----------------------------------------------------

from test_cetrafs_status_reads_only_what_the_nodes_said import KERNEL, answer  # noqa: E402

SID = 'san-cetra'
NEW = 'cetra2'   # an id the list does not have yet: Add, not Save
STORAGE = {'storage': SID, 'type': 'cetrafs', 'cetrafs-device': DEVICE, 'path': f'/mnt/pve/{SID}', 'content': 'images'}


def _facts(node, **over):
    f = cetrafs.node_facts(node, answer(mount=[f'dm-3 /mnt/pve/{SID}'], cfg=[SID]))
    for k, v in over.items():
        f[k] = v
    return f


def _status(public=False):
    """The status of Testi: pve1 fine but its next kernel has no build, pve2 on 6.8 without
    module and plugin, pve3 offline, pve4 boots 7.4 next and its mount stopped with damage."""
    online = {'pve1': True, 'pve2': True, 'pve3': False, 'pve4': True}
    base = _facts('pve1')
    facts = {
        'pve1': _facts('pve1', next_kernel='7.2.5-1-pve', next_kernel_supported=True,
                       dkms=dict(base['dkms'], next=False)),
        'pve2': _facts('pve2', kernel='6.8.12-4-pve', kernel_supported=False, next_kernel='6.8.12-4-pve',
                       next_kernel_supported=False, plugin=False, module={'loaded': False, 'version': None},
                       dkms=dict(base['dkms'], running=False, next=False), mounts=[],
                       params={'stale_secs': None, 'hb_interval_secs': None}),
        'pve3': cetrafs.unreadable('pve3', 'pve3 is not online in Proxmox VE'),
        'pve4': _facts('pve4', next_kernel='7.4.1-1-pve', next_kernel_supported=False,
                       mounts=[{'device': 'dm-7', 'target': f'/mnt/pve/{SID}', 'fenced': True, 'stopped': 'lease',
                                'corruptions': 2}]),
    }
    res = cetrafs.evaluate(online, facts, [STORAGE])
    out = dict(res, nodes=dict(sorted(facts.items())), experimental=True, details=True)
    return cetrafs.public_view(out) if public else out


def test_the_scene_has_every_item_code():
    full = _status()
    assert {i['code'] for i in full['items']} == set(cetrafs.ITEMS)
    assert {i['args'].get('reason') for i in full['items'] if i['code'] == 'cetrafs_next_kernel_unsupported'} == {'outside_range', 'not_built'}
    assert full['state'] == 'critical' and _status(public=True)['details'] is False


# --- runtime -----------------------------------------------------------------------------------

from test_corp_redesigned_datacenter_ui import C1, LAYOUT, _DcServer, _open_dc  # noqa: E402
from test_corp_redesigned_guard_ui import DETERMINISTIC, _GuardApp  # noqa: E402

CX = f'{C1}/storage/cetrafs'
LIST = [STORAGE, {'storage': 'local', 'type': 'dir', 'path': '/var/lib/vz', 'content': 'iso,vztmpl,backup'},
        {'storage': 'san', 'type': 'iscsi', 'portal': '10.0.0.5', 'target': 'iqn.2026-01.example:san', 'content': 'images'}]
SHOTS = os.environ.get('PEGAPROX_CETRA_SHOTS')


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

    def _open(layout=LAYOUT, extra=None, **kw):
        reads = {('GET', f'{C1}/datacenter/storage'): (200, LIST),
                 ('POST', f'{C1}/datacenter/storage'): (200, {'success': True})}
        reads.update(extra or {})
        app = _GuardApp(browser, _DcServer(layout=layout, extra=reads, **kw))
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.close()


def _shot(app, name, show=None):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        if show is not None:
            show.scroll_into_view_if_needed()
        app.page.wait_for_timeout(300)
        app.page.screenshot(path=os.path.join(SHOTS, f'{name}.png'))


def _storage(app):
    """Datacenter > Storage in the layout of the app."""
    page = app.page
    if app.server.layout == 'modern':
        page.get_by_text('Testi').first.click()
        page.locator('button', has_text=re.compile(r'^\s*Datacenter\s*$')).first.click()
        page.locator('button', has_text=re.compile(r'^\s*Storage\s*$')).first.click()
        page.get_by_text('Storage Configuration').first.wait_for(timeout=10000)
    else:
        _open_dc(app)
        page.locator('.corp-subnav-item').filter(has_text=re.compile(r'^\s*Storage\s*$')).first.click()
        page.locator('[data-cr-table="dc-storage"]').wait_for(timeout=10000)
    return page


def _dialog(app):
    """Add Storage with CetraFS picked."""
    page = _storage(app)
    if app.server.layout == 'modern':
        page.locator('button', has_text=re.compile(r'^\s*Add\s*$')).first.click()
    else:
        page.locator('[data-cr-dc-stor-add]').click()
    page.locator('button', has_text='CetraFS').first.click()
    form = page.locator('[data-cetra-form]')
    form.wait_for(timeout=5000)
    return page, form


def _posts(app, path):
    return app.server.bodies.get(path, [])


def test_runtime_the_dialog_warns_and_add_waits_for_the_acknowledgement(open_app):
    app = open_app()
    page, form = _dialog(app)
    pick = page.locator('button', has_text='CetraFS').first
    assert pick.locator('[data-cetra-badge]').inner_text() == 'Experimental'
    banner = form.locator('[data-cetra-banner]')
    assert EN['cetraBannerTitle'] in banner.inner_text()
    assert 'out of tree' in banner.inner_text() and '7.0 to 7.3' in banner.inner_text() and 'COMPARE AND WRITE' in banner.inner_text()
    assert banner.locator('[data-cetra-guide]').get_attribute('href').endswith('/docs/cetrafs.md')
    assert banner.evaluate('e => getComputedStyle(e).borderColor').startswith('rgba(239, 68, 68')
    # the single node select of the other types is not there, the node boxes are
    assert form.locator('[data-cetra-node-pick="pve1"]').count() == 1
    assert page.locator('option', has_text='All (No restrictions)').count() == 0
    add = page.locator('button', has_text=re.compile(r'^\s*Add\s*$')).last
    page.locator('input[placeholder="storage-name"]').fill(NEW)
    dev = form.locator('[data-cetra-device]')
    dev.fill('/dev/sdb')
    assert form.locator('[data-cetra-device-hint="bad"]').count() == 1
    assert 'Never /dev/sdX or /dev/dm-N' in form.locator('[data-cetra-device-hint]').inner_text()
    dev.fill(DEVICE)
    assert form.locator('[data-cetra-device-hint="bad"]').count() == 0
    assert form.locator('[data-cetra-content="images"]').is_checked()
    assert not form.locator('[data-cetra-content="rootdir"]').is_checked()
    assert 'mkfs.cetra' in form.locator('[data-cetra-format]').inner_text()
    assert add.is_disabled()
    _shot(app, 'cetrafs_add_storage_banner_cr')
    form.locator('[data-cetra-ack]').check()
    assert not add.is_disabled()
    form.locator('[data-cetra-content="backup"]').check()
    form.locator('[data-cetra-node-pick="pve1"]').check()
    form.locator('[data-cetra-node-pick="pve2"]').check()
    add.click()
    page.wait_for_timeout(500)
    sent = _posts(app, f'{C1}/datacenter/storage')
    assert sent == [{'type': 'cetrafs', 'storage': NEW, 'content': 'images,backup', 'experimental_ack': True,
                     'cetrafs-device': DEVICE, 'nodes': 'pve1,pve2'}], sent
    assert not app.errors, app.errors


def test_runtime_a_lun_of_an_iscsi_storage_goes_out_as_base(open_app):
    luns = [{'volid': 'san:0.0.1.scsi-36001405c0ffee0001', 'size': 500 * 1024 ** 3}]
    app = open_app(extra={('GET', f'{C1}/datastores/san/content'): (200, luns)})
    page, form = _dialog(app)
    page.locator('input[placeholder="storage-name"]').fill(NEW)
    form.locator('[data-cetra-source="base"]').check()
    form.locator('[data-cetra-iscsi]').select_option('san')
    form.locator('button', has_text='Scan LUNs').click()
    form.locator('[data-cetra-lun] option', has_text='san:0.0.1').wait_for(state='attached', timeout=5000)
    form.locator('[data-cetra-lun]').select_option(luns[0]['volid'])
    form.locator('[data-cetra-path]').fill('/srv/cetra')
    form.locator('[data-cetra-ack]').check()
    page.locator('button', has_text=re.compile(r'^\s*Add\s*$')).last.click()
    page.wait_for_timeout(500)
    sent = _posts(app, f'{C1}/datacenter/storage')
    assert sent == [{'type': 'cetrafs', 'storage': NEW, 'content': 'images', 'experimental_ack': True,
                     'base': luns[0]['volid'], 'path': '/srv/cetra'}], sent
    assert not app.errors, app.errors


def test_runtime_the_server_refusing_the_acknowledgement_is_said_in_words(open_app):
    app = open_app(extra={('POST', f'{C1}/datacenter/storage'): (409, {'error': 'no', 'error_code': 'cetrafs_experimental_needs_ack'})})
    page, form = _dialog(app)
    page.locator('input[placeholder="storage-name"]').fill(NEW)
    form.locator('[data-cetra-device]').fill(DEVICE)
    form.locator('[data-cetra-ack]').check()
    page.locator('button', has_text=re.compile(r'^\s*Add\s*$')).last.click()
    page.get_by_text(EN['cetraAckFirst']).first.wait_for(timeout=5000)
    # createStorage logs every refused create to the console, this one too
    errors = [e for e in app.errors if not e.startswith('console: Storage creation failed')]
    assert not errors, errors


def _every_install_result():
    codes = list(cetrafs._INSTALL_ERRORS) + ['offline', 'no_login', 'timeout', 'unexpected', 'a-code-from-later']
    rows = [{'node': 'pve1', 'success': True, 'already_installed': False, 'version': '0.11.1', 'kernel': KERNEL,
             'error_code': None, 'error': None},
            {'node': 'pve2', 'success': True, 'already_installed': True, 'version': '0.11.1', 'kernel': KERNEL,
             'error_code': None, 'error': None}]
    for n, code in enumerate(codes):
        rows.append({'node': f'n{n:02d}', 'success': False, 'already_installed': False, 'version': None, 'kernel': None,
                     'error_code': code, 'error': f'said by the server for {code}'})
    return {'success': False, 'installed': 2, 'total': len(rows), 'results': rows, 'experimental': True}, codes


def test_runtime_the_install_asks_again_and_says_every_node_in_words(open_app):
    body, codes = _every_install_result()
    app = open_app(extra={('POST', f'{CX}/install'): (200, body)})
    page, form = _dialog(app)
    box = form.locator('[data-cetra-install]')
    assert 'DKMS kernel module' in box.inner_text() and 'pvedaemon and pveproxy' in box.inner_text()
    box.locator('[data-cetra-install-open]').click()
    confirm = box.locator('[data-cetra-install-confirm]')
    assert EN['cetraAck'] in confirm.inner_text() and 'restarts pvedaemon and pveproxy on each node' in confirm.inner_text()
    go = confirm.locator('[data-cetra-install-go]')
    assert go.is_disabled()
    # only the online nodes are offered
    assert confirm.locator('[data-cetra-install-node]').evaluate_all('xs => xs.map(x => x.dataset.cetraInstallNode)') == ['pve1', 'pve2', 'pve4']
    confirm.locator('[data-cetra-install-ack]').check()
    go.click()
    res = box.locator('[data-cetra-install-result]')
    res.wait_for(timeout=8000)
    assert _posts(app, f'{CX}/install') == [{'experimental_ack': True}]
    lines = {r.get_attribute('data-cetra-install-node-result'): r.inner_text() for r in res.locator('[data-cetra-install-node-result]').all()}
    assert 'installed: 0.11.1, kernel ' + KERNEL in lines['pve1']
    assert 'already installed: 0.11.1' in lines['pve2']
    install = _js_map(_read('web', 'src', 'datacenter.js'), 'CETRA_INSTALL_ERR')
    for n, code in enumerate(codes):
        text = lines[f'n{n:02d}']
        if code in install:
            assert EN[install[code]] in text, (code, text)
            # the server's words come along where they say why
            assert ('said by the server' in text) == (code in ('no_login', 'unexpected')), (code, text)
        else:
            assert f'{code}: said by the server for {code}' in text
    assert '2 of %d nodes ready' % body['total'] in res.inner_text()
    # the block shows up on the page, ready to read
    page.locator('[data-cr-dc-cetrafs]').wait_for(state='attached', timeout=5000)
    assert not app.errors, app.errors


def test_runtime_install_and_caw_wait_for_admin_settings(open_app):
    app = open_app(admin=False, permissions=['storage.view', 'storage.create', 'cluster.view', 'node.view', 'vm.view'])
    page, form = _dialog(app)
    assert form.locator('[data-cetra-needs-settings]').count() == 1
    assert form.locator('[data-cetra-install-open]').count() == 0 and form.locator('[data-cetra-caw]').count() == 0
    assert not app.errors, app.errors


def test_runtime_the_caw_check_says_yes_no_or_unknown_with_the_probe_lines(open_app):
    probe = ['caw-probe.cetra: ' + DEVICE, 'COMPARE AND WRITE: not supported (ILLEGAL REQUEST)']
    app = open_app(extra={('POST', f'{CX}/caw-probe'): (200, {'caw': 'no', 'probe_rc': 1, 'lines': probe, 'error_code': None,
                                                              'error': None, 'node': 'pve1', 'device': DEVICE})})
    page, form = _dialog(app)
    caw = form.locator('[data-cetra-caw]')
    form.locator('[data-cetra-device]').fill(DEVICE)
    assert caw.locator('[data-cetra-caw-device]').input_value() == DEVICE
    caw.locator('[data-cetra-caw-node]').select_option('pve1')
    go = caw.locator('[data-cetra-caw-go]')
    assert go.is_disabled()
    form.locator('[data-cetra-ack]').check()
    go.click()
    caw.locator('[data-cetra-caw-result="no"]').wait_for(timeout=5000)
    assert _posts(app, f'{CX}/caw-probe') == [{'node': 'pve1', 'device': DEVICE, 'experimental_ack': True}]
    assert EN['cetraCawNo'] in caw.inner_text()
    assert caw.locator('[data-cetra-caw-lines]').inner_text() == '\n'.join(probe)
    app.server.extra[('POST', f'{CX}/caw-probe')] = (200, {'caw': 'unknown', 'probe_rc': None, 'lines': [], 'error_code': 'module-missing',
                                                          'error': 'x', 'node': 'pve1', 'device': DEVICE})
    go.click()
    caw.locator('[data-cetra-caw-result="unknown"]').wait_for(timeout=5000)
    assert EN['cetraCawUnknown'] in caw.inner_text() and EN['cetraCawErrModule'] in caw.inner_text()
    app.server.extra[('POST', f'{CX}/caw-probe')] = (200, {'caw': 'yes', 'probe_rc': 0, 'lines': ['atomic'], 'error_code': None,
                                                          'error': None, 'node': 'pve1', 'device': DEVICE})
    go.click()
    caw.locator('[data-cetra-caw-result="yes"]').wait_for(timeout=5000)
    assert EN['cetraCawYes'] in caw.inner_text()
    # a typed device for the check alone, refused before it goes out when it is no stable path
    caw.locator('[data-cetra-caw-device]').fill('/dev/sdc')
    assert go.is_disabled()
    app.server.extra[('POST', f'{CX}/caw-probe')] = (409, {'error': 'busy', 'error_code': 'cetrafs_caw_busy'})
    caw.locator('[data-cetra-caw-device]').fill('/dev/mapper/san2')
    go.click()
    caw.locator('[data-cetra-caw-error]').wait_for(timeout=5000)
    assert caw.locator('[data-cetra-caw-error]').inner_text() == EN['cetraCawBusy']
    assert not app.errors, app.errors


def _item_texts(page, attr):
    return {li.get_attribute(attr): li.inner_text() for li in page.locator(f'[{attr}]').all()}


def test_runtime_the_status_block_reads_when_asked_and_names_every_item(open_app):
    app = open_app(extra={('GET', f'{CX}/status'): (200, _status())})
    page = _storage(app)
    row = page.locator('[data-cr-table="dc-storage"] tbody tr', has_text=SID)
    assert row.locator('[data-cr-cetra-badge]').inner_text() == 'Experimental'
    assert DEVICE not in row.inner_text() and f'/mnt/pve/{SID}' in row.inner_text()
    block = page.locator('[data-cr-dc-cetrafs]')
    block.wait_for(timeout=5000)
    assert EN['cetraNotRead'] in block.inner_text()
    # nothing logs in to the nodes before the button
    assert not [p for m, p in app.server.calls if p == f'{CX}/status']
    block.locator('[data-cr-cetra-read]').click()
    block.locator('[data-cr-cetra-items]').wait_for(timeout=8000)
    assert block.locator('[data-cr-cetra-state="critical"]').count() == 1
    items = block.locator('[data-cr-cetra-item]')
    got = [(li.get_attribute('data-cr-cetra-item'), li.inner_text()) for li in items.all()]
    text = '\n'.join(t for _, t in got)
    assert {c for c, _ in got} == set(cetrafs.ITEMS)
    assert EN['cetraItemExperimental'] in text
    assert f'pve2 runs a kernel cetrafs is not built for (only 7.0 to 7.3), so it cannot mount {SID}.' in text
    assert 'Kernel 6.8.12-4-pve' in text
    assert f'pve2 has no cetrafs module for its running kernel, so it cannot mount {SID}.' in text
    assert 'pve2 has no cetrafs storage plugin' in text
    assert 'pve4 boots a kernel next that cetrafs is not built for' in text and 'Kernel 7.4.1-1-pve' in text
    assert 'pve1 boots a kernel next that DKMS has not built cetrafs for' in text
    assert 'A cetrafs mount on pve4 has stopped (lease ran out): every I/O on it fails until it is mounted again.' in text
    assert f'dm-7 on /mnt/pve/{SID}' in text
    assert 'cetrafs counted 2 corruption(s) on a volume on pve4' in text
    assert dict(got)['cetrafs_kernel_unsupported'].startswith(EN['critical'])
    assert dict(got)['cetrafs_plugin_missing'].startswith(EN['warning'])
    assert 'pve3: the node' in block.inner_text()
    nodes = block.locator('[data-cr-table="dc-cetra-nodes"]')
    pve2 = nodes.locator('tbody tr', has_text='pve2').first
    assert '6.8.12-4-pve' in pve2.inner_text() and 'none for this kernel' in pve2.inner_text()
    pve1 = nodes.locator('tbody tr', has_text='pve1').first
    assert KERNEL in pve1.inner_text() and 'loaded 0.11.1' in pve1.inner_text() and '3 of 3' in pve1.inner_text()
    assert 'not read' in nodes.locator('tbody tr', has_text='pve3').first.inner_text()
    nodes.locator('tbody tr', has_text='pve4').first.click()
    detail = block.locator('[data-cr-cetra-detail="pve4"]')
    detail.wait_for(timeout=5000)
    mount = detail.locator(f'[data-cr-cetra-mount="/mnt/pve/{SID}"]')
    assert 'stopped (lease ran out)' in mount.inner_text() and 'dm-7' in mount.inner_text() and '2' in mount.inner_text()
    assert 'stale_secs 120, hb_interval_secs 15' in detail.inner_text()
    assert SID in block.locator('[data-cr-cetra-storages]').inner_text()
    assert block.locator('[data-cr-cetra-public]').count() == 0
    _shot(app, 'cetrafs_status_cr', block)
    assert not app.errors, app.errors


def test_runtime_the_answer_without_cluster_admin_renders_without_details(open_app):
    app = open_app(extra={('GET', f'{CX}/status'): (200, _status(public=True))})
    page = _storage(app)
    block = page.locator('[data-cr-dc-cetrafs]')
    block.locator('[data-cr-cetra-read]').click()
    block.locator('[data-cr-cetra-items]').wait_for(timeout=8000)
    text = block.inner_text()
    assert f'pve2 runs a kernel cetrafs is not built for (only 7.0 to 7.3), so it cannot mount {SID}.' in text
    assert 'A cetrafs mount on pve4 has stopped (lease ran out)' in text and 'cetrafs counted 2 corruption(s)' in text
    # no kernel, version or device in it
    for secret in ('6.8.12', '7.4.1', KERNEL, 'dm-7', DEVICE, '0.11.1'):
        assert secret not in text, secret
    assert block.locator('[data-cr-cetra-public]').inner_text() == EN['cetraPublicNote']
    nodes = block.locator('[data-cr-table="dc-cetra-nodes"]')
    assert 'not 7.0 to 7.3' in nodes.locator('tbody tr', has_text='pve2').first.inner_text()
    assert nodes.locator('th', has_text='Next boot').count() == 0
    nodes.locator('tbody tr', has_text='pve4').first.click()
    page.wait_for_timeout(200)
    assert block.locator('[data-cr-cetra-detail]').count() == 0
    _shot(app, 'cetrafs_status_public_cr', block)
    assert not app.errors, app.errors


def test_runtime_a_busy_or_failed_read_is_said(open_app):
    app = open_app(extra={('GET', f'{CX}/status'): (409, {'error': 'x', 'error_code': 'cetrafs_read_busy'})})
    page = _storage(app)
    block = page.locator('[data-cr-dc-cetrafs]')
    block.locator('[data-cr-cetra-read]').click()
    page.get_by_text(EN['cetraReadBusy']).first.wait_for(timeout=5000)
    # a read that fails after one that answered keeps that one on screen, with the warning
    app.server.extra[('GET', f'{CX}/status')] = (200, _status())
    block.locator('[data-cr-cetra-read]').click()
    block.locator('[data-cr-cetra-items]').wait_for(timeout=8000)
    app.server.extra[('GET', f'{CX}/status')] = (502, {'error': 'Proxmox VE did not list the nodes of this cluster'})
    block.locator('[data-cr-cetra-read]').click()
    page.get_by_text('Proxmox VE did not list the nodes of this cluster').first.wait_for(timeout=5000)
    assert block.locator('[data-cr-cetra-items]').count() == 1
    assert not app.errors, app.errors


def test_runtime_no_block_without_a_cetrafs_storage(open_app):
    app = open_app(extra={('GET', f'{C1}/datacenter/storage'): (200, LIST[1:])})
    page = _storage(app)
    page.wait_for_timeout(500)
    assert page.locator('[data-cr-dc-cetrafs]').count() == 0
    assert not app.errors, app.errors


def test_runtime_modern_lists_the_badge_and_reads_the_status(open_app):
    app = open_app(layout='modern', extra={('GET', f'{CX}/status'): (200, _status())})
    page = _storage(app)
    row = page.locator('tr', has_text=SID).first
    assert row.locator('[data-cetra-badge]').inner_text() == 'Experimental'
    panel = page.locator('[data-cetra-status]')
    assert EN['cetraNotRead'] in panel.inner_text()
    panel.locator('[data-cetra-read]').click()
    panel.locator('[data-cetra-items]').wait_for(timeout=8000)
    assert {li.get_attribute('data-cetra-item') for li in panel.locator('[data-cetra-item]').all()} == set(cetrafs.ITEMS)
    assert 'A cetrafs mount on pve4 has stopped (lease ran out)' in panel.inner_text()
    panel.locator('[data-cetra-node="pve4"]').click()
    mounts = panel.locator('[data-cetra-mounts="pve4"]')
    assert 'stopped (lease ran out)' in mounts.inner_text()
    _shot(app, 'cetrafs_status_modern', panel)
    # the public answer as well
    app.server.extra[('GET', f'{CX}/status')] = (200, _status(public=True))
    panel.locator('[data-cetra-read]').click()
    panel.locator('[data-cetra-public]').wait_for(timeout=8000)
    assert '6.8.12' not in panel.inner_text()
    page, form = _dialog_from(app, page)
    assert EN['cetraBannerTitle'] in form.locator('[data-cetra-banner]').inner_text()
    _shot(app, 'cetrafs_add_storage_banner_modern')
    assert not app.errors, app.errors


def _dialog_from(app, page):
    page.locator('button', has_text=re.compile(r'^\s*Add\s*$')).first.click()
    page.locator('button', has_text='CetraFS').first.click()
    form = page.locator('[data-cetra-form]')
    form.wait_for(timeout=5000)
    return page, form


def test_runtime_the_datastore_lists_mark_a_cetrafs_storage(browser):
    from test_corp_redesigned_datastore_ui import DATASTORES, _DsServer, _st, _tab
    ds = dict(DATASTORES, shared=list(DATASTORES['shared']) + [_st(SID, 'cetrafs', 'images', 2000, 300, shared=True,
                                                                     active_on=['pve1', 'pve2'], inactive_on=[])])
    for layout in (LAYOUT, 'modern'):
        app = _GuardApp(browser, _DsServer(layout=layout, datastores=ds))
        try:
            page = _tab(app)
            if layout == LAYOUT:
                row = page.locator(f'[data-cr-ds-row="s:{SID}@"]')
                row.wait_for(timeout=8000)
                assert row.locator('[data-cr-ds-cetra]').inner_text() == 'Experimental'
                row.click()
                page.locator('[data-cr-ds-cetra="head"]').wait_for(timeout=8000)
            else:
                page.get_by_text('Shared Storage').first.wait_for(timeout=8000)
                if not page.get_by_text(SID).count():
                    page.get_by_text('Shared Storage').first.click()
                item = page.locator('div.cursor-pointer', has_text=SID).first
                item.wait_for(timeout=8000)
                assert item.locator('[data-cetra-badge]').inner_text() == 'Experimental'
            assert not app.errors, (layout, app.errors)
        finally:
            app.close()
