"""The migration wizard of one ESXi guest in Corporate Redesigned (web/src/cr_esxi_migrate.js).

- the steps Target, Transfer, Hardware, Windows (a Windows guest only) and Review in the frame of the
  create wizard; a step with a wrong field says so under it and Next stays on it
- every choice of the wizard goes into the request: target, VMID, bridge and VLAN, a row per NIC and
  per disk, the transfer mode, the SSH user, the verify mode, the switches, the hardware and its
  advanced folds, the Windows preparation
- Review is a dry run of exactly what Start sends, without the passwords; it lists what is still
  missing (the ESXi password, the Windows login, the support note) with the way to the step, and a
  refusal of the server with the steps it is about; Start stays off until nothing is open
- the support note is on the Review step only and still holds the start
- the Windows step: the automatic preparation, the two-stage boot and why it is off, Live Mirror, the
  preparation in the guest with its login, the login check and the script; the login goes with the
  start only and is never stored
- a click beside the wizard keeps it, Cancel and Escape ask before choices or a password go
- after the start the run opens in its panel on the Migrations tab
- the form and the requests are the ones of Modern's wizard (web/src/esxi_migrate.js)

Source checks read web/src; the runtime tests drive the built bundle in headless Chromium against the
fake server of tests/test_ha_ui.py and skip without Playwright. MK Dec 2026
"""
import json
import os
import re

import pytest

from test_ha_ui import CLUSTER, VM, _FakeServer, _classes, browser  # noqa: F401
from test_corp_redesigned_guard_ui import _GuardApp
import test_esxi_page_corp_redesigned_ui as P

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHOTS = os.environ.get('PEGAPROX_UI_SHOTS', '')
GiB = 1024 ** 3
LAYOUT = 'corporate-redesigned'
ESXI_PW = 'Esx1-root-pw'
GUEST_PW = 'Gu3st-Adm1n-pw'

NICS = [{'key': 4000, 'type': 'VirtualVmxnet3', 'pve_model': 'vmxnet3', 'mac_address': '00:50:56:aa:bb:01',
         'network': 'VM Network', 'label': 'Network adapter 1'},
        {'key': 4001, 'type': 'VirtualE1000e', 'pve_model': 'e1000e', 'mac_address': '00:50:56:aa:bb:02',
         'network': 'Backup', 'label': 'Network adapter 2'}]
DISKS = [{'key': '2000', 'label': 'Hard disk 1', 'capacity_gb': 40.0, 'vmdk_file': '[datastore1] win2025/win2025.vmdk'},
         {'key': '2001', 'label': 'Hard disk 2', 'capacity_gb': 4.0, 'vmdk_file': '[datastore1] win2025/win2025_1.vmdk'},
         {'key': '2002', 'label': 'Hard disk 3', 'capacity_gb': 2.0, 'vmdk_file': '[datastore1] win2025/win2025_2.vmdk'}]
TARGETS = [{'cluster_id': 'c1', 'cluster_name': 'Testi', 'nodes': ['pve1', 'pve2'],
            'storages': {'pve1': ['local-lvm', 'fast-lvm'], 'pve2': ['local-lvm']}}]
REQS = ['SSH must be enabled on ESXi host', 'ESXi root password is required for SSHFS access']
WIN_SOURCE = {'vm_id': 'vm-2', 'name': 'win2025', 'power_state': 'POWERED_ON',
              'guest_OS': 'Microsoft Windows Server 2025 (64-bit)', 'details': True, 'total_disk_gb': 46,
              'cpu': {'count': 4, 'sockets': 2, 'cores_per_socket': 2}, 'memory': {'size_MiB': 8192},
              'hardware': {'firmware': 'efi', 'secure_boot': True, 'has_tpm': False, 'disk_bus': 'scsi',
                           'scsi_controller': 'ParaVirtualSCSIController', 'scsi_controller_pve': 'pvscsi',
                           'nic_type': 'VirtualVmxnet3', 'nic_type_pve': 'vmxnet3'},
              'notes': 'owner: ops', 'nics': NICS, 'disks': DISKS}
WIN_PLAN = {'source': WIN_SOURCE, 'targets': TARGETS, 'requirements': REQS, 'method': 'SSHFS', 'esxi_host': '10.0.0.9'}
LINUX_SOURCE = {'vm_id': 'vm-1', 'name': 'legacy01', 'power_state': 'POWERED_ON', 'guest_OS': 'Ubuntu Linux (64-bit)',
                'details': True, 'total_disk_gb': 20, 'cpu': {'count': 2, 'sockets': 1, 'cores_per_socket': 2},
                'memory': {'size_MiB': 4096}, 'hardware': {'firmware': 'bios', 'disk_bus': 'scsi', 'scsi_controller_pve': 'lsi',
                                                            'nic_type_pve': 'vmxnet3'},
                'nics': NICS[:1], 'disks': [dict(DISKS[0], capacity_gb=20.0)]}
LINUX_PLAN = dict(WIN_PLAN, source=LINUX_SOURCE)
ISO_WARNING = 'virtio-win.iso is not on node pve1: the migration downloads it into /var/lib/vz/template/iso first'
AVAILABLE = {'bridges': [{'name': 'vmbr0', 'kind': 'bridge'}, {'name': 'vmbr1', 'kind': 'bridge'}, {'name': 'dmz10', 'kind': 'vnet'}],
             'storages': [{'storage': 'local-lvm', 'type': 'lvmthin', 'avail_bytes': 380 * GiB},
                          {'storage': 'fast-lvm', 'type': 'lvm', 'avail_bytes': 100 * GiB}]}
DRY = {'dry_run': True, 'ok': True, 'errors': [], 'warnings': [ISO_WARNING],
       'nics': [{'index': 0, 'net': 'net0', 'label': 'Network adapter 1', 'source_network': 'VM Network', 'skip': False,
                 'bridge': 'vmbr0', 'vlan': None},
                {'index': 1, 'net': 'net1', 'label': 'Network adapter 2', 'source_network': 'Backup', 'skip': False,
                 'bridge': 'vmbr0', 'vlan': '20'}],
       'disks': [{'index': 0, 'label': 'Hard disk 1', 'size_bytes': 40 * GiB, 'boot': True, 'skip': False, 'storage': 'local-lvm'},
                 {'index': 1, 'label': 'Hard disk 2', 'size_bytes': 4 * GiB, 'boot': False, 'skip': False, 'storage': 'local-lvm'},
                 {'index': 2, 'label': 'Hard disk 3', 'size_bytes': 2 * GiB, 'boot': False, 'skip': True, 'storage': None}],
       'storages': [{'storage': 'local-lvm', 'type': 'lvmthin', 'needed_bytes': 44 * GiB, 'avail_bytes': 380 * GiB, 'ok': True}],
       'verify': 'sample', 'target_vmid': None, 'vmid_range': [100, 999999],
       'available': AVAILABLE,
       'windows_prep': {'windows': True, 'on': True, 'offline': True, 'guest_prep': False, 'scsihw': 'virtio-scsi-single',
                        'net_driver': 'virtio', 'iso': 'missing', 'errors': [], 'warnings': [ISO_WARNING]},
       'two_stage': {'on': True, 'why': 'a Windows guest', 'first_bus': 'sata', 'final_bus': 'scsi', 'temp_disk': True},
       'node_packages': {'node': 'pve1', 'checked': True, 'error': None, 'allow_install': True, 'apt_command': None,
                         'items': [{'package': 'sshfs', 'feature': 'sshfs', 'needed': True, 'installed': False},
                                   {'package': 'sshpass', 'feature': 'sshpass', 'needed': False, 'installed': True}]},
       'migration_id': 'm-new'}
LINUX_DRY = dict(DRY, windows_prep={'windows': False}, two_stage={'on': False}, warnings=[],
                 nics=DRY['nics'][:1], disks=[dict(DRY['disks'][0], size_bytes=20 * GiB)])
STARTED = P._run('m-new', 'vm-2', 'win2025', 'running', 'planning', 0, '2026-12-16T13:00:00',
                 phase_times={'planning': {'start': '2026-12-16T13:00:00', 'end': None, 'duration': None}})
MIGRATE = '/api/vmware/v1/vms/vm-2/migrate'
LOGIN = '/api/vmware/v1/vms/vm-2/guest-login'
STORAGE_JS = '''() => { const out = [];
    for (const s of [localStorage, sessionStorage]) for (let i = 0; i < s.length; i++) {
        const k = s.key(i); out.push(k + '=' + s.getItem(k)); }
    return out.join('\\n'); }'''


def reads(extra=None):
    out = P.reads({('GET', '/api/vmware/v1/vms/vm-2/migration-plan'): (200, WIN_PLAN),
                   ('GET', '/api/vmware/v1/vms/vm-1/migration-plan'): (200, LINUX_PLAN),
                   ('POST', MIGRATE): (200, DRY),
                   ('POST', '/api/vmware/v1/vms/vm-1/migrate'): (200, LINUX_DRY),
                   ('POST', LOGIN): (200, {'ok': True, 'tools_running': True, 'windows': True, 'error': None}),
                   ('GET', '/api/vmware/migrations/m-new'): (200, STARTED),
                   ('GET', '/api/vmware/migrations/m-new/log'): (200, {'id': 'm-new', 'offset': 0, 'lines': [], 'next': 0,
                                                                       'total': 0, 'dropped': 0, 'status': 'running',
                                                                       'running': True})})
    out.update(extra or {})
    return out


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _shot(page, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.screenshot(path=os.path.join(SHOTS, name), full_page=False)


# --- the steps, as a person goes through them ------------------------------------------------------

def open_wizard(page, vm='vm-2'):
    P.open_host(page)
    page.locator(f'[data-esxi-row-migrate="{vm}"]').click()
    page.locator('[data-v2p-wizard]').wait_for(timeout=8000)
    page.locator('[data-v2p-wiz-step="target"] [data-v2p-target-cluster]').wait_for(timeout=8000)


def step(page):
    return page.locator('[data-v2p-wiz-step]').get_attribute('data-v2p-wiz-step')


def steps(page):
    return [re.sub(r'\s+', ' ', x).strip() for x in page.locator('[data-cr-steps="esxi-migrate"] li').all_inner_texts()]


def pick_target(page, node='pve1', storage='local-lvm'):
    page.locator('[data-v2p-target-node]').select_option(node)
    page.locator('[data-v2p-target-storage]').select_option(storage)
    # the node's bridges come with the dry run without maps
    page.locator('[data-v2p-nic-bridge="0"] option', has_text='dmz10 (vnet)').wait_for(state='attached', timeout=5000)


def next_step(page, want):
    page.locator('[data-v2p-next]').click()
    page.locator(f'[data-v2p-wiz-step="{want}"]').wait_for(timeout=5000)


def to_step(page, want):
    page.locator(f'[data-cr-steps="esxi-migrate"] [data-cr-step="{want}"] button').click()
    page.locator(f'[data-v2p-wiz-step="{want}"]').wait_for(timeout=5000)


def to_review(page):
    while step(page) != 'review':
        page.locator('[data-v2p-next]').click()
        page.wait_for_timeout(80)
    page.locator('[data-v2p-check="check"][data-v2p-check-state="ok"], [data-v2p-check="check"][data-v2p-check-state="error"]').first.wait_for(timeout=5000)


def checks(page):
    return page.locator('[data-v2p-check]').evaluate_all('els => els.map(e => [e.dataset.v2pCheck, e.dataset.v2pCheckState])')


def why(page):
    return page.locator('[data-cr-cw-why]').inner_text().strip()


def migrate_bodies(app, path=MIGRATE):
    return app.server.bodies.get(path, [])


def dry(app):
    return [b for b in migrate_bodies(app) if b.get('dry_run') and 'check_packages' not in b]


def sent(app):
    return [b for b in migrate_bodies(app) if not b.get('dry_run')]


def wait_for(page, cond, what, tries=50):
    for _ in range(tries):
        if cond():
            return
        page.wait_for_timeout(100)
    assert cond(), what


@pytest.fixture
def wiz(browser):  # noqa: F811
    apps = []

    def _open(language='en', extra=None, theme='', vm='vm-2', **kw):
        kw.setdefault('role', 'standalone')
        server = _FakeServer(layout=LAYOUT, language=language, extra=reads(extra), clusters=[CLUSTER], resources=[VM], **kw)
        app = _GuardApp(browser, server, corp_theme=theme)
        apps.append(app)
        if vm:
            open_wizard(app.page, vm)
        return app
    yield _open
    for app in apps:
        app.close()


# --- source ------------------------------------------------------------------------------------

def _blocks():
    src = _read('web', 'src', 'translations.js')
    starts = [(m.group(1), m.start()) for m in re.finditer(r'^            ([a-z]{2}): \{', src, re.M)]
    ends = [pos for _, pos in starts[1:]] + [len(src)]
    return {lang: src[pos:end] for (lang, pos), end in zip(starts, ends)}


def test_every_word_of_the_wizard_is_in_english_and_german_once_ahead_of_the_pinned_chain():
    src = _read('web', 'src', 'cr_esxi_migrate.js') + _read('web', 'src', 'dashboard.js')
    keys = sorted(set(re.findall(r"'(crEsxiWiz[A-Za-z]+)'", src))
                  | {f'crEsxiWizMode{k}{p}' for k in ('Clone', 'Mirror', 'Snapshot', 'Auto', 'Offline') for p in ('Desc', 'Tip')})
    assert len(keys) > 90, keys
    blocks = _blocks()
    for lang in ('en', 'de'):
        block = blocks[lang]
        chain = block.index('// LW Oct 2026 (#625) - the banners of a group that fails over automatically')
        for key in keys:
            found = list(re.finditer(rf"^\s*{key}: '((?:[^'\\]|\\.)*)',$", block, re.M))
            assert len(found) == 1, (lang, key, len(found))
            assert found[0].start() < chain, (lang, key)
            assert chr(0x2014) not in found[0].group(1), (lang, key)
    for key in keys:
        marks = [set(re.findall(r'\{[a-z]+\}', re.search(rf"^\s*{key}: '((?:[^'\\]|\\.)*)',$", blocks[lang], re.M).group(1)))
                 for lang in ('en', 'de')]
        assert marks[0] == marks[1], (key, marks)
    # the German words of the concept
    de = {k: re.search(rf"^\s*{k}: '((?:[^'\\]|\\.)*)',$", blocks['de'], re.M).group(1)
          for k in ('crEsxiWizStepTarget', 'crEsxiWizStepTransfer', 'crEsxiWizStepReview', 'crEsxiWizStart', 'crEsxiWizChecklist')}
    assert de == {'crEsxiWizStepTarget': 'Ziel', 'crEsxiWizStepTransfer': 'Übertragung', 'crEsxiWizStepReview': 'Prüfen',
                  'crEsxiWizStart': 'Migration starten', 'crEsxiWizChecklist': 'Vor dem Start'}


def test_the_wizard_keeps_its_passwords_to_itself():
    src = _read('web', 'src', 'cr_esxi_migrate.js')
    # the form lives in the dialog; only the switch of the advanced folds is remembered
    for call in ('localStorage', 'sessionStorage', 'console.', 'location.', 'confirm(', 'prompt(', 'alert('):
        assert call not in src, call
    assert re.findall(r'crWrite\(([^,]+),', src) == ['CR_EW_ADV_KEY']
    assert chr(0x2014) not in src and not re.search(r"t\('[A-Za-z]+'\)\s*\|\|", src)
    # the review is built without them, the start with them (esxi_migrate.js)
    helper = _read('web', 'src', 'esxi_migrate.js')
    body = helper[helper.index('function v2pMigrateBody('):helper.index('function v2pGuestPrepPatch(')]
    dry_part = body[body.index('if (dryRun) {'):]
    assert 'delete body.esxi_password;' in dry_part and 'delete body.guest_password;' in dry_part
    assert 'delete body.oc_acknowledge;' in body
    assert 'const key = plan ? JSON.stringify(v2pMigrateBody(fSent, plan, nics, disks, true))' in src
    assert 'v2pStart(x.authFetch, sid, vmId, v2pMigrateBody(fSent, plan, nics, disks, false))' in src
    # the review and the start send the same form: the one of the wizard, without the Windows choices
    # once an OS type that is no Windows took the Windows step away
    assert "const fSent = win ? f : { ...f, ...v2pGuestPrepPatch(f, false), virtio_iso_path: '' };" in src


def test_modern_and_the_redesign_share_the_form():
    dash = _read('web', 'src', 'dashboard.js')
    assert 'useState(v2pFormStart)' in dash
    assert ('const buildVmwareMigrateBody = (dryRun) => v2pMigrateBody(vmwareMigrateForm, vmwareMigrationPlan, '
            'v2pNicRows, v2pDiskRows, dryRun);') in dash
    for fn in ('v2pReadPlan(', 'v2pCheck(', 'v2pReadInventory(', 'v2pStart(', 'v2pGuestPrepPatch(', 'v2pPlanRows('):
        assert fn in dash, fn
    # one definition each, in the shared file
    for fn in ('function v2pVerifyFor(', 'function v2pMigrateBody(', 'function v2pFormStart('):
        assert dash.count(fn) == 0 and _read('web', 'src', 'esxi_migrate.js').count(fn) == 1, fn
    build = _read('web', 'Dev', 'build.sh')
    assert '    esxi_migrate.js\n' in build and '    cr_esxi_migrate.js\n' in build
    files = json.loads(_read('version.json'))['update_files']
    assert 'web/src/esxi_migrate.js' in files and 'web/src/cr_esxi_migrate.js' in files


def test_the_markup_uses_classes_the_redesign_has():
    css = _read('static', 'css', 'tailwind.min.css') + _read('web', 'index.html.original')
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    missing = sorted(n for n in _classes(_read('web', 'src', 'cr_esxi_migrate.js')) if n not in have)
    assert not missing, missing


def test_the_bundle_carries_it():
    bundle = _read('web', 'index.html')
    for needle in ('function CrEsxiMigrate(', 'function v2pMigrateBody(', 'data-v2p-checklist', "crEsxiWizStart:'Start migration'"):
        assert needle in bundle, needle
    de = json.loads(_read('web', 'i18n', 'de.json'))
    assert de['crEsxiWizChecklist'] == 'Vor dem Start' and de['crEsxiWizNoPassword'] == 'Das ESXi-Passwort fehlt.'


# --- runtime -----------------------------------------------------------------------------------

def test_runtime_the_steps_and_the_way_through_them(wiz):
    app = wiz()
    page = app.page
    dlg = page.locator('[data-cr-upd-dialog="esxi-migrate"]')
    assert dlg.locator('.cr-sp-title').inner_text().strip() == 'Migrate win2025 to Proxmox VE'
    assert dlg.locator('.cr-sp-sub').inner_text().strip() == 'From esx01 · Microsoft Windows Server 2025 (64-bit) · 3 disks, 46 GiB'
    assert steps(page) == ['1 Target', '2 Transfer', '3 Hardware', '4 Windows', '5 Review']
    # the only cluster is picked, its node of two and the storage are a choice
    assert page.locator('[data-v2p-target-cluster]').input_value() == 'c1'
    assert page.locator('[data-v2p-target-node]').input_value() == ''
    _shot(page, 'wizard-target-empty.png')
    # Next says what is missing on the step and stays
    page.locator('[data-v2p-next]').click()
    assert step(page) == 'target'
    assert page.locator('[data-cr-cw-error="target_node"]').inner_text().strip() == 'Pick one'
    assert why(page) == 'Fix the 1 marked fields'
    pick_target(page)
    # the storages say how much is free once the node answered
    assert 'local-lvm (380 GiB free)' in page.locator('[data-v2p-target-storage]').inner_text()
    assert page.locator('[data-v2p-disk="0"] [data-v2p-disk-skip]').count() == 0
    next_step(page, 'transfer')
    # the ESXi password is a point that is still open, not a reason to stay
    assert why(page) == 'Still open: ESXi password'
    assert page.locator('[data-cr-cw-field="transfer_mode"] [aria-checked="true"]').get_attribute('data-cr-cw-choice') == 'vmkfstools_clone'
    next_step(page, 'hardware')
    next_step(page, 'windows')
    page.locator('[data-v2p-win]').wait_for(timeout=3000)
    next_step(page, 'review')
    page.locator('[data-v2p-check="check"][data-v2p-check-state="ok"]').wait_for(timeout=5000)
    assert not app.errors, app.errors


def test_runtime_review_lists_what_is_missing_and_start_waits_for_it(wiz):
    app = wiz()
    page = app.page
    pick_target(page)
    to_review(page)
    _shot(page, 'wizard-review-open.png')
    assert checks(page) == [['check', 'ok'], ['packages', 'ok'], ['password', 'todo'], ['ack', 'todo']]
    assert page.locator('[data-v2p-check="check"]').inner_text().strip() == 'The plan fits pve1 (Testi): bridges, storages and VMID.'
    assert page.locator('[data-v2p-check="packages"]').inner_text().strip() == 'Packages on pve1: sshfs will be installed.'
    start = page.locator('[data-v2p-start]')
    assert start.is_disabled() and why(page) == '2 points open'
    assert page.locator('[data-v2p-start-why]').inner_text().strip() == '2 points open'
    # the password is not part of the check
    review = dry(app)[-1]
    assert 'esxi_password' not in review and 'oc_acknowledge' not in review and review['dry_run'] is True
    n = len(dry(app))
    # to the step that has it, and back: the check is still the one of this request
    page.locator('[data-v2p-check-go="password"]').click()
    page.locator('[data-v2p-wiz-step="transfer"]').wait_for(timeout=3000)
    page.locator('[data-v2p-esxi-password]').fill(ESXI_PW)
    to_step(page, 'review')
    page.locator('[data-v2p-check="check"][data-v2p-check-state="ok"]').wait_for(timeout=5000)
    assert len(dry(app)) == n
    assert checks(page)[-1] == ['ack', 'todo'] and why(page) == 'The support note below is not ticked yet.'
    # the note is on this step only, and it holds the start as before
    assert page.locator('[data-v2p-support]').count() == 1
    page.locator('[data-v2p-support-ack]').check()
    assert why(page) == '' and page.locator('[data-v2p-start-why]').count() == 0
    assert start.is_enabled() and start.get_attribute('title') is None
    # a change in a step makes the check out of date, and Start waits for the next one
    to_step(page, 'transfer')
    page.locator('[data-v2p-wait]').check(force=True)
    to_step(page, 'review')
    page.locator('[data-v2p-check="check"][data-v2p-check-state="ok"]').wait_for(timeout=5000)
    wait_for(page, lambda: len(dry(app)) == n + 1, 'checked again')
    assert dry(app)[-1]['wait_for_confirmation'] is True
    # a check that found problems says so, with the step it is about
    refusal = 'aio_mode native needs the cache mode none or directsync.'
    app.server.extra[('POST', MIGRATE)] = (400, {'error': refusal})
    page.locator('[data-v2p-check-again]').click()
    page.locator('[data-v2p-check="check"][data-v2p-check-state="error"]').wait_for(timeout=5000)
    assert refusal in page.locator('[data-v2p-review-errors]').inner_text()
    assert start.is_disabled() and why(page) == 'The check found something to fix first (see above).'
    _shot(page, 'wizard-review-refused.png')
    page.locator('[data-v2p-edit-in="hardware"]').click()
    page.locator('[data-v2p-wiz-step="hardware"]').wait_for(timeout=3000)
    assert sent(app) == []
    assert not app.errors, app.errors


def test_runtime_start_sends_what_the_review_checked_and_opens_the_run(wiz):
    app = wiz()
    page = app.page
    pick_target(page)
    page.locator('[data-v2p-nic-bridge="1"]').select_option('vmbr1')
    next_step(page, 'transfer')
    page.locator('[data-v2p-esxi-password]').fill(ESXI_PW)
    to_review(page)
    page.locator('[data-v2p-support-ack]').check()
    review = dict(dry(app)[-1])
    page.locator('[data-v2p-start]').click()
    wait_for(page, lambda: sent(app), 'started')
    body = dict(sent(app)[-1])
    assert body.pop('esxi_password') == ESXI_PW
    review.pop('dry_run')
    assert body == review, 'Start sent something other than what the review checked'
    # the wizard is gone, the new run is open beside the Migrations tab
    page.locator('[data-v2p-wizard]').wait_for(state='detached', timeout=5000)
    page.locator('[data-esxi-tab="migrations"][aria-selected="true"]').wait_for(timeout=3000)
    page.locator('[data-cr-esxi-run="m-new"]').wait_for(timeout=5000)
    page.get_by_text('Migration of win2025 started').first.wait_for(timeout=3000)
    assert ESXI_PW not in page.evaluate(STORAGE_JS)
    assert not app.errors, app.errors


def test_runtime_a_refused_start_stays_with_the_servers_words(wiz):
    app = wiz()
    page = app.page
    pick_target(page)
    next_step(page, 'transfer')
    page.locator('[data-v2p-esxi-password]').fill('wrong')
    to_review(page)
    page.locator('[data-v2p-support-ack]').check()
    app.server.extra[('POST', MIGRATE)] = (401, {'error': 'ESXi refused the SSH login of root'})
    page.locator('[data-v2p-start]').click()
    err = page.locator('[data-v2p-start-error]')
    err.wait_for(timeout=5000)
    assert 'ESXi refused the SSH login of root' in err.inner_text()
    assert page.locator('[data-v2p-wizard]').is_visible()
    assert not app.errors, app.errors


def test_runtime_every_choice_goes_into_the_request(wiz):
    app = wiz()
    page = app.page
    pick_target(page, node='pve1', storage='fast-lvm')
    page.locator('[data-v2p-target-vmid]').fill('4321')
    page.locator('[data-v2p-bridge]').select_option('vmbr1')
    page.locator('[data-v2p-vlan]').fill('30')
    page.locator('[data-v2p-nic-bridge="0"]').select_option('dmz10')
    page.locator('[data-v2p-nic-vlan="0"]').fill('40')
    page.locator('[data-v2p-nic-skip="1"]').check()
    page.locator('[data-v2p-disk-storage="1"]').select_option('local-lvm')
    page.locator('[data-v2p-disk-skip="2"]').check()
    next_step(page, 'transfer')
    page.locator('[data-cr-cw-choice="snapshot_zero"]').click()
    page.locator('[data-v2p-esxi-user]').fill('migrator')
    page.locator('[data-cr-cw-field="verify"] [data-cr-cw-choice="off"]').click()
    for hook, on in (('wait', True), ('start-after', False), ('preserve-mac', False), ('allow-packages', False), ('remove-source', True)):
        box = page.locator(f'[data-v2p-{hook}]')
        box.check(force=True) if on else box.uncheck(force=True)
    next_step(page, 'hardware')
    hw = {'bios': 'seabios', 'ostype': 'win10', 'vga': 'qxl', 'scsihw': 'virtio-scsi-pci', 'disk_bus': 'sata',
          'net_driver': 'e1000e', 'cpu_type': 'x86-64-v3'}
    for k, v in hw.items():
        page.locator(f'select[data-v2p-hw="{k}"]').select_option(v)
    page.locator('[data-v2p-hw="sockets"]').fill('1')
    page.locator('[data-v2p-hw="cores_per_socket"]').fill('8')
    page.locator('[data-v2p-hw="memory"]').fill('16384')
    page.locator('[data-cr-cw-field="advanced"]').check(force=True)
    page.locator('[data-cr-cw-fold="notes"][data-open="1"]').wait_for(timeout=2000)
    page.locator('select[data-cr-cw-field="disk_format"]').select_option('qcow2')
    page.locator('select[data-cr-cw-field="disk_cache"]').select_option('directsync')
    page.locator('select[data-cr-cw-field="aio_mode"]').select_option('native')
    page.locator('select[data-cr-cw-field="disk_discard"]').select_option('ignore')
    for field, on in (('disk_iothread', False), ('disk_ssd', True), ('secure_boot', False), ('tpm_enabled', True),
                      ('protection', True), ('numa', True), ('agent', False), ('onboot', True)):
        box = page.locator(f'input[data-cr-cw-field="{field}"]')
        box.check(force=True) if on else box.uncheck(force=True)
    page.locator('input[data-cr-cw-field="balloon"]').fill('2048')
    page.locator('input[data-cr-cw-field="tags"]').fill('migrated;prod')
    page.locator('textarea[data-cr-cw-field="description"]').fill('from esx01')
    _shot(page, 'wizard-hardware-advanced.png')
    next_step(page, 'windows')
    page.locator('[data-v2p-virtio-iso]').fill('/var/lib/vz/template/iso/virtio-win.iso')
    page.locator('[data-v2p-two-stage]').wait_for(timeout=2000)
    next_step(page, 'review')
    wait_for(page, lambda: dry(app), 'reviewed')
    got = dry(app)[-1]
    want = {'target_cluster': 'c1', 'target_node': 'pve1', 'target_storage': 'fast-lvm', 'target_vmid': '4321',
            'network_bridge': 'vmbr1', 'net_vlan_tag': '30', 'transfer_mode': 'snapshot_zero', 'esxi_user': 'migrator',
            'verify': 'off', 'wait_for_confirmation': True, 'start_after': False, 'preserve_mac': False,
            'allow_package_install': False, 'remove_source': True, 'sockets': 1, 'cores_per_socket': 8, 'memory': 16384,
            'disk_format': 'qcow2', 'disk_cache': 'directsync', 'aio_mode': 'native', 'disk_discard': 'ignore',
            'disk_iothread': False, 'disk_ssd': True, 'secure_boot': False, 'tpm_enabled': True, 'protection': True,
            'numa': True, 'agent': False, 'onboot': True, 'balloon': 2048, 'tags': 'migrated;prod', 'description': 'from esx01',
            'virtio_iso_path': '/var/lib/vz/template/iso/virtio-win.iso', 'install_virtio_drivers': None,
            'two_stage_boot': None, 'guest_prep': False, **hw}
    assert {k: got.get(k) for k in want} == want
    assert got['nic_map'] == [{'index': 0, 'skip': False, 'bridge': 'dmz10', 'vlan': '40'}, {'index': 1, 'skip': True}]
    assert got['disk_map'] == [{'index': 0, 'skip': False}, {'index': 1, 'skip': False, 'storage': 'local-lvm'},
                               {'index': 2, 'skip': True}]
    # SATA picked: the two-stage boot says why it does not run
    to_step(page, 'windows')
    assert page.locator('[data-v2p-two-stage]').is_disabled()
    page.get_by_text('Not with the disk bus or SCSI controller picked on the Hardware step').first.wait_for(timeout=2000)
    assert not app.errors, app.errors


def test_runtime_the_two_stage_boot_names_the_switch_it_needs(wiz):
    app = wiz()
    page = app.page
    pick_target(page)
    next_step(page, 'transfer')
    next_step(page, 'hardware')
    page.locator('[data-cr-cw-fold="runtime"] button').first.click()
    page.locator('input[data-cr-cw-field="agent"]').uncheck(force=True)
    next_step(page, 'windows')
    assert page.locator('[data-v2p-two-stage]').is_disabled()
    # where this wizard has the agent, not the Advanced step of Modern's
    page.get_by_text('Needs the QEMU guest agent (Hardware, Runtime).').first.wait_for(timeout=2000)
    assert not app.errors, app.errors


def test_runtime_a_field_that_is_wrong_keeps_its_step(wiz):
    app = wiz()
    page = app.page
    pick_target(page)
    page.locator('[data-v2p-target-vmid]').fill('12')
    page.locator('[data-v2p-nic-vlan="0"]').fill('5000')
    page.locator('[data-v2p-next]').click()
    assert step(page) == 'target'
    assert page.locator('#cr-ew-target_vmid-err').inner_text().strip() == 'An ID is a whole number from 100 to 999999999'
    assert page.locator('#cr-ew-nic_vlan_0-err').inner_text().strip() == 'A whole number from 1 to 4094'
    assert page.evaluate('() => document.activeElement.dataset.crCwField') == 'target_vmid'
    page.locator('[data-v2p-target-vmid]').fill('')
    page.locator('[data-v2p-nic-vlan="0"]').fill('')
    next_step(page, 'transfer')
    next_step(page, 'hardware')
    page.locator('[data-cr-cw-field="advanced"]').check(force=True)
    page.locator('select[data-cr-cw-field="aio_mode"]').select_option('native')
    page.locator('select[data-cr-cw-field="disk_cache"]').select_option('writeback')
    page.locator('[data-v2p-next]').click()
    assert step(page) == 'hardware'
    assert page.locator('#cr-ew-aio_mode-err').inner_text().strip() == 'native needs the cache No cache or Direct sync.'
    # the step pills cannot pass by it to the review either
    to_step(page, 'target')
    page.locator('[data-cr-steps="esxi-migrate"] [data-cr-step="hardware"] button').click()
    assert step(page) == 'hardware'
    assert dry(app) == []
    assert not app.errors, app.errors


def test_runtime_the_windows_step(wiz):
    app = wiz()
    page = app.page
    pick_target(page)
    assert page.locator('[data-cr-steps="esxi-migrate"] [data-cr-step="windows"]').count() == 1
    next_step(page, 'transfer')
    next_step(page, 'hardware')
    # Windows: Automatic is VirtIO here, with the drivers of the automatic preparation
    page.locator('[data-v2p-win-hw-hint]').wait_for(timeout=2000)
    assert page.locator('select[data-v2p-hw="scsihw"] option[value="auto"]').inner_text().strip() == 'Automatic: VirtIO SCSI single'
    assert page.locator('select[data-v2p-hw="bios"] option[value="auto"]').inner_text().strip() == 'Automatic: OVMF (UEFI)'
    next_step(page, 'windows')
    auto, two = page.locator('[data-v2p-win-auto]'), page.locator('[data-v2p-two-stage]')
    assert auto.is_checked() and two.is_checked() and two.is_enabled()
    page.get_by_text('Log: C:\\ProgramData\\KVMMigration\\migrate.log in the guest').first.wait_for(timeout=2000)
    # the preparation in the guest is folded away, its login is not there until it is asked for
    assert page.locator('[data-v2p-guest-prep]').count() == 0
    _shot(page, 'wizard-windows.png')
    auto.uncheck(force=True)
    assert two.is_disabled() and not two.is_checked()
    page.get_by_text('Needs the VirtIO drivers: leave the automatic preparation on').first.wait_for(timeout=2000)
    auto.check(force=True)
    # the preparation in the guest picks Auto over Live Clone, and says so
    page.locator('[data-cr-cw-fold="guest-prep"] button').first.click()
    page.locator('[data-v2p-guest-prep]').check(force=True)
    page.locator('[data-v2p-mode-switched]').wait_for(timeout=2000)
    user, pw = page.locator('[data-v2p-guest-user]'), page.locator('[data-v2p-guest-password]')
    assert pw.get_attribute('type') == 'password' and pw.get_attribute('autocomplete') == 'off'
    _shot(page, 'wizard-windows-guest-prep.png')
    to_step(page, 'transfer')
    assert page.locator('[data-cr-cw-field="transfer_mode"] [aria-checked="true"]').get_attribute('data-cr-cw-choice') == 'auto'
    page.locator('[data-v2p-esxi-password]').fill(ESXI_PW)
    to_step(page, 'windows')
    # the login check with what was typed, a refusal says why
    user.fill('Administrator')
    pw.fill(GUEST_PW)
    app.server.extra[('POST', LOGIN)] = (200, {'ok': False, 'error': 'the guest refused the login'})
    page.locator('[data-v2p-guest-login-check]').click()
    page.locator('[data-v2p-guest-login-result]', has_text='Login check failed: the guest refused the login').wait_for(timeout=3000)
    app.server.extra[('POST', LOGIN)] = (200, {'ok': True, 'tools_running': True, 'windows': True, 'error': None})
    page.locator('[data-v2p-guest-login-check]').click()
    page.locator('[data-v2p-guest-login-result]', has_text='The login works in the guest.').wait_for(timeout=3000)
    assert app.server.bodies[LOGIN][-1] == {'guest_user': 'Administrator', 'guest_password': GUEST_PW}
    # an edit of the login drops the answer about the one before
    user.fill('Administrator2')
    assert page.locator('[data-v2p-guest-login-result]').count() == 0
    user.fill('Administrator')
    # the account is part of what the review checks, its password is not
    next_step(page, 'review')
    page.locator('[data-v2p-check="check"][data-v2p-check-state="ok"]').wait_for(timeout=5000)
    review = dry(app)[-1]
    assert review['guest_prep'] is True and review['guest_user'] == 'Administrator' and 'guest_password' not in review
    assert GUEST_PW not in json.dumps(dry(app)) and ESXI_PW not in json.dumps(dry(app))
    lines = page.locator('[data-v2p-review-winprep]').inner_text()
    assert 'Preparation: automatic, on Proxmox VE after the copy' in lines, lines
    assert 'virtio-win.iso: downloaded to the node first' in lines, lines
    assert ('Two-stage boot: first boot from sata0, then scsi0, with a 1 GiB temporary disk for the first boot'
            in page.locator('[data-v2p-review-twostage]').inner_text())
    page.get_by_text(ISO_WARNING).first.wait_for(timeout=2000)
    page.locator('[data-v2p-support-ack]').check()
    page.locator('[data-v2p-start]').click()
    wait_for(page, lambda: sent(app), 'started')
    body = dict(sent(app)[-1])
    assert body.pop('guest_password') == GUEST_PW and body.pop('esxi_password') == ESXI_PW
    expect = dict(review)
    expect.pop('dry_run')
    assert body == expect
    assert GUEST_PW not in page.evaluate(STORAGE_JS)
    assert not app.errors, app.errors


def test_runtime_a_missing_windows_login_is_a_point_of_the_review(wiz):
    app = wiz()
    page = app.page
    pick_target(page)
    for want in ('transfer', 'hardware', 'windows'):
        next_step(page, want)
    page.locator('[data-cr-cw-fold="guest-prep"] button').first.click()
    page.locator('[data-v2p-guest-prep]').check(force=True)
    next_step(page, 'review')
    page.locator('[data-v2p-guest-prep-needs-login]').wait_for(timeout=5000)
    assert ['login', 'todo'] in checks(page)
    page.locator('[data-v2p-check-go="login"]').click()
    page.locator('[data-v2p-wiz-step="windows"]').wait_for(timeout=3000)
    assert page.locator('[data-v2p-guest-user]').is_visible()
    assert not app.errors, app.errors


def test_runtime_the_script_for_a_run_by_hand_downloads(wiz):
    app = wiz()
    page = app.page
    page.route('**/api/vmware/guest-prep-script', lambda route: route.fulfill(
        status=200, body='param()\r\n', headers={'Content-Type': 'text/plain; charset=us-ascii',
                                                 'Content-Disposition': 'attachment; filename="Prepare-KvmMigration.ps1"'}))
    pick_target(page)
    for want in ('transfer', 'hardware', 'windows'):
        next_step(page, want)
    page.locator('[data-cr-cw-fold="guest-prep"] button').first.click()
    with page.expect_download(timeout=8000) as dl:
        page.locator('[data-v2p-guest-prep-script]').click()
    assert dl.value.suggested_filename == 'Prepare-KvmMigration.ps1'
    assert not app.errors, app.errors


def test_runtime_live_mirror_and_the_windows_guest(wiz):
    app = wiz()
    page = app.page
    pick_target(page)
    next_step(page, 'transfer')
    page.locator('[data-cr-cw-field="verify"] [data-cr-cw-choice="full"]').click()
    page.locator('[data-cr-cw-choice="sshfs_boot"]').click()
    # no full verify with Live Mirror: the pick goes back to the mode's default
    assert page.locator('[data-cr-cw-field="verify"] [data-cr-cw-choice="full"]').is_disabled()
    assert page.locator('[data-cr-cw-field="verify"] [aria-checked="true"]').get_attribute('data-cr-cw-choice') == 'sample'
    next_step(page, 'hardware')
    assert page.locator('[data-v2p-win-hw-hint]').count() == 0
    next_step(page, 'windows')
    page.locator('[data-v2p-win-mirror]').wait_for(timeout=2000)
    assert page.locator('[data-v2p-two-stage]').is_disabled()
    page.get_by_text('Not with Live Mirror: the mirror boots the guest itself.').first.wait_for(timeout=2000)
    assert not app.errors, app.errors


def test_runtime_the_vioscsi_warning_sits_under_the_controller(wiz):
    app = wiz()
    page = app.page
    pick_target(page)
    next_step(page, 'transfer')
    next_step(page, 'hardware')
    warn = page.locator('[data-v2p-vioscsi-first-boot]')
    page.locator('select[data-v2p-hw="scsihw"]').select_option('virtio-scsi-single')
    page.wait_for_timeout(150)
    assert warn.count() == 0, 'the two-stage boot moves the disk'
    next_step(page, 'windows')
    page.locator('[data-v2p-two-stage]').uncheck(force=True)
    to_step(page, 'hardware')
    warn.wait_for(timeout=2000)
    text = warn.inner_text()
    assert 'Windows 11 / Server 2025 will not boot this way' in text and 'INACCESSIBLE_BOOT_DEVICE (0x7B)' in text, text
    _shot(page, 'wizard-hardware-vioscsi.png')
    page.locator('select[data-v2p-hw="scsihw"]').select_option('pvscsi')
    page.wait_for_timeout(150)
    assert warn.count() == 0
    assert not app.errors, app.errors


AGENT_MISSING = {'checked': True, 'error': '', 'missing': [
    {'privs': ['VM.GuestAgent.FileRead', 'VM.GuestAgent.Unrestricted', 'VM.Monitor'], 'path': '/vms', 'partial': False},
    {'privs': ['VM.GuestAgent.Unrestricted', 'VM.Monitor'], 'path': '/vms', 'partial': False}]}


@pytest.mark.parametrize('report, state, text, warn', [
    (AGENT_MISSING, 'missing', 'missing VM.GuestAgent.FileRead, VM.GuestAgent.Unrestricted on /vms (Proxmox VE 8: '
                               'VM.Monitor), the boot disk would stay on SATA', True),
    ({'checked': True, 'missing': [], 'error': ''}, 'ok', 'present', False),
    ({'checked': False, 'missing': [], 'error': 'HTTP 500'}, 'unread', 'could not be read (HTTP 500)', True),
])
def test_runtime_the_review_names_the_guest_agent_privileges_of_the_api_user(wiz, report, state, text, warn):
    # PVE 9 refuses agent/file-read and agent/exec without them, the two-stage boot then ends on SATA
    app = wiz(extra={('POST', MIGRATE): (200, dict(DRY, agent_privileges=report))})
    page = app.page
    pick_target(page)
    to_review(page)
    line = page.locator('[data-v2p-review-agent-privs]')
    assert line.get_attribute('data-v2p-review-agent-privs') == state
    assert line.inner_text() == f'Guest agent privileges of the API user: {text}', line.inner_text()
    assert line.locator('.cr-esxi-wiz-warn').count() == (1 if warn else 0)
    if state == 'missing':
        line.scroll_into_view_if_needed()
        _shot(page, 'wizard-review-agent-privileges.png')
    assert not app.errors, app.errors


def test_runtime_a_server_without_the_agent_privileges_shows_no_line_for_them(wiz):
    app = wiz()
    page = app.page
    pick_target(page)
    to_review(page)
    page.locator('[data-v2p-review-winprep]').wait_for(timeout=3000)
    assert page.locator('[data-v2p-review-agent-privs]').count() == 0
    assert not app.errors, app.errors


def test_runtime_a_linux_guest_has_no_windows_step(wiz):
    app = wiz(vm='')
    page = app.page
    open_wizard(page, 'vm-1')
    assert steps(page) == ['1 Target', '2 Transfer', '3 Hardware', '4 Review']
    pick_target(page)
    to_review(page)
    assert page.locator('[data-v2p-review-winprep]').count() == 0
    assert dry(app) == [] and migrate_bodies(app, '/api/vmware/v1/vms/vm-1/migrate')[-1]['install_virtio_drivers'] is None
    vmid = page.locator('[data-v2p-review-vmid]').inner_text().strip()
    assert vmid == 'next free ID (100-999999)', vmid
    assert not app.errors, app.errors


def test_runtime_a_click_beside_keeps_it_and_cancel_asks_before_choices_go(wiz):
    app = wiz()
    page = app.page
    # nothing chosen yet: Escape closes
    page.keyboard.press('Escape')
    page.locator('[data-v2p-wizard]').wait_for(state='detached', timeout=3000)
    page.locator('[data-esxi-row-migrate="vm-2"]').click()
    page.locator('[data-v2p-target-cluster]').wait_for(timeout=8000)
    pick_target(page)
    next_step(page, 'transfer')
    page.locator('[data-v2p-esxi-password]').fill(ESXI_PW)
    page.mouse.click(8, 500)
    page.wait_for_timeout(300)
    assert page.locator('[data-v2p-wizard]').is_visible()
    assert page.locator('[data-v2p-esxi-password]').input_value() == ESXI_PW
    page.keyboard.press('Escape')
    ask = page.locator('[data-cr-nc-confirm="esxi-wiz-leave"]')
    ask.wait_for(timeout=3000)
    _shot(page, 'wizard-leave.png')
    # keep: the choices stay
    page.locator('[data-cr-nc-confirm-cancel="esxi-wiz-leave"]').click()
    assert page.locator('[data-v2p-esxi-password]').input_value() == ESXI_PW
    page.locator('[data-v2p-cancel]').click()
    page.locator('[data-cr-nc-confirm-go="esxi-wiz-leave"]').click()
    page.locator('[data-v2p-wizard]').wait_for(state='detached', timeout=3000)
    # the next wizard starts without them
    page.locator('[data-esxi-row-migrate="vm-2"]').click()
    page.locator('[data-v2p-target-cluster]').wait_for(timeout=8000)
    pick_target(page)
    next_step(page, 'transfer')
    assert page.locator('[data-v2p-esxi-password]').input_value() == ''
    assert ESXI_PW not in page.evaluate(STORAGE_JS)
    assert not app.errors, app.errors


def test_runtime_a_plan_that_could_not_be_read_says_so(wiz):
    app = wiz(vm='', extra={('GET', '/api/vmware/v1/vms/vm-2/migration-plan'): (502, {'error': 'ESXi did not answer'})})
    page = app.page
    P.open_host(page)
    page.locator('[data-esxi-row-migrate="vm-2"]').click()
    state = page.locator('[data-v2p-plan="error"]')
    state.wait_for(timeout=8000)
    assert 'The migration plan could not be read: ESXi did not answer' in state.inner_text()
    assert page.locator('[data-v2p-next]').is_disabled()
    _shot(page, 'wizard-plan-failed.png')
    app.server.extra[('GET', '/api/vmware/v1/vms/vm-2/migration-plan')] = (200, dict(WIN_PLAN, targets=[]))
    state.locator('[data-cr-nc-retry]').click()
    page.locator('[data-v2p-no-targets]').wait_for(timeout=5000)
    assert not app.errors, app.errors


def test_runtime_without_the_manage_right_the_source_stays(wiz):
    app = wiz(admin=False, permissions=['vmware.view', 'vmware.vm.view', 'vmware.vm.migrate'])
    page = app.page
    pick_target(page)
    next_step(page, 'transfer')
    box = page.locator('[data-v2p-remove-source]')
    assert box.is_disabled() and not box.is_checked()
    page.get_by_text('Needs the vmware.vm.manage permission').first.wait_for(timeout=2000)
    assert not app.errors, app.errors



PVE2 = {'bridges': [{'name': 'vmbr0', 'kind': 'bridge'}, {'name': 'vmbr7', 'kind': 'bridge'}],
        'storages': [{'storage': 'local-lvm', 'type': 'lvmthin', 'avail_bytes': 200 * GiB}]}


def test_runtime_a_skipped_nic_a_hidden_iso_and_a_pasted_path_go_as_the_server_takes_them(wiz):
    app = wiz()
    page = app.page
    pick_target(page)
    # a VLAN typed for an adapter that is then left behind: the server checks it, so it does not go
    page.locator('[data-v2p-nic-vlan="1"]').fill('5000')
    page.locator('[data-v2p-nic-skip="1"]').check()
    for want in ('transfer', 'hardware', 'windows'):
        next_step(page, want)
    # a path pasted with a space in front goes as the field checked it
    page.locator('[data-v2p-virtio-iso]').fill(' /var/lib/vz/template/iso/virtio-win.iso')
    next_step(page, 'review')
    wait_for(page, lambda: dry(app), 'reviewed')
    got = dry(app)[-1]
    assert got['nic_map'] == [{'index': 0, 'skip': False}, {'index': 1, 'skip': True}], got['nic_map']
    assert got['virtio_iso_path'] == '/var/lib/vz/template/iso/virtio-win.iso'
    # a wrong path in a field the automatic preparation took away with it holds nothing and goes nowhere
    to_step(page, 'windows')
    page.locator('[data-v2p-virtio-iso]').fill('/root/not-an-iso.img')
    page.locator('[data-v2p-win-auto]').uncheck(force=True)
    assert page.locator('[data-v2p-virtio-iso]').count() == 0
    n = len(dry(app))
    next_step(page, 'review')
    wait_for(page, lambda: len(dry(app)) > n, 'reviewed again')
    assert dry(app)[-1]['virtio_iso_path'] == ''
    # the path typed is there again with the preparation
    to_step(page, 'windows')
    page.locator('[data-v2p-win-auto]').check(force=True)
    assert page.locator('[data-v2p-virtio-iso]').input_value() == '/root/not-an-iso.img'
    assert not app.errors, app.errors


def test_runtime_an_os_type_that_is_no_windows_takes_the_preparation_in_the_guest_along(wiz):
    app = wiz()
    page = app.page
    pick_target(page)
    for want in ('transfer', 'hardware', 'windows'):
        next_step(page, want)
    page.locator('[data-cr-cw-fold="guest-prep"] button').first.click()
    page.locator('[data-v2p-guest-prep]').check(force=True)
    # Linux on Hardware: the Windows step goes, and what it asked for neither goes nor holds the start
    to_step(page, 'hardware')
    page.locator('select[data-v2p-hw="ostype"]').select_option('l26')
    assert steps(page) == ['1 Target', '2 Transfer', '3 Hardware', '4 Review']
    next_step(page, 'review')
    page.locator('[data-v2p-check="check"][data-v2p-check-state="ok"]').wait_for(timeout=5000)
    assert 'login' not in [k for k, _ in checks(page)], checks(page)
    assert page.locator('[data-v2p-guest-prep-needs-login]').count() == 0
    got = dry(app)[-1]
    assert got['ostype'] == 'l26' and got['guest_prep'] is False and 'guest_user' not in got, got
    # Windows again: the choice is still there
    to_step(page, 'hardware')
    page.locator('select[data-v2p-hw="ostype"]').select_option('win11')
    to_step(page, 'windows')
    assert page.locator('[data-v2p-guest-prep]').is_checked()
    assert not app.errors, app.errors


def test_runtime_a_late_review_of_the_node_before_leaves_the_bridges_of_the_one_picked(wiz):
    app = wiz()
    page = app.page
    held = []

    def _migrate(route, request):
        body = json.loads(request.post_data or '{}')
        if body.get('target_node') == 'pve2':
            return route.fulfill(status=200, body=json.dumps(dict(DRY, available=PVE2)), headers={'Content-Type': 'application/json'})
        if body.get('dry_run') and 'check_packages' not in body:
            # the review of pve1 stays out until the test answers it
            held.append(route)
            return None
        return route.fallback()
    page.route('**/api/vmware/v1/vms/vm-2/migrate', _migrate)
    pick_target(page)
    for want in ('transfer', 'hardware', 'windows', 'review'):
        next_step(page, want)
    wait_for(page, lambda: held, 'the review asked')
    to_step(page, 'target')
    page.locator('[data-v2p-target-node]').select_option('pve2')
    page.locator('[data-v2p-target-storage]').select_option('local-lvm')
    page.locator('[data-v2p-nic-bridge="0"] option', has_text='vmbr7').wait_for(state='attached', timeout=5000)
    held[0].fulfill(status=200, body=json.dumps(DRY), headers={'Content-Type': 'application/json'})
    page.wait_for_timeout(500)
    # pve1's answer came late: the bridges are still pve2's
    assert page.locator('[data-v2p-nic-bridge="0"] option', has_text='vmbr7').count() == 1
    assert page.locator('[data-v2p-nic-bridge="0"] option', has_text='dmz10 (vnet)').count() == 0
    assert not app.errors, app.errors


def test_runtime_automatic_names_the_controller_the_dry_run_takes(wiz):
    app = wiz()
    page = app.page
    pick_target(page)
    for want in ('transfer', 'hardware', 'windows'):
        next_step(page, want)
    page.locator('[data-v2p-two-stage]').uncheck(force=True)
    # without the two-stage boot and the preparation in the guest the controller and NICs of the source stay
    to_step(page, 'hardware')
    assert page.locator('select[data-v2p-hw="scsihw"] option[value="auto"]').inner_text().strip() == 'Automatic: PVSCSI'
    assert 'VirtIO' not in page.locator('select[data-v2p-hw="net_driver"] option[value="auto"]').inner_text()
    next_step(page, 'windows')
    next_step(page, 'review')
    page.locator('[data-v2p-check="check"][data-v2p-check-state="ok"]').wait_for(timeout=5000)
    hw = page.locator('[data-v2p-what-row="hardware"]').inner_text()
    assert 'PVSCSI' in hw and 'VirtIO SCSI' not in hw, hw
    # with it, VirtIO
    to_step(page, 'windows')
    page.locator('[data-v2p-two-stage]').check(force=True)
    to_step(page, 'hardware')
    assert page.locator('select[data-v2p-hw="scsihw"] option[value="auto"]').inner_text().strip() == 'Automatic: VirtIO SCSI single'
    assert not app.errors, app.errors


def test_runtime_it_speaks_german(wiz):
    app = wiz(language='de')
    page = app.page
    assert steps(page) == ['1 Ziel', '2 Übertragung', '3 Hardware', '4 Windows', '5 Prüfen']
    dlg = page.locator('[data-cr-upd-dialog="esxi-migrate"]')
    assert dlg.locator('.cr-sp-title').inner_text().strip() == 'win2025 nach Proxmox VE migrieren'
    pick_target(page)
    to_review(page)
    assert page.locator('[data-v2p-check="password"]').inner_text().strip().startswith('Das ESXi-Passwort fehlt.')
    assert page.locator('[data-v2p-check-go="password"]').inner_text().strip() == 'Zu Schritt 2'
    assert why(page) == '2 Punkte offen'
    assert page.locator('[data-v2p-start]').inner_text().strip() == 'Migration starten'
    _shot(page, 'wizard-review-de.png')
    assert not app.errors, app.errors
