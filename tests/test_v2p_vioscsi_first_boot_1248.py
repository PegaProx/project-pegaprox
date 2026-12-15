"""Windows 11 and Server 2025 never boot from VirtIO SCSI before one boot that saw it (#1248).

The offline injection sets vioscsi to boot start, and the virtio-win guest tools put it into the
Driver Store, but Windows 11 / Server 2025 bind it to a device only in a boot in which they saw
a VirtIO SCSI controller: a boot disk on VirtIO SCSI before that boot stops with
INACCESSIBLE_BOOT_DEVICE (0x7B), at the first boot after the migration and after a later switch
alike. The old dialog text promised a clean switch for guests that had the drivers before the
migration. Now the texts say what it takes, the review and the wizard warn when the boot disk of
such a guest would sit on VirtIO SCSI from its first boot (no two-stage boot), the injection's log
line points at the runbook, and the docs carry the runbook. The default (auto) stays: with the
two-stage boot it boots on SATA first, without it on the source's controller. Only with the
preparation in the guest auto is VirtIO SCSI single, and that preparation uninstalls the ESXi
guest tools, which bring the pvscsi driver: there the advice is the two-stage boot, never pvscsi,
and auto without the two-stage boot is refused.
MK Dec 2026
"""
import os
import re
import time
import types

import pytest

import pegaprox.core.v2p as v2p
from pegaprox.core import v2p_twostage as ts
from test_esxi_bulk import env  # noqa: F401 (a fixture)
from test_esxi_mapping_verify import route  # noqa: F401 (a fixture)
from test_v2p_node_packages_1252 import probe  # noqa: F401 (a fixture)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LANGS = ['de', 'en', 'zh', 'pl', 'fr', 'es', 'pt', 'ko', 'it', 'ru']
RUNBOOK = 'Move a Windows 11 / Server 2025 boot disk to VirtIO SCSI'
# the words of the project's naming rule, spelled so this file does not carry them
NAMING = re.compile(r'\b(' + 'vm' + 'ware|vc' + 'enter)\b', re.I)
DASHES = (chr(0x2014), chr(0x2013))
# what the old body promised, per language
OLD_PROMISE = ['problemlos', 'cleanly', '干净地', 'bez problemu', 'sans souci', 'limpiamente', 'sem problemas',
               '깨끗하게', 'senza problemi', 'спокойно', 'Proxmox/QEMU']

S2025 = ('windows2022srvNext_64Guest', 'Microsoft Windows Server 2025 (64-bit)')
W11 = ('windows11_64Guest', 'Microsoft Windows 11 (64-bit)')
S2022 = ('windows2019srvNext_64Guest', 'Microsoft Windows Server 2022 (64-bit)')
LINUX = ('debian12_64Guest', 'Debian GNU/Linux 12 (64-bit)')


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _blocks():
    src = _read('web', 'src', 'translations.js')
    starts = [(m.group(1), m.start()) for m in re.finditer(r'^            ([a-z]{2}): \{', src, re.M)]
    ends = [pos for _, pos in starts[1:]] + [len(src)]
    return {lang: src[pos:end] for (lang, pos), end in zip(starts, ends)}


def _value(block, key):
    found = re.findall(rf"^\s*{key}: '((?:[^'\\]|\\.)+)',$", block, re.M)
    assert len(found) == 1, (key, found)
    return found[0]


# -- the texts ----------------------------------------------------------------------------------

def test_the_old_body_says_what_it_takes_in_every_language():
    blocks = _blocks()
    assert list(blocks) == LANGS
    for lang, block in blocks.items():
        body = _value(block, 'virtioPreInstallWarnBody')
        assert not any(d in body for d in DASHES), (lang, body)
        assert not NAMING.search(body), (lang, body)
        assert 'ESXi' in body and 'virtio-win-guest-tools.exe' in body, lang
        assert 'Windows 11 / Server 2025' in body and 'pvscsi' in body and RUNBOOK in body, lang
        assert not [w for w in OLD_PROMISE if w in body], (lang, body)
        # the title stays, it was right
        title = _value(block, 'virtioPreInstallWarnTitle')
        assert not any(d in title for d in DASHES) and not NAMING.search(title), lang


def test_the_new_warning_is_in_every_language_in_its_own_words_and_names_the_box():
    blocks = _blocks()
    en = blocks['en']
    for lang, block in blocks.items():
        title, body = _value(block, 'v2pVioscsiBootWarnTitle'), _value(block, 'v2pVioscsiBootWarnBody')
        if lang != 'en':
            assert title != _value(en, 'v2pVioscsiBootWarnTitle') and body != _value(en, 'v2pVioscsiBootWarnBody')
        for v in (title, body):
            assert not any(d in v for d in DASHES), (lang, v)
            assert not NAMING.search(v), (lang, v)
        assert 'Windows 11 / Server 2025' in title, lang
        assert 'INACCESSIBLE_BOOT_DEVICE (0x7B)' in body and 'PVSCSI (pvscsi)' in body and RUNBOOK in body, lang
        # the two-stage boot by the label of its box in that language
        assert f'"{_value(block, "v2pTwoStage")}"' in body, lang
        # after the ESXi wizard keys, out of the pinned tail of banners
        assert block.index('esxiBulkTagToolsOff:') < block.index('v2pVioscsiBootWarnTitle:') \
            < block.index('// LW Oct 2026 (#625) - the banners')


def test_with_the_preparation_in_the_guest_the_warning_says_leave_the_two_stage_boot_on():
    # the preparation uninstalls the ESXi guest tools, which bring the pvscsi driver: pvscsi is no
    # advice there, the two-stage boot is
    blocks = _blocks()
    en = _value(blocks['en'], 'v2pVioscsiBootWarnPrep')
    assert 'uninstalls the ESXi guest tools' in en and 'does not start without it' in en
    for lang, block in blocks.items():
        prep = _value(block, 'v2pVioscsiBootWarnPrep')
        if lang != 'en':
            assert prep != en, lang
        assert not any(d in prep for d in DASHES) and not NAMING.search(prep), (lang, prep)
        assert 'INACCESSIBLE_BOOT_DEVICE (0x7B)' in prep and RUNBOOK in prep and 'pvscsi' in prep, lang
        assert f'"{_value(block, "v2pTwoStage")}"' in prep, lang
        # no "keep PVSCSI (pvscsi)" in it, the way the other body puts that advice
        assert 'PVSCSI (pvscsi)' not in prep, lang
        assert block.index('v2pVioscsiBootWarnBody:') < block.index('v2pVioscsiBootWarnPrep:') \
            < block.index('// LW Oct 2026 (#625) - the banners')


def test_the_bundle_and_the_language_files_carry_it():
    import json
    bundle = _read('web', 'index.html')
    assert "v2pVioscsiBootWarnTitle:'Windows 11 / Server 2025 will not boot this way'" in bundle
    assert 'data-v2p-vioscsi-first-boot' in bundle
    assert 'switch to virtio-scsi cleanly afterwards' not in bundle
    assert 'v2pVioscsiBootWarnPrep:' in bundle
    for lang in LANGS[:1] + LANGS[2:]:
        tr = json.loads(_read('web', 'i18n', f'{lang}.json'))
        assert RUNBOOK in tr['v2pVioscsiBootWarnBody'] and RUNBOOK in tr['virtioPreInstallWarnBody'], lang
        assert RUNBOOK in tr['v2pVioscsiBootWarnPrep'], lang


def test_the_markup_uses_classes_the_static_build_has_and_says_everything_through_t():
    from test_ha_ui import _classes
    src = _read('web', 'src', 'dashboard.js')
    at = src.index('{/* LW Dec 2026 (#1248) - right under the controller')
    markup = src[at:src.index('<div>', at)]
    helpers = src[src.index('function v2pBindsVioscsiLate('):src.index('// the script of the preparation')]
    css = _read('static', 'css', 'tailwind.min.css')
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    assert not sorted(n for n in _classes(markup) if n not in have)
    assert "t('v2pVioscsiBootWarnTitle')" in markup and "t('v2pVioscsiBootWarnBody')" in markup
    assert "vmwareMigrateForm.guest_prep ? t('v2pVioscsiBootWarnPrep') : t('v2pVioscsiBootWarnBody')" in markup
    for part in (markup, helpers):
        assert not any(d in part for d in DASHES) and not NAMING.search(part)
    # a warning, never a block: nothing in it disables or rewrites a choice
    assert 'disabled' not in markup and 'setVmwareMigrateForm' not in markup + helpers


# -- the review (core/v2p_twostage.plan_view) -----------------------------------------------------

def _view(guest, **data):
    gid, name = guest
    vm = {'data': {'guest_id': gid, 'guest_OS': name,
                   'hardware': {'scsi_controller_pve': 'pvscsi', 'disk_bus': 'scsi', 'firmware': 'efi'}}}
    win = ts.is_windows(data.get('ostype') or '', gid, name)
    mode = data.get('transfer_mode') or 'offline'
    data.setdefault('transfer_mode', mode)
    # the drivers as the route works them out
    drivers = (win and data.get('install_virtio_drivers') is not False and mode != 'sshfs_boot') \
        or data.get('guest_prep') is True
    return ts.plan_view(vm, data, kept_disks=1, drivers=drivers)


def _warned(view):
    return [w for w in view['warnings'] if 'INACCESSIBLE_BOOT_DEVICE' in w]


@pytest.mark.parametrize('guest,data,why', [
    (S2025, {'scsihw': 'virtio-scsi-single', 'two_stage_boot': False}, 'turned off'),
    (W11, {'scsihw': 'virtio-scsi-pci', 'two_stage_boot': False}, 'turned off'),
    ((None, S2025[1]), {'scsihw': 'virtio-scsi-single', 'two_stage_boot': False}, 'turned off'),
    ((S2025[0], ''), {'scsihw': 'virtio-scsi-single', 'disk_bus': 'scsi', 'two_stage_boot': False}, 'turned off'),
    (S2025, {'scsihw': 'virtio-scsi-single', 'transfer_mode': 'sshfs_boot'}, 'live mirror'),
    (S2025, {'scsihw': 'virtio-scsi-single', 'agent': False}, 'guest agent'),
    (S2025, {'scsihw': 'virtio-scsi-single', 'install_virtio_drivers': False}, 'drivers'),
    # picked by hand with the preparation in the guest: a warning, not a refusal
    (S2025, {'scsihw': 'virtio-scsi-single', 'guest_prep': True, 'two_stage_boot': False}, 'turned off'),
], ids=['2025-single', 'w11-pci', 'by-name', 'by-id', 'live-mirror', 'no-agent', 'no-drivers', 'guest-prep-picked'])
def test_the_review_warns_when_the_boot_disk_of_such_a_guest_sits_on_virtio_scsi_from_its_first_boot(guest, data, why):
    view = _view(guest, **data)
    assert view['on'] is False and view['errors'] == []
    warned = _warned(view)
    assert len(warned) == 1, view['warnings']
    w = warned[0]
    assert 'Windows 11 / Server 2025' in w and view['scsihw'] in w and why in w and 'pvscsi' in w, w
    assert RUNBOOK in w and 'docs/esxi-windows-prep.md' in w
    assert not any(d in w for d in DASHES) and not NAMING.search(w)
    # pvscsi is advice only where the preparation in the guest does not uninstall the ESXi guest tools
    if data.get('guest_prep'):
        assert 'Leave the two-stage boot on: the preparation in the guest uninstalls the ESXi guest tools' in w, w
        assert 'Keep pvscsi' not in w
    else:
        assert 'Keep pvscsi for the first boot' in w and 'uninstalls' not in w, w


@pytest.mark.parametrize('guest,data', [
    (S2025, {}),                                                    # the preset: SATA first
    (S2025, {'scsihw': 'virtio-scsi-single'}),                      # the two-stage boot moves it
    (W11, {'scsihw': 'virtio-scsi-pci', 'guest_prep': True}),
    (S2025, {'two_stage_boot': False}),                             # auto: the source's pvscsi
    (S2025, {'scsihw': 'pvscsi', 'two_stage_boot': False}),
    (S2025, {'scsihw': 'virtio-scsi-single', 'disk_bus': 'sata', 'two_stage_boot': False}),
    (S2025, {'scsihw': 'virtio-scsi-single', 'disk_bus': 'virtio', 'two_stage_boot': False}),
    # Live Mirror boots a guest prepared in ESXi on SATA first
    (S2025, {'scsihw': 'virtio-scsi-single', 'transfer_mode': 'sshfs_boot', 'guest_prep': True}),
    (S2022, {'scsihw': 'virtio-scsi-single', 'two_stage_boot': False}),
    (LINUX, {'scsihw': 'virtio-scsi-single'}),
], ids=['preset', 'two-stage', 'two-stage-guest-prep', 'auto-off', 'pvscsi', 'sata', 'virtio-block',
        'mirror-prepared', 'server-2022', 'linux'])
def test_no_warning_where_the_first_boot_is_not_on_virtio_scsi_or_the_guest_binds_it(guest, data):
    view = _view(guest, **data)
    assert _warned(view) == [], view['warnings']


def test_the_default_controller_stays_auto_and_safe_for_these_guests():
    # with the two-stage boot (the preset) the first boot is on SATA, the end on VirtIO SCSI single
    on = _view(S2025)
    assert on['on'] is True and on['first_bus'] == 'sata' and on['scsihw'] == 'virtio-scsi-single'
    # without it, auto keeps the source's controller for the first boot
    off = _view(S2025, two_stage_boot=False)
    assert off['on'] is False and off['scsihw'] == 'pvscsi'


@pytest.mark.parametrize('gid,name,late', [
    ('windows11_64Guest', '', True), ('windows2022srvNext_64Guest', '', True),
    ('', 'Microsoft Windows 11 (64-bit)', True), ('', 'Microsoft Windows Server 2025 (64-bit)', True),
    ('windows2019srvNext_64Guest', 'Microsoft Windows Server 2022 (64-bit)', False),
    ('windows9_64Guest', 'Microsoft Windows 10 (64-bit)', False),
    ('windows2019srv_64Guest', 'Microsoft Windows Server 2019 (64-bit)', False),
    ('', 'Microsoft Windows 110', False), (None, None, False),
])
def test_which_guests_bind_vioscsi_late(gid, name, late):
    assert ts.binds_vioscsi_late(gid, name) is late


# -- auto refused where nothing it picks boots (core/v2p_twostage.guest_refusal) ------------------
# The preparation in the guest makes auto VirtIO SCSI single, and it uninstalls the ESXi guest
# tools, which bring the pvscsi driver: without the two-stage boot no controller auto could pick
# boots such a guest. A controller picked by hand stays the user's.

AUTO_PREP_OFF = {'guest_prep': True, 'two_stage_boot': False, 'transfer_mode': 'offline'}
REFUSED = 'boots from no SCSI controller auto can pick'


def _vd(guest, disk_bus='scsi'):
    gid, name = guest
    return {'guest_id': gid, 'guest_OS': name, 'hardware': {'scsi_controller_pve': 'pvscsi', 'disk_bus': disk_bus}}


@pytest.mark.parametrize('guest,data,why', [
    (S2025, {}, 'turned off'),
    (W11, {'scsihw': 'auto'}, 'turned off'),
    ((None, S2025[1]), {}, 'turned off'),
    (S2025, {'disk_bus': 'scsi'}, 'turned off'),
    (S2025, {'transfer_mode': 'auto'}, 'turned off'),
    (S2025, {'two_stage_boot': None, 'agent': False}, 'guest agent'),
], ids=['2025', 'w11-auto', 'by-name', 'bus-scsi', 'mode-auto', 'no-agent'])
def test_auto_with_the_preparation_in_the_guest_and_no_two_stage_boot_is_refused(guest, data, why):
    cfg = dict(AUTO_PREP_OFF, **data)
    msg = ts.guest_refusal(cfg, _vd(guest))
    assert msg and REFUSED in msg and why in msg, msg
    assert 'Leave the two-stage boot on (two_stage_boot)' in msg and 'pick the SCSI controller yourself (scsihw)' in msg
    assert 'uninstalls the ESXi guest tools' in msg and 'INACCESSIBLE_BOOT_DEVICE (0x7B)' in msg
    assert not any(d in msg for d in DASHES) and not NAMING.search(msg)
    # a bulk guest has no door of its own: its review has it as the error, no warning next to it
    view = _view(guest, **cfg)
    assert view['errors'] == [msg] and _warned(view) == []


@pytest.mark.parametrize('guest,data,disk_bus', [
    (S2025, {'scsihw': 'virtio-scsi-single'}, 'scsi'),        # picked by hand: the review warns
    (S2025, {'scsihw': 'pvscsi'}, 'scsi'),
    (S2025, {'two_stage_boot': None}, 'scsi'),                 # the two-stage boot runs
    (S2025, {'transfer_mode': 'sshfs_boot'}, 'scsi'),          # Live Mirror boots it on SATA first
    (S2025, {'guest_prep': False}, 'scsi'),                    # auto keeps the source's controller
    (S2025, {'disk_bus': 'sata'}, 'scsi'),
    (S2025, {}, 'sata'),                                       # the source's disks stay on SATA
    (S2025, {'ostype': 'l26'}, 'scsi'),
    (S2022, {}, 'scsi'),
    (LINUX, {}, 'scsi'),
], ids=['picked-virtio', 'picked-pvscsi', 'two-stage', 'live-mirror', 'no-prep', 'bus-sata', 'source-sata',
        'not-windows', 'server-2022', 'linux'])
def test_no_refusal_where_auto_is_not_the_problem(guest, data, disk_bus):
    assert ts.guest_refusal(dict(AUTO_PREP_OFF, **data), _vd(guest, disk_bus)) is None


# -- the review over the real route ----------------------------------------------------------------

def _server_2025(esxi):
    real = esxi.get_vm

    def get_vm(vm_id):
        d = real(vm_id)
        if 'data' in d:
            d['data']['guest_OS'], d['data']['guest_id'] = S2025[1], S2025[0]
        return d
    esxi.get_vm = get_vm


def test_the_dry_run_warns_and_still_lets_it_start(route, probe):
    _server_2025(route.esxi)
    p = route.post(dry_run=True, esxi_password=None).get_json()
    assert p['ok'] is True and p['two_stage']['on'] is True, p['errors']
    assert not [w for w in p['warnings'] if 'INACCESSIBLE_BOOT_DEVICE' in w]
    p = route.post(dry_run=True, esxi_password=None, scsihw='virtio-scsi-single', two_stage_boot=False).get_json()
    assert p['ok'] is True, p['errors']
    assert len([w for w in p['warnings'] if 'INACCESSIBLE_BOOT_DEVICE' in w and RUNBOOK in w]) == 1, p['warnings']
    # no refusal: the start goes through with the user's choice
    r = route.post(scsihw='virtio-scsi-single', two_stage_boot=False)
    assert r.status_code == 202, r.get_data(as_text=True)
    task = route.wait_started()[0]
    assert task.scsihw_override == 'virtio-scsi-single'


def _running_windows(esxi):
    esxi.guest_state = lambda vm_id: {'data': {'power_state': 'POWERED_ON', 'tools_running': True, 'ops_ready': True,
                                               'family': 'windowsGuest', 'full_name': 'Windows', 'soap': True}}


def test_the_route_refuses_auto_for_such_a_guest_dry_run_or_not(route, probe, monkeypatch):
    monkeypatch.setattr(v2p, '_node_cannot_reach', lambda *a, **k: '')
    _server_2025(route.esxi)
    _running_windows(route.esxi)
    prep = {'guest_prep': True, 'guest_user': 'Administrator'}
    r = route.post(dry_run=True, esxi_password=None, two_stage_boot=False, **prep)
    # without the refusal the review passes, and auto is VirtIO SCSI single for the first boot
    assert r.status_code == 400, ('accepted, auto picks', (r.get_json() or {}).get('windows_prep', {}).get('scsihw'))
    assert REFUSED in r.get_json()['error'] and 'Leave the two-stage boot on' in r.get_json()['error']
    r = route.post(two_stage_boot=False, guest_password='Gu3st-pw', **prep)
    assert r.status_code == 400, ('started', r.get_data(as_text=True)[:300])
    assert REFUSED in r.get_json()['error']
    time.sleep(0.05)
    assert route.started == []
    # picked by hand: no refusal, the review warns with the advice for the preparation
    p = route.post(dry_run=True, esxi_password=None, two_stage_boot=False, scsihw='virtio-scsi-single', **prep).get_json()
    assert p['ok'] is True, p['errors']
    assert any('Leave the two-stage boot on: the preparation in the guest uninstalls' in w for w in p['warnings'])
    # with the two-stage boot (the preset) auto is fine
    p = route.post(dry_run=True, esxi_password=None, **prep).get_json()
    assert p['ok'] is True and p['two_stage']['on'] is True, p['errors']


def test_a_bulk_check_fails_such_a_guest_and_leaves_the_others(env, probe):
    real = env.esxi.get_vm

    def get_vm(vm_id):
        d = real(vm_id)
        if vm_id == 'vm-1' and 'data' in d:
            d['data'].update(guest_OS=S2025[1], guest_id=S2025[0])
        return d
    env.esxi.get_vm = get_vm
    r = env.post(dry_run=True, esxi_password=None, guest_prep=True, two_stage_boot=False)
    assert r.status_code == 200, r.get_data(as_text=True)
    items = {it['vm_id']: it for it in r.get_json()['items']}
    assert items['vm-1']['ok'] is False and any(REFUSED in e for e in items['vm-1']['errors']), items['vm-1']
    assert not any(REFUSED in e for e in items['vm-2']['errors'])


# -- the injection's log line ----------------------------------------------------------------------

OUT = '\n'.join(['WIN_PART=/dev/loop0p3', 'WDIR=/mnt/w/Windows', 'VER_BUILD=26100', 'SUBDIR=2k25/amd64',
                 'COPIED vioscsi (/iso/vioscsi/2k25/amd64)', 'SVC_REGISTERED', 'INJECTION_OK']) + '\n'


def _inject(monkeypatch, two_stage, final_bus='scsi'):
    def node_exec(mgr, node, cmd, timeout=30, **kw):
        if 'bash /tmp/inject.sh' in cmd:
            return 0, OUT, ''
        if 'pvesm path' in cmd:
            return 0, '/dev/pve/vm-120-disk-0\n', ''
        if 'echo PRESENT' in cmd:
            return 0, 'PRESENT\n', ''
        return 0, '', ''
    monkeypatch.setattr(v2p, '_pve_node_exec', node_exec)
    monkeypatch.setattr(v2p, '_write_node_script', lambda *a, **k: '/tmp/inject.sh')
    monkeypatch.setattr(v2p, '_pve_storage_type', lambda *a, **k: 'lvmthin')
    logged = []
    task = types.SimpleNamespace(
        install_virtio_drivers=True, target_node='pve1', proxmox_vmid=120, target_storage='local-lvm',
        virtio_iso_path=None, ostype='win11', log=logged.append, result_warnings=[],
        boot_volume=lambda: 'local-lvm:vm-120-disk-0')
    if two_stage is not None:
        task._two_stage = {'on': two_stage, 'final_bus': final_bus}
    mgr = types.SimpleNamespace(host='pve1', api_port=8006,
                                _api_get=lambda *a, **k: (_ for _ in ()).throw(OSError('down')))
    assert v2p._inject_virtio_drivers(mgr, task) is True
    return [ln for ln in logged if 'scsihw left' in ln]


@pytest.mark.parametrize('two_stage', [None, False])
def test_without_the_two_stage_boot_the_log_points_at_the_runbook(monkeypatch, two_stage):
    lines = _inject(monkeypatch, two_stage)
    assert len(lines) == 1, lines
    assert 'Windows 11 / Server 2025' in lines[0] and f'"{RUNBOOK}"' in lines[0], lines
    assert 'docs/esxi-windows-prep.md' in lines[0]
    assert 'switch manually after first boot' not in lines[0]
    assert not any(d in lines[0] for d in DASHES)


@pytest.mark.parametrize('final_bus,label', [('scsi', 'VirtIO SCSI'), ('virtio', 'VirtIO Block')])
def test_with_the_two_stage_boot_the_log_says_where_it_moves_the_disk(monkeypatch, final_bus, label):
    lines = _inject(monkeypatch, True, final_bus)
    assert lines == [f'[VirtIO]   scsihw left as it is here: the two-stage boot moves the boot disk to {label}']


# -- the runbook ---------------------------------------------------------------------------------

def test_the_docs_carry_the_runbook_the_texts_point_at():
    doc = _read('docs', 'esxi-windows-prep.md')
    assert ts.RUNBOOK == RUNBOOK
    at = doc.index(f'## {RUNBOOK}\n')
    section = doc[at:doc.index('\n## ', at + 3)]
    for step in ('qm set <vmid> --delete scsi0', 'qm set <vmid> --sata0 <volume>', 'qm set <vmid> --boot order=sata0',
                 'qm set <vmid> --scsihw virtio-scsi-single', 'qm set <vmid> --scsi1 <storage>:1',
                 'qm disk unlink <vmid> --idlist scsi1 --force', 'qm set <vmid> --delete sata0',
                 'qm set <vmid> --scsi0 <volume>', 'qm set <vmid> --boot order=scsi0', 'Device Manager',
                 'sc qc vioscsi', 'https://pve.proxmox.com/wiki/Paravirtualized_Block_Drivers_for_Windows',
                 'PegaProx does not do it yet'):
        assert step in section, step
    # in the order the runbook gives them
    order = [section.index(s) for s in ('--sata0 <volume>', '--scsihw virtio-scsi-single', '--scsi1 <storage>:1',
                                        'Device Manager', '--idlist scsi1', '--scsi0 <volume>')]
    assert order == sorted(order)
    assert not any(d in section for d in DASHES) and not NAMING.search(section)


def test_the_docs_give_the_advice_by_preparation_and_name_the_refusal():
    doc = ' '.join(_read('docs', 'esxi-windows-prep.md').split())
    assert 'Without the preparation in the guest, keep PVSCSI (`pvscsi`) for the first boot' in doc
    assert ('With the preparation in the guest, leave the two-stage boot on. PVSCSI is no way out there: the '
            'preparation uninstalls the ESXi guest tools, which bring the pvscsi driver.') in doc
    assert 'With the SCSI controller on auto the migration is refused (the API answers 400' in doc
    assert '`guest_prep: true` with `scsihw` absent or `auto` is refused for a Windows 11 / Server 2025 guest' in doc


def test_the_pvscsi_warning_of_the_preparation_names_the_two_stage_boot():
    # its advice was auto alone, which the refusal above turns down for these guests without the
    # two-stage boot
    from pegaprox.core import v2p_guestprep
    mgr = types.SimpleNamespace(guest_state=lambda vm_id: {'data': {
        'power_state': 'POWERED_ON', 'tools_running': True, 'ops_ready': True, 'family': 'windowsGuest',
        'full_name': S2025[1], 'soap': True}})
    view = v2p_guestprep.plan_view(mgr, 'vm-7', {}, {'guest_prep': True, 'scsihw': 'pvscsi'})
    w = [x for x in view['warnings'] if 'which bring the pvscsi driver' in x]
    assert w == ['Prepare Windows uninstalls the ESXi guest tools, which bring the pvscsi driver: leave the SCSI '
                 'controller on auto (VirtIO SCSI single), with the two-stage boot on for Windows 11 / Server 2025.']
