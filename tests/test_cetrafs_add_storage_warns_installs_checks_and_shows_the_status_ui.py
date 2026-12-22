"""cetrafs in the UI (web/src/datacenter.js, cr_datacenter.js, cr_datastore.js, storage.js, cloud.js).

PegaProx mounts a cetrafs volume itself and Proxmox VE sees a directory storage. Add Storage
offers CetraFS with an Experimental badge; picking it shows the red warning, a link to the guide
and an acknowledgement that has to be ticked before anything goes out, then the guided add
(each of its steps in test_cetrafs_add_wizard_ui.py). Its last step has the id, the snapshot mode
(qcow2, or a volume chain on request, where falloc and full are not offered) and the
preallocation, and posts the nodes and the stable path picked to the datastore route. A refusal
names every node's reason in words, a step that failed names the step, the unit's journal and
what the rollback could not take back.

Datacenter > Storage shows a CetraFS block that reads the status only when asked: every item code
in words with its severity, the datastores, the confs left over and the storages of the upstream
plugin type, per node kernel, module, node scripts, packages and mounts. A datastore is removed
from there (or from its row) with its id typed; a refusal stays in the dialog. The node scripts
are updated from the block. The answer without cluster.admin (public_view) renders as well.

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

from pegaprox.core import cetrafs, cetrafs_flows
from _cetrafs_fakes import KERNEL, SHIP, UUID, answer, conf_line

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LANGS = ('de', 'en', 'zh', 'pl', 'fr', 'es', 'pt', 'ko', 'it', 'ru')
DEVICE = '/dev/disk/by-id/wwn-0x6001405c0ffee0001'
RAW_KEY = re.compile(r'\bcetra[A-Z]\w+')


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
    return dict(re.findall(r"""['"]?([\w.:-]+)['"]?: \[?['"](\w+)['"]""", body))


def _js_list(src, name):
    body = src[src.index(f'const {name} = ['):]
    return re.findall(r"'([\w-]+)'", body[:body.index('];')])


def _fill(key, **v):
    out = EN[key]
    for k, x in v.items():
        out = out.replace('{%s}' % k, str(x))
    return out


DC = _read('web', 'src', 'datacenter.js')
CRDC = _read('web', 'src', 'cr_datacenter.js')
CETRA_DC = DC[DC.index('        // LW Dec 2026 - cetrafs, a shared-disk filesystem'):DC.index('        // Datacenter Tab Component\n        function DatacenterTab')]
CETRA_CR = CRDC[CRDC.index('        // LW Dec 2026 - cetrafs (highly experimental) on Datacenter > Storage'):CRDC.index('        // multipathd on every node')]


# --- the source ------------------------------------------------------------------------------

def _node(code):
    if not shutil.which('node'):
        pytest.skip('needs node')
    part = DC[DC.index('        const CETRA_DEV_BYID'):DC.index('        // every PP_ERR code of the install script')]
    run = subprocess.run(['node', '-e', part + code], capture_output=True, text=True, timeout=30)
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout)


def test_the_device_and_id_checks_are_the_servers():
    devices = [DEVICE, '/dev/disk/by-id/scsi-36001405abc', '/dev/disk/by-id/dm-uuid-mpath-36001405abc',
               '/dev/disk/by-id/dm-name-san1', '/dev/mapper/san1', '/dev/mapper/mpatha', '/dev/sdb', '/dev/dm-3',
               '/dev/mapper/control', '/dev/disk/by-id/ata-WDC_1234', '/dev/disk/by-id/wwn-', '/dev/mapper/../sda',
               '/dev/disk/by-id/wwn-0x1..2', '/dev/mapper/a b', '/dev/mapper/a;id', '/dev/disk/by-id/wwn-0x1\n',
               '/dev/mapper/' + 'x' * 128, '/dev/mapper/' + 'x' * 129, ' /dev/mapper/san1', '', 'san:0.0.1.scsi-3600']
    ids = ['san1', 'cetra-b', 'a1', 'a', 'bundle', 'Bundle', '1san', 'san-', 'san.', 's_x.y-z9', 'x' * 64, 'x' * 65,
           'san 1', 'san/1', '', 'ä1']
    got = _node("""
const out = { dev: %s.map(cetraDeviceOk), id: %s.map(cetraIdOk) };
process.stdout.write(JSON.stringify(out));
""" % (json.dumps(devices), json.dumps(ids)))

    def py(fn, v):
        try:
            fn(v)
            return True
        except ValueError:
            return False
    assert got['dev'] == [py(cetrafs.check_device, v) for v in devices], list(zip(devices, got['dev']))
    assert got['id'] == [py(cetrafs.check_storeid, v) for v in ids], list(zip(ids, got['id']))
    assert got['dev'][0] is True and got['dev'][6] is False and got['id'][4] is False


def test_the_form_checks_and_the_body_are_what_the_route_takes():
    form = {'type': 'cetrafs', 'storage': 'cetra2', 'content': 'images,rootdir', 'enabled': True, 'experimental_ack': True,
            'device': DEVICE, 'snapshot_mode': 'qcow2', 'preallocation': 'metadata', 'nodes': ''}
    cases = [form, dict(form, experimental_ack=False), dict(form, experimental_ack='true'), dict(form, storage='bundle'),
             dict(form, storage='local'), dict(form, device=''), dict(form, device='/dev/sdb'),
             dict(form, snapshot_mode='volume-chain', preallocation='full'), dict(form, snapshot_mode='volume-chain', preallocation='off'),
             dict(form, nodes='pve1,pve2'), dict(form, snapshot_mode='odd', preallocation='odd')]
    got = _node("""
const storages = [{ storage: 'local', type: 'dir' }];
const cases = %s;
process.stdout.write(JSON.stringify(cases.map(c => [cetraFormProblem(c, storages), cetraBody(c)])));
""" % json.dumps(cases))
    assert [p for p, _b in got] == ['', 'cetraAckFirst', 'cetraAckFirst', 'cetraIdBad', 'cetraIdTaken', 'cetraDeviceNeeded',
                                    'cetraDeviceBad', 'cetraPreChainNo', '', '', '']
    want = {'experimental_ack': True, 'storage': 'cetra2', 'device': DEVICE, 'snapshot_mode': 'qcow2', 'preallocation': 'metadata'}
    assert got[0][1] == want
    assert got[8][1] == dict(want, snapshot_mode='volume-chain', preallocation='off')
    assert got[9][1] == dict(want, nodes=['pve1', 'pve2'])
    assert got[10][1] == want
    # every body the form lets out, the route takes
    for problem, body in got:
        if not problem:
            params, refused = cetrafs.add_params(body)
            assert refused is None and params['device'] == DEVICE, (body, refused)


def test_every_code_the_server_can_send_has_words():
    api = _read('pegaprox', 'api', 'cetrafs.py')
    flows = _read('pegaprox', 'core', 'cetrafs_flows.py')
    core = _read('pegaprox', 'core', 'cetrafs.py')
    # per node: the install route's own codes next to the script's
    route = {'offline', 'no_login', 'timeout', 'not_started', 'unexpected', 'bundle-failed'}
    for code in route - {'unexpected'}:
        assert f"'{code}'" in api, code
    install = _js_map(DC, 'CETRA_INSTALL_ERR')
    assert set(install) == set(cetrafs._INSTALL_ERRORS) | route and 'plugin-missing' not in install
    assert set(_js_map(DC, 'CETRA_BUNDLE_ERR')) == set(cetrafs._BUNDLE_ERRORS) | {'offline', 'no_login', 'timeout', 'unexpected'}
    assert set(_js_map(DC, 'CETRA_NODE_ERR')) == set(cetrafs._NODE_ERRORS) | {'no_login', 'timeout', 'unexpected'}
    caw = _js_map(DC, 'CETRA_CAW_ERR')
    assert set(caw) == set(cetrafs._CAW_ERRORS) | {'probe-timeout', 'unexpected'}
    # what keeps a node from a datastore, what keeps a datastore from going
    refusals = set(re.findall(r"_refusal\([^,()]+, '(\w+)'", flows))
    assert refusals and set(_js_map(DC, 'CETRA_REFUSAL')) == refusals
    assert set(_js_list(DC, 'CETRA_REFUSAL_RAW')) < refusals
    ocfs2 = _read('pegaprox', 'core', 'ocfs2_flows.py')
    refs = ocfs2[ocfs2.index('def _references('):ocfs2.index('def _guest_refs(')]
    assert set(_js_map(DC, 'CETRA_IN_USE')) == set(re.findall(r"_item\('(\w+)', 'refusal'", refs))
    # every error_code of the add and the remove, in words or by its step
    codes = set(re.findall(r"fail\(\d+, '(cetrafs_\w+)'", flows))
    codes |= {c for c in re.findall(r"'error_code': '(cetrafs_\w+)'", api)
              if c not in ('cetrafs_read_busy', 'cetrafs_install_busy', 'cetrafs_caw_busy', 'cetrafs_scripts_busy')}
    change = set(_js_map(DC, 'CETRA_CHANGE_ERR'))
    # the restart of a mount has its words in the CetraFS view (cr_cetrafs.js), the format of a LUN in the
    # guided add (test_cetrafs_add_wizard_ui.py); a failed one by its step
    restart = set(_js_map(_read('web', 'src', 'cr_cetrafs.js'), 'CR_CETRA_RS_ERR'))
    fmt = set(_js_map(DC, 'CETRA_FMT_ERR'))
    assert codes - change - restart - fmt == {'cetrafs_add_failed', 'cetrafs_remove_failed', 'cetrafs_restart_failed',
                                              'cetrafs_format_failed'}, codes - change - restart - fmt
    # the remove ends where the guests of the datastores begin (the restart has its own steps)
    rs = flows.index('def remove_datastore(')
    add, rem = flows[flows.index('def add_datastore('):rs], flows[rs:flows.index('\n# ---', rs)]
    steps = {f'add:{s}' for s in re.findall(r"step='(\w+)'", add)} | {f'remove:{s}' for s in re.findall(r"step='(\w+)'", rem)}
    fail = _js_map(DC, 'CETRA_FAIL_STEP')
    assert set(fail) == steps == {'add:mount', 'add:storage', 'add:verify', 'remove:disable', 'remove:stop',
                                  'remove:storage', 'remove:drop'}
    assert set(_js_list(DC, 'CETRA_NOTHING_DONE')) <= change
    # the status
    assert set(_js_map(DC, 'CETRA_WHY')) == set(cetrafs.STOP_REASONS)
    whats = set(re.findall(r"unk\([^,()]+, '([a-z._]+)'", core))
    assert whats and whats == set(_js_map(DC, 'CETRA_WHAT'))
    items = DC[DC.index('function cetraItemText('):DC.index('function cetraUnknownText(')]
    assert set(re.findall(r"case '(cetrafs_\w+)'", items)) == set(cetrafs.ITEMS)
    assert set(_js_map(DC, 'CETRA_MOUNT_MISSING')) == {'unit_failed', 'not_mounted', 'no_conf'}
    assert set(_js_map(DC, 'CETRA_MOUNT_WAITING')) == {'registration', 'starting'}
    assert set(_js_map(DC, 'CETRA_SCRIPTS_WHY')) == {'missing', 'version', 'changed'}
    for reason in ('unit_failed', 'not_mounted', 'no_conf', 'registration', 'starting', 'missing', 'version', 'changed'):
        assert f"'{reason}'" in core, reason
    assert set(_js_map(DC, 'CETRA_STATE')) == {'ok', 'critical', 'warning', 'unknown', 'unused'}
    assert set(_js_map(DC, 'CETRA_SEV')) == set(cetrafs.ITEMS.values())
    assert _js_list(DC, 'CETRA_PACKAGES') == list(cetrafs.PACKAGES)
    maps = ('CETRA_INSTALL_ERR', 'CETRA_BUNDLE_ERR', 'CETRA_NODE_ERR', 'CETRA_CAW_ERR', 'CETRA_REFUSAL', 'CETRA_IN_USE',
            'CETRA_CHANGE_ERR', 'CETRA_FAIL_STEP', 'CETRA_WHY', 'CETRA_WHAT', 'CETRA_MOUNT_MISSING', 'CETRA_MOUNT_WAITING',
            'CETRA_SCRIPTS_WHY')
    for name in maps:
        for key in _js_map(DC, name).values():
            assert key in EN, (name, key)


def test_every_cetrafs_key_is_said_in_every_language_with_its_placeholders():
    blocks = _blocks()
    src = ''.join(_read('web', 'src', f) for f in ('datacenter.js', 'cr_datacenter.js', 'cr_datastore.js', 'storage.js', 'cloud.js'))
    used = set(re.findall(r"['\"](cetra[A-Z]\w*)['\"]", src))
    assert len(used) > 200
    keys = {k for k in EN if k.startswith('cetra')}
    assert used <= keys, sorted(used - keys)
    # nothing the page no longer says stays behind
    assert keys <= used, sorted(keys - used)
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


def test_no_text_asks_for_the_storage_plugin_any_more():
    plugin_ok = {'cetraPluginEdit', 'cetraItemPluginStorage', 'cetraRmPlugin', 'cetraPluginPkg', 'cetraPluginBadge',
                 'cetraPluginStoragesTitle'}
    for k, v in EN.items():
        if not k.startswith('cetra'):
            continue
        assert 'pvedaemon' not in v and 'pveproxy' not in v, k
        if k not in plugin_ok:
            assert 'plugin' not in v.lower(), (k, v)
    for gone in ('cetraPluginNote', 'cetraErrPlugin', 'cetraItemPlugin', 'cetraColPlugin', 'cetraSourceBase', 'cetraLun',
                 'cetraPath', 'cetraOptions'):
        assert gone not in EN, gone
    # the old body of the plugin type: no base, no content choice, no create through the generic route
    body = CETRA_DC[CETRA_DC.index('function cetraBody('):]
    body = body[:body.index('\n        }\n')]
    assert "'cetrafs-device'" not in body and 'content' not in body and 'base' not in body
    assert 'cetraByBase' not in DC and 'check_base' not in CETRA_DC
    assert "storage/cetrafs/datastores`, {" in DC and 'createCetrafs()' in DC


def test_cetrafs_counts_as_shared_file_storage_where_the_ui_sorts_types():
    crds, modals = (_read('web', 'src', f) for f in ('cr_datastore.js', 'vm_modals.js'))
    assert "'starlvm', 'cetrafs']" in CRDC[CRDC.index('const CR_DC_SHARED_TYPES'):][:120]
    assert "'btrfs', 'cetrafs']" in modals[modals.index('const MIG_SNAP_FILE_STORAGES'):][:120]
    # a cetrafs volume has no rescan: PVE has none for it
    assert 'cetrafs' not in crds[crds.index('const CR_DS_RESCAN'):][:120]
    assert "{ id: 'cetrafs', label: 'CetraFS'" in DC


def test_every_icon_the_cetrafs_parts_draw_exists():
    icons = _read('web', 'src', 'icons.js')
    have = set(re.findall(r'^ {12}([A-Z]\w*): ', icons, re.M))
    used = set(re.findall(r'Icons\.(\w+)', CETRA_DC + CETRA_CR))
    assert {'Trash', 'Upload', 'AlertTriangle', 'AlertCircle', 'RotateCw', 'Download', 'Search'} <= used
    assert used <= have, sorted(used - have)


def test_the_bundle_carries_it():
    bundle = _read('web', 'index.html')
    for needle in ('data-cetra-banner', 'data-cetra-install-confirm', 'data-cetra-caw-result', 'data-cr-dc-cetrafs',
                   'data-cetra-status', 'function CrDcCetrafs', 'function CetrafsAddWizard', 'function CrDcCetraRemove',
                   'storage/cetrafs/status', 'storage/cetrafs/datastores', 'storage/cetrafs/scripts', 'data-cetra-outcome'):
        assert needle in bundle, needle


# --- the answers, as the routes build them -----------------------------------------------------

SID, SID2, ORPHAN, PLUGIN = 'san-cetra', 'cetra-b', 'gone1', 'old1'
NEW = 'cetra2'   # an id the list does not have yet
DEV2 = DEVICE.replace('0001', '0002')


def _dir(sid, nodes=None, chain=False):
    e = {'storage': sid, 'type': 'dir', 'path': f'/mnt/pve/{sid}', 'content': 'images', 'shared': 1, 'is_mountpoint': 'yes',
         'format': 'qcow2', 'preallocation': 'metadata'}
    if nodes:
        e['nodes'] = nodes
    if chain:
        e['snapshot-as-volume-chain'] = 1
    return e


STORAGES = [_dir(SID), _dir(SID2, 'pve1,pve4', chain=True),
            {'storage': PLUGIN, 'type': 'cetrafs', 'path': f'/mnt/pve/{PLUGIN}', 'content': 'images', 'shared': 1},
            {'storage': 'local', 'type': 'dir', 'path': '/var/lib/vz', 'content': 'iso,vztmpl,backup'}]
LIST = STORAGES + [{'storage': 'san', 'type': 'iscsi', 'portal': '10.0.0.5', 'target': 'iqn.2026-01.example:san', 'content': 'images'}]


def _boot(running, nxt=None):
    lines = [f'running {running}', 'nextpin -', 'pin -', 'grubdefault 0', 'grubenv - -', f'kernel {running} 1 -']
    if nxt:
        lines.append(f'kernel {nxt} 1 -')
    return lines + ['done']


def _unit(sid, state='active'):
    return f'pegaprox-cetrafs@{sid}.service {state} enabled'


def _scene():
    """The facts of Testi: pve1 fine but its next kernel has no build, the path of its mount of
    cetra-b hung with no path of its multipath map left, one of two paths of the other mount down,
    with a conf left over (gone1); pve2 on 6.8 without module, with old node scripts and a failed unit; pve3 offline;
    pve4 boots 7.4 next, runs another module version, its mount of san-cetra stopped with damage
    and cetra-b still waiting for its row."""
    c1, c2 = conf_line(SID, device=DEVICE), conf_line(SID2, device=DEV2, uuid=UUID.replace('42a', '43a'))
    c3 = conf_line(ORPHAN, device=DEVICE.replace('0001', '0003'), uuid=UUID.replace('42a', '44a'))
    return {
        'pve1': cetrafs.node_facts('pve1', answer(
            conf=[c1, c2, c3], unit=[_unit(SID), _unit(SID2), _unit(ORPHAN)],
            mount=[f'dm-3 /mnt/pve/{SID}', f'dm-4 /mnt/pve/{SID2}'], info_rc=['dm-3 0', 'dm-4 hung'],
            paths=['dm-3 1 2', 'dm-4 0 2'],
            info=['dm-3 fenced no', 'dm-3 stopped none', 'dm-3 corruptions 0'], boot=_boot(KERNEL, '7.2.5-1-pve'))),
        'pve2': cetrafs.node_facts('pve2', answer(
            kernel='6.8.12-4-pve', module='no', module_version='-', module_file='-', dkms=[], conf=[c1],
            unit=[_unit(SID, 'failed')], mount=[], info_rc=[], info=[], bundle=f"{SHIP['version'] - 1} {SHIP['sha256']}",
            boot=_boot('6.8.12-4-pve'))),
        'pve3': cetrafs.unreadable('pve3', 'pve3 is not online in Proxmox VE'),
        'pve4': cetrafs.node_facts('pve4', answer(
            module_version='0.12.0+src.1', module_file='0.12.0+src.1', watching='yes', conf=[c1, c2],
            unit=[_unit(SID), _unit(SID2, 'activating')], mount=[f'dm-7 /mnt/pve/{SID}'], info_rc=['dm-7 0'],
            info=['dm-7 fenced yes', 'dm-7 stopped lease', 'dm-7 corruptions 2'], boot=_boot(KERNEL, '7.4.1-1-pve'))),
    }


def _status(public=False):
    online = {'pve1': True, 'pve2': True, 'pve3': False, 'pve4': True}
    facts = _scene()
    res = cetrafs.evaluate(online, facts, STORAGES, SHIP)
    out = dict(res, nodes=dict(sorted(facts.items())), bundle=SHIP, experimental=True, details=True)
    return cetrafs.public_view(out) if public else out


def test_the_scene_has_every_item_code():
    full = _status()
    assert {i['code'] for i in full['items']} == set(cetrafs.ITEMS)
    assert {i['args'].get('reason') for i in full['items'] if i['code'] == 'cetrafs_next_kernel_unsupported'} == {'outside_range', 'not_built'}
    assert [d['storage'] for d in full['datastores']] == [SID2, SID] and full['orphans'] == [{'storage': ORPHAN, 'nodes': ['pve1']}]
    assert [s['storage'] for s in full['plugin_storages']] == [PLUGIN]
    assert full['state'] == 'critical' and _status(public=True)['details'] is False


# --- runtime -----------------------------------------------------------------------------------

from test_corp_redesigned_datacenter_ui import C1, LAYOUT, _DcServer, _open_dc  # noqa: E402
from test_corp_redesigned_guard_ui import DETERMINISTIC, _GuardApp  # noqa: E402

CX = f'{C1}/storage/cetrafs'
DS = f'{CX}/datastores'
SHOTS = os.environ.get('PEGAPROX_CETRA_SHOTS')
ADDED = {'success': True, 'storage': NEW, 'device': DEVICE, 'uuid': UUID, 'path': f'/mnt/pve/{NEW}',
         'nodes': ['pve1', 'pve2', 'pve4'], 'skipped': [], 'snapshot_mode': 'qcow2', 'preallocation': 'metadata',
         'experimental': True, 'results': []}
CAW_YES = {'caw': 'yes', 'probe_rc': 0, 'lines': ['atomic'], 'error_code': None, 'error': None, 'node': 'pve1', 'device': DEVICE}
# the nodes of the scene that can take a datastore: pve2 runs 6.8, pve3 is offline
READY = ['pve1', 'pve4']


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
        # the OCFS2 status read, so that a directory storage is no longer one that waits for it
        reads = {('GET', f'{C1}/datacenter/storage'): (200, LIST),
                 ('GET', f'{C1}/ocfs2/status'): (200, {'domains': []}),
                 ('POST', DS): (200, ADDED),
                 ('GET', f'{CX}/status'): (200, _status()),
                 # the guided add: no LUN in the list, the path is typed, and the check says yes
                 ('GET', f'{CX}/luns'): (200, {'nodes': {n: {'readable': True, 'error': None} for n in ('pve1', 'pve2', 'pve4')},
                                               'luns': [], 'experimental': True}),
                 ('POST', f'{CX}/caw-probe'): (200, CAW_YES)}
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


def _no_raw_keys(loc):
    """A key t() did not find is shown as the key itself."""
    text = loc.inner_text()
    assert not RAW_KEY.findall(text), RAW_KEY.findall(text)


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


def _open_dialog(page, modern=False):
    if modern:
        page.locator('button', has_text=re.compile(r'^\s*Add\s*$')).first.click()
    else:
        page.locator('[data-cr-dc-stor-add]').click()
    page.locator('button', has_text='CetraFS').first.click()
    form = page.locator('[data-cetra-form]')
    form.wait_for(timeout=5000)
    return page, form


def _dialog(app):
    """Add Storage with CetraFS picked."""
    return _open_dialog(_storage(app), app.server.layout == 'modern')


def _add_button(page):
    return page.locator('[data-cetra-wiz-add]')


def _to_check(page, form):
    """The guided add up to its check: the acknowledgement, the nodes the status calls ready, DEVICE typed."""
    form.locator('[data-cetra-ack]').check()
    form.locator('[data-cetra-wiz-status="ok"]').wait_for(timeout=8000)
    for li in form.locator('[data-cetra-wiz-node]').all():
        box = li.locator('[data-cetra-node-pick]')
        if li.get_attribute('data-cetra-wiz-node-state') != 'ready' and box.is_checked():
            box.uncheck()
    form.locator('[data-cetra-wiz-next]').click()
    form.locator('[data-cetra-wiz-step="lun"]').wait_for(timeout=8000)
    if not form.locator('[data-cetra-device]').count():
        form.locator('[data-cetra-typed-open]').click()
    form.locator('[data-cetra-device]').fill(DEVICE)
    form.locator('[data-cetra-wiz-next]').click()
    form.locator('[data-cetra-wiz-step="check"]').wait_for(timeout=8000)


def _to_add(page, form):
    _to_check(page, form)
    form.locator('[data-cetra-caw-result="yes"]').wait_for(timeout=8000)
    form.locator('[data-cetra-wiz-next]').click()
    form.locator('[data-cetra-wiz-step="add"]').wait_for(timeout=8000)


def _fill_form(page, form, sid=NEW):
    _to_add(page, form)
    form.locator('[data-cetra-id]').fill(sid)


def _posts(app, path):
    return app.server.bodies.get(path, [])


def _gets(app, path):
    return [p for m, p in app.server.calls if m == 'GET' and p == path]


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
    # the single node select of the other types is not there, the node boxes are; offline pve3 waits
    assert form.locator('[data-cetra-node-pick="pve1"]').count() == 1
    assert form.locator('[data-cetra-node-pick="pve3"]').is_disabled()
    assert page.locator('option', has_text='All (No restrictions)').count() == 0
    # no source choice, no mount path, no content, no mount options; the id comes in the last step
    for gone in ('[data-cetra-source]', '[data-cetra-path]', '[data-cetra-content]', '[data-cetra-options]'):
        assert form.locator(gone).count() == 0, gone
    assert page.locator('input[placeholder="storage-name"]').count() == 0
    # nothing goes on before the acknowledgement
    form.locator('[data-cetra-wiz-status="ok"]').wait_for(timeout=8000)
    assert form.locator('[data-cetra-wiz-next]').is_disabled()
    _shot(app, 'cetrafs_add_storage_banner_cr')
    _to_add(page, form)
    add = _add_button(page)
    page.locator('input[placeholder="storage-name"]').fill(NEW)
    assert _fill('cetraMountAt', id=NEW) in form.locator('[data-cetra-id-hint]').inner_text()
    # the defaults of the server, under Options
    form.locator('[data-cetra-more]').click()
    assert form.locator('[data-cetra-snapshot]').input_value() == 'qcow2'
    assert form.locator('[data-cetra-prealloc]').input_value() == 'metadata'
    assert EN['cetraSnapQcow2Hint'] in form.inner_text() and EN['cetraPreMetadataHint'] in form.inner_text()
    assert not add.is_disabled()
    # the acknowledgement taken back holds the add
    form.locator('[data-cetra-ack]').uncheck()
    assert add.is_disabled()
    form.locator('[data-cetra-ack]').check()
    assert not add.is_disabled()
    _no_raw_keys(form)
    add.click()
    # the dialog closes, says it, and reads the status for the new datastore
    page.get_by_text(_fill('cetraAdded', id=NEW, nodes='pve1, pve2, pve4')).first.wait_for(timeout=5000)
    assert _posts(app, DS) == [{'experimental_ack': True, 'storage': NEW, 'device': DEVICE, 'snapshot_mode': 'qcow2',
                                'preallocation': 'metadata', 'nodes': READY}]
    # nothing goes to the generic create any more
    assert _posts(app, f'{C1}/datacenter/storage') == []
    assert form.count() == 0
    page.locator('[data-cr-cetra-items]').wait_for(timeout=8000)
    # read when the first step opened, and again after the add
    assert len(_gets(app, f'{CX}/status')) == 2
    assert not app.errors, app.errors


def test_runtime_volume_chain_takes_no_falloc_or_full_and_the_nodes_go_as_a_list(open_app):
    app = open_app()
    page, form = _dialog(app)
    _fill_form(page, form)
    form.locator('[data-cetra-more]').click()
    pre = form.locator('[data-cetra-prealloc]')
    pre.select_option('falloc')
    assert EN['cetraPreFallocHint'] in form.inner_text()
    form.locator('[data-cetra-snapshot]').select_option('volume-chain')
    # the preallocation the chain refuses went back to the default, and is not offered
    assert pre.input_value() == 'metadata'
    disabled = pre.locator('option').evaluate_all('xs => xs.filter(x => x.disabled).map(x => x.value)')
    assert disabled == ['falloc', 'full']
    assert EN['cetraSnapChainHint'] in form.inner_text()
    assert form.locator('[data-cetra-prealloc-chain]').inner_text() == EN['cetraPreChainNo']
    pre.select_option('off')
    # the summary says what goes out
    assert form.locator('[data-cetra-sum="snapshot"]').inner_text() == EN['cetraSnapChain']
    assert form.locator('[data-cetra-sum="prealloc"]').inner_text() == EN['cetraPreOff']
    _add_button(page).click()
    page.get_by_text(_fill('cetraAdded', id=NEW, nodes='pve1, pve2, pve4')).first.wait_for(timeout=5000)
    assert _posts(app, DS) == [{'experimental_ack': True, 'storage': NEW, 'device': DEVICE, 'snapshot_mode': 'volume-chain',
                                'preallocation': 'off', 'nodes': READY}]
    assert not app.errors, app.errors


def test_runtime_an_id_the_server_refuses_or_has_keeps_add_off(open_app):
    app = open_app()
    page, form = _dialog(app)
    _to_add(page, form)
    name = page.locator('input[placeholder="storage-name"]')
    for sid, hint in (('bundle', 'bad'), ('x', 'bad'), ('san-', 'bad'), ('local', 'taken'), (SID, 'taken'), (PLUGIN, 'taken')):
        name.fill(sid)
        assert form.locator(f'[data-cetra-id-hint="{hint}"]').count() == 1, sid
        # an id the server would refuse never goes out
        assert _add_button(page).is_disabled(), sid
    assert _posts(app, DS) == []
    form.locator('[data-cetra-wiz-cancel]').click()
    form.wait_for(state='detached', timeout=5000)
    # a storage of the plugin type opened for an edit is not a form: PegaProx does not manage it
    page.locator(f'[data-cr-dc-stor-edit="{PLUGIN}"]').click()
    form = page.locator('[data-cetra-form]')
    form.wait_for(timeout=5000)
    note = form.locator('[data-cetra-plugin-edit]')
    assert _fill('cetraPluginEdit', id=PLUGIN) in note.inner_text()
    assert note.locator('a').get_attribute('href').endswith('#storages-of-the-upstream-plugin')
    assert form.locator('[data-cetra-banner]').count() == 1 and form.locator('[data-cetra-wiz-steps]').count() == 0
    assert form.locator('[data-cetra-device]').count() == 0 and _add_button(page).count() == 0
    reads = len(_gets(app, f'{CX}/status'))
    page.wait_for_timeout(300)
    assert len(_gets(app, f'{CX}/status')) == reads
    form.locator('[data-cetra-wiz-cancel]').click()
    form.wait_for(state='detached', timeout=5000)
    assert _posts(app, DS) == []
    assert not app.errors, app.errors


def _refusals():
    """What precheck says of pve2 of the scene with an ext4 device in use and of pve1 whose check
    did not run, the refusals no node of the scene has, and a code from later."""
    facts = _scene()
    check = {'ok': True, 'facts': {'device': 'yes', 'fstype': 'ext4', 'uuid': '-', 'link': '-', 'used_at': '/srv/x', 'mp': 'ext4',
                                   'conf': 'yes'}}
    out = cetrafs_flows.precheck('pve2', facts['pve2'], check, SHIP)
    out += cetrafs_flows.precheck('pve1', facts['pve1'], None, SHIP)
    out += cetrafs_flows.precheck('pve3', facts['pve3'], None, SHIP)
    out += cetrafs_flows.precheck('pve4', facts['pve4'], {'ok': True, 'facts': {'device': 'no'}}, SHIP)
    out += cetrafs_flows.precheck('pve4', facts['pve4'], {'ok': True, 'facts': {'device': 'yes', 'fstype': 'cetrafs', 'uuid': UUID,
                                                                                'link': 'other', 'used_at': '-', 'mp': '-', 'conf': 'no'}}, SHIP)
    out += [{'node': None, 'code': 'uuid_differs', 'text': 'The nodes see different cetrafs volumes at that path: a, b'},
            {'node': None, 'code': 'uuid_changed', 'text': 'The nodes see the cetrafs volume a at that path, not b: '
                                                          'read the LUNs again'},
            {'node': 'pve4', 'code': 'a_code_from_later', 'text': 'said by the server for pve4'}]
    return out


def test_runtime_a_refusal_names_each_node_in_words_and_changes_nothing(open_app):
    refusals = _refusals()
    refusal = _js_map(DC, 'CETRA_REFUSAL')
    assert {r['code'] for r in refusals} >= set(refusal)
    body = {'success': False, 'storage': NEW, 'device': DEVICE, 'snapshot_mode': 'qcow2', 'preallocation': 'metadata',
            'experimental': True, 'error': 'The datastore cannot be added: ' + refusals[0]['text'],
            'error_code': 'cetrafs_precheck_failed', 'refusals': refusals, 'skipped': [], 'nodes': ['pve1', 'pve2', 'pve4']}
    app = open_app(extra={('POST', DS): (409, body)})
    page, form = _dialog(app)
    _fill_form(page, form)
    _add_button(page).click()
    box = form.locator('[data-cetra-outcome="cetrafs_precheck_failed"]')
    box.wait_for(timeout=5000)
    assert box.locator('[data-cetra-outcome-head]').inner_text() == EN['cetraAddRefused']
    lines = box.locator('[data-cetra-outcome-line]').all()
    assert len(lines) == len(refusals)
    raw = _js_list(DC, 'CETRA_REFUSAL_RAW')
    for r, line in zip(refusals, lines):
        text = line.inner_text()
        assert line.get_attribute('data-cetra-outcome-line') == r['code']
        detail = line.locator('[data-cetra-outcome-detail]')
        if r['code'] in refusal:
            assert _fill(refusal[r['code']], node=r['node'] or '-', id=NEW) in text, (r, text)
            # the server's words come along where they name what was found
            assert detail.count() == (1 if r['code'] in raw else 0), r
            if r['code'] in raw:
                assert detail.inner_text() == f"({r['text']})"
        else:
            assert r['text'] in text and detail.count() == 0
        if r['node']:
            assert line.get_attribute('data-cetra-outcome-node') == r['node']
    assert 'kernel 6.8.12-4-pve' in box.inner_text() and 'but ext4' in box.inner_text()
    assert box.locator('svg').count() >= 1
    # the dialog stays with what was typed, ready for another try
    assert page.locator('input[placeholder="storage-name"]').input_value() == NEW
    assert not _add_button(page).is_disabled()
    _no_raw_keys(form)
    _shot(app, 'cetrafs_add_refused_cr', box)
    assert not app.errors, app.errors


def test_runtime_a_step_that_failed_says_the_step_the_journal_and_what_stayed(open_app):
    started = cetrafs.node_result(1, 'log: cetrafs-mount: the by-uuid link names another device\n'
                                     'log: pegaprox-cetrafs@cetra2.service: Failed with result exit-code\nPP_ERR start-failed\n')
    body = {'success': False, 'storage': NEW, 'device': DEVICE, 'snapshot_mode': 'qcow2', 'preallocation': 'metadata',
            'experimental': True, 'error': f"pve2 did not mount {NEW}: {started['error']}", 'error_code': 'cetrafs_add_failed',
            'step': 'mount',
            'results': [{'node': 'pve1', 'ok': True, 'result': 'mounted', 'error_code': None, 'error': None, 'log': [], 'holders': []},
                        dict(cetrafs_flows._brief(started), node='pve2')],
            'rollback': [{'node': 'pve1', 'ok': True, 'error_code': None, 'error': None, 'holders': []},
                         {'node': 'pve2', 'ok': False, 'error_code': 'still-mounted', 'error': 'x', 'holders': ['qemu-kvm 4242']},
                         {'node': None, 'ok': False, 'error_code': 'storage', 'holders': [],
                          'error': f'the storage {NEW} could not be deleted again: 500'}]}
    app = open_app(extra={('POST', DS): (502, body)})
    page, form = _dialog(app)
    _fill_form(page, form)
    _add_button(page).click()
    box = form.locator('[data-cetra-outcome="cetrafs_add_failed"]')
    box.wait_for(timeout=5000)
    assert box.get_attribute('data-cetra-step') == 'mount'
    # the rollback did not get everywhere: the headline does not say the mounts were taken back
    assert box.locator('[data-cetra-outcome-head]').inner_text() == _fill('cetraFailLeft', id=NEW)
    # the server's reason comes along under it
    assert box.locator('[data-cetra-outcome-line="reason"]').inner_text() == body['error']
    line = box.locator('[data-cetra-outcome-line="start-failed"]')
    assert line.get_attribute('data-cetra-outcome-node') == 'pve2' and EN['cetraNodeErrStart'] in line.inner_text()
    assert line.locator('[data-cetra-outcome-log]').inner_text() == '\n'.join(started['log'])
    assert len(started['log']) == 2
    # pve1 mounted: only what failed is a line, besides the reason
    assert box.locator('[data-cetra-outcome-line]').count() == 2
    left = box.locator('[data-cetra-outcome-left]')
    assert EN['cetraNotTakenBack'] in left.inner_text()
    stayed = left.locator('[data-cetra-outcome-left-line]').all()
    assert len(stayed) == 2
    assert EN['cetraNodeErrBusy'] in stayed[0].inner_text()
    assert stayed[0].locator('[data-cetra-outcome-holders]').inner_text() == 'qemu-kvm 4242'
    assert EN['cetraPveStorage'] in stayed[1].inner_text() and 'could not be deleted again' in stayed[1].inner_text()
    _no_raw_keys(form)
    _shot(app, 'cetrafs_add_failed_cr', box)
    # every step of the add has its words
    for step, key in (('storage', 'cetraAddFailStorage'), ('verify', 'cetraAddFailVerify')):
        app.server.extra[('POST', DS)] = (502, dict(body, step=step, results=[], rollback=[]))
        _add_button(page).click()
        form.locator(f'[data-cetra-step="{step}"]').wait_for(timeout=5000)
        assert form.locator('[data-cetra-outcome-head]').inner_text() == _fill(key, id=NEW)
    # neither the write nor the read-back answered: said as unconfirmed, never as "not created"
    app.server.extra[('POST', DS)] = (502, dict(body, step='mount', results=[], rollback=[], unconfirmed=True,
                                                error=f'Proxmox VE did not confirm the storage {NEW}'))
    _add_button(page).click()
    form.locator('[data-cetra-step="mount"]').wait_for(timeout=5000)
    page.wait_for_function('(want) => document.querySelector("[data-cetra-outcome-head]").innerText === want',
                           arg=_fill('cetraFailUnconfirmed', id=NEW), timeout=5000)
    assert len(_posts(app, DS)) == 4
    assert not app.errors, app.errors


def test_runtime_an_answer_that_never_came_is_not_sent_again(open_app):
    app = open_app(extra={('POST', DS): (504, {})})
    page, form = _dialog(app)
    _fill_form(page, form)
    _add_button(page).click()
    form.locator('[data-cetra-outcome]').wait_for(timeout=5000)
    assert form.locator('[data-cetra-outcome-head]').inner_text() == EN['cetraNoAnswer']
    page.wait_for_timeout(500)
    assert len(_posts(app, DS)) == 1
    # the other refusals of the route, in words
    for code, status, key, extra in (('cetrafs_storage_exists', 409, 'cetraAddExists', {}),
                                     ('cetrafs_node_offline', 409, 'cetraAddOffline', {'nodes': ['pve2']}),
                                     ('cetrafs_no_node', 409, 'cetraAddNoNode',
                                      {'skipped': [{'node': 'pve2', 'why': 'no cetrafs module for its running kernel'}]}),
                                     ('cetrafs_datastore_busy', 409, 'cetraChangeBusy', {}),
                                     ('cetrafs_bundle_unreadable', 500, 'cetraBundleUnread', {}),
                                     ('cetrafs_pve_unreadable', 502, 'cetraPveUnread', {})):
        app.server.extra[('POST', DS)] = (status, dict({'error': 'x', 'error_code': code, 'storage': NEW}, **extra))
        _add_button(page).click()
        form.locator(f'[data-cetra-outcome="{code}"]').wait_for(timeout=5000)
        assert form.locator('[data-cetra-outcome-head]').inner_text() == _fill(key, id=NEW, nodes='pve2')
        if code == 'cetrafs_no_node':
            skipped = form.locator('[data-cetra-outcome-line="skipped"]')
            assert EN['cetraSkipped'] in skipped.inner_text() and 'no cetrafs module' in skipped.inner_text()
    assert not app.errors, app.errors


def _every_install_result():
    codes = list(cetrafs._INSTALL_ERRORS) + ['offline', 'no_login', 'timeout', 'unexpected', 'a-code-from-later']
    rows = [{'node': 'pve1', 'success': True, 'already_installed': False, 'version': '0.11.1', 'kernel': KERNEL,
             'error_code': None, 'error': None, 'bundle': {'ok': True, 'version': SHIP['version'], 'changed': 3,
                                                           'error_code': None, 'error': None},
             'default_headers': 'installed', 'built_also': [NEWEST], 'not_built': []},
            {'node': 'pve2', 'success': True, 'already_installed': True, 'version': '0.11.1', 'kernel': KERNEL,
             'error_code': None, 'error': None, 'default_headers': 'missing', 'built_also': [], 'not_built': []},
            {'node': 'pve3', 'success': True, 'already_installed': False, 'version': '0.11.1', 'kernel': KERNEL,
             'error_code': None, 'error': None, 'default_headers': 'failed', 'built_also': [], 'not_built': [NEWEST]},
            {'node': 'pve5', 'success': True, 'already_installed': False, 'version': '0.11.1', 'kernel': KERNEL,
             'error_code': None, 'error': None, 'default_headers': 'held', 'built_also': [], 'not_built': []},
            {'node': 'pve7', 'success': True, 'already_installed': False, 'version': '0.11.1', 'kernel': KERNEL,
             'error_code': None, 'error': None, 'default_headers': 'late', 'built_also': [], 'not_built': [NEWEST]},
            {'node': 'pve6', 'success': False, 'already_installed': False, 'version': None, 'kernel': None,
             'error_code': 'dkms-build-failed', 'error': 'x', 'restored': '0.10.7'},
            {'node': 'pve4', 'success': False, 'already_installed': False, 'version': '0.11.1', 'kernel': KERNEL,
             'error_code': 'bundle-failed', 'error': 'the node scripts were not written',
             'bundle': {'ok': False, 'version': None, 'changed': None, 'error_code': 'link-refused', 'error': 'x'}}]
    for n, code in enumerate(codes):
        rows.append({'node': f'n{n:02d}', 'success': False, 'already_installed': False, 'version': None, 'kernel': None,
                     'error_code': code, 'error': f'said by the server for {code}'})
    return {'success': False, 'installed': 4, 'total': len(rows), 'results': rows, 'experimental': True,
            'bundle': SHIP}, codes


NEWEST = '7.0.14-35-pve'


def test_runtime_the_install_asks_again_and_says_every_node_in_words(open_app):
    body, codes = _every_install_result()
    app = open_app(extra={('POST', f'{CX}/install'): (200, body)})
    page, form = _dialog(app)
    box = form.locator('[data-cetra-install]')
    assert EN['cetraInstallNote'] in box.inner_text() and 'pvedaemon' not in box.inner_text()
    box.locator('[data-cetra-install-open]').click()
    confirm = box.locator('[data-cetra-install-confirm]')
    assert EN['cetraAck'] in confirm.inner_text() and 'the node scripts of PegaProx' in confirm.inner_text()
    assert 'pve-storage-cetrafs' not in confirm.inner_text()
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
    assert 'installed: 0.11.1, kernel ' + KERNEL in lines['pve1'] and _fill('cetraScriptsSent', version=SHIP['version']) in lines['pve1']
    assert 'already installed: 0.11.1' in lines['pve2']
    # what came of proxmox-default-headers and the build for the newest kernel, under each node
    notes = {n: res.locator(f'[data-cetra-install-node-result="{n}"] [data-cetra-install-note]').evaluate_all(
        'xs => xs.map(x => [x.dataset.cetraInstallNote, x.innerText])') for n in ('pve1', 'pve2', 'pve3', 'pve4', 'pve5',
                                                                                 'pve7')}
    assert notes['pve1'] == [['built', _fill('cetraBuiltAlso', kernel=NEWEST)]]
    assert notes['pve2'] == [['headers-missing', EN['cetraHeadersMissing']]]
    assert notes['pve3'] == [['headers-failed', EN['cetraHeadersFailed']], ['not-built', _fill('cetraNotBuiltFor', kernel=NEWEST)]]
    assert notes['pve4'] == []
    # headers that would bring a newer kernel along are held: the install never picks the next kernel
    assert notes['pve5'] == [['headers-held', EN['cetraHeadersHeld']]]
    # too little of the install's time was left for them (their apt run is never cut short)
    assert notes['pve7'] == [['headers-late', EN['cetraHeadersLate']], ['not-built', _fill('cetraNotBuiltFor', kernel=NEWEST)]]
    # a failed upgrade that went back to the version the node had says so
    assert lines['pve6'].endswith(EN['cetraErrDkms'] + '; ' + _fill('cetraRestored', version='0.10.7')), lines['pve6']
    assert EN['cetraInstallForce'] in EN['cetraHeadersMissing']
    assert EN['cetraErrBundle'] in lines['pve4'] and EN['cetraBunErrLink'] in lines['pve4']
    install = _js_map(DC, 'CETRA_INSTALL_ERR')
    for n, code in enumerate(codes):
        text = lines[f'n{n:02d}']
        if code in install:
            assert EN[install[code]] in text, (code, text)
            # the server's words come along where they say why
            assert ('said by the server' in text) == (code in ('no_login', 'unexpected')), (code, text)
        else:
            assert f'{code}: said by the server for {code}' in text
    assert '4 of %d nodes ready' % body['total'] in res.inner_text()
    # the block shows up on the page, ready to read
    page.locator('[data-cr-dc-cetrafs]').wait_for(state='attached', timeout=5000)
    _no_raw_keys(form)
    assert not app.errors, app.errors


def test_runtime_install_caw_and_add_wait_for_their_permissions(open_app):
    app = open_app(admin=False, permissions=['storage.view', 'storage.create', 'cluster.view', 'node.view', 'vm.view'])
    page, form = _dialog(app)
    assert form.locator('[data-cetra-needs-settings]').inner_text() == EN['cetraNeedsSettings']
    assert form.locator('[data-cetra-install-open]').count() == 0
    assert form.locator('[data-cetra-needs-add]').inner_text() == EN['cetraNeedsAdd']
    # the check is as far as the add goes without admin.settings
    _to_check(page, form)
    assert form.locator('[data-cetra-wiz-needs="settings"]').inner_text() == EN['cetraNeedsSettings']
    assert form.locator('[data-cetra-caw]').count() == 0 and form.locator('[data-cetra-wiz-next]').is_disabled()
    page.wait_for_timeout(300)
    assert _posts(app, f'{CX}/caw-probe') == [] and _add_button(page).count() == 0
    assert not app.errors, app.errors


def test_runtime_the_caw_check_says_yes_no_or_unknown_with_the_probe_lines(open_app):
    probe = ['caw-probe.cetra: ' + DEVICE, 'COMPARE AND WRITE: not supported (ILLEGAL REQUEST)']
    app = open_app(extra={('POST', f'{CX}/caw-probe'): (200, {'caw': 'no', 'probe_rc': 1, 'lines': probe, 'error_code': None,
                                                              'error': None, 'node': 'pve1', 'device': DEVICE})})
    page, form = _dialog(app)
    _to_check(page, form)
    caw = form.locator('[data-cetra-caw]')
    # it runs by itself, on the first picked node
    caw.locator('[data-cetra-caw-result="no"]').wait_for(timeout=5000)
    assert _posts(app, f'{CX}/caw-probe') == [{'node': 'pve1', 'device': DEVICE, 'experimental_ack': True}]
    assert EN['cetraCawNo'] in caw.inner_text()
    assert caw.locator('[data-cetra-caw-lines]').inner_text() == '\n'.join(probe)
    go = caw.locator('[data-cetra-caw-go]')
    app.server.extra[('POST', f'{CX}/caw-probe')] = (200, {'caw': 'unknown', 'probe_rc': None, 'lines': [], 'error_code': 'module-missing',
                                                          'error': 'x', 'node': 'pve1', 'device': DEVICE})
    go.click()
    caw.locator('[data-cetra-caw-result="unknown"]').wait_for(timeout=5000)
    assert EN['cetraCawUnknown'] in caw.inner_text() and EN['cetraCawErrModule'] in caw.inner_text()
    app.server.extra[('POST', f'{CX}/caw-probe')] = (409, {'error': 'busy', 'error_code': 'cetrafs_caw_busy'})
    go.click()
    caw.locator('[data-cetra-caw-error]').wait_for(timeout=5000)
    assert caw.locator('[data-cetra-caw-error]').inner_text() == EN['cetraCawBusy']
    app.server.extra[('POST', f'{CX}/caw-probe')] = (200, {'caw': 'yes', 'probe_rc': 0, 'lines': ['atomic'], 'error_code': None,
                                                          'error': None, 'node': 'pve1', 'device': DEVICE})
    go.click()
    caw.locator('[data-cetra-caw-result="yes"]').wait_for(timeout=5000)
    assert EN['cetraCawYes'] in caw.inner_text()
    assert len(_posts(app, f'{CX}/caw-probe')) == 4
    assert not form.locator('[data-cetra-wiz-next]').is_disabled()
    assert not app.errors, app.errors


def _read_block(app):
    page = _storage(app)
    block = page.locator('[data-cr-dc-cetrafs]')
    block.wait_for(timeout=5000)
    block.locator('[data-cr-cetra-read]').click()
    block.locator('[data-cr-cetra-items]').wait_for(timeout=8000)
    return page, block


def _row(page, sid):
    return page.locator('[data-cr-table="dc-storage"] tbody tr').filter(has=page.locator(f'text="{sid}"')).first


def test_runtime_the_status_block_reads_when_asked_and_names_every_item(open_app):
    app = open_app()
    page = _storage(app)
    # the plugin type keeps its badge; a datastore is a directory storage until the status says
    assert _row(page, PLUGIN).locator('[data-cr-cetra-badge]').inner_text() == 'Experimental'
    assert _row(page, SID).locator('[data-cr-cetra-ds]').count() == 0
    assert _row(page, SID).locator(f'[data-cr-dc-stor-edit="{SID}"]').count() == 1
    block = page.locator('[data-cr-dc-cetrafs]')
    block.wait_for(timeout=5000)
    assert EN['cetraNotRead'] in block.inner_text()
    # nothing logs in to the nodes before the button
    assert not _gets(app, f'{CX}/status')
    block.locator('[data-cr-cetra-read]').click()
    block.locator('[data-cr-cetra-items]').wait_for(timeout=8000)
    assert block.locator('[data-cr-cetra-state="critical"]').count() == 1
    got = [(li.get_attribute('data-cr-cetra-item'), li.get_attribute('data-cr-cetra-sev'), li.inner_text())
           for li in block.locator('[data-cr-cetra-item]').all()]
    text = '\n'.join(t for _c, _s, t in got)
    assert {c for c, _s, _t in got} == set(cetrafs.ITEMS)
    # each item with its severity, the word of it first
    for code, sev, t in got:
        assert sev == cetrafs.ITEMS[code] and t.startswith(EN[sev]), (code, sev, t)
    assert EN['cetraItemExperimental'] in text
    assert f'pve2 runs a kernel cetrafs is not built for (only 7.0 to 7.3), so it cannot mount {SID}.' in text
    assert 'Kernel 6.8.12-4-pve' in text
    assert f'pve2 has no cetrafs module for its running kernel, so it cannot mount {SID}.' in text
    assert 'pve4 boots a kernel next that cetrafs is not built for' in text and 'Kernel 7.4.1-1-pve' in text
    assert ('pve1 boots kernel 7.2.5-1-pve next and DKMS has not built cetrafs for it: keep the running kernel '
            'pinned, install proxmox-headers-7.2.5-1-pve and run dkms autoinstall -k 7.2.5-1-pve.') in text
    assert 'A cetrafs mount on pve4 has stopped (lease ran out): every I/O on it fails until it is mounted again.' in text
    assert _fill('cetraItemHung', node='pve1') in text and f'dm-4 on /mnt/pve/{SID2}' in text
    # the paths of the multipath maps: none left under cetra-b, one of two under the other
    assert _fill('cetraItemPathsDown', node='pve1') in text
    assert _fill('cetraItemPathsDegraded', node='pve1', active=1, total=2) in text
    assert f'dm-7 on /mnt/pve/{SID}' in text
    assert 'cetrafs counted 2 corruption(s) on a volume on pve4' in text
    assert _fill('cetraItemVersions', storage=SID, nodes='pve1, pve4') in text and 'pve4 0.12.0+src.1' in text
    assert _fill('cetraItemMountFailed', storage=SID, node='pve2') in text
    assert _fill('cetraItemWaitReg', storage=SID2, node='pve4') in text
    assert _fill('cetraItemScriptsVersion', node='pve2') in text
    assert _fill('cetraBundleHaveWant', have=SHIP['version'] - 1, want=SHIP['version']) in text
    assert _fill('cetraItemPluginStorage', storage=PLUGIN) in text
    assert 'pve3: the node' in block.inner_text()
    # the datastores, the conf left over and the plugin storage, each with what can be done
    stores = block.locator('[data-cr-table="dc-cetra-stores"]')
    kinds = {e.get_attribute('data-cr-cetra-store'): e.get_attribute('data-cr-cetra-kind') for e in stores.locator('[data-cr-cetra-store]').all()}
    assert kinds == {SID: 'ds', SID2: 'ds', ORPHAN: 'orphan', PLUGIN: 'plugin'}
    srow = lambda sid: stores.locator('tbody tr').filter(has=page.locator(f'[data-cr-cetra-store="{sid}"]')).first
    assert EN['cetraSnapChain'] in srow(SID2).inner_text() and 'pve1, pve4' in srow(SID2).inner_text() and DEV2 in srow(SID2).inner_text()
    assert EN['cetraSnapQcow2'] in srow(SID).inner_text()
    assert _fill('cetraConfOn', nodes='pve1') in srow(ORPHAN).inner_text()
    assert EN['cetraNotManaged'] in srow(PLUGIN).inner_text()
    assert {b.get_attribute('data-cr-cetra-remove') for b in stores.locator('[data-cr-cetra-remove]').all()} == {SID, SID2, ORPHAN}
    assert stores.locator('[data-cr-cetra-remove] svg').count() == 3
    # per node: kernel, module, the node scripts against the shipped ones, the two packages
    nodes = block.locator('[data-cr-table="dc-cetra-nodes"]')
    pve2 = nodes.locator('tbody tr', has_text='pve2').first
    assert '6.8.12-4-pve' in pve2.inner_text() and 'none for this kernel' in pve2.inner_text()
    assert _fill('cetraScriptsVersion', version=SHIP['version'] - 1) + f" ({EN['cetraScriptsOld']})" in pve2.inner_text()
    pve1 = nodes.locator('tbody tr', has_text='pve1').first
    assert KERNEL in pve1.inner_text() and 'loaded 0.11.1' in pve1.inner_text() and '2 of 2' in pve1.inner_text()
    assert _fill('cetraScriptsVersion', version=SHIP['version']) in pve1.inner_text()
    assert 'not read' in nodes.locator('tbody tr', has_text='pve3').first.inner_text()
    assert nodes.locator('th', has_text=EN['cetraColScripts']).count() == 1 and nodes.locator('th', has_text='Plugin').count() == 0
    nodes.locator('tbody tr', has_text='pve4').first.click()
    detail = block.locator('[data-cr-cetra-detail="pve4"]')
    detail.wait_for(timeout=5000)
    mount = detail.locator(f'[data-cr-cetra-mount="/mnt/pve/{SID}"]')
    assert 'stopped (lease ran out)' in mount.inner_text() and 'dm-7' in mount.inner_text() and '2' in mount.inner_text()
    assert 'stale_secs 120, hb_interval_secs 15' in detail.inner_text()
    assert detail.locator('[data-cr-cetra-confs]').inner_text() == f"{EN['cetraConfsTitle']}: {SID2} (activating, enabled), {SID} (active, enabled)"
    assert block.locator('[data-cr-cetra-public]').count() == 0
    # once read, the list marks the datastores, keeps their settings and removes them with their mounts
    row = _row(page, SID)
    assert row.locator('[data-cr-cetra-ds]').inner_text() == EN['cetraDsBadge']
    assert row.locator(f'[data-cr-cetra-ds-edit="{SID}"]').get_attribute('title') == EN['cetraEditNo']
    assert row.locator(f'[data-cr-dc-stor-edit="{SID}"]').count() == 0
    assert row.locator(f'[data-cr-cetra-ds-remove="{SID}"]').count() == 1
    _no_raw_keys(block)
    _shot(app, 'cetrafs_status_cr', block)
    assert not app.errors, app.errors


def test_runtime_a_datastore_goes_only_with_its_id_typed_and_a_refusal_stays_in_the_dialog(open_app):
    in_use = {'success': False, 'storage': SID, 'experimental': True, 'error': f'{SID} is still in use: Guest 101 uses it',
              'error_code': 'cetrafs_in_use',
              'refusals': [{'code': 'guest_uses_storage', 'text': 'Guest 101 uses it (config, scsi0).'},
                           {'code': 'guest_uses_storage', 'text': 'Guest 102 uses it (snapshot pre, scsi1).'},
                           {'code': 'backup_job_uses_storage', 'text': 'The backup job backup-1 writes to it.'},
                           {'code': 'ha_resource_uses_storage', 'text': 'The HA resource vm:101 has a disk on it.'},
                           {'code': 'storage_has_volumes', 'text': f'2 volume(s) are still on it, the first: {SID}:101/vm-101-disk-0.qcow2.'},
                           {'code': 'refs_unreadable', 'text': 'The backup jobs could not be read.'}],
              'found': {'volumes': [f'{SID}:101/vm-101-disk-0.qcow2', f'{SID}:102/vm-102-disk-0.qcow2'], 'guests': [101, 102],
                        'backups': ['backup-1'], 'ha': [101]}}
    app = open_app(extra={('DELETE', f'{DS}/{SID}'): (409, in_use)})
    page, block = _read_block(app)
    # from the row of the storage list as well as from the block
    _row(page, SID).locator(f'[data-cr-cetra-ds-remove="{SID}"]').click()
    dlg = page.locator('[data-cr-upd-dialog="cetra-remove"]')
    dlg.wait_for(timeout=5000)
    assert _fill('cetraRmTitle', id=SID) in dlg.inner_text()
    assert _fill('cetraRmText', id=SID) in dlg.inner_text() and EN['cetraRmKeeps'] in dlg.inner_text()
    go = dlg.locator('[data-cr-cetra-rm-go]')
    typed = dlg.locator('[data-cr-cetra-rm-typed]')
    assert go.is_disabled()
    typed.fill(SID.upper())
    assert go.is_disabled()
    typed.fill(SID + ' ')
    assert go.is_disabled()
    typed.fill(SID)
    assert not go.is_disabled() and go.locator('svg').count() == 1
    _no_raw_keys(dlg)
    go.click()
    out = dlg.locator('[data-cetra-outcome="cetrafs_in_use"]')
    out.wait_for(timeout=5000)
    assert out.locator('[data-cetra-outcome-head]').inner_text() == _fill('cetraRmInUse', id=SID)
    lines = {li.get_attribute('data-cetra-outcome-line'): li.inner_text() for li in out.locator('[data-cetra-outcome-line]').all()}
    assert lines['guest_uses_storage'] == _fill('cetraRmGuests', vmids='101, 102')
    assert lines['backup_job_uses_storage'] == _fill('cetraRmBackups', ids='backup-1')
    assert lines['ha_resource_uses_storage'] == _fill('cetraRmHa', vmids='101')
    assert lines['storage_has_volumes'] == _fill('cetraRmVolumes', n=2, first=f'{SID}:101/vm-101-disk-0.qcow2')
    assert EN['cetraRmUnread'] in lines['refs_unreadable'] and 'The backup jobs could not be read.' in lines['refs_unreadable']
    # one line per kind: the second guest is in the first line
    assert out.locator('[data-cetra-outcome-line="guest_uses_storage"]').count() == 1
    assert dlg.count() == 1 and typed.input_value() == SID
    _shot(app, 'cetrafs_remove_in_use_cr', dlg)
    # a mount that stayed busy names what holds it
    busy = {'success': False, 'storage': SID, 'experimental': True, 'error_code': 'cetrafs_busy', 'step': 'stop',
            'error': f'{SID} is still in use on pve4', 'rollback': [],
            'results': [{'node': 'pve1', 'ok': True, 'result': 'stopped', 'error_code': None, 'error': None, 'log': [], 'holders': []},
                        {'node': 'pve4', 'ok': False, 'result': None, 'error_code': 'still-mounted', 'error': 'x', 'log': [],
                         'holders': ['qemu-kvm 4242 (VM 101)', 'rsync 777']}]}
    app.server.extra[('DELETE', f'{DS}/{SID}')] = (409, busy)
    go.click()
    out = dlg.locator('[data-cetra-outcome="cetrafs_busy"]')
    out.wait_for(timeout=5000)
    assert out.locator('[data-cetra-outcome-head]').inner_text() == _fill('cetraRmBusy', id=SID)
    held = out.locator('[data-cetra-outcome-line="still-mounted"]')
    assert held.get_attribute('data-cetra-outcome-node') == 'pve4'
    assert held.locator('[data-cetra-outcome-holders]').inner_text() == 'qemu-kvm 4242 (VM 101)\nrsync 777'
    # every step of the remove has its words
    for step, key in (('disable', 'cetraRmFailDisable'), ('stop', 'cetraRmFailStop'), ('storage', 'cetraRmFailStorage'),
                      ('drop', 'cetraRmFailDrop')):
        app.server.extra[('DELETE', f'{DS}/{SID}')] = (502, {'success': False, 'storage': SID, 'error_code': 'cetrafs_remove_failed',
                                                             'step': step, 'error': 'x', 'results': [], 'rollback': []})
        go.click()
        dlg.locator(f'[data-cetra-outcome="cetrafs_remove_failed"][data-cetra-step="{step}"]').wait_for(timeout=5000)
        assert dlg.locator('[data-cetra-outcome-head]').inner_text() == _fill(key, id=SID)
    # it went: the dialog closes, the list and the status are read again
    listed = len(_gets(app, f'{C1}/datacenter/storage'))
    reads = len(_gets(app, f'{CX}/status'))
    app.server.extra[('DELETE', f'{DS}/{SID}')] = (200, {'success': True, 'storage': SID, 'nodes': ['pve1', 'pve2', 'pve4'],
                                                         'unchecked': [], 'content_checked': False, 'results': [], 'experimental': True})
    go.click()
    page.get_by_text(_fill('cetraRemoved', id=SID)).first.wait_for(timeout=5000)
    page.get_by_text(EN['cetraRemovedUnlisted']).first.wait_for(timeout=5000)
    dlg.wait_for(state='detached', timeout=5000)
    page.wait_for_timeout(500)
    assert len(_gets(app, f'{C1}/datacenter/storage')) > listed
    assert len(_gets(app, f'{CX}/status')) > reads
    deletes = [p for m, p in app.server.calls if m == 'DELETE']
    assert deletes == [f'{DS}/{SID}'] * 7, deletes
    assert not app.errors, app.errors


def test_runtime_confs_left_over_are_removed_from_the_block(open_app):
    app = open_app(extra={('DELETE', f'{DS}/{ORPHAN}'): (200, {'success': True, 'storage': ORPHAN, 'nodes': ['pve1'], 'unchecked': ['pve3'],
                                                               'results': [], 'experimental': True})})
    page, block = _read_block(app)
    block.locator(f'[data-cr-cetra-remove="{ORPHAN}"]').click()
    dlg = page.locator('[data-cr-upd-dialog="cetra-remove"]')
    dlg.wait_for(timeout=5000)
    assert _fill('cetraRmOrphanText', id=ORPHAN, nodes='pve1') in dlg.inner_text()
    dlg.locator('[data-cr-cetra-rm-typed]').fill(ORPHAN)
    dlg.locator('[data-cr-cetra-rm-go]').click()
    page.get_by_text(_fill('cetraRemovedUnchecked', nodes='pve3')).first.wait_for(timeout=5000)
    dlg.wait_for(state='detached', timeout=5000)
    assert [p for m, p in app.server.calls if m == 'DELETE'] == [f'{DS}/{ORPHAN}']
    assert not app.errors, app.errors


def test_runtime_the_remove_waits_for_its_permissions(open_app):
    app = open_app(admin=False, permissions=['storage.view', 'storage.create', 'admin.settings', 'cluster.view', 'node.view', 'vm.view'])
    page, block = _read_block(app)
    assert block.locator('[data-cr-cetra-remove]').count() == 0
    row = _row(page, SID)
    assert row.locator('[data-cr-cetra-ds-remove]').get_attribute('title') == EN['cetraNeedsRemove']
    row.locator('[data-cr-cetra-ds-remove]').click()
    page.wait_for_timeout(300)
    assert page.locator('[data-cr-upd-dialog="cetra-remove"]').count() == 0
    assert not [p for m, p in app.server.calls if m == 'DELETE']
    assert not app.errors, app.errors


def test_runtime_the_node_scripts_are_updated_from_the_block(open_app):
    done = {'success': False, 'updated': 2, 'total': 3, 'experimental': True, 'bundle': SHIP,
            'results': [{'node': 'pve1', 'ok': True, 'version': SHIP['version'], 'changed': 0, 'error_code': None, 'error': None},
                        {'node': 'pve2', 'ok': True, 'version': SHIP['version'], 'changed': 2, 'error_code': None, 'error': None},
                        {'node': 'pve4', 'ok': False, 'version': None, 'changed': None, 'error_code': 'checksum', 'error': 'x'}]}
    app = open_app(extra={('POST', f'{CX}/scripts'): (200, done)})
    page, block = _read_block(app)
    reads = len(_gets(app, f'{CX}/status'))
    head = block.locator('[data-cr-cetra-scripts]')
    assert head.locator('svg').count() == 1
    head.click()
    dlg = page.locator('[data-cr-upd-dialog="cetra-scripts"]')
    dlg.wait_for(timeout=5000)
    assert _fill('cetraScriptsText', nodes=EN['cetraScriptsAll']) in dlg.inner_text()
    assert _fill('cetraScriptsShips', version=SHIP['version']) in dlg.inner_text()
    go = dlg.locator('[data-cr-cetra-scripts-go]')
    assert go.is_disabled()
    dlg.locator('[data-cr-cetra-scripts-ack]').check()
    _no_raw_keys(dlg)
    _shot(app, 'cetrafs_scripts_cr', dlg)
    go.click()
    res = block.locator('[data-cr-cetra-scripts-result]')
    res.wait_for(timeout=5000)
    assert _posts(app, f'{CX}/scripts') == [{'experimental_ack': True}]
    assert _fill('cetraScriptsDone', done=2, total=3) in res.inner_text()
    lines = {li.get_attribute('data-cr-cetra-scripts-node'): li.inner_text() for li in res.locator('[data-cr-cetra-scripts-node]').all()}
    assert EN['cetraScriptsSame'] in lines['pve1'] and _fill('cetraScriptsWrote', n=2) in lines['pve2']
    assert EN['cetraBunErrChecksum'] in lines['pve4']
    page.wait_for_timeout(500)
    assert len(_gets(app, f'{CX}/status')) > reads
    # the item of a node with old node scripts sends them to that node only
    block.locator('[data-cr-cetra-items]').wait_for(timeout=8000)
    block.locator('[data-cr-cetra-scripts-node-go="pve2"]').click()
    dlg.wait_for(timeout=5000)
    assert _fill('cetraScriptsText', nodes='pve2') in dlg.inner_text()
    dlg.locator('[data-cr-cetra-scripts-ack]').check()
    app.server.extra[('POST', f'{CX}/scripts')] = (409, {'error': 'x', 'error_code': 'cetrafs_scripts_busy'})
    dlg.locator('[data-cr-cetra-scripts-go]').click()
    page.get_by_text(EN['cetraScriptsBusy']).first.wait_for(timeout=5000)
    assert _posts(app, f'{CX}/scripts')[-1] == {'experimental_ack': True, 'nodes': ['pve2']}
    assert not app.errors, app.errors


def test_runtime_the_answer_without_cluster_admin_renders_without_details(open_app):
    app = open_app(extra={('GET', f'{CX}/status'): (200, _status(public=True))})
    page, block = _read_block(app)
    text = block.inner_text()
    assert f'pve2 runs a kernel cetrafs is not built for (only 7.0 to 7.3), so it cannot mount {SID}.' in text
    assert 'A cetrafs mount on pve4 has stopped (lease ran out)' in text and 'cetrafs counted 2 corruption(s)' in text
    assert _fill('cetraItemScriptsVersion', node='pve2') in text and _fill('cetraItemWaitReg', storage=SID2, node='pve4') in text
    assert _fill('cetraItemVersions', storage=SID, nodes='pve1, pve4') in text
    # the next kernel without a build: without its name the advice names no command to run
    assert _fill('cetraItemNextBuiltAny', node='pve1') in text
    assert 'proxmox-headers-?' not in text and 'autoinstall -k ?' not in text
    # no kernel, version, device or bundle checksum in it
    for secret in ('6.8.12', '7.4.1', KERNEL, 'dm-7', DEVICE, DEV2, '0.11.1', '0.12.0', SHIP['sha256'][:12]):
        assert secret not in text, secret
    assert block.locator('[data-cr-cetra-public]').inner_text() == EN['cetraPublicNote']
    nodes = block.locator('[data-cr-table="dc-cetra-nodes"]')
    pve2 = nodes.locator('tbody tr', has_text='pve2').first.inner_text()
    assert 'not 7.0 to 7.3' in pve2 and EN['cetraScriptsOld'] in pve2
    assert EN['cetraScriptsCurrent'] in nodes.locator('tbody tr', has_text='pve1').first.inner_text()
    assert nodes.locator('th', has_text='Next boot').count() == 0
    assert block.locator('[data-cr-table="dc-cetra-stores"] th', has_text=EN['cetraDevice']).count() == 0
    nodes.locator('tbody tr', has_text='pve4').first.click()
    page.wait_for_timeout(200)
    assert block.locator('[data-cr-cetra-detail]').count() == 0
    _no_raw_keys(block)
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


def test_runtime_the_block_shows_for_a_directory_storage_mounted_the_way_pegaprox_does(open_app):
    others = [s for s in LIST if s['type'] != 'cetrafs' and s['storage'] not in (SID, SID2)]
    app = open_app(extra={('GET', f'{C1}/datacenter/storage'): (200, others)})
    page = _storage(app)
    page.wait_for_timeout(500)
    assert page.locator('[data-cr-dc-cetrafs]').count() == 0
    assert not app.errors, app.errors
    app = open_app(extra={('GET', f'{C1}/datacenter/storage'): (200, others + [_dir(SID)])})
    page = _storage(app)
    page.locator('[data-cr-dc-cetrafs]').wait_for(timeout=5000)
    assert not app.errors, app.errors


def test_runtime_modern_lists_the_badge_and_reads_the_status(open_app):
    app = open_app(layout='modern')
    page = _storage(app)
    row = page.locator('tr', has_text=PLUGIN).first
    assert row.locator('[data-cetra-badge]').inner_text() == 'Experimental'
    panel = page.locator('[data-cetra-status]')
    assert EN['cetraNotRead'] in panel.inner_text()
    panel.locator('[data-cetra-read]').click()
    panel.locator('[data-cetra-items]').wait_for(timeout=8000)
    assert {li.get_attribute('data-cetra-item') for li in panel.locator('[data-cetra-item]').all()} == set(cetrafs.ITEMS)
    assert 'A cetrafs mount on pve4 has stopped (lease ran out)' in panel.inner_text()
    assert _fill('cetraItemMountFailed', storage=SID, node='pve2') in panel.inner_text()
    stores = {p.get_attribute('data-cetra-stores'): p.inner_text() for p in panel.locator('[data-cetra-stores]').all()}
    assert SID in stores['datastores'] and SID2 in stores['datastores']
    assert PLUGIN in stores['plugin'] and f'{ORPHAN} (pve1)' in stores['orphans']
    assert EN['cetraColScripts'] in panel.inner_text()
    panel.locator('[data-cetra-node="pve4"]').click()
    mounts = panel.locator('[data-cetra-mounts="pve4"]')
    assert 'stopped (lease ran out)' in mounts.inner_text()
    assert f'{SID2} (activating, enabled)' in mounts.locator('[data-cetra-confs]').inner_text()
    _no_raw_keys(panel)
    _shot(app, 'cetrafs_status_modern', panel)
    # once read the list marks a datastore, and its delete opens the cetrafs remove (nothing is
    # deleted before the id is typed); its edit stays off, as in Corporate
    sid_row = page.locator('tr').filter(has=page.locator(f'span.font-medium.text-white:text-is("{SID}")')).first
    assert sid_row.locator('[data-cetra-badge="ds"]').inner_text() == EN['cetraDsBadge']
    assert sid_row.locator(f'[data-cetra-ds-edit="{SID}"]').count() == 1
    assert sid_row.locator('button[title="Edit"]').count() == 0
    sid_row.locator(f'[data-cetra-ds-remove="{SID}"]').click()
    page.locator(f'[data-cetra-rm="{SID}"]').wait_for(timeout=5000)
    page.locator('[data-cetra-rm-cancel]').click()
    assert not [p for m, p in app.server.calls if m == 'DELETE']
    # the public answer as well
    app.server.extra[('GET', f'{CX}/status')] = (200, _status(public=True))
    panel.locator('[data-cetra-read]').click()
    panel.locator('[data-cetra-public]').wait_for(timeout=8000)
    assert '6.8.12' not in panel.inner_text()
    page, form = _open_dialog(page, modern=True)
    assert EN['cetraBannerTitle'] in form.locator('[data-cetra-banner]').inner_text()
    _shot(app, 'cetrafs_add_storage_banner_modern')
    _fill_form(page, form)
    _add_button(page).click()
    page.get_by_text(_fill('cetraAdded', id=NEW, nodes='pve1, pve2, pve4')).first.wait_for(timeout=5000)
    assert len(_posts(app, DS)) == 1
    assert not app.errors, app.errors


def test_runtime_the_datastore_lists_mark_a_storage_of_the_plugin_type(browser):
    from test_corp_redesigned_datastore_ui import DATASTORES, _DsServer, _st, _tab
    ds = dict(DATASTORES, shared=list(DATASTORES['shared']) + [_st(PLUGIN, 'cetrafs', 'images', 2000, 300, shared=True,
                                                                     active_on=['pve1', 'pve2'], inactive_on=[])])
    for layout in (LAYOUT, 'modern'):
        app = _GuardApp(browser, _DsServer(layout=layout, datastores=ds))
        try:
            page = _tab(app)
            if layout == LAYOUT:
                row = page.locator(f'[data-cr-ds-row="s:{PLUGIN}@"]')
                row.wait_for(timeout=8000)
                assert row.locator('[data-cr-ds-cetra]').inner_text() == 'Experimental'
                row.click()
                page.locator('[data-cr-ds-cetra="head"]').wait_for(timeout=8000)
            else:
                page.get_by_text('Shared Storage').first.wait_for(timeout=8000)
                if not page.get_by_text(PLUGIN).count():
                    page.get_by_text('Shared Storage').first.click()
                item = page.locator('div.cursor-pointer', has_text=PLUGIN).first
                item.wait_for(timeout=8000)
                assert item.locator('[data-cetra-badge]').inner_text() == 'Experimental'
            assert not app.errors, (layout, app.errors)
        finally:
            app.close()


def test_runtime_an_add_whose_row_the_database_refused_says_so(open_app):
    # the datastore is there, PegaProx did not note it: the next status read does
    app = open_app(extra={('POST', DS): (200, dict(ADDED, warnings=[f'PegaProx could not note {NEW} as its datastore']))})
    page, form = _dialog(app)
    _fill_form(page, form)
    _add_button(page).click()
    page.get_by_text(_fill('cetraAdded', id=NEW, nodes='pve1, pve2, pve4')).first.wait_for(timeout=5000)
    page.get_by_text(_fill('cetraRowNotNoted', id=NEW)).first.wait_for(timeout=5000)
    assert not app.errors, app.errors
