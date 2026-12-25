"""The source side of the phase 3a views of an Incus cluster (#542, A6).

The six flags of web/src/constants.js (migrate, maintenance, updates, backups, nodeShell, syslog)
name the routes each needs; the keys of the new views are in English and German once, before the
pinned end of translations.js; every class they use is in the static Tailwind build and every icon
is one of icons.js; the bundle was rebuilt from them; and the new code keeps the house rules. The
runtime half is in test_incus_{migrate,maintenance,backups,updates,node_shell_syslog}_ui.py.
LW Dec 2026
"""
import json
import os
import re
import shutil
import subprocess

import pytest

from test_ha_ui import _blocks, _classes, _read

# no em or en dash in the new code, spelled out of their code points
DASHES = (chr(0x2014), chr(0x2013))
# the product names the house rules keep out of the code, put together so this file names neither
VENDOR_WORDS = ('VM' + 'ware', 'v' + 'Center')
SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'web', 'src')
# what the flags of phase 3a name, as A2 and A5 list the endpoints (and the address of the member shell)
FEATURES = {
    'migrate': ['vms.migrate_vm_api', 'vms.migrate_check_api', 'vms.bulk_migrate_api'],
    'maintenance': ['vms.set_maintenance_mode', 'vms.get_maintenance_status', 'vms.exit_maintenance_mode_api',
                    'vms.acknowledge_maintenance_warning', 'vms.maintenance_capacity_preview_api', 'vms.get_node_progress'],
    'updates': ['vms.start_node_update', 'vms.get_update_status', 'vms.clear_update_status_api',
                'groups.get_node_apt_updates_api', 'groups.refresh_node_apt_api', 'settings.check_cluster_updates',
                'settings.get_cluster_update_status', 'settings.start_rolling_update', 'settings.cancel_rolling_update',
                'settings.resume_rolling_update', 'settings.clear_rolling_update_status',
                'settings.get_rolling_update_history', 'settings.get_rolling_update_plan',
                'schedules.get_update_schedule', 'schedules.set_update_schedule', 'schedules.delete_update_schedule'],
    'backups': ['vms.get_vm_backups', 'vms.create_vm_backup', 'vms.delete_vm_backup', 'incus_backups.export_backup',
                'incus_backups.import_backup'],
    'nodeShell': ['__flask_sock.node_shell_websocket_proxy', 'nodes.get_node_ip_api'],
    'syslog': ['nodes.get_node_syslog_api'],
}
# the components of A6, by the file they are in
PARTS = {
    'vm_modals.js': ('IncusMigrateModal', 'IncusBackupsPanel', 'IncusBackupImportDialog'),
    'security.js': ('IncusEvacOptions', 'IncusRestoreDialog'),
    'node_modals.js': ('incusMemberSshTabs', 'IncusMemberSyslog'),
    'cr_node.js': ('CrNodeIncusSyslog',),
}
# the lines A6 added to components of Proxmox VE, by a marker each holds
LINES = {
    'security.js': ("t(incus ? 'incusMaintDesc'", "t('incusMaintPreviewFailed')", "t('incusRollingNote')", "t('incusUpdatesNote')",
                    'data-incus-maint-preview'),
    'vm_modals.js': ("t('incusBulkNote')", "t('incusBulkRestartHint')", 'data-incus-mig-soft'),
    'dashboard.js': ("'incusSettingsNaUpd'",),
}


def _src(name):
    return _read('web', 'src', name)


def _function(src, name):
    head = f'        function {name}('
    start = src.index(head)
    return src[start:src.index('\n        }\n', start) + 10]


def _parts():
    out = {f'{name}:{fn}': _function(_src(name), fn) for name, fns in PARTS.items() for fn in fns}
    sec = _src('security.js')
    out['security.js:INCUS_EVAC_MODES'] = sec[sec.index('const INCUS_EVAC_MODES = ['):sec.index('function IncusEvacOptions(')]
    for name, markers in LINES.items():
        src = _src(name)
        for marker in markers:
            at = src.index(marker)
            out[f'{name}:{marker}'] = src[src.rindex('\n', 0, at) + 1:src.index('\n', at)]
    return out


def _keys():
    keys = set()
    for block in _parts().values():
        keys |= set(re.findall(r"'(incus[A-Z][A-Za-z0-9]*)'", block))
    return keys


@pytest.fixture(scope='module')
def features():
    if not shutil.which('node'):
        pytest.skip('needs node')
    src = _src('constants.js')
    helpers = src[src.index('const clusterKind = '):src.index('const DRAG_FIELDS')]
    run = subprocess.run(['node', '-'], input=helpers + '\nprocess.stdout.write(JSON.stringify(INCUS_FEATURES));',
                         capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr[-2000:]
    return json.loads(run.stdout)


def test_the_flags_of_phase_3a_name_their_routes(features):
    for name, endpoints in FEATURES.items():
        assert features.get(name) == endpoints, (name, features.get(name))


def test_every_incus_can_of_phase_3a_is_asked_somewhere():
    asked = set()
    for name in sorted(os.listdir(SRC)):
        if name.endswith('.js') and name != 'translations.js':
            asked |= set(re.findall(r"incusCan\([^;]*?'(migrate|maintenance|updates|backups|nodeShell|syslog)'\)", _src(name)))
            asked |= set(re.findall(r"offers\('(migrate|backups)'\)", _src(name)))
            asked |= set(re.findall(r"nodeOffers\('(maintenance|updates)'\)", _src(name)))
    assert asked == set(FEATURES), sorted(set(FEATURES) - asked)


def test_every_key_is_in_english_and_german_once():
    """Red until i18n-A6.json is merged into translations.js (the integrator's step)."""
    keys = _keys()
    assert len(keys) > 40, sorted(keys)
    blocks = _blocks()
    for lang in ('en', 'de'):
        lines = blocks[lang].split('\n')
        missing = []
        for key in sorted(keys):
            found = [i for i, ln in enumerate(lines) if ln.startswith(f'                {key}: ')]
            if len(found) != 1:
                missing.append(key)
                continue
            assert found[0] < len(lines) - 100, (lang, key)
        assert not missing, (lang, missing)
    texts = {lang: dict(re.findall(r"^ {16}(\w+): '((?:[^'\\]|\\.)*)',", blocks[lang], re.M)) for lang in ('en', 'de')}
    for key in keys:
        en, de = texts['en'].get(key), texts['de'].get(key)
        assert en and de, key
        assert sorted(re.findall(r'\{\w+\}', en)) == sorted(re.findall(r'\{\w+\}', de)), key
        assert not re.search('[\\u2013\\u2014]', en + de), key


def test_every_class_is_in_the_static_tailwind_build():
    css = _read('static', 'css', 'tailwind.min.css') + _read('web', 'index.html.original')
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    names = set()
    for block in _parts().values():
        names |= _classes(block)
    # the names of the code that sit in ${...}, and the ternaries of a className that _classes reads as words
    names -= {'btn', 'primary', 'field', 'label', 'note'}
    missing = sorted(n for n in names if n not in have)
    assert not missing, f'not in static/css/tailwind.min.css: {missing}'


def test_every_icon_is_one_of_icons_js():
    icons = set(re.findall(r'^ {12}([A-Z][A-Za-z0-9]*): ', _src('icons.js'), re.M))
    used = set()
    for block in _parts().values():
        used |= set(re.findall(r'Icons\.([A-Z][A-Za-z0-9]*)', block))
    assert used and used <= icons, sorted(used - icons)


def test_the_new_code_keeps_the_house_rules():
    for where, block in _parts().items():
        assert DASHES[0] not in block and DASHES[1] not in block, where
        assert not any(w in block for w in VENDOR_WORDS), where
    for name in ('constants.js', 'vm_modals.js', 'dashboard.js', 'tables.js', 'vm_config.js', 'cr_vm.js', 'cr_node.js',
                 'node_modals.js', 'cr_updates.js', 'security.js', 'cloud.js'):
        for line in _src(name).split('\n'):
            if 'phase 3a' in line or 'incusCan' in line:
                assert DASHES[0] not in line and DASHES[1] not in line, (name, line)


def test_the_bundle_was_rebuilt():
    bundle = _read('web', 'index.html')
    for needle in ('function IncusMigrateModal(', 'function IncusBackupsPanel(', 'function IncusBackupImportDialog(',
                   'function IncusEvacOptions(', 'function IncusRestoreDialog(', 'function IncusMemberSyslog(',
                   'function CrNodeIncusSyslog(', 'nodeShell:', 'data-incus-mig-go', 'data-incus-restore-skip'):
        assert needle in bundle, needle


def test_the_cloud_updates_page_is_drawn_anew_for_another_cluster():
    """Its confirmation would otherwise stay open over the next cluster and post there."""
    assert '<UpdateManagerSection key={cid} clusterId={cid}' in _src('cloud.js')


def test_the_import_and_evacuation_texts_say_what_the_server_does():
    """The cap of an import is a default the server setting lowers or raises; a refused guest whose
    delete failed is left to be deleted by hand; a guest the evacuation did not move as planned is
    not said to be stopped on the member (it may have moved and not started, or not been read)."""
    src = _src('translations.js')

    def all_of(key):
        return re.findall(r"^ {16}%s: '((?:[^'\\]|\\.)*)',$" % key, src, re.M)
    caps, notes, stay = all_of('incusImportCap'), all_of('incusImportNote'), all_of('incusVmsStayStopped')
    assert len(caps) == len(notes) == len(stay) == 10
    assert all('{max}' in c and '{ceiling}' in c and 'PEGAPROX_INCUS_BACKUP_MAX_GB' in c for c in caps)
    assert all('{n}' in s for s in stay)
    de, en = 0, 1                        # the order of the blocks: de, en, zh, ...
    assert 'lowers or raises' in caps[en] and 'senkt oder erhöht' in caps[de], caps[:2]
    assert 'by hand' in notes[en] and 'von Hand' in notes[de], notes[:2]
    assert 'stopped them' not in stay[en] and 'gestoppt' not in stay[de], stay[:2]


def test_the_texts_of_the_third_round_are_in_every_language():
    """The outcome of a delete whose task could not be read is said in all ten languages, and the
    Chinese text of guests whose place was not read after a cancel names guests (containers too),
    not virtual machines. LW Dec 2026"""
    src = _src('translations.js')

    def all_of(key):
        return re.findall(r"^ {16}%s: '((?:[^'\\]|\\.)*)',$" % key, src, re.M)
    unseen, unread = all_of('incusBackupDeleteUnseen'), all_of('rollRunUndoneGuestsUnread')
    assert len(unseen) == len(set(unseen)) == len(unread) == 10
    zh = unread[2]                       # the order of the blocks: de, en, zh, ...
    assert '\u5ba2\u6237\u673a' in zh and '\u865a\u62df\u673a' not in zh, zh
