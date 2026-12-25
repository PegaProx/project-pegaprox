"""The source side of the phase 3b views of an Incus cluster (#542, B5).

The four flags of web/src/constants.js (projects, healing, balancer, spice) name the routes each
needs, as B2, B3 and B4 list them, and each is asked by a view; no Incus feature reaches another
kind of cluster. The keys of the new views are in English and German once, before the pinned end of
translations.js (red until i18n-B5.json is merged, the integrator's step); every class they use is
in the static Tailwind build and every icon is one of icons.js; spice_console.js is built into the
bundle and shipped; the bundle was rebuilt from them; and the new code keeps the house rules. The
runtime half is in test_incus_{projects,create_project,ha_balancer,spice}_ui.py.
LW Dec 2026
"""
import json
import os
import re
import shutil
import subprocess

import pytest

from test_ha_ui import _blocks, _classes, _read

DASHES = (chr(0x2014), chr(0x2013))
VENDOR_WORDS = ('VM' + 'ware', 'v' + 'Center')
SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'web', 'src')
FEATURES = {
    'projects': ['users.get_cluster_pools', 'users.get_pool_details', 'users.get_pool_permissions_api',
                 'users.add_pool_permission_api', 'users.delete_pool_permission_api', 'users.get_all_pool_permissions_api',
                 'users.refresh_pool_cache_api', 'incus_projects.get_project_limits', 'incus_projects.get_create_projects'],
    'healing': ['clusters.get_ha_status', 'clusters.get_ha_status_detailed', 'incus_cluster.set_healing'],
    'balancer': ['clusters.trigger_balance_now', 'clusters.get_excluded_nodes', 'clusters.set_excluded_nodes',
                 'clusters.add_excluded_node', 'clusters.remove_excluded_node', 'clusters.get_excluded_vms',
                 'clusters.add_excluded_vm', 'clusters.remove_excluded_vm'],
    'spice': ['incus_spice.open_session', '__flask_sock.incus_spice_channel'],
}
# the components and helpers of B5, by the file they are in
PARTS = {
    'spice_console.js': ('incusSpiceLoad', 'incusSpiceSid', 'incusSpicePath', 'IncusSpiceScreen'),
    'dashboard.js': ('incusHaMembers', 'useIncusRead', 'IncusReadFailed', 'IncusHealingCard', 'IncusBalancerCard'),
    'settings_modal.js': ('incusLimitRows', 'incusLimitText', 'IncusProjectLimits'),
    'create_modals.js': ('incusCwProjects', 'incusProjectImages', 'IncusCwProject'),
    'cr_datacenter.js': ('crDcHealLine',),
}
# the lines B5 added to components that were there, by a marker each holds
LINES = {
    'tables.js': ('data-incus-project-filter=""', "{ key: 'project', incus: true, label: t('incusProject') },",
                  '<td className="px-4 py-3" data-col="project">', "<option value=\"all\">{t('incusAllProjects')}</option>"),
    'cloud.js': ('data-incus-project-filter=""', '{incus && <td data-col="project">'),
    'settings_modal.js': ("t('incusProjGrantNote')", 'data-incus-proj-unread=""', 'data-incus-proj-create-hint=""',
                          "t('incusProjSelect')", "t('incusProjNone')", "incusT(t, 'incusProjPermsFor'",
                          "incusT(t, poolPermForm.subject_id ? 'incusProjEditGrant' : 'incusProjAddGrant'"),
    'node_modals.js': ("t('incusSpiceMode')", "'incusSpiceTitle'", "t('incusSpiceNote')"),
    'dashboard.js': ("t(incusCan(selectedCluster, 'balancer') ? 'incusSettingsNaBal'",),
    'create_modals.js': ("key: 'incusCwProjectsLoading'", "key: projects.rows.length ? 'incusCwPickProject' : 'incusCwNoProject'"),
}


def _src(name):
    return _read('web', 'src', name)


def _function(src, name):
    for head in (f'        function {name}(', f'        async function {name}('):
        if head in src:
            start = src.index(head)
            return src[start:src.index('\n        }\n', start) + 10]
    raise AssertionError(f'no function {name}')


def _parts():
    out = {f'{name}:{fn}': _function(_src(name), fn) for name, fns in PARTS.items() for fn in fns}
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


def test_the_flags_of_phase_3b_name_their_routes(features):
    for name, endpoints in FEATURES.items():
        assert features.get(name) == endpoints, (name, features.get(name))


def test_every_flag_of_phase_3b_is_asked_by_a_view():
    asked = set()
    for name in sorted(os.listdir(SRC)):
        if name.endswith('.js') and name != 'translations.js':
            text = _src(name)
            asked |= set(re.findall(r"incusCan\([^;]*?'(projects|healing|balancer|spice)'\)", text))
            asked |= set(re.findall(r"offers\('(spice)'\)", text))
    assert asked == set(FEATURES), sorted(set(FEATURES) - asked)


def test_every_key_is_in_english_and_german_once():
    """Red until i18n-B5.json is merged into translations.js (the integrator's step)."""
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


def test_every_class_is_in_the_static_tailwind_build():
    css = _read('static', 'css', 'tailwind.min.css') + _read('web', 'index.html.original')
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    names = set()
    for block in _parts().values():
        names |= _classes(block)
    # the classes of spice-html5's own screen (spice.css of the client) and words of the code in ${...}
    names -= {'spice-screen', 'cls', 'box', 'input'}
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
    for name in ('constants.js', 'dashboard.js', 'tables.js', 'cloud.js', 'settings_modal.js', 'node_modals.js',
                 'create_modals.js', 'cr_datacenter.js', 'cr_create.js', 'spice_console.js'):
        for line in _src(name).split('\n'):
            if 'phase 3b' in line or 'incusCan' in line or 'Incus' in line:
                assert DASHES[0] not in line and DASHES[1] not in line, (name, line)


def test_the_spice_page_is_built_and_shipped():
    build = _read('web', 'Dev', 'build.sh')
    files = re.findall(r'^    ([a-z_0-9]+\.js)$', build[build.index('SRC_FILES=('):build.index(')', build.index('SRC_FILES=('))], re.M)
    assert 'spice_console.js' in files and files.index('spice_console.js') < files.index('node_modals.js')
    assert sorted(files) == sorted(n for n in os.listdir(SRC) if n.endswith('.js')), 'a file of web/src is not built'


def test_the_bundle_was_rebuilt():
    bundle = _read('web', 'index.html')
    for needle in ('function IncusSpiceScreen(', 'function IncusHealingCard(', 'function IncusBalancerCard(',
                   'function IncusProjectLimits(', 'function IncusCwProject(', 'function crDcHealLine(',
                   'data-incus-project-filter', 'import(INCUS_SPICE_GLUE)', 'spice:', 'healing:', 'balancer:'):
        assert needle in bundle, needle
