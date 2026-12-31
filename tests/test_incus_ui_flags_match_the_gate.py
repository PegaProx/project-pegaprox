"""The UI flags of an Incus cluster (web/src/constants.js INCUS_FEATURES, incusCan) against the gate
of the server (pegaprox/core/incus_routes.py INCUS_ENDPOINTS), #542 phase 2.

The gate answers every route of an Incus cluster it does not list with 400 NOT_ON_INCUS. The UI
offers a feature (the create wizard, the pools, the networks, a guest's settings, its console, ...)
only while incusCan(cluster, feature) is true, and that is the case while the feature is in
INCUS_FEATURES. Each entry names the routes it needs by endpoint, so the two flip together: every
endpoint of a listed feature is a route of the app under /api/clusters/<cluster_id>, and the gate
lists it. A planted feature with a route the gate refuses has to fail the same check, or the check
proves nothing. Every incusCan() of web/src asks a feature that is there, and no other kind of
cluster gets an Incus feature.

The runtime tests of the wizard and of the storage and network views (test_incus_create_wizard_ui.py,
test_incus_storage_network_ui.py) hold the other half: their fake answers an Incus cluster only on
the routes of INCUS_FEATURES and phase 1, and a view that asks another one fails them.
LW Dec 2026
"""
import json
import os
import re
import shutil
import subprocess

import pytest

from pegaprox.core import incus_routes

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# no em or en dash in the new code, spelled out of their code points
DASHES = (chr(0x2014), chr(0x2013))
SRC = os.path.join(ROOT, 'web', 'src')


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _node(code):
    if not shutil.which('node'):
        pytest.skip('needs node')
    run = subprocess.run(['node', '-'], input=code, capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr[-2000:]
    return json.loads(run.stdout)


def _helpers():
    src = _read('web', 'src', 'constants.js')
    return src[src.index('const clusterKind = '):src.index('const DRAG_FIELDS')]


@pytest.fixture(scope='module')
def features():
    return _node(_helpers() + '\nprocess.stdout.write(JSON.stringify(INCUS_FEATURES));')


def _gate():
    return set(incus_routes.INCUS_ENDPOINTS)


# LW Dec 2026 - phase 4b: the flags of the administration and the parity views, with their routes
PHASE4B_FLAGS = {
    'profiles': ['incus_profiles.list_profiles', 'incus_profiles.get_profile', 'incus_profiles.create_profile',
                 'incus_profiles.update_profile', 'incus_profiles.rename_profile', 'incus_profiles.delete_profile'],
    'projectAdmin': ['incus_projects.get_project', 'incus_projects.create_project', 'incus_projects.update_project',
                     'incus_projects.rename_project', 'incus_projects.delete_project', 'incus_projects.set_project_limits'],
    'identity': ['incus_cluster.rotate_identity'],
    'repin': ['clusters.repin_cluster_host_keys'],
    'hardware': ['incus_cluster.member_hardware'],
    'costs': ['costs.cluster_summary', 'costs.per_vm'],
    'topology': ['topology.topology'],
    'reportSummary': ['reports.get_cluster_report_summary'],
    'cveScan': ['reports.scan_all_nodes_cves', 'reports.scan_single_node_cves'],
    'migrationHistory': ['history.get_vm_migration_history'],
    'drift': ['drift.drift_status', 'drift.list_events', 'drift.manual_scan', 'drift.reset_baseline',
              'drift.get_policy', 'drift.set_policy'],
    'compliance': ['reports.check_hardening'],
}
# LW Dec 2026 - phase 4c: the System tab of a member (DNS, hosts file, timezone)
PHASE4C_FLAGS = {
    'nodeSystem': ['nodes.get_node_dns_api', 'nodes.update_node_dns_api', 'nodes.get_node_hosts_api',
                   'nodes.update_node_hosts_api', 'nodes.get_node_time_api', 'nodes.update_node_time_api'],
}


@pytest.fixture(scope='module')
def routes(_integration_app):
    """endpoint -> the rules of the app it has"""
    out = {}
    for rule in _integration_app.url_map.iter_rules():
        out.setdefault(rule.endpoint, []).append(rule.rule)
    return out


def _problems(features, gate, routes):
    """What keeps the features from matching the gate: [(feature, endpoint, why)]"""
    bad = []
    for feature, endpoints in sorted(features.items()):
        assert endpoints, f'{feature} names no route'
        for ep in endpoints:
            if ep not in routes:
                bad.append((feature, ep, 'no route of the app'))
            elif not all(incus_routes.gated(r) for r in routes[ep]):
                bad.append((feature, ep, 'not under /api/clusters/<cluster_id>'))
            elif ep not in gate:
                bad.append((feature, ep, 'refused by the gate'))
    return bad


def test_every_route_a_feature_needs_is_one_the_gate_lets_through(features, routes):
    assert {'create', 'catalog', 'storage', 'pools', 'networks', 'config', 'console'} <= set(features)
    # LW Dec 2026 - phase 3a and 3b, each with the routes it needs listed in the gate
    assert {'migrate', 'maintenance', 'updates', 'backups', 'nodeShell', 'syslog'} <= set(features)
    assert {'projects', 'healing', 'balancer', 'spice'} <= set(features)
    # LW Dec 2026 - phase 4a: Move Disk of a guest's root disk
    assert features['moveDisk'] == ['vms.move_disk_api']
    # phase 4b: the administration and the parity views
    assert set(PHASE4B_FLAGS) <= set(features)
    assert {f: sorted(features[f]) for f in PHASE4B_FLAGS} == {f: sorted(v) for f, v in PHASE4B_FLAGS.items()}
    # and 4c: the System tab of a member
    assert {f: sorted(features.get(f, [])) for f in PHASE4C_FLAGS} == {f: sorted(v) for f, v in PHASE4C_FLAGS.items()}
    assert not _problems(features, _gate(), routes)


def test_a_feature_with_a_route_the_gate_refuses_fails_the_check(features, routes):
    """Counterproof: the check sees a feature the gate does not serve, and a route that is no route."""
    planted = dict(features, plantedFlag=['clusters.get_predictive_analysis'], typo=['vms.create_vm_apii'])
    bad = _problems(planted, _gate(), routes)
    assert ('plantedFlag', 'clusters.get_predictive_analysis', 'refused by the gate') in bad
    assert ('typo', 'vms.create_vm_apii', 'no route of the app') in bad
    # and a route of the wizard the gate stops listing
    gate = _gate() - {'incus_catalog.pull_catalog_image'}
    assert ('catalog', 'incus_catalog.pull_catalog_image', 'refused by the gate') in _problems(features, gate, routes)
    # and one of 3b: the graphical console without its socket
    gate = _gate() - {'__flask_sock.incus_spice_channel'}
    assert ('spice', '__flask_sock.incus_spice_channel', 'refused by the gate') in _problems(features, gate, routes)
    # and the one of 4a, Move Disk without its route
    gate = _gate() - {'vms.move_disk_api'}
    assert ('moveDisk', 'vms.move_disk_api', 'refused by the gate') in _problems(features, gate, routes)
    # and those of 4b, each with one of its routes the gate stops listing
    for flag, ep in (('profiles', 'incus_profiles.update_profile'), ('projectAdmin', 'incus_projects.set_project_limits'),
                     ('drift', 'drift.set_policy'), ('hardware', 'incus_cluster.member_hardware')):
        assert (flag, ep, 'refused by the gate') in _problems(features, _gate() - {ep}, routes)
    # and of 4c, the System tab without the change of the timezone
    ep = 'nodes.update_node_time_api'
    assert ('nodeSystem', ep, 'refused by the gate') in _problems(features, _gate() - {ep}, routes)


def test_every_incus_can_of_the_ui_asks_a_feature_that_is_listed(features):
    asked = {}
    for name in sorted(os.listdir(SRC)):
        if not name.endswith('.js') or name == 'translations.js':
            continue
        text = _read('web', 'src', name)
        for m in re.finditer(r"incusCan\([^,()]+(?:\([^()]*\))?,\s*'([A-Za-z]+)'\)", text):
            asked.setdefault(m.group(1), set()).add(name)
    # LW Dec 2026 - the flags the views of incus_admin.js INCUS_VIEWS name, which incusViewShown asks with incusCan
    admin = _read('web', 'src', 'incus_admin.js')
    views = admin[admin.index('        const INCUS_VIEWS = {'):admin.index('        function incusViewShown(')]
    for m in re.finditer(r"\[([^\[\]]*)\]", views):
        for flag in re.findall(r"'([A-Za-z]+)'", m.group(1)):
            asked.setdefault(flag, set()).add('incus_admin.js INCUS_VIEWS')
    assert {'create', 'catalog', 'iso', 'storage', 'pools', 'networks'} <= set(asked), asked
    assert {'projects', 'healing', 'balancer', 'spice', 'moveDisk'} <= set(asked), asked
    # and of 4b; migrationHistory is listed for its route, no view asks it yet
    assert set(PHASE4B_FLAGS) - {'migrationHistory'} <= set(asked), asked
    # and of 4c
    assert set(PHASE4C_FLAGS) <= set(asked), asked
    assert not set(asked) - set(features), {k: sorted(v) for k, v in asked.items() if k not in features}


def test_only_an_incus_cluster_has_the_features_and_it_creates_guests(features):
    names = sorted(features)
    out = _node(_helpers() + '\nconst kinds = [undefined, null, {}, {cluster_type: "proxmox"}, {cluster_type: "xcpng"}, '
                '{cluster_type: "esxi"}, {cluster_type: "incus"}, {cluster_type: "somethingnew"}];\n'
                'const names = ' + json.dumps(names + ['nosuchfeature']) + ';\n'
                'process.stdout.write(JSON.stringify(kinds.map(c => [names.filter(n => incusCan(c, n)), clusterCreatesGuests(c), '
                'clusterHasTools(c)])));')
    assert out == [[[], False, False], [[], False, False], [[], True, True], [[], True, True], [[], True, True],
                   [[], True, True], [names, True, False], [[], False, False]]


def test_the_flags_follow_the_house_rules():
    src = _read('web', 'src', 'constants.js')
    block = src[src.index('const INCUS_FEATURES = {'):src.index('const clusterHasTools')]
    assert DASHES[0] not in block and DASHES[1] not in block
    assert 'LW Dec 2026' in src[src.index('const clusterKindLabel'):src.index('const INCUS_FEATURES = {')]
