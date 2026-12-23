"""What ocfs2_files renders and what the shipped node scripts read are one format.

The Python side and the bash side each have their own tests, against texts each side wrote
by hand. Here the scripts get the files ocfs2_files renders, through a real bash:

  * every key a script's key list (domain_key, store_key, reclaim_key) knows is one the
    renderer writes, and none more: domain.conf in FORMAT 2 (one state, and the files of a
    change of regions or of nodes, with both hashes), <storeid>.conf in FORMAT 2 with an
    offline hold (fsck and slots), the plain <storeid>.conf and the reclaim file
  * each script that reads one of them takes it whole, value for value, and its format
    check passes it
  * the same text with one key renamed or written twice is refused, and so is one whose
    REGION_UUIDS lost an entry or whose hold lost its id
  * run as a whole, on a made-up node, the mount unit, the gate, the SAN unit, the fsck
    script and the trim act on the rendered files, and stop on a renamed key

MK Dec 2026
"""
import os
import re
import subprocess

import pytest

from _ocfs2_node import CLUSTER, DATA, DATA_UUID, PORTALS, TARGET, stub
from _ocfs2_scripts import DATASTORE_ROW, DOMAIN_ROW, PKG, STOREID, ScriptNode
from pegaprox.core import ocfs2_files as F

MP = f'/mnt/pve/{STOREID}'
SINCE = 1764547200
TARGETS = [(TARGET, f'{PORTALS[0]}:3260'), (TARGET, f'{PORTALS[1]}:3260')]
HELD = ['libc6', 'libglib2.0-0t64']
# the datastore LUN becomes the fourth region
GROWN = dict(DOMAIN_ROW, regions=DOMAIN_ROW['regions'] + [
    {'wwid': DATA, 'uuid': DATA_UUID, 'role': 'datastore', 'position': len(DOMAIN_ROW['regions']) + 1}])
# node3 leaves
SHRUNK = F.with_nodes(DOMAIN_ROW, DOMAIN_ROW['nodes'][:2])


def _domain_conf(**kw):
    return F.domain_files(DOMAIN_ROW, TARGETS, held=HELD, fmt=2, **kw)[F.DOMAIN_CONF]


def _store_conf(offline=None):
    files, _line = F.datastore_files(CLUSTER, DATASTORE_ROW, offline=offline)
    return files[F.datastore_conf_path(STOREID)]


def _hold(reason='fsck', mode='check', node='node1', remount=True, reenable=(STOREID,)):
    return {'reason': reason, 'id': '0123456789abcdef', 'since': SINCE, 'mode': mode, 'node': node,
            'remount': remount, 'reenable': list(reenable)}


DOMAIN = {
    'one state': _domain_conf(),
    'regions change': _domain_conf(transition_to=GROWN),
    'nodes change': _domain_conf(transition_to=SHRUNK),
}
STORE = {
    'fsck hold': _store_conf(_hold(mode='repair', node='node2', reenable=(STOREID, 'isos'))),
    'slots hold': _store_conf(_hold(reason='slots', remount=False, reenable=())),
    'no hold': _store_conf(),
}
RECLAIM = {
    'some off': F.reclaim_conf([{'storeid': STOREID, 'space_reclaim': 'off'},
                                {'storeid': 'other', 'space_reclaim': 'daily'},
                                {'storeid': 'alpha', 'space_reclaim': 'off'}]),
    'none off': F.reclaim_conf([{'storeid': STOREID}]),
}
# the key list of each file and the format check that goes with it, where a script has one
KINDS = {'domain': ('domain_key', 'domain_format', DOMAIN), 'store': ('store_key', 'store_format', STORE),
         'reclaim': ('reclaim_key', None, RECLAIM)}
# the texts that carry every key of their kind
FULL = {'domain': DOMAIN['regions change'], 'store': STORE['fsck hold'], 'reclaim': RECLAIM['some off']}


def _script(name):
    with open(os.path.join(PKG, name)) as fh:
        return fh.read()


def _function(text, name):
    m = re.search(rf'^{name}\(\) \{{\n.*?^\}}\n', text, re.M | re.S)
    return m.group(0) if m else None


def _readers(kind):
    """The shipped scripts that have the key list of `kind`."""
    spec = KINDS[kind][0]
    return sorted(src for src, _path, mode in F.BUNDLE_FILES if mode == 0o755 and _function(_script(src), spec))


READERS = [(kind, script) for kind in KINDS for script in _readers(kind)]
# the readers with a format check of their own (ocfs2-fsck checks its hold in place)
CHECKED = {kind: [s for k, s in READERS if k == kind and _function(_script(s), KINDS[kind][1])]
           for kind in ('domain', 'store')}


def _known(script, spec):
    """The keys the case of `spec` in `script` names."""
    body = _function(_script(script), spec)
    keys = set()
    for label in re.findall(r'^\s+([A-Z][A-Z0-9_|]*)\)', body, re.M):
        keys.update(label.split('|'))
    return keys


def _keys(text):
    return [ln.split('=', 1)[0] for ln in text.splitlines() if ln and not ln.startswith('#')]


def _values(text):
    return dict(ln.split('=', 1) for ln in text.splitlines() if ln and not ln.startswith('#'))


def _parser(script, kind):
    """The reading part of `script`, cut out of the shipped file: its patterns, the key list,
    _fits and read_conf, and the format check when it has one. It prints what it read."""
    spec, check, _texts = KINDS[kind]
    text = _script(script)
    parts = re.findall(r'^[A-Z][A-Z0-9_]*_RX=.*\n', text, re.M)
    for name in (spec, '_fits', 'read_conf'):
        assert _function(text, name), f'{script} has no {name}'
        parts.append(_function(text, name))
    run = f'read_conf "$1" {spec}'
    if check and _function(text, check):
        parts.append(_function(text, check))
        run += f' && {check} "$1"'
    return ('set -euo pipefail\nexport LC_ALL=C\nROOT=\ndeclare -A C=()\nCONF_ERR=\n' + ''.join(parts) +
            f'if {run}; then\n'
            '    for k in "${!C[@]}"; do printf "%s=%s\\n" "$k" "${C[$k]}"; done\n'
            'else\n'
            '    printf "%s\\n" "$CONF_ERR"\n'
            '    exit 1\n'
            'fi\n')


def _read(tmp_path, script, kind, text):
    f = tmp_path / 'file.conf'
    f.write_text(text)
    out = subprocess.run(['bash', '-c', _parser(script, kind), 'reader', str(f)], capture_output=True, text=True,
                         env={'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'LANG': 'C'}, timeout=30)
    assert out.stderr == '', out.stderr
    return out


def _renamed(key):
    return key[:-1]


def test_the_scripts_that_read_each_file_are_the_ones_expected():
    assert _readers('domain') == ['ocfs2-fsck', 'ocfs2-gate', 'ocfs2-mount', 'ocfs2-san']
    assert _readers('store') == ['ocfs2-fsck', 'ocfs2-gate', 'ocfs2-mount', 'ocfs2-trim']
    assert _readers('reclaim') == ['ocfs2-trim']
    assert CHECKED == {'domain': ['ocfs2-gate', 'ocfs2-mount', 'ocfs2-san'],
                       'store': ['ocfs2-gate', 'ocfs2-mount', 'ocfs2-trim']}


@pytest.mark.parametrize('kind, script', READERS)
def test_every_key_a_script_knows_is_one_pegaprox_renders(kind, script):
    rendered = set().union(*(_keys(t) for t in KINDS[kind][2].values()))
    assert _known(script, KINDS[kind][0]) == rendered
    # one text of each kind carries all of them, in FORMAT 2 where the kind has one
    assert set(_keys(FULL[kind])) == rendered
    assert _values(FULL[kind])['FORMAT'] == ('1' if kind == 'reclaim' else '2')


@pytest.mark.parametrize('kind, script', READERS)
def test_each_reader_takes_the_rendered_files_value_for_value(tmp_path, kind, script):
    for label, text in KINDS[kind][2].items():
        out = _read(tmp_path, script, kind, text)
        assert out.returncode == 0, (label, out.stdout)
        assert _values(out.stdout) == _values(text), label


@pytest.mark.parametrize('kind, script', READERS)
def test_a_renamed_key_is_refused(tmp_path, kind, script):
    text = FULL[kind]
    known = _known(script, KINDS[kind][0])
    for key in _keys(text):
        other = _renamed(key)
        assert other not in known
        out = _read(tmp_path, script, kind, text.replace(f'\n{key}=', f'\n{other}=', 1))
        assert out.returncode == 1, key
        assert f'has the key {other}, which this version does not know' in out.stdout, (key, out.stdout)


@pytest.mark.parametrize('kind, script', READERS)
def test_a_key_written_twice_is_refused(tmp_path, kind, script):
    text = FULL[kind]
    for key, value in _values(text).items():
        out = _read(tmp_path, script, kind, text + f'{key}={value}\n')
        assert out.returncode == 1 and f'has {key} twice' in out.stdout, (key, out.stdout)


@pytest.mark.parametrize('script', CHECKED['domain'])
def test_a_region_uuid_short_is_refused_by_the_format_check(tmp_path, script):
    text = DOMAIN['regions change']
    uuids = _values(text)['REGION_UUIDS']
    short = text.replace(f'REGION_UUIDS={uuids}', 'REGION_UUIDS=' + uuids.rsplit(',', 1)[0])
    out = _read(tmp_path, script, 'domain', short)
    assert out.returncode == 1 and 'names 4 region LUNs and 3 region UUIDs' in out.stdout, out.stdout


@pytest.mark.parametrize('script', CHECKED['store'])
def test_a_hold_without_its_id_is_refused_by_the_format_check(tmp_path, script):
    text = STORE['fsck hold']
    out = _read(tmp_path, script, 'store', re.sub(r'^OFFLINE_ID=.*\n', '', text, flags=re.M))
    assert out.returncode == 1 and 'without its reason, id or start' in out.stdout, out.stdout


# ---------------------------------------------------------------------------
# the scripts as a whole on a made-up node
# ---------------------------------------------------------------------------

@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    n.set_mounts([('/etc/pve', 'fuse')])
    return n


def _put(node, domain=None, store=None):
    if domain is not None:
        node.f(F.DOMAIN_CONF.lstrip('/'), domain)
    if store is not None:
        node.f(F.datastore_conf_path(STOREID).lstrip('/'), store)


@pytest.mark.parametrize('label', sorted(DOMAIN))
def test_the_mount_unit_mounts_with_the_rendered_files(node, label):
    # the node still runs the state before the change; either state is fine during one
    _put(node, DOMAIN[label], STORE['no hold'])
    out = node.run_file('ocfs2-mount', 'start', STOREID, wait=2)
    assert out.returncode == 0, out.stdout
    assert (MP, 'ocfs2') in node.mounts()


def test_the_mount_unit_stops_on_a_renamed_key(node):
    _put(node, DOMAIN['regions change'].replace('\nREGION_UUIDS=', '\nREGION_UUID='), STORE['no hold'])
    out = node.run_file('ocfs2-mount', 'start', STOREID, wait=2)
    assert out.returncode == 1 and 'has the key REGION_UUID, which this version does not know' in out.stdout
    assert node.called('mount') == []


def test_the_mount_unit_leaves_a_rendered_hold_offline(node):
    _put(node, DOMAIN['one state'], STORE['fsck hold'])
    out = node.run_file('ocfs2-mount', 'start', STOREID, wait=2)
    assert out.returncode == 3 and f'{STOREID} is offline for fsck since 2025-12-01' in out.stdout, out.stdout
    _put(node, store=STORE['fsck hold'].replace('\nOFFLINE_ID=', '\nOFFLINE_I='))
    out = node.run_file('ocfs2-mount', 'start', STOREID, wait=2)
    assert out.returncode == 1 and 'has the key OFFLINE_I' in out.stdout
    assert node.called('mount') == []


def test_the_gate_takes_a_rendered_hold_for_offline_on_purpose(node):
    _put(node, DOMAIN['nodes change'], STORE['slots hold'])
    node.set_unit(f'pegaprox-ocfs2@{STOREID}.service', 'enabled', 'failed')
    out = node.run_file('ocfs2-gate', wait=2)
    assert out.returncode == 0, out.stdout
    assert f'{STOREID} is offline for slots on purpose, not missing' in out.stdout
    assert node.called('ha-manager') == []
    _put(node, store=STORE['slots hold'].replace('\nREENABLE=', '\nREENABL='))
    out = node.run_file('ocfs2-gate', wait=2)
    assert out.returncode == 1 and f'not mounted: {STOREID}' in out.stdout and 'has the key REENABL' in out.stdout


@pytest.mark.parametrize('label, state, luns', [('one state', None, 3), ('regions change', None, 3),
                                                ('regions change', GROWN, 4), ('nodes change', None, 3)])
def test_the_san_unit_waits_for_the_rendered_region_luns(node, label, state, luns):
    # during a change only the LUNs whose region the node's cluster.conf names count: the
    # added one before the node has the new cluster.conf is not waited for, after it is
    if state is not None:
        node.f(F.CLUSTER_CONF.lstrip('/'), F.domain_files(state)[F.CLUSTER_CONF])
    _put(node, DOMAIN[label])
    out = node.run_file('ocfs2-san', wait=2)
    assert out.returncode == 0 and f'all {luns} region LUNs' in out.stdout, out.stdout
    _put(node, DOMAIN[label].replace('\nCONFIGFS_SHA256=', '\nCONFIGFS_SHA25='))
    out = node.run_file('ocfs2-san', wait=2)
    assert out.returncode == 1 and 'has the key CONFIGFS_SHA25' in out.stdout


def test_the_fsck_script_checks_under_a_rendered_hold(node):
    node.f('proc/self/mountinfo', '25 1 252:2 / / rw - ext4 /dev/mapper/pve-root rw\n')
    with open(os.path.join(node.state, 'fnodes'), 'w') as fh:
        fh.write('Not mounted')
    _put(node, DOMAIN['one state'], _store_conf(_hold()))
    out = node.run_file('ocfs2-fsck', STOREID)
    assert out.returncode == 0, out.stdout
    assert node.called('fsck.ocfs2') == [f'-f -n {F.device_path(DATA)}']
    _put(node, store=_store_conf(_hold()).replace('\nFSCK_NODE=', '\nFSCK_NOD='))
    out = node.run_file('ocfs2-fsck', STOREID)
    assert out.returncode == 2 and 'has the key FSCK_NOD' in out.stdout
    assert len(node.called('fsck.ocfs2')) == 1


def test_the_trim_leaves_out_what_the_rendered_reclaim_file_switches_off(node):
    node.set_mounts([('/etc/pve', 'fuse'), (MP, 'ocfs2', node.devnum(DATA))])
    stub(node.bin, 'date', f'echo {SINCE}\n')
    node.f(F.RECLAIM_CONF.lstrip('/'), RECLAIM['some off'])
    out = node.run_file('ocfs2-trim')
    assert out.returncode == 0 and f'{STOREID}: off' in out.stdout, out.stdout
    assert node.called('fstrim') == []
    node.f(F.RECLAIM_CONF.lstrip('/'), RECLAIM['none off'])
    out = node.run_file('ocfs2-trim')
    assert out.returncode == 0 and f'{STOREID}: trimmed' in out.stdout, out.stdout
    node.f(F.RECLAIM_CONF.lstrip('/'), RECLAIM['some off'].replace('\nOFF=', '\nOF='))
    out = node.run_file('ocfs2-trim')
    assert out.returncode == 1 and 'nothing is trimmed' in out.stdout and 'has the key OF,' in out.stdout
