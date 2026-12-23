"""The multipath status gives each map its own paths and nothing a node answers goes back
into a command.

The paths of a map were collected with `multipathd show paths ... | grep "^<name>"`, so from
the 27th LUN on mpatha also took the paths of mpathaa and mpathab, and an alias db those of
db2: a map with every path gone still read as healthy. The map name went into that command
and into an lsblk unquoted. Now one probe per node lists maps, paths and dm sizes, and the
paths are matched to their map by the whole first field in Python.

Also here: the WWID of each map with its /dev/disk/by-id name, the maps of all nodes by WWID
(the names differ per node), a probe answer that is not whole being an error and never a
status, the probe itself run through a real bash against a made-up /etc, and the deep storage
rescan counting maps that are named by WWID and resizing each map once, the lone "ok" of an
empty list none.

MK Nov 2026
"""
import os
import stat
import subprocess
import textwrap
import threading

import pytest

from pegaprox.api import datacenter as dc
from _multipath_node import BASE, CID, FakeNode, cluster, letters

WWID = '36589cfc000000{:010x}'


def _san(names, failed=()):
    """maps, paths and sizes of a node with one LUN per name, two paths each; the names in
    `failed` have their second path gone"""
    maps, paths, sizes = [], [], []
    for i, name in enumerate(names):
        nr = 1 if name in failed else 2
        maps.append(f'{name} {WWID.format(i)} dm-{i} {nr}')
        paths.append(f'{name} sd{name}1 active ready TrueNAS,iSCSI Disk,0123')
        paths.append(f'{name} sd{name}2 {"failed faulty" if name in failed else "active ready"} TrueNAS,iSCSI Disk,0123')
        sizes.append(f'dm-{i} {(i + 1) * 2097152}')
    return maps, paths, sizes


@pytest.fixture
def admin(api, seed):
    return api.as_user(seed.user('root', role='admin'))


def _status(admin):
    r = admin.get(f'{BASE}/datacenter/multipath/status')
    assert r.status_code == 200, r.get_data(as_text=True)[:400]
    return r.get_json()


def test_28_maps_each_get_their_own_paths_only(api, admin):
    names = [f'mpath{s}' for s in letters(28)]
    assert names[0] == 'mpatha' and names[26:] == ['mpathaa', 'mpathab']
    maps, paths, sizes = _san(names, failed=('mpathaa',))
    node = FakeNode(maps=maps, paths=paths, sizes=sizes)
    cluster(api, {'pve1': node})

    got = _status(admin)['nodes']['pve1']
    assert got['state'] == 'ok' and got['error'] is None
    devs = {d['name']: d for d in got['devices']}
    assert len(devs) == 28
    for name in names:
        assert [p['device'] for p in devs[name]['paths']] == [f'sd{name}1', f'sd{name}2'], name
        assert devs[name]['total_paths'] == 2
    # mpatha is no longer healthy on the strength of mpathaa's paths, nor mpathaa on its own
    assert devs['mpatha']['status'] == 'healthy'
    assert devs['mpathaa']['status'] == 'degraded'
    assert [p['dm_state'] for p in devs['mpathaa']['paths']] == ['active', 'failed']
    assert got['paths_total'] == 56 and got['paths_failed'] == 1 and got['paths_active'] == 55
    assert devs['mpathab']['size_bytes'] == 28 * 2097152 * 512


def test_an_alias_does_not_take_the_paths_of_a_longer_one(api, admin):
    maps, paths, sizes = _san(['db', 'db2', 'db20'], failed=('db',))
    node = FakeNode(maps=maps, paths=paths, sizes=sizes)
    cluster(api, {'pve1': node})

    devs = {d['name']: d for d in _status(admin)['nodes']['pve1']['devices']}
    assert [p['device'] for p in devs['db']['paths']] == ['sddb1', 'sddb2']
    assert [p['device'] for p in devs['db2']['paths']] == ['sddb21', 'sddb22']
    assert devs['db']['status'] == 'degraded' and devs['db2']['status'] == 'healthy'


def test_what_a_node_answers_never_goes_into_a_command(api, admin):
    evil = 'mp$(touch${IFS}/tmp/pp-pwned);reboot'
    node = FakeNode(maps=[f'{evil} 3600a`id` dm-0 2'],
                    paths=[f'{evil} sdq active ready X', f'{evil} sdr active ready X'],
                    sizes=['dm-0 2048'])
    cluster(api, {'pve1': node})

    dev = _status(admin)['nodes']['pve1']['devices'][0]
    assert dev['name'] == evil and len(dev['paths']) == 2
    # a WWID that is no file name gets no by-id path
    assert dev['by_id'] is None
    probe = dc._MP_STATE_PROBE + dc._MP_MAPS_PROBE + "echo '#end'\n"
    assert node.cmds[0] == 'id -u' and node.scripts() == [probe]
    assert not [c for c in node.cmds if 'touch' in c or 'reboot' in c or '`id`' in c]


def test_the_wwid_correlates_maps_whose_names_differ_per_node(api, admin):
    lun_a, lun_b = WWID.format(1), WWID.format(2)
    pve1 = FakeNode(maps=[f'mpatha {lun_a} dm-0 2', f'mpathb {lun_b} dm-1 2'],
                    paths=['mpatha sda active ready X', 'mpatha sdb active ready X',
                           'mpathb sdc active ready X', 'mpathb sdd active ready X'],
                    sizes=['dm-0 2048', 'dm-1 4096'])
    # pve2 found the LUNs the other way round
    pve2 = FakeNode(maps=[f'mpatha {lun_b} dm-3 2', f'mpathb {lun_a} dm-4 1'],
                    paths=['mpatha sde active ready X', 'mpatha sdf active ready X',
                           'mpathb sdg active ready X', 'mpathb sdh failed faulty X'],
                    sizes=['dm-3 4096', 'dm-4 2048'])
    cluster(api, {'pve1': pve1, 'pve2': pve2})

    body = _status(admin)
    dev = body['nodes']['pve1']['devices'][0]
    assert dev['wwid'] == lun_a and dev['by_id'] == f'/dev/disk/by-id/dm-uuid-mpath-{lun_a}'
    a = body['luns'][lun_a]
    assert a['nodes']['pve1']['name'] == 'mpatha' and a['nodes']['pve2']['name'] == 'mpathb'
    assert a['nodes']['pve2']['status'] == 'degraded'
    assert a['names_differ'] is True and a['sizes_differ'] is False and a['size_bytes'] == 2048 * 512
    assert body['name_conflicts'] == ['mpatha', 'mpathb']
    assert body['summary']['luns'] == 2


@pytest.mark.parametrize('answer,why', [
    ('uid=0\nbin=1\npkg=install ok installed\nactive=active\nconf=1\npvefs=1\npvecfg=0\n', 'ended early'),
    ('uid=0\nbin=1\nactive=active\nconf=1\npvefs=1\npvecfg=0\n#end\n', 'misses pkg'),
    ('uid=1000\nbin=1\npkg=\nactive=active\nconf=1\npvefs=1\npvecfg=0\n#end\n', 'not as root'),
    ('', 'ended early'),
])
def test_an_answer_that_is_not_whole_is_an_error_not_a_status(answer, why):
    class Shell:
        def run(self, script, data=None, timeout=None, limit=None):
            return 0, answer, ''
    with pytest.raises(dc._MpNodeError) as e:
        dc._mp_probe(Shell(), 'pve1', maps=True)
    assert e.value.code == 'probe_unreadable' and why in str(e.value)


def test_a_map_list_multipathd_did_not_finish_is_an_error(api, admin):
    maps, paths, sizes = _san(['mpatha'])
    cluster(api, {'pve1': FakeNode(maps=maps, paths=paths, sizes=sizes, maps_rc=1)})
    got = _status(admin)['nodes']['pve1']
    assert got['state'] == 'error' and 'did not list its maps' in got['error']
    assert got['devices'] == []


def test_a_line_that_cannot_be_read_makes_the_node_an_error(api, admin):
    maps, paths, sizes = _san(['mpatha'])
    cluster(api, {'pve1': FakeNode(maps=maps + ['timeout receiving packet'], paths=paths, sizes=sizes)})
    body = _status(admin)
    got = body['nodes']['pve1']
    assert got['state'] == 'error' and 'could not be read' in got['error']
    # the maps it could read are not counted as healthy next to the one it could not
    assert got['devices'] == [] and body['summary']['healthy_devices'] == 0


# --- multipathd with nothing to list -----------------------------------------------------------

def test_a_node_running_multipathd_without_maps_is_read_with_no_devices(api, admin):
    # multipathd answers both lists with the one line "ok", as FakeNode does
    node = FakeNode(maps=(), paths=())
    assert '#maps\nok\n' in node.probe("echo '#end' #maps", 0)
    cluster(api, {'pve1': node})
    body = _status(admin)
    got = body['nodes']['pve1']
    assert got['state'] == 'ok' and got['error'] is None and 'code' not in got
    assert got['running'] is True and got['devices'] == []
    assert got['paths_total'] == 0
    assert body['summary']['nodes_error'] == 0 and body['summary']['nodes_with_multipath'] == 1


def test_a_map_whose_paths_are_all_gone_is_read_as_failed(api, admin):
    # queue_if_no_path keeps the map when its last path goes: multipathd lists no path at all
    cluster(api, {'pve1': FakeNode(maps=[f'mpatha {WWID.format(0)} dm-0 0'], paths=(),
                                   sizes=['dm-0 2048'])})
    got = _status(admin)['nodes']['pve1']
    assert got['state'] == 'ok', got['error']
    assert [(d['name'], d['total_paths'], d['status']) for d in got['devices']] == [('mpatha', 0, 'failed')]


def test_ok_among_real_lines_is_still_a_line_that_cannot_be_read():
    maps, paths, sizes = _san(['mpatha'])
    sections = {'maps': {'lines': maps + ['ok'], 'rc': '0'}, 'paths': {'lines': paths, 'rc': '0'},
                'sizes': {'lines': sizes, 'rc': None}}
    devices, _totals, problem = dc._mp_devices(sections)
    assert devices and problem == '1 line(s) of the multipathd answer could not be read'


def test_a_checker_state_of_two_words_stays_one(api, admin):
    cluster(api, {'pve1': FakeNode(maps=[f'mpatha {WWID.format(0)} dm-0 1'],
                                   paths=['mpatha sda active ready TrueNAS,iSCSI Disk,0123',
                                          'mpatha sdb failed i/o timeout TrueNAS,iSCSI Disk,0123'],
                                   sizes=['dm-0 2048'])})
    paths = _status(admin)['nodes']['pve1']['devices'][0]['paths']
    assert [p['path_state'] for p in paths] == ['ready', 'i/o timeout']
    assert paths[1]['host'] == 'TrueNAS,iSCSI'


# --- the probe through a real shell --------------------------------------------------------

def _stub(bindir, name, body):
    path = bindir / name
    path.write_text('#!/bin/sh\n' + textwrap.dedent(body))
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


def _run_probe(tmp_path, pve_header=True, pvefs=True, maps=True, extra=()):
    root = tmp_path / 'root'
    (root / 'etc/multipath/conf.d').mkdir(parents=True)
    for name in extra:
        (root / 'etc/multipath/conf.d' / name).write_text('# mine too\n')
    (root / 'etc/pve').mkdir(parents=True)
    (root / 'etc/multipath.conf').write_text('defaults {}\n')
    if pve_header:
        (root / 'etc/multipath/conf.d/pve-wwids.conf').write_text(
            '# Managed by Proxmox VE.\nblacklist { wwid .* }\n')
    (root / 'etc/multipath/conf.d/local.conf').write_text('# mine\n')
    (root / 'sys/block/dm-0').mkdir(parents=True)
    (root / 'sys/block/dm-0/size').write_text('2097152\n')
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    _stub(bindir, 'id', 'echo 0\n')
    _stub(bindir, 'multipathd', '''\
        case "$*" in
          *"show maps"*) echo "mpatha 36589cfc0000001 dm-0 2"; echo "mpathaa 36589cfc0000002 dm-1 1" ;;
          *"show paths"*) echo "mpatha sda active ready TrueNAS,iSCSI Disk,0123"
                          echo "mpatha sdb active ready TrueNAS,iSCSI Disk,0123"
                          echo "mpathaa sdc active ready TrueNAS,iSCSI Disk,0123"
                          printf "mpathaa sdd failed faulty X" ;;
        esac
    ''')
    _stub(bindir, 'dpkg-query', 'printf "install ok installed"\n')
    _stub(bindir, 'systemctl', 'echo active\n')
    _stub(bindir, 'mountpoint', f'exit {0 if pvefs else 1}\n')
    script = dc._MP_STATE_PROBE + (dc._MP_MAPS_PROBE if maps else '') + "echo '#end'\n"
    script = script.replace('/etc/', f'{root}/etc/').replace('/sys/block/', f'{root}/sys/block/')
    env = dict(os.environ, PATH=f'{bindir}:{os.environ.get("PATH", "/usr/bin:/bin")}')
    out = subprocess.run(['bash', '-c', script], capture_output=True, text=True, env=env, timeout=30)
    assert out.returncode == 0, out.stderr
    return dc._mp_parse(out.stdout)


def test_the_probe_runs_in_a_real_shell_and_finds_what_proxmox_ve_manages(tmp_path):
    fields, sections = _run_probe(tmp_path)
    state = dc._mp_state(fields)
    assert state['package_installed'] and state['running'] and state['config_exists']
    assert sorted(state['conf_d']) == ['local.conf', 'pve-wwids.conf']
    assert state['managed_by_pve'] is True
    devices, totals, problem = dc._mp_devices(sections)
    assert problem is None
    devs = {d['name']: d for d in devices}
    assert [p['device'] for p in devs['mpatha']['paths']] == ['sda', 'sdb']
    # the last path line came without a newline and still is a line of its own
    assert [p['device'] for p in devs['mpathaa']['paths']] == ['sdc', 'sdd']
    assert devs['mpatha']['size_bytes'] == 2097152 * 512 and devs['mpathaa']['size_bytes'] == 0


def test_without_the_header_proxmox_ve_does_not_manage_and_without_etc_pve_nobody_can_tell(tmp_path):
    fields, _s = _run_probe(tmp_path / 'a', pve_header=False)
    assert dc._mp_state(fields)['managed_by_pve'] is False
    fields, _s = _run_probe(tmp_path / 'b', pve_header=False, pvefs=False)
    assert dc._mp_state(fields)['managed_by_pve'] is None
    # the header alone says it, mounted or not
    fields, _s = _run_probe(tmp_path / 'c', pve_header=True, pvefs=False)
    assert dc._mp_state(fields)['managed_by_pve'] is True


def test_a_newline_in_a_conf_d_file_name_hides_no_file_behind_it(tmp_path):
    # sorts before pve-wwids.conf; printed as it is, its '#end' line ended the answer there
    fields, _s = _run_probe(tmp_path, maps=False, extra=['a\n#end\nx.conf'])
    state = dc._mp_state(fields)
    assert state['managed_by_pve'] is True
    assert sorted(state['conf_d']) == ['?', 'local.conf', 'pve-wwids.conf']


def test_a_proxmox_ve_file_past_the_listed_ones_still_counts():
    fields = {'uid': '0', 'bin': '1', 'pkg': 'install ok installed', 'active': 'active', 'conf': '0',
              'pvefs': '1', 'pvecfg': '0',
              'confd': [f'0 local{i:03d}.conf' for i in range(300)] + ['1 pve-wwids.conf']}
    state = dc._mp_state(fields)
    assert state['managed_by_pve'] is True and len(state['conf_d']) == 256


def test_a_big_san_is_read_whole(api, admin):
    from pegaprox.core import qnetd
    names = [f'mpath{s}' for s in letters(1200)]
    maps, paths, sizes = [], [], []
    for i, name in enumerate(names):
        maps.append(f'{name} 3600a098038303053453f4a{i:09x} dm-{i} 4')
        paths += [f'{name} sd{name}{k} active ready NETAPP,LUN C-Mode,9800' for k in range(4)]
        sizes.append(f'dm-{i} 2147483648')
    node = FakeNode(maps=maps, paths=paths, sizes=sizes)
    # past what NodeShell keeps of an answer unless told otherwise
    assert len(node.probe("echo '#end' #maps", 0)) > qnetd.NODE_OUT_MAX
    cluster(api, {'pve1': node})
    got = _status(admin)['nodes']['pve1']
    assert got['state'] == 'ok', got['error']
    assert len(got['devices']) == 1200 and got['paths_total'] == 4800


# --- the deep storage rescan -----------------------------------------------------------------

class _RescanClient:
    # by default maps named by WWID and by alias: none of them says "mpath"
    def __init__(self, maps=b'36589cfc000000aaa\n36589cfc000000bbb\n36589cfc000000ccc\n'):
        self.cmds, self.maps = [], maps

    def connect(self, **kw):
        pass

    def exec_command(self, cmd, timeout=None):
        from _multipath_node import _Chan, _File
        self.cmds.append(cmd)
        out = b''
        if 'show maps raw format "%w"' in cmd:
            out = self.maps
        chan = _Chan(0)
        return _File(chan=chan), _File(out, chan), _File(b'', chan)

    def close(self):
        pass


def _deep_rescan(api, admin, monkeypatch, client):
    """The actions the deep storage rescan reports for its one node."""
    import types
    import pegaprox.utils.ssh_security as sshsec
    from pegaprox import globals as _g
    monkeypatch.setattr(sshsec, 'secure_ssh_client', lambda pk, **k: client)
    monkeypatch.setattr(sshsec, 'persist_host_keys', lambda c: None)
    monkeypatch.setattr(_g, '_ssh_semaphore', threading.BoundedSemaphore(4))
    m = api.make_fake_manager(CID)
    m.is_connected = True
    m.host, m.api_port = '192.0.2.10', 8006
    m.config = types.SimpleNamespace(name=CID, ssh_user='', ssh_port=22, ssh_key='')
    m.member_node_ip.return_value = '10.0.0.1'

    def get(url, **k):
        if url.endswith('/storage/lun1'):
            return types.SimpleNamespace(status_code=200, json=lambda: {'data': {'type': 'iscsi'}})
        if url.endswith('/nodes'):
            return types.SimpleNamespace(status_code=200, json=lambda: {'data': [{'node': 'pve1', 'status': 'online'}]})
        return types.SimpleNamespace(status_code=200, json=lambda: {'data': {}})
    m._create_session.return_value.get.side_effect = get
    m._create_session.return_value.post.return_value = types.SimpleNamespace(status_code=200, text='')
    api.set_manager(CID, m)
    import pegaprox.api.storage as storage_api
    monkeypatch.setattr(storage_api, 'ssh_blocked_for', lambda mgr: None)
    monkeypatch.setattr(storage_api, 'ssh_password_to', lambda mgr, host, node=None: None)

    r = admin.post(f'{BASE}/datacenter/storage/lun1/rescan', json={'deep_scan': True})
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    return {a['action']: a for a in r.get_json()['results'][0]['actions']}


def test_the_deep_rescan_counts_maps_named_by_wwid(api, admin, monkeypatch):
    client = _RescanClient()
    actions = _deep_rescan(api, admin, monkeypatch, client)
    assert actions['multipath_reconfigure']['maps_count'] == 3
    assert actions['multipath_reconfigure']['status'] == 'success'
    assert not [c for c in client.cmds if 'grep -c' in c]
    # the names for the resize are read line by line, never word-split or globbed (what a
    # real shell makes of them: test_the_deep_rescan_resizes_each_map_once)
    resize = next(c for c in client.cmds if 'resize map' in c)
    assert 'while IFS= read -r map' in resize and 'for map in' not in resize


def test_the_deep_rescan_counts_no_maps_where_multipathd_has_none(api, admin, monkeypatch):
    # multipathd's whole answer to a list of no maps
    actions = _deep_rescan(api, admin, monkeypatch, _RescanClient(maps=b'ok\n'))
    assert actions['multipath_reconfigure']['maps_count'] == 0
    assert actions['multipath_reconfigure']['status'] == 'success'


class _ShellRescanClient(_RescanClient):
    """The resize step run in a real bash, against a multipathd that lists `maps` as they
    are given and, like the real one, fails the resize of a name that is no map"""

    def __init__(self, tmp_path, maps, failing=(), show_fails=False):
        super().__init__(maps)
        self.bindir, self.cwd, self.log = tmp_path / 'bin', tmp_path / 'cwd', tmp_path / 'resized'
        self.bindir.mkdir()
        self.cwd.mkdir()
        # what a map name that went through a glob would turn into
        (self.cwd / 'lun1').write_text('')
        (self.cwd / 'lun2').write_text('')
        listed, broken = tmp_path / 'maps', tmp_path / 'failing'
        listed.write_bytes(maps)
        broken.write_text(''.join(n + '\n' for n in failing))
        self.log.write_text('')
        _stub(self.bindir, 'multipathd', f'''\
            case "$1 $2" in
              "show maps") {'exit 1' if show_fails else f'cat "{listed}"'} ;;
              "resize map")
                printf '%s\\n' "$3" >> "{self.log}"
                if grep -qxF -- "$3" "{broken}"; then echo fail; exit 1; fi
                if [ "$3" != ok ] && grep -qxF -- "$3" "{listed}"; then echo ok; else echo fail; exit 1; fi ;;
            esac
        ''')

    def exec_command(self, cmd, timeout=None):
        if 'resize map' not in cmd:
            return super().exec_command(cmd, timeout)
        from _multipath_node import _Chan, _File
        self.cmds.append(cmd)
        env = dict(os.environ, PATH=f'{self.bindir}:{os.environ.get("PATH", "/usr/bin:/bin")}')
        run = subprocess.run(['bash', '-c', cmd], cwd=self.cwd, capture_output=True, env=env, timeout=30)
        chan = _Chan(run.returncode)
        return _File(chan=chan), _File(run.stdout, chan), _File(run.stderr, chan)

    def resized(self):
        return self.log.read_text().splitlines()


def test_the_deep_rescan_resizes_nothing_where_multipathd_has_no_maps(api, admin, monkeypatch, tmp_path):
    # the lone "ok" of an empty list is no map: resizing it failed and the node read as partial
    client = _ShellRescanClient(tmp_path, b'ok\n')
    actions = _deep_rescan(api, admin, monkeypatch, client)
    assert client.resized() == []
    assert actions['multipath_resize']['status'] == 'success'


def test_the_deep_rescan_resizes_each_map_once(api, admin, monkeypatch, tmp_path):
    names = ['36589cfc000000aaa', 'lun*', 'db 2', 'ok2']
    client = _ShellRescanClient(tmp_path, ''.join(n + '\n' for n in names).encode())
    actions = _deep_rescan(api, admin, monkeypatch, client)
    assert client.resized() == names
    assert actions['multipath_resize']['status'] == 'success'


def test_a_map_that_fails_to_resize_early_in_the_list_still_reads_as_partial(api, admin, monkeypatch, tmp_path):
    # the loop used to report only its last resize, so a failure before it went unseen
    names = ['36589cfc000000aaa', '36589cfc000000bbb', '36589cfc000000ccc']
    client = _ShellRescanClient(tmp_path, ''.join(n + '\n' for n in names).encode(), failing=[names[0]])
    actions = _deep_rescan(api, admin, monkeypatch, client)
    assert client.resized() == names
    assert actions['multipath_resize']['status'] == 'partial'


def test_a_map_list_that_could_not_be_read_is_no_resize_that_worked(api, admin, monkeypatch, tmp_path):
    """MK Dec 2026 - a `show maps` that failed without a word read as a node without maps:
    nothing resized, and the step said success."""
    client = _ShellRescanClient(tmp_path, b'36589cfc000000aaa\n', show_fails=True)
    actions = _deep_rescan(api, admin, monkeypatch, client)
    assert client.resized() == []
    assert actions['multipath_resize']['status'] == 'partial'
