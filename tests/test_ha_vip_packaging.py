"""The install and update paths of the HA group's virtual IP (#625), read from the files
themselves (CI has no YAML module): what the HA page tells an admin to run is what the
docs say, the units and the image grant nothing by default, the Docker override holds
what the docs and the CI job rely on, and every new file ships with an update.

MK Dec 2026 (#625)
"""
import json
import os
import re

import pytest

from pegaprox.core import ha_vip

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


DOC = _read('docs', 'ha-virtual-ip.md')


def test_the_docs_show_the_lines_the_page_shows():
    assert ha_vip.privilege_fix('apt') in DOC
    assert ha_vip.privilege_fix('docker') in DOC
    assert ha_vip.privilege_fix('rpm') == '' and 'RPM** - nothing to do' in DOC


def test_the_drop_in_the_line_writes_is_the_one_systemd_reads():
    line = ha_vip.privilege_fix('apt')
    written = re.search(r"printf '([^']*)'", line).group(1).replace('\\n', '\n')
    assert written == ha_vip.DROP_IN_TEXT
    assert ha_vip.DROP_IN_PATH in line and ha_vip.DROP_IN_PATH.startswith('/etc/systemd/system/pegaprox.service.d/')
    assert line.endswith('sudo systemctl daemon-reload')


def test_the_units_and_the_image_grant_nothing_by_default():
    """Opt-in: CAP_NET_RAW lets a process send any frame on the host's links."""
    unit = _read('systemd', 'pegaprox.service')
    assert re.findall(r'^AmbientCapabilities=.*$', unit, re.M) == ['AmbientCapabilities=CAP_NET_BIND_SERVICE']
    assert '60-virtual-ip.conf' in unit and 'AF_NETLINK AF_PACKET' in unit
    deploy = _read('deploy.sh')
    unit_text = deploy[deploy.index('cat > /etc/systemd/system/pegaprox.service'):]
    unit_text = unit_text[:unit_text.index('\nEOF\n')]
    assert re.findall(r'^AmbientCapabilities=.*$', unit_text, re.M) == ['AmbientCapabilities=CAP_NET_BIND_SERVICE']
    assert '60-virtual-ip.conf' in unit_text
    docker = _read('Dockerfile')
    assert 'USER pegaprox' in docker and 'NET_ADMIN' not in docker and 'setcap' not in docker
    # the RPM runs as root: the fix of that path is no line at all
    spec = _read('packaging', 'rpm', 'pegaprox.spec')
    unit = spec[spec.index('pegaprox.service << '):]
    assert not re.search(r'^User=', unit[:unit.index('\nEOF')], re.M)


def _override():
    return _read('docker-compose.vip.yml')


def _entrypoint():
    lines = _override().splitlines()
    at = next(i for i, line in enumerate(lines) if line.strip() == 'entrypoint:')
    out = []
    for line in lines[at + 1:]:
        if not line.startswith('      - '):
            break
        out.append(line[8:])
    return out


def test_the_override_runs_on_the_host_network_and_drops_to_pegaprox():
    text = _override()
    for line in ('services:', '  pegaprox:', '    network_mode: host', '    ports: !reset []',
                 '    user: "0:0"', '    cap_add:', '      - NET_ADMIN', '      - NET_RAW'):
        assert re.search('^' + re.escape(line) + '$', text, re.M), line
    entry = _entrypoint()
    assert entry[0] == 'setpriv'
    caps = '-all,+net_admin,+net_raw,+net_bind_service'
    assert {'--reuid=pegaprox', '--regid=pegaprox', '--init-groups', f'--inh-caps={caps}',
            f'--ambient-caps={caps}', f'--bounding-set={caps}', '--no-new-privs'} <= set(entry)
    # what follows -- is what the image runs anyway
    image = re.search(r'^ENTRYPOINT (\[.*\])$', _read('Dockerfile'), re.M).group(1)
    assert entry[entry.index('--') + 1:] == json.loads(image)


def _healthcheck():
    """The health check of the override as the CI job reads it: an item in double quotes is a
    JSON string (YAML reads it the same)."""
    lines = _override().splitlines()
    at = next(i for i, line in enumerate(lines) if line.strip() == 'healthcheck:')
    at = next(i for i in range(at, len(lines)) if lines[i].strip() == 'test:')
    out = []
    for line in lines[at + 1:]:
        if not line.startswith('        - '):
            break
        item = line[10:]
        out.append(json.loads(item) if item.startswith('"') else item)
    return out


def test_the_health_check_of_the_override_drops_to_pegaprox_with_nothing():
    """Docker runs a health check as the user of the container, root under the override,
    with the two capabilities: the image's own would run Python from /app, which pegaprox
    owns, as root."""
    hc = _healthcheck()
    assert hc[:3] == ['CMD', 'setpriv', '--reuid=pegaprox']
    assert set(hc[2:hc.index('--')]) == {'--reuid=pegaprox', '--regid=pegaprox', '--init-groups', '--inh-caps=-all',
                                         '--ambient-caps=-all', '--bounding-set=-all', '--no-new-privs'}
    cmd = hc[hc.index('--') + 1:]
    # isolated: nothing from the working directory /app or PYTHON* is imported
    assert cmd[:3] == ['python3', '-I', '-c'] and len(cmd) == 4
    compile(cmd[3], 'healthcheck', 'exec')
    assert "'://127.0.0.1:5000/api/health'" in cmd[3] and 'PEGAPROX_BEHIND_PROXY' in cmd[3]
    # none of the image's branches that run code of the app (the witness, QNetd)
    assert 'pegaprox_multi_cluster' not in cmd[3]
    # the CI job runs it as Docker does, and looks at who it is then
    wf = _read('.github', 'workflows', 'docker-upgrade-test.yml')
    job = wf[wf.index('  vip-override:'):]
    assert "lines[i].strip() == 'test:'" in job and 'docker exec ppvip "${argv[@]}"' in job
    assert 'CapPrm CapEff CapAmb' in job and '0000000000000000' in job and "'^NoNewPrivs:[[:space:]]+1$'" in job


def test_the_ci_job_proves_the_restart_happened_before_it_checks_again():
    wf = _read('.github', 'workflows', 'docker-upgrade-test.yml')
    job = wf[wf.index('  vip-override:'):]
    restart = job[job.index('/api/settings/server/restart'):]
    restart = restart[:restart.index('\n          check\n')]
    assert 'test "$code" = 200' in restart and "jq -e '.success == true' /tmp/rs" in restart
    assert 'the process never went away' in restart and 'it did not come back' in restart
    assert restart.count('exit 1') >= 2


@pytest.mark.parametrize('cgroup,want', [('0::/system.slice/containerd.service\n', 'docker'),
                                         ('12:pids:/kubepods/besteffort/pod1\n', 'docker'),
                                         ('0::/docker/abc\n', 'docker'), ('0::/init.scope\n', 'source')])
def test_a_container_is_told_by_its_cgroup_whatever_word_names_it(monkeypatch, cgroup, want):
    """The file is read once: a second read() of it is empty, and the words after the first
    were tested against nothing."""
    import io
    import types
    from pegaprox.utils import install_kind
    monkeypatch.setattr(install_kind, 'os', types.SimpleNamespace(path=types.SimpleNamespace(
        exists=lambda p: False, join=os.path.join)))
    monkeypatch.setattr(install_kind, 'open', lambda path, *a, **kw: io.StringIO(cgroup) if path == '/proc/1/cgroup'
                        else open(path, *a, **kw), raising=False)
    monkeypatch.setattr(install_kind, 'subprocess', types.SimpleNamespace(
        run=lambda *a, **kw: types.SimpleNamespace(returncode=1, stdout='')))
    assert install_kind.detect('/nowhere') == want


def test_the_image_names_setpriv_and_compose_points_at_the_override():
    assert re.search(r'^\s+util-linux \\$', _read('Dockerfile'), re.M)
    assert 'docker compose -f docker-compose.yml -f docker-compose.vip.yml up -d' in _read('docker-compose.yml')
    assert ha_vip.privilege_fix('docker') in _override()


def test_the_ci_job_starts_the_image_the_way_the_override_does():
    wf = _read('.github', 'workflows', 'docker-upgrade-test.yml')
    job = wf[wf.index('  vip-override:'):]
    assert "open('docker-compose.vip.yml')" in job and '--entrypoint setpriv' in job
    assert '--cap-add NET_ADMIN --cap-add NET_RAW' in job and '--user 0:0' in job
    assert '0000000000003400' in job and 'NoNewPrivs' in job and '/api/settings/server/restart' in job
    assert "'docker-compose.vip.yml'" in wf[:wf.index('jobs:')]
    assert 'import yaml' not in wf


def test_every_new_file_ships_with_an_update():
    shipped = set(json.loads(_read('version.json'))['update_files'])
    for f in ('pegaprox/core/ha_vip.py', 'pegaprox/core/ha_vip_net.py', 'pegaprox/utils/install_kind.py',
              'docs/ha-virtual-ip.md', 'docker-compose.vip.yml'):
        assert f in shipped, f
        assert os.path.exists(os.path.join(ROOT, f)), f


@pytest.mark.parametrize('where', [('README.md',), ('docs', 'ha-witness.md'), ('docs', 'federation.md'),
                                   ('docs', 'SECURITY.md')])
def test_the_docs_lead_to_it(where):
    assert 'ha-virtual-ip.md' in _read(*where)


def test_the_docs_name_every_state_and_every_finding():
    for state in ha_vip.STATES:
        assert f'| `{state}` |' in DOC, state
    src = _read('pegaprox', 'core', 'ha_vip.py')
    for code in sorted(set(re.findall(r"_finding\('(VIP_[A-Z_]+)'", src))):
        assert f'`{code}`' in DOC, code


def test_the_manual_mode_text_of_the_page_is_the_one_of_the_docs():
    assert ' '.join(ha_vip.MANUAL_NOTE.split()) in ' '.join(DOC.split())


def test_no_em_dash_in_what_this_ships():
    for path in (('docs', 'ha-virtual-ip.md'), ('docker-compose.vip.yml',), ('pegaprox', 'core', 'ha_vip.py'),
                 ('pegaprox', 'core', 'ha_vip_net.py'), ('pegaprox', 'utils', 'install_kind.py')):
        assert chr(0x2014) not in _read(*path), path
