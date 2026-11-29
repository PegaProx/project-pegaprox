"""deploy.sh sets a port other than 5000 through PegaProx, not with the sqlite3 CLI.

The sqlite3 CLI cannot open a SQLCipher database, and deploy.sh installs the SQLCipher
package of requirements.txt: its port write failed on every such install, quietly, and said
"set port manually". The block runs here as deploy.sh has it, with runuser, systemctl and
sleep stubbed. The appliance setup scripts are tested in test_appliance_setup_network.py.

NS Nov 2026
"""
import os
import re
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*rel):
    with open(os.path.join(ROOT, *rel), encoding='utf-8') as fh:
        return fh.read()


def _port_block():
    text = _read('deploy.sh')
    m = re.search(r'^    # Set port in database if not default\n(.*?)^    fi\n', text, re.M | re.S)
    assert m, 'deploy.sh lost its port block'
    return m.group(0)


@pytest.mark.parametrize('answer,works', [(0, True), (4, False)])
def test_deploy_sets_the_port_as_the_service_user_in_its_directory(tmp_path, answer, works):
    stubs = tmp_path / 'bin'
    stubs.mkdir()
    log = tmp_path / 'calls.log'
    for cmd, code in (('runuser', answer), ('systemctl', 0), ('sleep', 0), ('sqlite3', 0)):
        (stubs / cmd).write_text(f'#!/bin/sh\necho "$PWD {cmd} $*" >> "{log}"\nexit {code}\n')
        (stubs / cmd).chmod(0o755)
    install = tmp_path / 'opt'
    install.mkdir()
    script = ('set -e\nprint_info() { echo "$1"; }\nprint_success() { echo "$1"; }\n'
              'print_warning() { echo "WARN $1"; }\n'
              f'INSTALL_DIR={install}\nSERVICE_USER=pegaprox\nPYTHON_FILE=pegaprox_multi_cluster.py\n'
              'ACCESS_PORT=8443\n' + _port_block())
    r = subprocess.run(['bash', '-c', script], capture_output=True, text=True, timeout=30,
                       env={'PATH': f'{stubs}:/usr/bin:/bin'})
    assert r.returncode == 0, r.stdout + r.stderr
    calls = log.read_text().splitlines()
    assert calls[0] == (f'{install} runuser -u pegaprox -- {install}/venv/bin/python '
                        f'{install}/pegaprox_multi_cluster.py --set-port 8443')
    assert not any(' sqlite3 ' in c for c in calls)
    if works:
        assert any(c.endswith(' systemctl restart pegaprox') for c in calls)
        assert 'Port set to 8443' in r.stdout
    else:
        assert not any('systemctl' in c for c in calls)
        assert 'WARN Set port manually' in r.stdout


@pytest.mark.parametrize('port', ['a[$(touch {mark})]', '0', '65536', '443x', '', '0x1bb', '99999999999999999999',
                                  '0443', '08080', '00080'])
def test_deploy_refuses_a_port_argument_that_is_no_port(tmp_path, port):
    # --port= went unchecked into $((ACCESS_PORT+1)), which bash evaluates as an expression;
    # the port typed at the prompt was checked already. --help after it: nothing else runs
    mark = tmp_path / 'ran'
    r = subprocess.run(['bash', os.path.join(ROOT, 'deploy.sh'), '--port=' + port.format(mark=mark), '--help'],
                       capture_output=True, text=True, timeout=30, cwd=tmp_path)
    assert r.returncode == 1 and 'Invalid port' in r.stderr, r.stdout[:200] + r.stderr
    assert not mark.exists()


@pytest.mark.parametrize('port', ['1', '443', '8443', '65535'])
def test_deploy_takes_a_port_argument_that_is_a_port(tmp_path, port):
    r = subprocess.run(['bash', os.path.join(ROOT, 'deploy.sh'), f'--port={port}', '--help'],
                       capture_output=True, text=True, timeout=30, cwd=tmp_path)
    assert r.returncode == 0 and 'Usage:' in r.stdout, r.stderr


def _is_port():
    m = re.search(r'^is_port\(\) \{\n.*?^\}\n', _read('deploy.sh'), re.M | re.S)
    assert m, 'deploy.sh lost is_port'
    return m.group(0)


@pytest.mark.parametrize('port,ok', [('1', True), ('443', True), ('65535', True), ('0443', False),
                                     ('08080', False), ('65536', False), ('', False), ('1 2', False)])
def test_the_prompt_and_the_argument_take_the_same_ports(port, ok):
    # a leading zero passed both checks, and $((ACCESS_PORT+1)) then read 0443 as octal (the
    # consoles were said to be on 292 and 293) and 08080 as no number
    r = subprocess.run(['bash', '-c', _is_port() + 'is_port "$1"', 'x', port], capture_output=True, timeout=30)
    assert (r.returncode == 0) is ok and not r.stderr, r.stderr
    text = _read('deploy.sh')
    assert 'if ! is_port "$ACCESS_PORT"; then' in text and 'if is_port "$CUSTOM_PORT"; then' in text


def test_no_installer_writes_the_database_with_the_sqlite3_cli():
    for rel in (('deploy.sh',), ('.github', 'workflows', 'release-images.yml')):
        text = _read(*rel)
        assert not re.search(r'sqlite3 "\$\w+" "(INSERT|UPDATE)', text), rel
        assert '--set-port' in text, rel
