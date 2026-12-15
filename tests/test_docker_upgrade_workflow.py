"""The upgrade job of .github/workflows/docker-upgrade-test.yml, its two shell steps run as
the runner runs them (bash -e) against a fake curl and docker on PATH.

The fake answers like PegaProx does: a token gets an expiry only for expires_days, the
preferences of an account that could not sign in are an error without ui_layout, and the
image under test moves classic Corporate to Corporate Redesigned. A scenario changes one
answer of the released image or of the image under test, and the step that should catch it
has to end red. The real images need Docker and the network; the CI job runs those.

MK Dec 2026
"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
WF = ROOT / '.github' / 'workflows' / 'docker-upgrade-test.yml'

pytestmark = pytest.mark.skipif(shutil.which('jq') is None, reason='the job uses jq, which is not installed here')

SEED, UPGRADE = 'The released image, with data', 'The image to test, on the same volumes'
OLD, NEW = 'pegaprox/pegaprox:1.5.1', 'pegaprox-under-test:ci'


def _step(name):
    """The run block of a step of the upgrade job, dedented (no YAML module needed)."""
    lines = WF.read_text(encoding='utf-8').splitlines()
    at = lines.index(f'      - name: {name}')
    assert lines[at + 1] == '        run: |', lines[at + 1]
    out = []
    for line in lines[at + 2:]:
        if line.strip() and not line.startswith(' ' * 10):
            break
        out.append(line[10:])
    return '\n'.join(out) + '\n'


FAKE_CURL = r'''
import json, os, sys
from urllib.parse import urlparse

state_path = os.environ['FAKE_STATE']
with open(state_path) as fh:
    st = json.load(fh)
args, i = sys.argv[1:], 0
method, data, out, fmt, url, jar_in, jar_out, bearer = 'GET', None, None, '', None, None, None, None
while i < len(args):
    a = args[i]
    if a in ('-s', '-k', '-sk'):
        i += 1
        continue
    if a in ('-X', '-d', '-o', '-w', '-H', '-b', '-c'):
        v = args[i + 1]
        i += 2
        if a == '-X': method = v
        elif a == '-d': data = v
        elif a == '-o': out = v
        elif a == '-w': fmt = v
        elif a == '-b': jar_in = v
        elif a == '-c': jar_out = v
        elif a == '-H' and v.startswith('Authorization: Bearer '): bearer = v.split(' ', 2)[2]
        continue
    url = a
    i += 1
if data is not None and method == 'GET':
    method = 'POST'
path = urlparse(url).path
phase = st['phase']
sc = st['scenario'].get(phase, {})
body = json.loads(data) if data else {}
st['log'].append([phase, method, path, body])
who = None
if jar_in and os.path.exists(jar_in):
    with open(jar_in) as fh:
        who = fh.read().strip() or None
status, answer = 200, {}

def forced(key):
    return sc.get('status', {}).get(key)

key = f'{method} {path}' + (f' {body.get("username")}' if path == '/api/auth/login' else '')
if forced(key):
    status, answer = forced(key), {'error': 'refused'}
elif path == '/api/health':
    pass
elif path == '/api/auth/setup':
    st['users']['admin'] = 'admin'
    answer = {'success': True, 'username': 'admin'}
elif path == '/api/auth/login':
    if body.get('username') in st['users'] and body.get('password') == os.environ['PW']:
        answer = {'success': True}
        if jar_out:
            with open(jar_out, 'w') as fh:
                fh.write(body['username'])
    else:
        status, answer = 401, {'error': 'Invalid credentials'}
elif who is None and not bearer:
    status, answer = 401, {'error': 'Not authenticated'}
elif path == '/api/users' and method == 'POST':
    st['users'][body['username']] = body['role']
    answer = {'success': True}
elif path == '/api/users':
    gone = sc.get('drop_user')
    answer = {'users': [{'username': u, 'role': sc.get('roles', {}).get(u, r)}
                        for u, r in st['users'].items() if u != gone]}
elif path == '/api/auth/tokens' and method == 'POST':
    st['expires'] = '2026-12-16T10:00:00.000001' if 'expires_days' in body else None
    answer = {'success': True, 'token': 'pgx_abc_secret', 'expires_at': st['expires']}
elif path == '/api/auth/tokens':
    answer = {'tokens': [{'name': 'upgrade-check', 'expires_at': sc.get('expires', st['expires'])}]}
elif path == '/api/clusters':
    answer = []
elif path == '/api/user/preferences' and method == 'PUT':
    st['layouts'][who] = body.get('ui_layout')
    answer = {'success': True}
elif path == '/api/user/preferences':
    lay = st['layouts'].get(who, 'modern')
    if phase == 'new' and lay == 'corporate':
        lay = sc.get('migrated_to', 'corporate-redesigned')
    answer = {'ui_layout': lay}
with open(state_path, 'w') as fh:
    json.dump(st, fh)
raw = json.dumps(answer)
if out and out != '/dev/null':
    with open(out, 'w') as fh:
        fh.write(raw)
elif not out:
    sys.stdout.write(raw)
sys.stdout.write(fmt.replace('%{http_code}', str(status)).replace('\\n', '\n'))
'''

FAKE_DOCKER = r'''
import json, os, sys
state_path = os.environ['FAKE_STATE']
with open(state_path) as fh:
    st = json.load(fh)
if sys.argv[1:2] == ['run']:
    st['phase'] = 'old' if sys.argv[-1] == os.environ['OLD_IMAGE'] else 'new'
    with open(state_path, 'w') as fh:
        json.dump(st, fh)
elif sys.argv[1:2] == ['logs']:
    sys.stdout.write(st['scenario'].get(st['phase'], {}).get('log', ''))
'''


class Job:
    def __init__(self, tmp_path, scenario):
        self.tmp = tmp_path
        self.bin = tmp_path / 'bin'
        self.bin.mkdir()
        for name, src in (('curl', FAKE_CURL), ('docker', FAKE_DOCKER)):
            p = self.bin / name
            p.write_text(f'#!{sys.executable}\n' + src, encoding='utf-8')
            p.chmod(0o755)
        (self.bin / 'sleep').write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
        (self.bin / 'sleep').chmod(0o755)
        self.state = tmp_path / 'state.json'
        self.state.write_text(json.dumps({'phase': None, 'scenario': scenario, 'log': [], 'users': {},
                                          'layouts': {}, 'expires': None}), encoding='utf-8')
        self.work = tmp_path / 'work'
        self.work.mkdir()

    def run(self, name):
        # the steps keep their files in /tmp of the runner; here in a folder of this test
        script = _step(name).replace('/tmp/', f'{self.work}/')
        env = dict(os.environ, PATH=f'{self.bin}:{os.environ["PATH"]}', FAKE_STATE=str(self.state),
                   U='https://127.0.0.1:5000', PW='Up-0123456789abcdef01234567-A1!', OLD_IMAGE=OLD, NEW_IMAGE=NEW)
        return subprocess.run(['bash', '-e', '-c', script], env=env, capture_output=True, text=True, timeout=60)

    def log(self):
        return json.loads(self.state.read_text(encoding='utf-8'))['log']


def _upgrade(tmp_path, old=None, new=None):
    job = Job(tmp_path, {'old': old or {}, 'new': new or {}})
    seed = job.run(SEED)
    return job, seed, (job.run(UPGRADE) if seed.returncode == 0 else None)


def test_an_upgrade_that_keeps_everything_passes(tmp_path):
    job, seed, up = _upgrade(tmp_path)
    assert seed.returncode == 0, seed.stdout + seed.stderr
    assert up.returncode == 0, up.stdout + up.stderr
    assert 'users unchanged' in up.stdout
    assert 'layout of the account on classic Corporate: corporate-redesigned' in up.stdout
    # the token is made with an expiry, and that expiry is what is compared afterwards
    made = [b for phase, m, p, b in job.log() if (m, p) == ('POST', '/api/auth/tokens')]
    assert made == [{'name': 'upgrade-check', 'expires_days': 1}]
    assert 'token expires at 2026-12-16T10:00:00.000001' in up.stdout


def test_a_lost_account_fails_the_upgrade_step(tmp_path):
    _job, seed, up = _upgrade(tmp_path, new={'drop_user': 'viewer1'})
    assert seed.returncode == 0, seed.stdout + seed.stderr
    assert up.returncode != 0 and 'users unchanged' not in up.stdout


def test_a_changed_role_fails_the_upgrade_step(tmp_path):
    _job, _seed, up = _upgrade(tmp_path, new={'roles': {'corpuser': 'viewer'}})
    assert up.returncode != 0 and 'users unchanged' not in up.stdout


def test_a_layout_reset_to_another_one_fails(tmp_path):
    _job, _seed, up = _upgrade(tmp_path, new={'migrated_to': 'modern'})
    assert up.returncode != 0
    assert 'layout of the account on classic Corporate: modern' in up.stdout


def test_an_account_that_cannot_sign_in_after_the_upgrade_fails(tmp_path):
    # its preferences answer an error without ui_layout, which must not pass for "not corporate"
    _job, _seed, up = _upgrade(tmp_path, new={'status': {'POST /api/auth/login corpuser': 401}})
    assert up.returncode != 0
    assert 'corpuser login after the upgrade answered 401' in up.stdout


def test_a_token_expiry_that_does_not_survive_fails(tmp_path):
    _job, _seed, up = _upgrade(tmp_path, new={'expires': None})
    assert up.returncode != 0


def test_a_layout_the_released_image_did_not_store_fails_the_seed(tmp_path):
    _job, seed, _up = _upgrade(tmp_path, old={'status': {'PUT /api/user/preferences': 403}})
    assert seed.returncode != 0 and 'layout answered 403' in seed.stdout


def test_an_account_the_released_image_did_not_create_fails_the_seed(tmp_path):
    _job, seed, _up = _upgrade(tmp_path, old={'status': {'POST /api/users': 400}})
    assert seed.returncode != 0 and 'answered 400' in seed.stdout


def test_a_check_stands_on_its_own_line():
    """A failure on the left of && does not end a bash -e step: no check of the job sits there."""
    for name in (SEED, UPGRADE):
        for line in _step(name).splitlines():
            for check in ('diff ', 'test ', 'jq -e'):
                if check in line and '&&' in line.split(check, 1)[1]:
                    raise AssertionError(f'{name}: {line.strip()}')
