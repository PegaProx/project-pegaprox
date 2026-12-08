"""websockets 17.4 caps the fragments one message may have (GHSA-6m5v-9gmr-5665) and needs
Python 3.11. README and deploy.sh still take 3.10, and no 16.x release carries the fix, so
3.10 keeps its own line instead of failing the single `pip install -r` of every package.
Nothing in PegaProx imports websockets any more; the packages still depend on it.

MK Dec 2026
"""
from pathlib import Path

from packaging.requirements import Requirement

REPO = Path(__file__).resolve().parent.parent


def _websockets_for(python_version):
    env = {'python_version': python_version, 'sys_platform': 'linux', 'platform_machine': 'x86_64'}
    found = []
    for line in (REPO / 'requirements.txt').read_text().splitlines():
        line = line.split('#', 1)[0].strip()
        if not line:
            continue
        req = Requirement(line)
        if req.name.lower() == 'websockets' and (req.marker is None or req.marker.evaluate(env)):
            found.append(req)
    return found


def test_python_3_10_gets_one_websockets_that_exists_for_it():
    (req,) = _websockets_for('3.10')
    # 16.1 is the last line that installs on 3.10
    assert req.specifier.contains('16.1.1') and not req.specifier.contains('17.4'), str(req)


def test_python_3_11_and_newer_get_the_fixed_websockets():
    for v in ('3.11', '3.12', '3.13'):
        (req,) = _websockets_for(v)
        assert req.specifier.contains('17.4') and not req.specifier.contains('17.3'), (v, str(req))


def test_nothing_imports_websockets():
    # the reason 3.10 may keep a line without the fix: no code path reaches it
    hits = [p for p in (REPO / 'pegaprox').rglob('*.py')
            if 'import websockets' in p.read_text(encoding='utf-8')
            or 'from websockets' in p.read_text(encoding='utf-8')]
    assert hits == [], hits
