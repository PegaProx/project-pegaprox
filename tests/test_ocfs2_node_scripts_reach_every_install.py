"""packaging/ocfs2 reaches every kind of PegaProx install, so PegaProx always has the node scripts
it sends: a git checkout and deploy.sh, the in-app update (version.json), the deb, the rpm and
the Docker image. ocfs2_files.packaging_dir() finds the directory next to the code in each of
them.

MK Nov 2026
"""
import json
import os

from pegaprox.core import ocfs2_files as F

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = sorted(os.listdir(os.path.join(ROOT, 'packaging', 'ocfs2')))


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def test_the_directory_holds_the_bundle_and_the_installer_and_nothing_else():
    assert FILES == sorted([src for src, _p, _m in F.BUNDLE_FILES] + [F.INSTALLER])
    assert os.path.realpath(F.packaging_dir()) == os.path.realpath(os.path.join(ROOT, 'packaging', 'ocfs2'))


def test_the_in_app_update_ships_every_file_and_both_modules():
    listed = set(json.loads(_read('version.json'))['update_files'])
    missing = [f for f in ['packaging/ocfs2/' + n for n in FILES] + ['pegaprox/core/ocfs2_files.py',
                                                                      'pegaprox/core/ocfs2_steps.py']
               if f not in listed]
    assert missing == []


def test_the_image_the_deb_the_rpm_and_deploy_sh_carry_the_directory():
    assert 'COPY --chown=pegaprox:pegaprox packaging/ocfs2/ packaging/ocfs2/' in _read('Dockerfile')
    rows = [ln.split() for ln in _read('debian', 'install').splitlines() if ln.strip()]
    assert ['packaging/ocfs2', 'usr/lib/pegaprox/packaging'] in rows
    assert ['pegaprox', 'usr/lib/pegaprox'] in rows
    # the rpm copies the whole tree next to the code
    assert 'cp -a * %{buildroot}%{_libexecdir}/pegaprox/' in _read('packaging', 'rpm', 'pegaprox.spec')
    deploy = _read('deploy.sh')
    assert 'cp "$SCRIPT_DIR/packaging/ocfs2/"* "$INSTALL_DIR/packaging/ocfs2/"' in deploy
    # a clone copies everything
    assert 'cp -r "$TEMP_DIR/pegaprox/"* "$INSTALL_DIR/"' in deploy


def test_the_files_keep_the_house_rules():
    for name in FILES + ['../../pegaprox/core/ocfs2_files.py', '../../pegaprox/core/ocfs2_steps.py']:
        text = _read('packaging', 'ocfs2', name)
        assert chr(0x2014) not in text and chr(0x2013) not in text, name
        assert not [c for c in text if ord(c) > 126 and c not in '\n'], name
