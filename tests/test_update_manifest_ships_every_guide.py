"""Every guide under docs/ reaches an install through version.json's update_files.

The README, the app's own messages (the Windows preparation of an ESXi migration names
docs/esxi-windows-prep.md) and the guides themselves link to each other. An update that
goes by the file list brings the code that points at a guide; a guide missing from that
list stays behind on the disk, or is not there at all.

MK Dec 2026
"""
import json
import os
import subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _manifest():
    with open(os.path.join(ROOT, 'version.json'), encoding='utf-8') as fh:
        return set(json.load(fh).get('update_files') or [])


def _tracked_docs():
    out = subprocess.run(['git', 'ls-files', 'docs'], cwd=ROOT, capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    return [f for f in out.stdout.split() if f.endswith(('.md', '.json'))]


def test_every_guide_under_docs_ships_with_an_update():
    docs = _tracked_docs()
    assert 'docs/ocfs2.md' in docs, docs
    missing = sorted(f for f in docs if f not in _manifest())
    assert not missing, 'these guides would not reach an update by the file list: ' + ', '.join(missing)


def test_the_guides_the_readme_and_the_migration_name_are_among_them():
    shipped = _manifest()
    for f in ('docs/clusters.md', 'docs/client-portal.md', 'docs/esxi-windows-prep.md'):
        assert f in shipped, f
        assert os.path.exists(os.path.join(ROOT, f)), f
