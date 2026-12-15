"""The multipath panel never shows a node it could not read as running, and the Easy Setup
asks for the package install each time it opens.

A node whose maps could not be read comes back with state error, an empty device list and
running true when multipathd itself answered. The status card put the green "multipathd
running" badge over that empty list, which reads as a node with no LUNs. The consent to
install multipath-tools is unticked when the dialog opens and is never carried over from an
earlier run or another cluster.

Source checks of web/src/datacenter.js and of the bundle built from it.
"""
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as f:
        return f.read()


def _status_badge(src):
    start = src.index("{nodeData.state === 'unknown' ? (")
    return src[start:src.index("not installed</span>", start)]


def test_an_unread_node_gets_the_not_readable_badge_whatever_running_says():
    badge = _status_badge(_read('web', 'src', 'datacenter.js'))
    error_at = badge.index("nodeData.state === 'error' ? (")
    assert error_at < badge.index("nodeData.running ? (")
    assert "t('mpNotReadable')" in badge[error_at:badge.index("nodeData.running ? (")]


def test_the_package_consent_starts_unticked_every_time():
    src = _read('web', 'src', 'datacenter.js')
    assert "skipExistingConfig: false, allow_package_install: false });" in src
    # on a cluster change and on every open of the dialog
    assert src.count("setMultipathSetupData(d => ({ ...d, allow_package_install: false }));") == 2
    assert 'checked={multipathSetupData.allow_package_install === true}' in src


def test_the_bundle_is_built_from_it():
    html = _read('web', 'index.html')
    assert "nodeData.state==='error'?" in html
    assert "nodeData.state==='error'&&nodeData.running==null" not in html
