"""What the storage views of an Incus cluster say before anything goes out (#542, phase 2 fix
round).

The largest ISO an upload takes comes with the datastores (iso_max_bytes, PEGAPROX_INCUS_ISO_MAX_GB):
a larger file is refused in the page with that cap, and not sent. Sent, the server answers 413 at
once while the browser still pushes the body, and a browser cut off mid-send reports a connection
error and nothing of the cap. A file within it goes up as before.

The pool dialog says what "free" means where it formats disks: PegaProx sees partitions and Incus
pools only, a disk LVM, ZFS, RAID or a file system uses whole looks free as well; the create of
the disks then carries the wipe the admin ticked, which the server asks for
(tests/test_incus_storage_network_ui.py checks the body).

The built bundle in headless Chromium against the fake of test_incus_storage_network_ui.py. LW Dec 2026
"""
import pytest

from test_ha_ui import browser  # noqa: F401
from test_incus_create_wizard_ui import url_adapter  # noqa: F401
from test_incus_storage_network_ui import ALL_ONLINE, DATASTORES, LAYOUTS, _clean, _open_pools, _open_store, open_app  # noqa: F401


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_an_iso_past_the_cap_is_not_sent(open_app, layout):
    app = open_app(layout=layout, datastores=dict(DATASTORES, iso_max_bytes=8192))
    page = _open_store(app, layout)
    page.locator('[data-incus-iso-file]').first.set_input_files(files=[{'name': 'big.iso', 'mimeType': 'application/octet-stream',
                                                                       'buffer': b'\x00' * 8193}])
    note = page.locator('[data-incus-upload="failed"]').first
    note.wait_for(timeout=8000)
    assert 'big.iso' in note.inner_text() or 'incusIsoTooLarge' in note.inner_text(), note.inner_text()
    page.wait_for_timeout(300)
    assert app.server.uploads == []
    # within the cap it goes
    page.locator('[data-incus-iso-file]').first.set_input_files(files=[{'name': 'small.iso', 'mimeType': 'application/octet-stream',
                                                                       'buffer': b'\x00' * 8192}])
    page.locator('[data-incus-upload="ok"]').first.wait_for(timeout=8000)
    assert len(app.server.uploads) == 1
    _clean(app)


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_the_pool_dialog_says_what_free_means_where_it_formats(open_app, layout):
    app = open_app(layout=layout, status_map=ALL_ONLINE)
    page = _open_pools(app, layout)
    page.locator('[data-incus-pool-new]').first.click()
    page.locator('[data-incus-pool-driver="btrfs"]').first.click()
    page.locator('[data-incus-pool-disk="incus-1"]').first.wait_for(timeout=5000)
    assert page.locator('[data-incus-pool-wipe-unseen]').count() == 0
    page.locator('[data-incus-pool-disk="incus-1"]').first.select_option('/dev/sdb')
    page.locator('[data-incus-pool-wipe-unseen]').first.wait_for(timeout=3000)
    # a loop file only: nothing is formatted, nothing to say
    page.locator('[data-incus-pool-disk="incus-1"]').first.select_option('-loop-')
    page.wait_for_timeout(200)
    assert page.locator('[data-incus-pool-wipe-unseen]').count() == 0
    _clean(app)
