"""Move Disk of an Incus guest in the web UI (#542, phase 4a).

The root disk row of an Incus guest's devices has Move Disk where the gate serves it (INCUS_FEATURES.moveDisk,
vms.move_disk_api); a data volume and the CD-ROM have none. The dialog picks another pool of the guest's
member and sends POST .../disks/<disk>/move with {storage, restart, drop_backups}, never delete: false
(Incus keeps no copy). A guest that runs moves only with restart, which the dialog asks for; a paused one
not at all (resume or stop it first). A pool move deletes the guest's backups (Incus does that): the dialog
reads them first, names them and sends nothing before the tick that drops them, and then their names
(drop_backups); a refusal that names backups asks the same, and a list that was not read is said, not
taken for none. A long list scrolls inside the dialog. Modern, Corporate Redesigned and Cloud; the Proxmox VE guest is the
counterproof: its own Move Disk sends {storage, delete} as before.

The built bundle in headless Chromium against the fake of tests/_incus_ui3b.py, and the source flag
against the gate. LW Dec 2026
"""
import re

import pytest

from _incus_ui3a import say3a
from _incus_ui3b import open_app  # noqa: F401
from test_ha_ui import CLUSTER, _App, _classes, _read, browser  # noqa: F401
from test_incus_cluster_views_ui import INCUS, _refused, _wait
from test_incus_config_devices_ui import _open, _tab

MOVE = r'/disks/root/move$'


def _devices(app, guest):
    page, modal = _open(app, guest)
    _tab(modal, 'devices')
    modal.locator('[data-incus-dev="root"]').wait_for(timeout=8000)
    return page, modal


def _dialog(modal):
    modal.locator('[data-incus-dev-move="root"]').click()
    dlg = modal.page.locator('[data-incus-dev-dialog="move"]')
    dlg.wait_for(timeout=5000)
    return dlg


def _go(dlg):
    return dlg.locator('[data-incus-dev-go="move"]')


def _moves(app):
    return [(p, b) for m, p, _q, b in app.server.writes if m == 'POST' and re.search(MOVE, p)]


def test_runtime_modern_the_root_disk_moves_to_another_pool_and_its_backups_are_named(open_app):
    app = open_app(layout='modern')
    page, modal = _devices(app, 'alp1')
    # the root disk only: no move on a data volume
    assert modal.locator('[data-incus-dev-move]').evaluate_all('bs => bs.map(b => b.getAttribute("data-incus-dev-move"))') == ['root']
    dlg = _dialog(modal)
    assert dlg.locator('[data-incus-move-from="local"]').count() == 1
    pool = dlg.locator('[data-incus-move-pool]')
    pool.wait_for(timeout=5000)
    # another pool than the one the disk is on
    assert pool.locator('option').evaluate_all('os => os.map(o => o.value)') == ['fast']
    # a stopped guest: no restart asked
    assert dlg.locator('[data-incus-move-restart]').count() == 0
    box = dlg.locator('[data-incus-move-backups]')
    box.wait_for(timeout=5000)
    assert box.locator('[data-incus-move-backup]').all_inner_texts() == ['backup0', 'nightly']
    assert _go(dlg).is_disabled()
    box.locator('[data-incus-move-drop]').check()
    assert not _go(dlg).is_disabled()
    _go(dlg).click()
    assert _wait(page, lambda: _moves(app))
    # the names it showed, not a flag: a backup made after that read is the server's to refuse (MK Dec 2026)
    assert _moves(app) == [('/vms/incus-1/lxc/103/disks/root/move',
                            {'storage': 'fast', 'restart': False, 'drop_backups': ['backup0', 'nightly']})]
    # done: the dialog closes and the guest is read again
    assert _wait(page, lambda: page.locator('[data-incus-dev-dialog="move"]').count() == 0)
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_a_running_guest_moves_only_with_restart(open_app):
    app = open_app(layout='modern')
    app.server.backups[102] = []
    page, modal = _devices(app, 'vm1')
    dlg = _dialog(modal)
    restart = dlg.locator('[data-incus-move-restart]')
    restart.wait_for(timeout=5000)
    _wait(page, lambda: dlg.locator('select[data-incus-move-pool]').count() == 1)
    # no backups: nothing to drop, but the move waits for the restart
    assert dlg.locator('[data-incus-move-backups]').count() == 0
    assert _go(dlg).is_disabled()
    restart.check()
    assert not _go(dlg).is_disabled()
    _go(dlg).click()
    assert _wait(page, lambda: _moves(app))
    assert _moves(app) == [('/vms/incus-2/qemu/102/disks/root/move', {'storage': 'fast', 'restart': True, 'drop_backups': []})]
    assert not app.errors, app.errors


def test_runtime_a_refusal_that_names_backups_asks_for_them_and_an_unread_list_is_said(open_app):
    refused = (409, {'error': 'Guest 103 has backups that a pool move deletes', 'code': 'INCUS_HAS_BACKUPS',
                     'backups': ['made-meanwhile']})
    app = open_app(layout='modern', reads={'backups': (503, {'error': 'not read'})}, answers={('POST', MOVE): refused})
    page, modal = _devices(app, 'alp1')
    dlg = _dialog(modal)
    dlg.locator('[data-incus-move-backups-unread]').wait_for(timeout=5000)
    assert dlg.locator('[data-incus-move-backups]').count() == 0
    _wait(page, lambda: not _go(dlg).is_disabled())
    _go(dlg).click()
    box = dlg.locator('[data-incus-move-backups]')
    box.wait_for(timeout=5000)
    assert box.locator('[data-incus-move-backup]').all_inner_texts() == ['made-meanwhile']
    assert refused[1]['error'] in dlg.locator('[data-incus-move-refused]').inner_text()
    assert dlg.locator('[data-incus-move-backups-unread]').count() == 0
    # nothing goes again before the tick
    assert _go(dlg).is_disabled()
    box.locator('[data-incus-move-drop]').check()
    app.server.answers = {}
    _go(dlg).click()
    assert _wait(page, lambda: len(_moves(app)) == 2)
    assert [b for _p, b in _moves(app)] == [{'storage': 'fast', 'restart': False, 'drop_backups': []},
                                            {'storage': 'fast', 'restart': False, 'drop_backups': ['made-meanwhile']}]
    assert not app.errors, app.errors


def test_runtime_another_refusal_is_said_as_the_other_device_writes_say_it(open_app):
    busy = (409, {'error': 'Guest 103 is moving to another cluster (migration a0000001)', 'code': 'XHM_SOURCE_BUSY'})
    app = open_app(layout='modern', backups=[], answers={('POST', MOVE): busy})
    page, modal = _devices(app, 'alp1')
    dlg = _dialog(modal)
    _wait(page, lambda: not _go(dlg).is_disabled())
    _go(dlg).click()
    note = modal.locator('[data-incus-refusal="XHM_SOURCE_BUSY"]')
    note.wait_for(timeout=5000)
    assert busy[1]['error'] in note.inner_text()
    # the dialog stays for another try
    assert page.locator('[data-incus-dev-dialog="move"]').count() == 1
    assert not app.errors, app.errors


def test_runtime_corporate_redesigned_moves_the_root_disk(open_app):
    app = open_app(layout='corporate-redesigned', backups=[])
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('.corp-tree-child', has_text='vm1').first.click()
    head = page.locator('[data-cr-objhead]').first
    head.wait_for(timeout=10000)
    head.locator('[data-incus-tool="config"]').first.click()
    modal = page.locator('[data-incus-config="102"]')
    modal.wait_for(timeout=8000)
    _tab(modal, 'devices')
    dlg = _dialog(modal)
    assert dlg.locator('.corp-vm-modal').count() == 1
    dlg.locator('[data-incus-move-restart]').check()
    _wait(page, lambda: not _go(dlg).is_disabled())
    _go(dlg).click()
    assert _wait(page, lambda: _moves(app))
    assert _moves(app)[0][1] == {'storage': 'fast', 'restart': True, 'drop_backups': []}
    assert not app.errors, app.errors


def test_runtime_cloud_moves_the_root_disk(open_app):
    from test_ha_ui import VM
    app = open_app(layout='cloud', clusters=[INCUS], resources=[VM], backups=[])
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    page.get_by_text('Containers').first.click()
    page.get_by_text('alp1', exact=True).first.wait_for(timeout=8000)
    page.locator('tr', has=page.get_by_text('alp1', exact=True)).first.locator('button[title="Actions"]').first.click()
    menu = page.locator('.cloud-menu').first
    menu.wait_for(timeout=3000)
    menu.locator('.cloud-menu-item', has_text='Edit').first.click()
    modal = page.locator('[data-incus-config="103"]')
    modal.wait_for(timeout=8000)
    _tab(modal, 'devices')
    dlg = _dialog(modal)
    _wait(page, lambda: not _go(dlg).is_disabled())
    _go(dlg).click()
    assert _wait(page, lambda: _moves(app))
    assert _moves(app)[0] == ('/vms/incus-1/lxc/103/disks/root/move', {'storage': 'fast', 'restart': False, 'drop_backups': []})
    assert not app.errors, app.errors


def test_runtime_a_proxmox_guest_keeps_its_own_move_disk(browser):
    """Counterproof: the Proxmox VE guest of the page moves a disk with its own dialog, {storage, delete}."""
    from test_virtio_block_ssd_ui import NODE, STORAGE, VM, VM_URL, _DiskServer, _modal
    from test_lxc_features_passthrough_ui import _open_config, _tab as _pve_tab
    srv = _DiskServer(role='standalone', layout='modern', clusters=[CLUSTER], resources=[VM], metrics={})
    srv.extra[('GET', f'{NODE}/storage')] = (200, STORAGE + [dict(STORAGE[0], storage='local-zfs', type='zfspool')])
    srv.extra[('POST', f'{VM_URL}/disks/scsi0/move')] = (200, {'message': 'Move started'})
    app = _App(browser, srv)
    try:
        page = app.page
        _open_config(app, 'web01')
        _pve_tab(app, 'Disks').click()
        page.get_by_text('scsi0').first.wait_for(timeout=5000)
        page.locator('button[title="Move"]').first.click()
        modal = _modal(page, 'Move Disk')
        modal.wait_for(timeout=3000)
        assert page.locator('[data-incus-dev-dialog]').count() == 0
        modal.locator('button', has_text=re.compile(r'^\s*Move\s*$')).click()
        assert _wait(page, lambda: srv.bodies.get(f'{VM_URL}/disks/scsi0/move'))
        assert srv.bodies[f'{VM_URL}/disks/scsi0/move'] == [{'storage': 'local-zfs', 'delete': True}]
        assert not app.errors, app.errors
    finally:
        app.ctx.close()


# -- source ------------------------------------------------------------------------------------

def _function(src, name):
    start = src.index(f'        function {name}(')
    return src[start:src.index('\n        }\n', start) + 10]


def test_the_new_code_keeps_the_house_rules_and_ships_its_classes():
    css = _read('static', 'css', 'tailwind.min.css') + _read('web', 'index.html.original')
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    cfg = _read('web', 'src', 'vm_config.js')
    dash = _read('web', 'src', 'dashboard.js')
    blocks = [_function(cfg, 'IncusMoveDiskDialog'), _function(dash, 'XhmNicMap'), _function(dash, 'XhmIncusTarget')]
    # MK Dec 2026 - the end after the start: the first '/* #612' is the sidebar's, long before (the view was empty)
    start = dash.index('/* NS: Mar 2026 - Cross-Hypervisor Migration view */')
    view = dash[start:dash.index('/* #612', start)]
    assert 'data-xhm-incus-note' in view
    names = set()
    for block in blocks + [view]:
        names |= _classes(block)
    missing = sorted(n for n in names if n not in have and not n.startswith(('corp-', 'cloud-')))
    assert not missing, missing
    for block in blocks:
        assert chr(0x2014) not in block and chr(0x2013) not in block
    # the bundle was built from them
    bundle = _read('web', 'index.html')
    for needle in ('function IncusMoveDiskDialog(', 'function XhmIncusTarget(', 'data-xhm-incus-target', 'moveDisk:',
                   'incusMoveDiskDropBackups', 'xhmIncusCancelAsk'):
        assert needle in bundle, needle


def test_a_move_sends_no_delete_and_a_running_guest_no_move_without_restart():
    block = _function(_read('web', 'src', 'vm_config.js'), 'IncusMoveDiskDialog')
    assert "{ storage: pool, restart: running && restart, drop_backups: dropping.length > 0 && drop ? dropping : [] }" in block
    go = block[block.index('const go = '):block.index('const field = ')]
    assert 'delete' not in re.sub(r'//[^\n]*', '', go)
    assert '(!running || restart)' in block and '(!dropping.length || drop)' in block and '&& still &&' in block


def test_the_move_disk_flag_names_the_route_the_gate_lets_through(_integration_app):
    """INCUS_FEATURES.moveDisk flips with the gate: vms.move_disk_api is a route under /api/clusters/<cluster_id>,
    listed there once the gate has it (patched here as the gate of phase 4a lists it); without it the check
    names it."""
    import test_incus_ui_flags_match_the_gate as flags
    from pegaprox.core import incus_routes
    features = flags._node(flags._helpers() + '\nprocess.stdout.write(JSON.stringify(INCUS_FEATURES));')
    assert features['moveDisk'] == ['vms.move_disk_api']
    routes = {}
    for rule in _integration_app.url_map.iter_rules():
        routes.setdefault(rule.endpoint, []).append(rule.rule)
    gate = set(incus_routes.INCUS_ENDPOINTS) | {'vms.move_disk_api'}
    assert not flags._problems({'moveDisk': features['moveDisk']}, gate, routes)
    assert ('moveDisk', 'vms.move_disk_api', 'refused by the gate') in \
        flags._problems({'moveDisk': features['moveDisk']}, gate - {'vms.move_disk_api'}, routes)


def test_runtime_a_standby_moves_no_disk(open_app):
    """The active acts (#625): on a standby the root disk row has no Move Disk."""
    app = open_app(layout='modern', role='standby')
    page, modal = _devices(app, 'alp1')
    assert modal.locator('[data-incus-dev="root"]').count() == 1
    assert modal.locator('[data-incus-dev-move]').count() == 0
    assert not _moves(app)


# -- MK Dec 2026: what the first review of the dialog found -----------------------------------------------

LAYOUTS = ['modern', 'corporate-redesigned', 'cloud']


def _app_in(open_app, layout, **kw):
    if layout == 'cloud':
        from test_ha_ui import VM
        kw.setdefault('clusters', [INCUS])
        kw.setdefault('resources', [VM])
    return open_app(layout=layout, **kw)


def _move_in(app, layout, guest, vmid):
    """The Move Disk dialog of the guest's root disk, from its configuration in the layout."""
    page = app.page
    if layout == 'modern':
        from test_incus_config_devices_ui import _modern_cluster
        _modern_cluster(app)
        page.locator('button', has_text='Resources').first.click()
        page.locator('button[title="List View"]').first.click()
        page.get_by_text(guest, exact=True).first.wait_for(timeout=8000)
        page.locator('tr', has=page.get_by_text(guest, exact=True)).first.locator('button[title="Configuration"]').first.click()
    elif layout == 'corporate-redesigned':
        page.locator('.corp-tree-item', has_text='Lab').first.click()
        page.locator('.corp-tree-child', has_text=guest).first.click()
        head = page.locator('[data-cr-objhead]').first
        head.wait_for(timeout=10000)
        head.locator('[data-incus-tool="config"]').first.click()
    else:
        page.locator('.cloud-shell').first.wait_for(timeout=10000)
        page.get_by_text('Containers').first.click()
        page.get_by_text(guest, exact=True).first.wait_for(timeout=8000)
        page.locator('tr', has=page.get_by_text(guest, exact=True)).first.locator('button[title="Actions"]').first.click()
        menu = page.locator('.cloud-menu').first
        menu.wait_for(timeout=3000)
        menu.locator('.cloud-menu-item', has_text='Edit').first.click()
    modal = page.locator(f'[data-incus-config="{vmid}"]')
    modal.wait_for(timeout=8000)
    _tab(modal, 'devices')
    modal.locator('[data-incus-dev="root"]').wait_for(timeout=8000)
    return page, _dialog(modal)


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_a_long_list_of_backups_scrolls_and_move_stays_in_the_window(open_app, layout):
    """60 backups on a laptop screen: Move and the tick that drops them stay reachable (the Modern frame
    grew past the window, with nothing to scroll)."""
    from _incus_ui3a import BACKUPS
    many = [dict(BACKUPS[0], volid=f'backup{i}', name=f'backup{i}') for i in range(60)]
    app = _app_in(open_app, layout, backups=many)
    app.page.set_viewport_size({'width': 1366, 'height': 768})
    page, dlg = _move_in(app, layout, 'alp1', 103)
    box = dlg.locator('[data-incus-move-backups]')
    box.wait_for(timeout=5000)
    assert box.locator('[data-incus-move-backup]').count() == 60
    go = _go(dlg).bounding_box()
    assert go and go['y'] >= 0 and go['y'] + go['height'] <= 768, go
    drop = box.locator('[data-incus-move-drop]')
    drop.scroll_into_view_if_needed()
    tick = drop.bounding_box()
    assert tick and tick['y'] >= 0 and tick['y'] + tick['height'] <= 768, tick
    drop.check()
    _go(dlg).click()
    assert _wait(page, lambda: _moves(app))
    assert _moves(app)[0][1]['drop_backups'] == [f'backup{i}' for i in range(60)]
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_a_paused_guest_is_told_to_resume_or_stop_it_and_moves_nothing(open_app, layout):
    """Incus refuses a paused guest (Frozen) even with restart: no restart is offered for it, the dialog
    says to resume or stop it first, and Move stays off. A running guest keeps its restart (above)."""
    app = _app_in(open_app, layout, backups=[])
    page, dlg = _move_in(app, layout, 'cold1', 104)
    _wait(page, lambda: dlg.locator('select[data-incus-move-pool]').count() == 1)
    assert dlg.locator('[data-incus-move-restart]').count() == 0
    note = dlg.locator('[data-incus-move-paused]')
    note.wait_for(timeout=5000)
    assert say3a('incusMoveDiskPaused') in note.inner_text()
    page.wait_for_timeout(300)
    assert _go(dlg).is_disabled()
    assert not _moves(app) and not app.errors, app.errors


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_the_list_of_a_refusal_takes_the_place_of_the_first_read(open_app, layout):
    """The refusal names the backups Incus holds now: backup0 expired, made-meanwhile came. The dialog shows that
    list instead of adding it to the first read (an expired name stayed, and the list could pass what the server
    takes), asks for the tick again and sends those names."""
    refused = (409, {'error': 'CT 103 has backups (made-meanwhile), and a pool move deletes them',
                     'code': 'INCUS_HAS_BACKUPS', 'backups': ['nightly', 'made-meanwhile']})
    app = _app_in(open_app, layout, answers={('POST', MOVE): refused})
    page, dlg = _move_in(app, layout, 'alp1', 103)
    box = dlg.locator('[data-incus-move-backups]')
    box.wait_for(timeout=5000)
    assert box.locator('[data-incus-move-backup]').all_inner_texts() == ['backup0', 'nightly']
    drop = box.locator('[data-incus-move-drop]')
    drop.check()
    _go(dlg).click()
    shown = box.locator('[data-incus-move-backup]')
    assert _wait(page, lambda: shown.all_inner_texts() == ['nightly', 'made-meanwhile'])
    assert not drop.is_checked() and _go(dlg).is_disabled()
    app.server.answers = {}
    drop.check()
    _go(dlg).click()
    assert _wait(page, lambda: len(_moves(app)) == 2)
    assert [b['drop_backups'] for _p, b in _moves(app)] == [['backup0', 'nightly'], ['nightly', 'made-meanwhile']]
    assert not app.errors, app.errors


def test_the_paused_note_says_how_the_disk_moves():
    """A running guest is stopped for the move and started again: resumed, it moves with a restart."""
    src = _read('web', 'src', 'translations.js')
    lines = re.findall(r"^ {16}incusMoveDiskPaused: '((?:[^'\\]|\\.)*)',$", src, re.M)
    assert len(lines) == 10, lines
    assert 'Resume it to move its disk with a restart, or stop it first' in say3a('incusMoveDiskPaused')
    assert not [t for t in lines if 'runs or is stopped' in t or 'läuft oder gestoppt' in t]
