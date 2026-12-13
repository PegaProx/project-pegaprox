"""The create wizard offers HA as the server allows it and shows what the server answered.

- The server puts a new guest into HA only for who holds ha.config (403 MISSING_PERMISSION
  otherwise). The wizard offered the switch to everyone; it offers it to admins and holders of
  ha.config now.
- The HA group was free text: a typo, or any group on a PVE 9 cluster whose groups moved into
  rules, failed after the create. It is a select of the cluster's groups now
  (/proxmox-ha/groups), and with rules (rows that carry _pve_rule_id) there is no group to
  pick, a note says where the guest goes instead.
- A refused create (400 INVALID_CREATE, 403 PVE_ROOT_REQUIRED, ...) was a toast only, the
  wizard stayed on its last step without a word. The answer shows inside the wizard now. A
  PVE_ROOT_REQUIRED for a container greys out keyctl and FUSE with the reason, so the next
  try goes without them.
- A create that worked can carry warnings (an HA add PVE refused): each one is a warning toast.
- A refusal with a code of its own (a full OCFS2 datastore) shows the server's sentence alone
  here; the headline for the code is the Corporate Redesigned wizard's.

The runtime tests drive the built bundle in headless Chromium against the fake server of
tests/test_ha_ui.py and skip where Playwright is not installed. MK Dec 2026
"""

# Classic Corporate is gone with 1.6: an account on it opens Corporate Redesigned, which has tests of
# its own. The layouts here no longer list it; a test of a view only it had is skipped until it is
# retargeted or removed with that view.
import re

import pytest

from _create_wizard_rig import (NODE, TEMPLATE, browser, open_app, open_wizard, select_of, sent,  # noqa: F401
                                step)

CLASSIC_GONE = 'drives a view of classic Corporate, unreachable since 1.6'

KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0yTestKeyTestKeyTestKeyTestKeyTest0 ops@example'
HA = 'Add to Proxmox Native HA'
VIEWER = ['cluster.view', 'vm.view', 'vm.create', 'storage.view', 'node.view']
GROUPS = (200, [{'group': 'prod', 'nodes': 'pve1,pve2', 'restricted': 0, 'nofailback': 0},
                {'group': 'lab', 'nodes': 'pve3', 'restricted': 0, 'nofailback': 0}])
RULES = (200, [{'group': 'keep-db', 'nodes': 'pve1', 'restricted': 1, 'nofailback': 0,
                '_pve_rule_id': 'keep-db', '_pve_rule_resources': 'vm:101', '_pve_rule_disable': 0,
                'affinity': 'positive'}])
REFUSED = "Storage 'nfs-vm' (scsi0) takes raw, qcow2, vmdk and no vhdx"
ROOT = ('Proxmox lets only root@pam set the container feature flags keyctl, fuse. This cluster is '
        'connected with an API token, and Proxmox accepts none for this.')


def _vm_last_step(app, layout):
    page = open_wizard(app, layout)
    page.locator('input[placeholder="my-virtual-machine"]').fill('vm-new')
    step(page, times=5)
    return page


def _ct_last_step(app, layout):
    page = open_wizard(app, layout, 'Container')
    page.locator('input[placeholder="my-container"]').fill('ct-new')
    step(page)
    select_of(page, TEMPLATE).select_option(TEMPLATE)
    page.locator('textarea[placeholder^="ssh-rsa"]').fill(KEY)
    step(page, times=4)
    return page


def _create(page, kind='VM'):
    page.locator('button', has_text=re.compile(rf'^\s*Create new {kind}\s*$')).last.click()
    page.wait_for_timeout(600)


def _dialog(page, layout):
    if layout == 'modern':
        return page.locator('div.max-w-2xl', has=page.locator('h2', has_text=re.compile(r'Create new (VM|Container)'))).last
    return page.locator('.corp-vm-modal').last


def test_runtime_without_ha_config_there_is_no_ha_switch(open_app):
    app = open_app('modern', admin=False, permissions=VIEWER, ha_groups=GROUPS)
    page = _vm_last_step(app, 'modern')
    assert page.locator('label', has_text=HA).count() == 0
    _create(page)
    [body] = sent(app)
    assert body['ha_enabled'] is False and body['ha_group'] == '', body
    assert not app.errors, app.errors


def test_runtime_with_ha_config_the_switch_is_there(open_app):
    app = open_app('modern', admin=False, permissions=VIEWER + ['ha.config', 'ha.view'], ha_groups=GROUPS)
    page = _vm_last_step(app, 'modern')
    page.locator('label', has_text=HA).locator('input').check()
    _create(page)
    [body] = sent(app)
    assert body['ha_enabled'] is True, body


@pytest.mark.parametrize('layout', ['modern'])
def test_runtime_the_ha_group_is_picked_from_the_cluster(open_app, layout):
    app = open_app(layout, ha_groups=GROUPS)
    page = _vm_last_step(app, layout)
    page.locator('label', has_text=HA).locator('input').check()
    section = page.locator('[data-create-ha]') if page.locator('[data-create-ha]').count() else page
    assert section.locator('input[placeholder^="Default group"]').count() == 0     # no free text
    group = select_of(page, 'prod')
    assert group.locator('option').evaluate_all('os => os.map(o => o.value)') == ['', 'prod', 'lab']
    group.select_option('lab')
    _create(page)
    [body] = sent(app)
    assert body['ha_enabled'] is True and body['ha_group'] == 'lab', body


def test_runtime_with_ha_rules_there_is_no_group_to_pick(open_app):
    app = open_app('modern', ha_groups=RULES)
    page = _ct_last_step(app, 'modern')
    page.locator('label', has_text=HA).locator('input').check()
    assert page.locator('input[placeholder^="Default group"]').count() == 0
    assert page.locator('select').filter(has=page.locator('option[value="keep-db"]')).count() == 0
    assert page.get_by_text('This cluster places HA guests with rules, not groups.').count() == 1
    _create(page, 'Container')
    [body] = sent(app, 'lxc')
    assert body['ha_enabled'] is True and body['ha_group'] == '', body


@pytest.mark.parametrize('layout', ['modern'])
def test_runtime_a_refused_create_says_why_inside_the_wizard(open_app, layout):
    app = open_app(layout, created=(400, {'error': REFUSED, 'code': 'INVALID_CREATE'}))
    page = _vm_last_step(app, layout)
    _create(page)
    dialog = _dialog(page, layout)
    assert dialog.count() == 1, 'the wizard closed'
    assert REFUSED in dialog.inner_text()
    assert dialog.get_by_role('alert').count() == 1
    # gone once the step changes
    step(page, 'Back')
    assert REFUSED not in dialog.inner_text()


@pytest.mark.parametrize('layout', ['modern'])
def test_runtime_a_full_ocfs2_datastore_is_the_servers_sentence(open_app, layout):
    said = ('ocfsdata is 90.2 % full counting the local alloc windows of its nodes (limit 90 %): PegaProx '
            'puts no new disk, clone, copy, restore, import or snapshot on it.')
    app = open_app(layout, created=(409, {'error': said, 'code': 'OCFS2_FILL_LOCKED'}))
    page = _vm_last_step(app, layout)
    _create(page)
    text = _dialog(page, layout).inner_text()
    assert said in text
    assert 'over its fill limit' not in text


def test_runtime_a_root_refusal_greys_out_keyctl_and_fuse(open_app):
    app = open_app('modern', created=(403, {'error': ROOT, 'code': 'PVE_ROOT_REQUIRED', 'reason': 'token'}))
    page = _ct_last_step(app, 'modern')
    keyctl = page.locator('label', has_text=re.compile(r'^\s*keyctl\b')).locator('input')
    fuse = page.locator('label', has_text=re.compile(r'^\s*FUSE\b')).locator('input')
    keyctl.check()
    fuse.check()
    _create(page, 'Container')
    dialog = _dialog(page, 'modern')
    assert ROOT in dialog.inner_text()
    assert 'This cluster is connected with an API token, which Proxmox never accepts for this.' in dialog.inner_text()
    assert keyctl.is_disabled() and not keyctl.is_checked()
    assert fuse.is_disabled() and not fuse.is_checked()
    # the next try goes without them
    app.server.extra[('POST', f'{NODE}/lxc')] = (200, {'success': True, 'vmid': 105})
    _create(page, 'Container')
    first, second = sent(app, 'lxc')
    assert first['keyctl'] is True and first['fuse'] is True, first
    assert second['keyctl'] is False and second['fuse'] is False, second


def test_runtime_the_warnings_of_a_create_are_shown(open_app):
    warning = 'Created, but not added to HA: no such group'
    app = open_app('modern', created=(200, {'success': True, 'vmid': 105, 'warnings': [warning]}))
    page = _vm_last_step(app, 'modern')
    _create(page)
    page.get_by_text(warning).first.wait_for(timeout=3000)
    assert page.get_by_text('VM 105 created').count() == 1


@pytest.mark.skip(reason=CLASSIC_GONE)
@pytest.mark.parametrize('kind', ['VM', 'Container'])
def test_runtime_a_refusal_is_said_once(open_app, kind):
    # inside the wizard and nowhere else: a toast at the bottom covered the wizard's own footer, and
    # the root reason stood twice, after the server's sentence and next to the flags
    answer = (400, {'error': REFUSED, 'code': 'INVALID_CREATE'}) if kind == 'VM' else (
        403, {'error': ROOT, 'code': 'PVE_ROOT_REQUIRED', 'reason': 'token'})
    # classic Corporate: Corporate Redesigned has a wizard of its own (cr_create.js)
    layout = 'corporate'
    app = open_app(layout, created=answer)
    page = (_vm_last_step if kind == 'VM' else _ct_last_step)(app, layout)
    if kind == 'Container':
        page.locator('label', has_text=re.compile(r'^\s*keyctl\b')).locator('input').check()
    _create(page, kind)
    page.wait_for_timeout(400)
    text = page.evaluate('() => document.body.innerText')
    said = REFUSED if kind == 'VM' else ROOT
    assert text.count(said) == 1, text.count(said)
    assert text.count('which Proxmox never accepts for this') == (0 if kind == 'VM' else 1)
