"""The container create wizard starts where PVE's starts and sends its mount points the way PVE reads them.

- Defaults: 512 MiB memory and 1 core (it took the VM's 2048 MiB and 2 cores), nesting on for
  an unprivileged container, IPv4 by DHCP so a container clicked through has a network, IPv6
  static with no address, which configures nothing (it was DHCP: a DHCPv6 nobody answers held
  Debian containers at boot).
- The swap field is labelled Swap: its MB/GB select names the unit, the label said (MB) next
  to GB too.
- Unprivileged off greys out and clears nesting and keyctl, as PVE's wizard does; a feature
  flag on a privileged container is root@pam's.
- A mount point has a Backup box, ticked: PVE leaves a volume mount point out of every backup
  without backup=1. The idmap placeholder was lxc.idmap's host-range syntax, which PVE
  refuses; it shows PVE's type:container:disk:count now, and a wrong map or a relative path
  stops at the disk step. The keepattrs line said what it does not do.

The runtime tests drive the built bundle in headless Chromium against the fake server of
tests/test_ha_ui.py and skip where Playwright is not installed. MK Dec 2026
"""

# Classic Corporate is gone with 1.6: an account on it opens Corporate Redesigned, which has tests of
# its own. The layouts here no longer list it; a test of a view only it had is skipped until it is
# retargeted or removed with that view.
import re

import pytest

from _create_wizard_rig import (TEMPLATE, browser, card, open_app, open_wizard, select_of, sent,  # noqa: F401
                                step)


KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0yTestKeyTestKeyTestKeyTestKeyTest0 ops@example'


def _to(app, layout, steps):
    """The wizard of a container with a hostname, a template and a key, `steps` steps on."""
    page = open_wizard(app, layout, 'Container')
    page.locator('input[placeholder="my-container"]').fill('ct-new')
    step(page)
    select_of(page, TEMPLATE).select_option(TEMPLATE)
    page.locator('textarea[placeholder^="ssh-rsa"]').fill(KEY)
    step(page, times=steps - 1)
    return page


def _create(page):
    page.locator('button', has_text=re.compile(r'^\s*Create new Container\s*$')).last.click()
    page.wait_for_timeout(500)


def _flag(page, name):
    return page.locator('label', has_text=re.compile(rf'^\s*{name}\b')).locator('input').first


@pytest.mark.parametrize('layout', ['modern'])
def test_runtime_a_container_starts_with_pves_defaults(open_app, layout):
    app = open_app(layout)
    page = _to(app, layout, 4)
    shown = {'ipv4': select_of(page, 'manual').input_value(), 'ipv6': select_of(page, 'slaac').input_value()}
    address = page.locator('input[placeholder="192.168.1.100/24"]')
    shown['address'] = address.input_value() if address.count() else None
    step(page)
    shown['nesting'] = _flag(page, 'Nesting').is_checked()
    _create(page)
    [body] = sent(app, 'lxc')
    got = {k: body.get(k) for k in ('memory', 'cores', 'swap', 'disk_size', 'unprivileged', 'nesting',
                                    'net_ip_type', 'net_ip', 'net_ip6_type', 'net_ip6')}
    # every default in one comparison, so a failure lists all that differ
    assert (got, shown) == ({'memory': 512, 'cores': 1, 'swap': 512, 'disk_size': '8', 'unprivileged': True,
                             'nesting': True, 'net_ip_type': 'dhcp', 'net_ip': '', 'net_ip6_type': 'static',
                             'net_ip6': ''},
                            {'ipv4': 'dhcp', 'ipv6': 'static', 'address': None, 'nesting': True})
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', ['modern'])
def test_runtime_swap_is_labelled_without_a_unit(open_app, layout):
    app = open_app(layout)
    page = _to(app, layout, 2)
    unit = page.locator('select').filter(has=page.locator('option[value="GB"]')).last
    unit.select_option('GB')
    labels = page.locator('label').evaluate_all('ls => ls.map(l => l.textContent.trim())')
    assert 'Swap' in labels and not [x for x in labels if '(MB)' in x], labels
    assert not app.errors, app.errors


def test_runtime_a_privileged_container_greys_out_nesting_and_keyctl(open_app):
    app = open_app('modern')
    page = _to(app, 'modern', 5)
    nesting, keyctl, unpriv = _flag(page, 'Nesting'), _flag(page, 'keyctl'), _flag(page, 'Unprivileged Container')
    keyctl.check()
    unpriv.uncheck()
    assert nesting.is_disabled() and not nesting.is_checked()
    assert keyctl.is_disabled() and not keyctl.is_checked()
    assert not _flag(page, 'FUSE').is_disabled()
    _create(page)
    [body] = sent(app, 'lxc')
    assert body['unprivileged'] is False and body['nesting'] is False and body['keyctl'] is False, body
    assert not app.errors, app.errors


def test_runtime_a_mount_point_is_in_the_backups_unless_unticked(open_app):
    app = open_app('modern')
    page = _to(app, 'modern', 3)
    add = page.locator('button', has_text='Add Mount Point').last
    add.click()
    add.click()
    first, second = card(page, r'\(mp0\)'), card(page, r'\(mp1\)')
    assert first.locator('label', has_text='Backup').count() == 1
    assert first.locator('label', has_text='Backup').locator('input').is_checked()
    second.locator('label', has_text='Backup').locator('input').uncheck()
    step(page, times=2)
    _create(page)
    [body] = sent(app, 'lxc')
    assert [d.get('backup') for d in body['additional_disks']] == [True, False], body
    assert not app.errors, app.errors


def test_runtime_idmap_and_keepattrs_say_what_pve_takes(open_app):
    app = open_app('modern')
    page = _to(app, 'modern', 3)
    page.locator('button', has_text='Add Mount Point').last.click()
    mp = card(page, r'\(mp0\)')
    idmap = mp.locator('input.font-mono')
    assert idmap.get_attribute('placeholder') == 'u:1000:1000:1;g:1000:1000:1'
    assert mp.get_by_text('Keep attributes: take owner, group and mode from the mount point directory').count() == 1
    assert mp.get_by_text('preserve xattrs').count() == 0

    idmap.fill('u 0 100000 65536')                       # lxc.idmap's syntax, refused by PVE
    mp.locator('input[placeholder="/mnt/data"]').fill('mnt/data')
    step(page)
    assert mp.locator('[data-step-error="mp0_idmap"]').inner_text().strip().startswith('Use passthrough or entries like')
    assert mp.locator('[data-step-error="mp0_path"]').inner_text().strip() == (
        'Enter an absolute path inside the container, like /mnt/data')
    idmap.fill('passthrough')
    mp.locator('input[placeholder="/mnt/data"]').fill('/srv/share')
    mp.locator('label', has_text='Keep attributes').locator('input').check()
    step(page)
    assert page.locator('[data-step-error]').count() == 0
    step(page)
    _create(page)
    [body] = sent(app, 'lxc')
    [disk] = body['additional_disks']
    assert (disk['idmap'], disk['keepattrs'], disk['path']) == ('passthrough', True, '/srv/share'), body
    assert not app.errors, app.errors
