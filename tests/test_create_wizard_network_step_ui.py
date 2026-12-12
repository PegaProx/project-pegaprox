"""The network step of the create wizard holds what the server refuses, and reads right.

The server checks every NIC value against PVE's format before it builds net0 (a VLAN tag of
1-4094, a unicast MAC other than the all-zero one, the MTU range of a VM or a container, a
rate, a container's static address with its prefix length). The wizard sent them unchecked and
the refusal came after the last step; now each stops at the network step with the reason
under its field, and the
advanced fold of the VM opens when one of its fields is refused. The rate label read
'Rate Limit (MB/s) (MB/s)' (its translation carries the unit), and the container's MAC
placeholder was cut off in a third of the row; it says 'auto' as PVE does.

The runtime tests drive the built bundle in headless Chromium against the fake server of
tests/test_ha_ui.py and skip where Playwright is not installed. MK Dec 2026
"""

# Classic Corporate is gone with 1.6: an account on it opens Corporate Redesigned, which has tests of
# its own. The layouts here no longer list it; a test of a view only it had is skipped until it is
# retargeted or removed with that view.
import re

import pytest

from _create_wizard_rig import (TEMPLATE, browser, open_app, open_wizard, select_of, sent,  # noqa: F401
                                step)

CLASSIC_GONE = 'drives a view of classic Corporate, unreachable since 1.6'

KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0yTestKeyTestKeyTestKeyTestKeyTest0 ops@example'


def _vm_network(app, layout):
    page = open_wizard(app, layout)
    page.locator('input[placeholder="my-virtual-machine"]').fill('vm-new')
    step(page, times=4)
    page.get_by_text('Bridge / VNet').first.wait_for(timeout=3000)
    return page


def _ct_network(app, layout):
    page = open_wizard(app, layout, 'Container')
    page.locator('input[placeholder="my-container"]').fill('ct-new')
    step(page)
    select_of(page, TEMPLATE).select_option(TEMPLATE)
    page.locator('textarea[placeholder^="ssh-rsa"]').fill(KEY)
    step(page, times=3)
    page.get_by_text('IPv4').first.wait_for(timeout=3000)
    return page


def _err(page, key):
    return page.locator(f'[data-step-error="{key}"]')


def _field(page, label):
    # the input right under its label
    return page.locator('label', has_text=label).locator('xpath=following-sibling::input[1]').first


def _labels(page):
    return page.locator('label').evaluate_all('ls => ls.map(l => l.textContent.trim())')


@pytest.mark.skip(reason=CLASSIC_GONE)
@pytest.mark.parametrize('kind', ['VM', 'Container'])
def test_runtime_the_rate_label_names_its_unit_once(open_app, kind):
    # classic Corporate: Corporate Redesigned has a wizard of its own (cr_create.js)
    layout = 'corporate'
    app = open_app(layout)
    page = _vm_network(app, layout) if kind == 'VM' else _ct_network(app, layout)
    if kind == 'VM':
        page.locator('summary', has_text='Advanced Network').click()
    rates = [x for x in _labels(page) if x.startswith('Rate Limit')]
    assert rates == ['Rate Limit (MB/s)'], rates


def test_runtime_the_container_mac_placeholder_fits(open_app):
    app = open_app('modern')
    page = _ct_network(app, 'modern')
    mac = _field(page, 'MAC Address')
    assert mac.get_attribute('placeholder') == 'auto'
    fits = mac.evaluate('''el => { const c = document.createElement('canvas').getContext('2d');
        c.font = getComputedStyle(el).font; return c.measureText(el.placeholder).width < el.clientWidth; }''')
    assert fits


@pytest.mark.parametrize('layout', ['modern'])
def test_runtime_vm_nic_values_the_server_refuses_stop_at_their_step(open_app, layout):
    app = open_app(layout)
    page = _vm_network(app, layout)
    vlan, mac = _field(page, 'VLAN'), _field(page, 'MAC Address')
    vlan.fill('5000')
    mac.fill('01:00:5e:00:00:01')                 # multicast
    page.locator('summary', has_text='Advanced Network').click()
    mtu = _field(page, 'MTU')
    mtu.fill('70000')
    page.locator('summary', has_text='Advanced Network').click()   # folded again
    step(page)
    assert _err(page, 'net_tag').inner_text().strip() == 'A VLAN tag is a whole number from 1 to 4094'
    assert _err(page, 'net_macaddr').inner_text().strip().startswith('Enter a unicast MAC address')
    # the fold opens for the field it holds
    assert _err(page, 'net_mtu').is_visible()
    assert _err(page, 'net_mtu').inner_text().strip() == 'MTU is a whole number from 1 to 65520'
    vlan.fill('10')
    mac.fill('BC:24:11:00:00:01')
    mtu.fill('9000')
    step(page)
    assert page.locator('[data-step-error]').count() == 0
    page.locator('button', has_text=re.compile(r'^\s*Create new VM\s*$')).last.click()
    page.wait_for_timeout(500)
    [body] = sent(app)
    assert (body['net_tag'], body['net_macaddr'], body['net_mtu']) == ('10', 'BC:24:11:00:00:01', '9000'), body


@pytest.mark.parametrize('kind', ['VM', 'Container'])
def test_runtime_the_all_zero_mac_stops_at_the_network_step(open_app, kind):
    app = open_app('modern')
    page = _vm_network(app, 'modern') if kind == 'VM' else _ct_network(app, 'modern')
    mac = _field(page, 'MAC Address')
    mac.fill('00:00:00:00:00:00')                 # fits the pattern, QEMU reads it as unset
    step(page)
    assert _err(page, 'net_macaddr').count() == 1, 'the wizard went on with the all-zero MAC'
    assert _err(page, 'net_macaddr').inner_text().strip().startswith('Enter a unicast MAC address')
    mac.fill('BC:24:11:00:00:00')
    step(page)
    assert page.locator('[data-step-error]').count() == 0
    page.locator('button', has_text=re.compile(rf'^\s*Create new {kind}\s*$')).last.click()
    page.wait_for_timeout(500)
    [body] = sent(app, 'qemu' if kind == 'VM' else 'lxc')
    assert body['net_macaddr'] == 'BC:24:11:00:00:00', body
    assert not app.errors, app.errors


def test_runtime_a_container_static_address_needs_its_prefix(open_app):
    app = open_app('modern')
    page = _ct_network(app, 'modern')
    # IPv4 starts on DHCP, the address fields come with Static
    assert page.locator('input[placeholder="192.168.1.100/24"]').count() == 0
    select_of(page, 'manual').select_option('static')
    page.locator('input[placeholder="192.168.1.100/24"]').fill('192.168.1.5')
    page.locator('input[placeholder="192.168.1.1"]').fill('gateway')
    page.locator('input[placeholder="2001:db8::100/64"]').fill('2001:db8::5')
    _field(page, 'MTU').fill('32')
    step(page)
    assert _err(page, 'net_ip').inner_text().strip() == 'Enter an IPv4 address with prefix length, like 192.0.2.10/24'
    assert _err(page, 'net_gw').inner_text().strip() == 'The gateway is an IPv4 address, like 192.0.2.1'
    assert _err(page, 'net_ip6').inner_text().strip().startswith('Enter an IPv6 address with prefix length')
    assert _err(page, 'net_mtu').inner_text().strip() == 'MTU is a whole number from 64 to 65535'
    page.locator('input[placeholder="192.168.1.100/24"]').fill('192.168.1.5/24')
    page.locator('input[placeholder="192.168.1.1"]').fill('192.168.1.1')
    page.locator('input[placeholder="2001:db8::100/64"]').fill('2001:db8::5/64')
    _field(page, 'MTU').fill('1500')
    step(page)
    assert page.locator('[data-step-error]').count() == 0
    page.locator('button', has_text=re.compile(r'^\s*Create new Container\s*$')).last.click()
    page.wait_for_timeout(500)
    [body] = sent(app, 'lxc')
    assert (body['net_ip'], body['net_gw'], body['net_ip6']) == ('192.168.1.5/24', '192.168.1.1', '2001:db8::5/64'), body
    assert not app.errors, app.errors
