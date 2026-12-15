"""The container steps of the Corporate Redesigned create wizard (web/src/cr_create.js): what each one
starts with, what it refuses before the server does, and the body each choice sends.

- General: the root password with its twin or an SSH key (typed or loaded from a file), nesting on
  for an unprivileged container and off for a privileged one, the flags only root@pam may set by
  the kind of container they are for.
- Template: the templates of the node's architecture, the others on request, by template storage.
- Disks: the root disk and mount points with PVE's options (quota where PVE has it, no nodev or
  noexec on the root disk), paths absolute and each once.
- CPU, memory, network (IPv4 DHCP and IPv6 unconfigured at first, host-managed not with SLAAC), DNS.

The body is the one the preview route gets; the fake server answers it with the parameters the
create route builds (ct_create_params), so the tests read what Proxmox VE would be sent. The
runtime tests drive the built bundle in headless Chromium against tests/_cr_create_rig.py and skip
where Playwright is not installed. MK Dec 2026
"""
import pytest

from _cr_create_rig import (ARM_TEMPLATE, CT_DIALOG, NODES_STATUS, TEMPLATE, browser, cr_app, created, error_of,  # noqa: F401
                            field, kv, next_step, open_cr, previews, step_id, to_step, wait_preview)

KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl admin@lab'


def _ct(app):
    return open_cr(app, 'Container')


def _creds(page, password='secret1'):
    field(page, 'password').fill(password)
    field(page, 'password_again').fill(password)


def _template(page):
    to_step(page, 'template')
    page.wait_for_function("""() => document.querySelectorAll('[data-cr-cw-field="template"] option').length > 1""")
    field(page, 'template').select_option(TEMPLATE)


def _confirm(page):
    to_step(page, 'confirm')
    wait_preview(page)
    return kv(page)


def _fold(page, fold):
    page.locator(f'{CT_DIALOG} [data-cr-cw-fold="{fold}"] > button').click()


def test_runtime_a_container_clicked_through_is_what_pves_wizard_makes(cr_app):
    app = cr_app()
    page = _ct(app)
    assert field(page, 'vmid').input_value() == '105' and field(page, 'hostname').input_value() == ''
    assert field(page, 'hostname').get_attribute('placeholder') == 'ct-105'
    assert field(page, 'unprivileged').is_checked() and field(page, 'nesting').is_checked()
    _creds(page)
    _template(page)
    assert field(page, 'tmpl_storage').input_value() == 'local'
    next_step(page)
    assert step_id(page) == 'disks'
    assert field(page, 'storage').input_value() == 'local-lvm' and field(page, 'disk_size').input_value() == '8'
    assert page.locator(f'{CT_DIALOG} [data-cr-cw-slot]').evaluate_all('els => els.map(e => e.dataset.crCwSlot)') == ['rootfs']
    next_step(page)
    assert field(page, 'cores').input_value() == '1' and field(page, 'cpulimit').count() == 0
    next_step(page)
    assert page.locator(f'{CT_DIALOG} [data-cr-cw-field="memory"] input').input_value() == '512'
    assert page.locator(f'{CT_DIALOG} [data-cr-cw-field="swap"] input').input_value() == '512'
    next_step(page)
    assert field(page, 'net_name').input_value() == 'eth0' and field(page, 'net_bridge').input_value() == 'vmbr0'
    assert field(page, 'net_firewall').is_checked()
    on = lambda name: field(page, name).locator('[aria-checked="true"]').get_attribute('data-cr-cw-choice')  # noqa: E731
    assert on('net_ip_type') == 'dhcp' and on('net_ip6_type') == 'static'
    assert 'IPv6 stays unconfigured' in page.locator(f'{CT_DIALOG} [data-cr-vc-sec="ipv6"]').inner_text()
    next_step(page)
    assert step_id(page) == 'dns' and field(page, 'dns_domain').get_attribute('placeholder') == 'Use host settings'
    rows = _confirm(page)
    [body] = previews(app, 'lxc')
    assert body == {
        'vmid': 105, 'protection': False, 'onboot': False, 'template': TEMPLATE, 'password': 'secret1', 'unprivileged': True,
        'nesting': True, 'keyctl': False, 'fuse': False, 'mknod': False, 'storage': 'local-lvm', 'disk_size': '8', 'cores': 1,
        'memory': 512, 'swap': 512, 'net_name': 'eth0', 'net_bridge': 'vmbr0', 'net_firewall': True, 'net_ip_type': 'dhcp',
        'net_ip6_type': 'static', 'net_disconnected': False, 'start': False}, body
    assert rows == {'vmid': '105', 'hostname': 'ct-105', 'ostemplate': TEMPLATE, 'password': 'hidden', 'unprivileged': '1',
                    'features': 'nesting=1', 'rootfs': 'local-lvm:8', 'cores': '1', 'memory': '512', 'swap': '512',
                    'net0': 'name=eth0,bridge=vmbr0,ip=dhcp,firewall=1'}, rows
    summary = page.locator(f'{CT_DIALOG} [data-cr-cw-summary]').inner_text()
    for text in ('CT ID', 'ct-105', 'debian-12-standard_12.7-1_amd64', '1 core', '0.5 GiB', '1 disk · 8 GiB', 'vmbr0'):
        assert text in summary, (text, summary)
    # the template by its short name, the volume ID in its title
    assert 'tar.zst' not in summary and 'local:' not in summary, summary
    assert page.locator(f'{CT_DIALOG} [data-cr-cw-tile="template"] strong').get_attribute('title') == TEMPLATE
    cards = page.locator(f'{CT_DIALOG} [data-cr-cw-edit]').evaluate_all('bs => bs.map(b => b.dataset.crCwEdit)')
    assert cards == ['general', 'template', 'disks', 'cpu', 'memory', 'network'], cards
    page.locator(f'{CT_DIALOG} [data-cr-cw-create]').click()
    page.locator(CT_DIALOG).wait_for(state='detached', timeout=5000)
    assert created(app, 'lxc') == [body]
    page.get_by_text('Container 105 created').first.wait_for(timeout=3000)
    assert not app.errors, app.errors


def test_runtime_root_gets_a_password_of_five_with_its_twin_or_a_key(cr_app):
    app = cr_app()
    page = _ct(app)
    next_step(page)
    assert step_id(page) == 'general'
    assert error_of(page, 'password').inner_text() == 'Enter a root password or an SSH public key to create the container.'
    assert page.evaluate('() => document.activeElement.dataset.crCwField') == 'password'
    field(page, 'password').fill('abc')
    assert error_of(page, 'password').inner_text() == 'The root password needs at least 5 characters'
    # counted in characters as the server and Proxmox VE count them: three emoji are six UTF-16 units
    emoji = chr(0x1F511) * 3
    field(page, 'password').fill(emoji)
    field(page, 'password_again').fill(emoji)
    assert error_of(page, 'password').inner_text() == 'The root password needs at least 5 characters'
    field(page, 'password').fill(chr(0x1F511) * 5)
    assert error_of(page, 'password').count() == 0
    field(page, 'password').fill('secret1')
    field(page, 'password_again').fill('secret2')
    assert error_of(page, 'password_again').inner_text() == 'Passwords do not match'
    # a key alone is enough; each of its lines must be a key
    field(page, 'password').fill('')
    field(page, 'password_again').fill('')
    field(page, 'ssh_public_keys').fill(f'{KEY}\nnot a key')
    assert error_of(page, 'ssh_public_keys').inner_text() == 'Line 2 is no OpenSSH public key'
    field(page, 'ssh_public_keys').fill('')
    # PVE's wizard loads key files: appended, one a line; one past the 64 KiB the server takes is refused
    page.locator(f'{CT_DIALOG} [data-cr-cw-keyfile-input]').set_input_files(
        {'name': 'id_ed25519.pub', 'mimeType': 'text/plain', 'buffer': (KEY + '\n').encode()})
    page.wait_for_function("""() => document.querySelector('[data-cr-cw-field="ssh_public_keys"]').value.length > 0""")
    page.locator(f'{CT_DIALOG} [data-cr-cw-keyfile-input]').set_input_files(
        {'name': 'big.pub', 'mimeType': 'text/plain', 'buffer': b'x' * (70 * 1024)})
    assert error_of(page, 'keyfile').inner_text() == 'The files picked come to more than 64 KiB'
    assert field(page, 'ssh_public_keys').input_value() == KEY
    # so are many small ones that come to more together
    page.locator(f'{CT_DIALOG} [data-cr-cw-keyfile-input]').set_input_files(
        [{'name': f'k{i}.pub', 'mimeType': 'text/plain', 'buffer': b'x' * (20 * 1024)} for i in range(4)])
    assert error_of(page, 'keyfile').inner_text() == 'The files picked come to more than 64 KiB'
    assert field(page, 'ssh_public_keys').input_value() == KEY
    next_step(page)
    assert step_id(page) == 'template'
    _template(page)
    rows = _confirm(page)
    body = previews(app, 'lxc')[-1]
    assert 'password' not in body and body['ssh_public_keys'] == KEY, body
    assert rows['ssh-public-keys'] == KEY and 'password' not in rows, rows
    assert not app.errors, app.errors


def test_runtime_nesting_and_the_root_only_flags_follow_the_kind_of_container(cr_app):
    app = cr_app()
    page = _ct(app)
    _creds(page)
    _fold(page, 'ct-features')
    assert field(page, 'mount_nfs').is_disabled() and not field(page, 'keyctl').is_disabled()
    assert 'Mount NFS, Mount CIFS/SMB: Privileged containers only' in page.locator(f'{CT_DIALOG} [data-cr-cw-why-off="features"]').inner_text()
    field(page, 'keyctl').check(force=True)
    field(page, 'unprivileged').uncheck(force=True)
    # a privileged container: no nesting, keyctl or mknod, a mount of NFS or CIFS instead
    assert field(page, 'nesting').is_disabled() and not field(page, 'nesting').is_checked()
    assert field(page, 'keyctl').is_disabled() and not field(page, 'keyctl').is_checked() and field(page, 'mknod').is_disabled()
    assert 'keyctl, mknod: Unprivileged containers only' in page.locator(f'{CT_DIALOG} [data-cr-cw-why-off="features"]').inner_text()
    field(page, 'mount_nfs').check(force=True)
    field(page, 'mount_cifs').check(force=True)
    field(page, 'fuse').check(force=True)
    _template(page)
    rows = _confirm(page)
    body = previews(app, 'lxc')[-1]
    assert (body['unprivileged'], body['nesting'], body['keyctl'], body['fuse'], body['mount']) == (False, False, False, True, 'nfs;cifs'), body
    assert rows['unprivileged'] == '0' and rows['features'] == 'fuse=1,mount=nfs;cifs', rows


def test_runtime_flags_proxmox_takes_from_root_only_are_greyed_out_after_a_refusal(cr_app):
    answer = (403, {'error': 'Proxmox VE lets only root@pam set the container feature flags keyctl, and this cluster '
                             'connects with an API token', 'code': 'PVE_ROOT_REQUIRED', 'reason': 'token'})
    app = cr_app(created=answer)
    page = _ct(app)
    _creds(page)
    _fold(page, 'ct-features')
    field(page, 'keyctl').check(force=True)
    _template(page)
    _confirm(page)
    assert previews(app, 'lxc')[-1]['keyctl'] is True
    page.locator(f'{CT_DIALOG} [data-cr-cw-create]').click()
    note = page.locator(f'{CT_DIALOG} [data-cr-cw-server-error="PVE_ROOT_REQUIRED"]')
    note.wait_for(timeout=5000)
    assert page.evaluate('() => document.activeElement.dataset.crCwServerError') == 'PVE_ROOT_REQUIRED'
    note.locator('[data-cr-cw-edit-in="general"]').click()
    assert step_id(page) == 'general'
    for flag in ('keyctl', 'fuse', 'mknod', 'mount_nfs', 'mount_cifs'):
        assert field(page, flag).is_disabled() and not field(page, flag).is_checked(), flag
    assert 'API token' in page.locator(f'{CT_DIALOG} [data-cr-cw-fold="ct-features"]').inner_text()
    assert field(page, 'nesting').is_checked() and not field(page, 'nesting').is_disabled()
    rows = _confirm(page)
    body = previews(app, 'lxc')[-1]
    assert body['keyctl'] is False and body['nesting'] is True and rows['features'] == 'nesting=1', (body, rows)


@pytest.mark.parametrize('arch', ['amd64', 'arm64'])
def test_runtime_templates_of_the_nodes_architecture_and_the_others_on_request(cr_app, arch):
    app = cr_app(nodes_status=[dict(NODES_STATUS[0], arch=arch)])
    page = _ct(app)
    _creds(page)
    to_step(page, 'template')
    page.wait_for_function("""() => document.querySelectorAll('[data-cr-cw-field="template"] option').length > 1""")
    names = lambda: field(page, 'template').locator('option').evaluate_all('os => os.map(o => o.value).filter(Boolean)')  # noqa: E731
    shown = ['local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst', 'local:vztmpl/alpine-3.22-default_20250617_amd64.tar.xz',
             ARM_TEMPLATE, 'local:vztmpl/custom-rootfs.tar.gz']
    hint = page.locator(f'{CT_DIALOG} [data-cr-cw-arch-hidden]')
    if arch == 'amd64':
        assert names() == [v for v in shown if v != ARM_TEMPLATE]
        assert hint.inner_text() == '1 template for another architecture is hidden'
    else:
        assert names() == [ARM_TEMPLATE, 'local:vztmpl/custom-rootfs.tar.gz']
        assert hint.inner_text() == '2 templates for other architectures are hidden'
    assert f'Node architecture: {arch}' in page.locator(f'{CT_DIALOG} [data-cr-cw-step="template"]').inner_text()
    option = field(page, 'template').locator(f'option[value="{ARM_TEMPLATE}"]')
    field(page, 'all_arch').check(force=True)
    assert names() == shown and hint.count() == 0
    assert option.inner_text() == 'debian-13-standard_13.1-2_arm64.tar.zst · arm64 · 120 MiB'
    field(page, 'template').select_option('local:vztmpl/alpine-3.22-default_20250617_amd64.tar.xz')
    other = page.locator(f'{CT_DIALOG} [data-cr-upd-note="arch"]')
    assert (other.count() == 1) == (arch == 'arm64')
    if arch == 'arm64':
        assert other.inner_text() == 'This template is built for amd64; pve1 runs arm64.'
    # the filter, and Escape in it clears it without closing the dialog
    field(page, 'all_arch').uncheck(force=True)
    page.locator(f'{CT_DIALOG} [data-cr-cw-filter="template"]').fill('debian')
    assert 'local:vztmpl/custom-rootfs.tar.gz' not in names()
    page.locator(f'{CT_DIALOG} [data-cr-cw-filter="template"]').press('Escape')
    assert page.locator(f'{CT_DIALOG} [data-cr-cw-filter="template"]').input_value() == '' and page.locator(CT_DIALOG).count() == 1
    # another template storage lists its own; the template picked goes
    field(page, 'tmpl_storage').select_option('tpl-nfs')
    page.wait_for_function("""() => !/Reading/.test(document.querySelector('[data-cr-cw-field="template"] option').textContent)""")
    assert field(page, 'template').input_value() == ''
    ubuntu = 'tpl-nfs:vztmpl/ubuntu-24.04-standard_24.04-2_amd64.tar.zst'
    assert names() == ([ubuntu] if arch == 'amd64' else [])
    assert (hint.count() == 1) == (arch == 'arm64')
    next_step(page)
    assert step_id(page) == 'template' and error_of(page, 'template').inner_text() == 'Pick a template for the container'
    assert not app.errors, app.errors


def test_runtime_root_disk_and_mount_points_go_out_with_pves_options(cr_app):
    app = cr_app()
    page = _ct(app)
    _creds(page)
    _template(page)
    next_step(page)
    page.locator(f'{CT_DIALOG} [data-cr-cw-disk="0"] [data-cr-cw-fold] > button').click()
    # an unprivileged container has no quota, and ZFS none either
    assert field(page, 'rootfs_quota').is_disabled()
    assert page.locator(f'{CT_DIALOG} [data-cr-cw-why-off="rootfs_quota"]').inner_text() == 'Not on ZFS and not in unprivileged containers'
    opts = field(page, 'rootfs_mountoptions').locator('[data-cr-cw-opt]').evaluate_all('xs => xs.map(x => x.dataset.crCwOpt)')
    assert opts == ['discard', 'lazytime', 'noatime', 'nosuid'], opts
    page.locator(f'{CT_DIALOG} [data-cr-step="general"] button').click()
    field(page, 'unprivileged').uncheck(force=True)
    page.locator(f'{CT_DIALOG} [data-cr-step="disks"] button').click()
    field(page, 'storage').select_option('tank')
    assert field(page, 'rootfs_quota').is_disabled()
    field(page, 'storage').select_option('ct-dir')
    field(page, 'disk_size').fill('12')
    field(page, 'rootfs_quota').check(force=True)
    field(page, 'rootfs_acl').locator('[data-cr-cw-choice="1"]').click()
    for opt in ('noatime', 'nosuid'):
        field(page, 'rootfs_mountoptions').locator(f'[data-cr-cw-opt="{opt}"]').check()
    field(page, 'rootfs_replicate').uncheck(force=True)
    page.locator(f'{CT_DIALOG} [data-cr-cw-add="mp"]').click()
    assert field(page, 'additional_disks[0].path').input_value() == '/mnt/data0'
    assert field(page, 'additional_disks[0].storage').input_value() == 'ct-dir'
    assert page.locator(f'{CT_DIALOG} [data-cr-cw-slot]').evaluate_all('els => els.map(e => e.dataset.crCwSlot)') == ['rootfs', 'mp0']
    field(page, 'additional_disks[0].storage').select_option('local-lvm')
    field(page, 'additional_disks[0].size').fill('16')
    field(page, 'additional_disks[0].path').fill('/srv/data')
    field(page, 'additional_disks[0].backup').uncheck(force=True)
    mp = page.locator(f'{CT_DIALOG} [data-cr-cw-disk="1"]')
    mp.locator('[data-cr-cw-fold] > button').click()
    opts = field(page, 'additional_disks[0].mountoptions').locator('[data-cr-cw-opt]').evaluate_all('xs => xs.map(x => x.dataset.crCwOpt)')
    assert opts == ['discard', 'lazytime', 'noatime', 'nodev', 'noexec', 'nosuid'], opts
    field(page, 'additional_disks[0].ro').check(force=True)
    field(page, 'additional_disks[0].acl').locator('[data-cr-cw-choice="0"]').click()
    for opt in ('noexec', 'nodev'):
        field(page, 'additional_disks[0].mountoptions').locator(f'[data-cr-cw-opt="{opt}"]').check()
    field(page, 'additional_disks[0].keepattrs').check(force=True)
    page.locator(f'{CT_DIALOG} [data-cr-cw-passthrough="1"]').click()
    assert 'pve-container 6.1.6 or newer' in mp.inner_text()
    rows = _confirm(page)
    body = previews(app, 'lxc')[-1]
    assert {k: v for k, v in body.items() if k.startswith(('rootfs_', 'storage', 'disk_size', 'additional'))} == {
        'storage': 'ct-dir', 'disk_size': '12', 'rootfs_quota': True, 'rootfs_acl': '1', 'rootfs_mountoptions': ['noatime', 'nosuid'],
        'rootfs_replicate': False,
        'additional_disks': [{'storage': 'local-lvm', 'size': '16', 'path': '/srv/data', 'backup': False, 'ro': True, 'acl': '0',
                              'mountoptions': ['nodev', 'noexec'], 'keepattrs': True, 'idmap': 'passthrough'}]}, body
    assert rows['rootfs'] == 'ct-dir:12,quota=1,acl=1,mountoptions=noatime;nosuid,replicate=0', rows
    assert rows['mp0'] == 'local-lvm:16,mp=/srv/data,idmap=passthrough,keepattrs=1,ro=1,acl=0,mountoptions=nodev;noexec', rows
    assert '2 disks · 28 GiB' in page.locator(f'{CT_DIALOG} [data-cr-cw-summary]').inner_text()
    assert not app.errors, app.errors


def test_runtime_mount_point_paths_are_absolute_and_each_once(cr_app):
    app = cr_app()
    page = _ct(app)
    _creds(page)
    _template(page)
    next_step(page)
    add = page.locator(f'{CT_DIALOG} [data-cr-cw-add="mp"]')
    add.click()
    add.click()
    assert [field(page, f'additional_disks[{i}].path').input_value() for i in (0, 1)] == ['/mnt/data0', '/mnt/data1']
    field(page, 'additional_disks[0].path').fill('srv')
    field(page, 'additional_disks[1].path').fill('/srv/../etc')
    next_step(page)
    assert step_id(page) == 'disks'
    for i in (0, 1):
        assert error_of(page, f'additional_disks[{i}].path').inner_text() == 'Enter an absolute path inside the container, like /mnt/data'
    field(page, 'additional_disks[0].path').fill('/srv/data')
    field(page, 'additional_disks[1].path').fill('/srv/data/')
    assert error_of(page, 'additional_disks[1].path').inner_text() == 'Two mount points cannot share a path'
    field(page, 'additional_disks[1].path').fill('/srv/logs')
    mp = page.locator(f'{CT_DIALOG} [data-cr-cw-disk="2"]')
    mp.locator('[data-cr-cw-fold] > button').click()
    field(page, 'additional_disks[1].idmap').fill('u:0:100000')
    mp.locator('[data-cr-cw-fold] > button').click()       # closed again: the error opens it
    next_step(page)
    assert step_id(page) == 'disks' and mp.locator('[data-cr-cw-fold]').get_attribute('data-open') == '1'
    assert error_of(page, 'additional_disks[1].idmap').inner_text().startswith('Use passthrough or entries like')
    field(page, 'additional_disks[1].idmap').fill('u:0:100000:65536;g:0:100000:65536')
    page.locator(f'{CT_DIALOG} [data-cr-cw-remove="1"]').click()
    assert page.locator(f'{CT_DIALOG} [data-cr-cw-slot]').evaluate_all('els => els.map(e => e.dataset.crCwSlot)') == ['rootfs', 'mp0']
    rows = _confirm(page)
    assert rows['mp0'] == 'local-lvm:8,mp=/srv/logs,backup=1,idmap=u:0:100000:65536;g:0:100000:65536', rows


def test_runtime_cpu_and_memory_keep_to_pves_ranges(cr_app):
    app = cr_app()
    page = _ct(app)
    _creds(page)
    _template(page)
    to_step(page, 'cpu')
    field(page, 'cores').fill('0')
    _fold(page, 'cpu-adv')
    field(page, 'cpulimit').fill('9000')
    next_step(page)
    assert step_id(page) == 'cpu'
    assert error_of(page, 'cores').inner_text() == 'A whole number from 1 to 8192'
    assert error_of(page, 'cpulimit').inner_text() == 'A number from 0 to 8192, with up to two decimals'
    field(page, 'cores').fill('4')
    field(page, 'cpulimit').fill('1.5')
    field(page, 'cpuunits').fill('300')
    assert page.locator(f'{CT_DIALOG} [data-cr-cw-sum="cpu"]').inner_text() == '4 cores'
    next_step(page)
    memory = page.locator(f'{CT_DIALOG} [data-cr-cw-field="memory"] input')
    swap = page.locator(f'{CT_DIALOG} [data-cr-cw-field="swap"] input')
    memory.fill('8')
    swap.fill('')
    next_step(page)
    assert step_id(page) == 'memory'
    assert error_of(page, 'memory').inner_text() == 'At least 16 MiB' and error_of(page, 'swap').inner_text() == 'A whole number of at least 0'
    memory.fill('2048')
    swap.fill('0')
    rows = _confirm(page)
    assert (rows['cores'], rows['cpulimit'], rows['cpuunits'], rows['memory'], rows['swap']) == ('4', '1.5', '300', '2048', '0'), rows


def test_runtime_the_network_device_and_its_ipv4_and_ipv6(cr_app):
    app = cr_app()
    page = _ct(app)
    _creds(page)
    _template(page)
    to_step(page, 'network')
    field(page, 'net_name').fill('eth 0')
    field(page, 'net_ip_type').locator('[data-cr-cw-choice="static"]').click()
    field(page, 'net_ip').fill('10.0.0.300/24')
    field(page, 'net_ip6').fill('')
    field(page, 'net_gw6').fill('2001:db8::1')
    _fold(page, 'network-adv')
    field(page, 'net_mtu').fill('50')
    next_step(page)
    assert step_id(page) == 'network'
    assert error_of(page, 'net_name').inner_text() == '1 to 15 letters, digits, dots, hyphens or underscores'
    assert error_of(page, 'net_ip').inner_text() == 'Enter an IPv4 address with prefix length, like 192.0.2.10/24'
    assert error_of(page, 'net_gw6').inner_text() == 'A gateway needs an address'
    assert error_of(page, 'net_mtu').inner_text() == 'MTU is a whole number from 64 to 65535'
    field(page, 'net_name').fill('lan0')
    field(page, 'net_ip').fill('10.0.0.30/24')
    field(page, 'net_gw').fill('10.0.0.1')
    field(page, 'net_gw6').fill('')
    field(page, 'net_mtu').fill('9000')
    field(page, 'net_tag').fill('20')
    field(page, 'net_rate').fill('12.5')
    # host-managed takes no SLAAC, unless the NIC is disconnected
    field(page, 'net_ip6_type').locator('[data-cr-cw-choice="slaac"]').click()
    field(page, 'net_host_managed').check(force=True)
    next_step(page)
    assert step_id(page) == 'network'
    assert error_of(page, 'net_host_managed').inner_text() == 'A host-managed interface takes DHCP or a static IPv6 address, not SLAAC'
    field(page, 'net_ip6_type').locator('[data-cr-cw-choice="static"]').click()
    field(page, 'net_ip6').fill('2001:db8::30/64')
    field(page, 'net_gw6').fill('2001:db8::1')
    rows = _confirm(page)
    assert rows['net0'] == ('name=lan0,bridge=vmbr0,ip=10.0.0.30/24,gw=10.0.0.1,ip6=2001:db8::30/64,gw6=2001:db8::1,tag=20,firewall=1,'
                            'mtu=9000,rate=12.5,host-managed=1'), rows
    body = previews(app, 'lxc')[-1]
    assert body['net_ip_type'] == 'static' and body['net_ip6_type'] == 'static' and body['net_host_managed'] is True, body


def test_runtime_dns_takes_names_and_addresses(cr_app):
    app = cr_app()
    page = _ct(app)
    _creds(page)
    _template(page)
    to_step(page, 'dns')
    field(page, 'dns_domain').fill('lab.example bad_name')
    field(page, 'dns_servers').fill('192.0.2.53, 2001:db8::53 10.0.0.256')
    next_step(page)
    assert step_id(page) == 'dns'
    assert error_of(page, 'dns_domain').inner_text() == 'DNS names separated by spaces, like example.com'
    assert error_of(page, 'dns_servers').inner_text() == '10.0.0.256 is no IP address'
    field(page, 'dns_domain').fill('lab.example  example.org')
    field(page, 'dns_servers').fill('192.0.2.53, 2001:db8::53 fe80::1%eth0')
    rows = _confirm(page)
    assert rows['searchdomain'] == 'lab.example example.org' and rows['nameserver'] == '192.0.2.53 2001:db8::53 fe80::1%eth0', rows
    cards = page.locator(f'{CT_DIALOG} [data-cr-cw-edit]').evaluate_all('bs => bs.map(b => b.dataset.crCwEdit)')
    assert cards[-1] == 'dns', cards


def test_runtime_a_container_in_ha_with_a_group_is_added_after_the_create(cr_app):
    app = cr_app(ha_groups=(200, [{'group': 'lab', 'nodes': 'pve1', 'restricted': 0, 'nofailback': 0}]))
    page = _ct(app)
    _creds(page)
    field(page, 'ha_enabled').check(force=True)
    field(page, 'ha_group').select_option('lab')
    field(page, 'pool').select_option('prod')
    _template(page)
    _confirm(page)
    after = page.locator(f'{CT_DIALOG} [data-cr-cw-after="ha"]')
    assert after.inner_text() == 'ct:105 is added to HA as stopped (HA Group: lab)'
    field(page, 'start').check(force=True)
    for _ in range(30):
        if len(previews(app, 'lxc')) == 2:
            break
        page.wait_for_timeout(100)
    wait_preview(page)
    assert after.inner_text() == 'ct:105 is added to HA as started (HA Group: lab)'
    assert 'With HA, the HA stack starts the guest.' in page.locator(f'{CT_DIALOG} .cr-cw-startrow').inner_text()
    body = previews(app, 'lxc')[-1]
    assert body['ha_enabled'] is True and body['ha_group'] == 'lab' and body['pool'] == 'prod' and body['start'] is True, body


def test_runtime_a_refused_preview_leads_to_the_mount_point_it_names(cr_app):
    refusal = {'error': 'Mount point 0: another mount point has the path /srv', 'code': 'INVALID_CREATE',
               'field': 'additional_disks[0].path'}
    app = cr_app(preview=(400, refusal))
    page = _ct(app)
    _creds(page)
    _template(page)
    next_step(page)
    page.locator(f'{CT_DIALOG} [data-cr-cw-add="mp"]').click()
    to_step(page, 'confirm')
    note = page.locator(f'{CT_DIALOG} [data-cr-cw-server-error="INVALID_CREATE"]')
    note.wait_for(timeout=5000)
    assert refusal['error'] in note.inner_text() and page.locator(f'{CT_DIALOG} [data-cr-cw-create]').is_disabled()
    note.locator('[data-cr-cw-edit-in="disks"]').click()
    assert step_id(page) == 'disks'
    assert error_of(page, 'additional_disks[0].path').inner_text() == refusal['error']
    assert page.evaluate('() => document.activeElement.dataset.crCwField') == 'additional_disks[0].path'
    field(page, 'additional_disks[0].path').fill('/srv/other')
    assert error_of(page, 'additional_disks[0].path').count() == 0
