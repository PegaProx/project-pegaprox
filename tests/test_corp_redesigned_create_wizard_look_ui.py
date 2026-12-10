"""How the Corporate Redesigned create wizard (web/src/cr_create.js) looks next to the redesign's own
dialogs, the VM config (cr_vmcfg.js) and the blueprint editor above all:

- Confirm: the Proxmox VE parameters and the SSH keys are mono, as the VM config shows a volume or
  a NIC; a value the server hides is a word in the text font. The summary keeps to short facts on
  one line each, a VM's in one row and a container's in two even ones, figures in tabular digits
  and names not.
- Short choices (CD media, TPM version, the IP modes) are the kit's segmented control as high as a
  field; the firmware keeps its tiles with a line on each choice.
- A storage select is as high as the fields beside it: the free space is in its option, no bar
  is drawn under it.
- Add disk and Add mount point are the primary button of their card, Import disk a ghost.
- General has start and shutdown, tags and notes in cards of their own, open without a fold;
  placement is pool and HA.
- The switch that opens every fold is not named like a fold.

The runtime tests drive the built bundle in headless Chromium against tests/_cr_create_rig.py and skip
where Playwright is not installed. MK Dec 2026
"""
import pytest

from _cr_create_rig import (ARM_TEMPLATE, CT_DIALOG, DIALOG, OTHER_ISO, TEMPLATE, WIZ, browser, cr_app, field,  # noqa: F401
                            next_step, open_cr, to_step, wait_preview)

KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl admin@lab'
FONT = '(el) => getComputedStyle(el).fontFamily'
# the font of the kit's cr-mono and of its text, read from probes inside the open dialog
PROBE = '''(cls) => { const d = document.querySelector('[data-cr-upd-dialog^="create-"] .cr-sb-dbody');
    const s = document.createElement('span'); if (cls) s.className = cls; d.appendChild(s);
    const f = getComputedStyle(s).fontFamily; s.remove(); return f; }'''
# [top, height, line height, scrollWidth, clientWidth] of a summary value
TILE = '''(el) => { const r = el.getBoundingClientRect(), cs = getComputedStyle(el);
    return [Math.round(r.top), r.height, parseFloat(cs.lineHeight) || parseFloat(cs.fontSize) * 1.4, el.scrollWidth, el.clientWidth,
            cs.fontVariantNumeric]; }'''
# how far the content of the field that holds a control reaches below its top (a grid row stretches
# the field itself, not what is in it)
REACH = '''(el) => { const h = el.closest('.cr-vc-field');
    return Math.round(Math.max(...[...h.children].map(c => c.getBoundingClientRect().bottom)) - h.getBoundingClientRect().top); }'''
# the tiles of the summary: [label, value]
TILES = 'ts => ts.map(t => [t.querySelector("span").textContent, t.querySelector("strong").textContent])'


def _ct_to(page, sid, template=TEMPLATE):
    field(page, 'password').fill('secret1')
    field(page, 'password_again').fill('secret1')
    to_step(page, 'template')
    page.wait_for_function("""() => document.querySelectorAll('[data-cr-cw-field="template"] option').length > 1""")
    if template == ARM_TEMPLATE:
        field(page, 'all_arch').check(force=True)
    field(page, 'template').select_option(template)
    to_step(page, sid)


def _height(loc):
    return round(loc.bounding_box()['height'])


def _reach(page, name):
    return field(page, name).evaluate(REACH)


def _section(loc):
    return loc.evaluate('el => el.closest("[data-cr-vc-sec]").dataset.crVcSec')


def test_runtime_confirm_shows_the_parameters_and_the_keys_in_mono(cr_app):
    app = cr_app()
    page = open_cr(app, 'Container')
    mono = page.evaluate(PROBE, 'cr-mono')
    text = page.evaluate(PROBE, '')
    assert mono != text, (mono, text)
    field(page, 'ssh_public_keys').fill(KEY)
    # the SSH keys as the blueprint editor has them
    assert field(page, 'ssh_public_keys').evaluate(FONT) == mono
    _ct_to(page, 'confirm')
    wait_preview(page)
    rows = page.locator(f'{CT_DIALOG} [data-cr-cw-kv]')
    fonts = rows.evaluate_all('''rs => rs.map(r => [r.dataset.crCwKv, getComputedStyle(r.querySelector("dt")).fontFamily,
                                                  getComputedStyle(r.querySelector("dd")).fontFamily])''')
    assert {k for k, _dt, _dd in fonts} >= {'password', 'ssh-public-keys', 'rootfs', 'net0', 'ostemplate'}, fonts
    for key, dt, dd in fonts:
        assert dt == mono, (key, dt)
        # the password is no parameter but the word that says it is hidden
        assert dd == (text if key == 'password' else mono), (key, dd)
    assert not app.errors, app.errors


@pytest.mark.parametrize('light', [False, True])
def test_runtime_the_vm_summary_is_one_row_of_short_facts(cr_app, light):
    app = cr_app(viewport=(1366, 768), light=light)
    page = open_cr(app)
    long_name = 'database-primary-eu-west-backup-replica-01'
    field(page, 'name').fill(long_name)
    to_step(page, 'os')
    field(page, 'iso').select_option(OTHER_ISO)
    to_step(page, 'confirm')
    wait_preview(page)
    tiles = page.locator(f'{DIALOG} [data-cr-cw-summary] > .cr-vc-kv')
    labels = [k for k, _v in tiles.evaluate_all(TILES)]
    assert labels == ['Node', 'VM ID', 'Name', 'CPU', 'Memory', 'Disks', 'Network'], labels
    seen = dict(zip(labels, (t.locator('strong').evaluate(TILE) for t in tiles.all())))
    assert len({v[0] for v in seen.values()}) == 1, seen
    for label, (_top, height, line, _sw, _cw, _num) in seen.items():
        assert height <= line * 1.5, (label, height, line)
    # the CPU tile says the vCPUs, the type is in the CPU card
    assert dict(tiles.evaluate_all(TILES))['CPU'] == '2 vCPUs'
    # a long name is cut with an ellipsis and whole in its title
    name = tiles.nth(2).locator('strong')
    assert seen['Name'][3] > seen['Name'][4] and name.get_attribute('title') == long_name, seen['Name']
    assert name.evaluate('el => getComputedStyle(el).textOverflow') == 'ellipsis'
    # tabular digits for figures, not for names
    assert 'tabular-nums' in seen['VM ID'][5] and 'tabular-nums' in seen['Disks'][5], seen
    assert 'tabular-nums' not in seen['Name'][5] and 'tabular-nums' not in seen['Node'][5], seen
    assert not app.errors, app.errors


def test_runtime_the_container_summary_is_two_even_rows_with_the_template_by_its_short_name(cr_app):
    app = cr_app(viewport=(1366, 768))
    page = open_cr(app, 'Container')
    _ct_to(page, 'confirm', template=ARM_TEMPLATE)
    wait_preview(page)
    tiles = page.locator(f'{CT_DIALOG} [data-cr-cw-summary] > .cr-vc-kv')
    labels = [k for k, _v in tiles.evaluate_all(TILES)]
    rows = {}
    for label, t in zip(labels, tiles.all()):
        box = t.bounding_box()
        rows.setdefault(round(box['y']), []).append((label, box['x'] + box['width'], box['width']))
    assert [[x[0] for x in row] for _y, row in sorted(rows.items())] == [
        ['Node', 'CT ID', 'Hostname', 'Template'], ['CPU', 'Memory', 'Swap', 'Disks', 'Network']], rows
    # the template's tile is two of the others wide, both rows end at the same edge
    widths = {x[0]: x[2] for row in rows.values() for x in row}
    assert widths['Template'] > 1.9 * widths['Node'], widths
    ends = [max(x[1] for x in row) for row in rows.values()]
    assert abs(ends[0] - ends[1]) < 1.5, ends
    tpl = tiles.nth(labels.index('Template')).locator('strong')
    assert tpl.inner_text() == 'debian-13-standard_13.1-2_arm64' and tpl.get_attribute('title') == ARM_TEMPLATE
    for label, t in zip(labels, tiles.all()):
        _top, height, line, _sw, _cw, _num = t.locator('strong').evaluate(TILE)
        assert height <= line * 1.5, (label, height, line)
    assert not app.errors, app.errors


def test_runtime_short_choices_are_a_segmented_control_as_high_as_a_field(cr_app):
    app = cr_app()
    page = open_cr(app)
    next_step(page)
    media = field(page, 'cd_mode')
    assert _height(media) == _height(field(page, 'iso')) == 30
    assert 'cr-seg' in media.get_attribute('class').split()
    assert media.locator('[aria-checked="true"]').get_attribute('data-cr-cw-choice') == 'iso'
    field(page, 'iso').select_option(OTHER_ISO)
    to_step(page, 'system')
    # the firmware keeps its tiles, each with the line that says what it is
    assert field(page, 'bios').locator('.cr-vc-choice-btn span').count() == 2
    field(page, 'tpm').check(force=True)
    tpm = field(page, 'tpm_version')
    assert _height(tpm) == _height(field(page, 'tpm_storage')) and 'cr-seg' in tpm.get_attribute('class').split()
    tpm.locator('[data-cr-cw-choice="v1.2"]').click()
    assert tpm.locator('[aria-checked="true"]').inner_text() == '1.2'
    page.locator(f'{DIALOG} [data-cr-cw-cancel]').click()
    page = open_cr(app, 'Container')
    _ct_to(page, 'network')
    for mode in ('net_ip_type', 'net_ip6_type'):
        seg = field(page, mode)
        assert _height(seg) == _height(field(page, 'net_name')) and 'cr-seg' in seg.get_attribute('class').split(), mode
        # as wide as its choices, not the card
        assert seg.bounding_box()['width'] < 0.5 * page.locator(f'{CT_DIALOG} [data-cr-vc-sec="ipv4"]').bounding_box()['width'], mode
    assert not app.errors, app.errors


def test_runtime_a_storage_select_is_as_high_as_the_fields_beside_it(cr_app):
    app = cr_app()
    page = open_cr(app)
    to_step(page, 'os')
    field(page, 'iso').select_option(OTHER_ISO)
    to_step(page, 'system')
    field(page, 'bios').locator('[data-cr-cw-choice="ovmf"]').click()
    field(page, 'tpm').check(force=True)
    for store, beside in (('efi_storage', 'efi_format'), ('tpm_storage', 'tpm_format')):
        assert _reach(page, store) == _reach(page, beside), (store, _reach(page, store), _reach(page, beside))
    to_step(page, 'disks')
    reach = [_reach(page, name) for name in ('disk_type', 'storage', 'disk_size', 'disk_format')]
    assert len(set(reach)) == 1, reach
    # the free space is in the option
    assert '93.1 GiB free' in field(page, 'storage').locator('option:checked').inner_text()
    page.locator(f'{DIALOG} [data-cr-cw-cancel]').click()
    page = open_cr(app, 'Container')
    _ct_to(page, 'disks')
    page.locator(f'{CT_DIALOG} [data-cr-cw-add="mp"]').click()
    for row in (('storage', 'disk_size'), ('additional_disks[0].storage', 'additional_disks[0].size', 'additional_disks[0].path')):
        reach = [_reach(page, name) for name in row]
        assert len(set(reach)) == 1, (row, reach)
    assert not app.errors, app.errors


def test_runtime_add_is_the_primary_button_of_its_card_and_import_a_ghost(cr_app):
    app = cr_app()
    page = open_cr(app)
    to_step(page, 'os')
    field(page, 'iso').select_option(OTHER_ISO)
    to_step(page, 'disks')
    head = page.locator(f'{DIALOG} [data-cr-vc-sec="disks"] > .cr-vc-sec-head')
    add, imp = head.locator('[data-cr-cw-add="disk"]'), head.locator('[data-cr-cw-add="import"]')
    assert 'cr-btn-primary' in add.get_attribute('class').split()
    assert 'cr-btn-ghost' in imp.get_attribute('class').split() and 'cr-btn-primary' not in imp.get_attribute('class').split()
    # the main action at the end of the head, as Add Disk of the VM config
    assert add.bounding_box()['x'] > imp.bounding_box()['x']
    page.locator(f'{DIALOG} [data-cr-cw-cancel]').click()
    page = open_cr(app, 'Container')
    _ct_to(page, 'disks')
    mp = page.locator(f'{CT_DIALOG} [data-cr-vc-sec="disks"] > .cr-vc-sec-head [data-cr-cw-add="mp"]')
    assert 'cr-btn-primary' in mp.get_attribute('class').split()
    assert not app.errors, app.errors


@pytest.mark.parametrize('kind', ['VM', 'Container'])
def test_runtime_general_has_start_tags_and_notes_cards_of_their_own(cr_app, kind):
    app = cr_app()
    page = open_cr(app, kind)
    assert not field(page, 'advanced').is_checked()
    cards = {'pool': 'placement', 'ha_enabled': 'placement', 'onboot': 'start', 'startup_order': 'start', 'startup_up': 'start',
             'startup_down': 'start', 'protection': 'start', 'tags': 'tags', 'description': 'notes'}
    for name, sec in cards.items():
        ctl = field(page, name)
        assert ctl.count() == 1 and _section(ctl) == sec, (name, ctl.count() and _section(ctl))
        assert ctl.is_visible() or ctl.locator('xpath=..').is_visible(), name
    # none of them behind a fold, placement holds nothing else
    for name in cards:
        assert field(page, name).evaluate('el => !el.closest("[data-cr-cw-fold]")'), name
    placed = page.locator(f'{WIZ} [data-cr-vc-sec="placement"] [data-cr-cw-field]').evaluate_all('es => es.map(e => e.dataset.crCwField)')
    assert set(placed) <= {'pool', 'ha_enabled', 'ha_group'}, placed
    secs = page.locator(f'{WIZ} [data-cr-cw-step="general"] [data-cr-vc-sec]').evaluate_all('ss => ss.map(s => s.dataset.crVcSec)')
    assert secs[-4:] == ['placement', 'start', 'tags', 'notes'], secs
    # the cards say what they are, as the VM config's
    titles = page.locator(f'{WIZ} [data-cr-cw-step="general"] .cr-vc-sec-title').all_inner_texts()
    assert [x.lower() for x in titles[-3:]] == ['start and shutdown', 'tags', 'notes'], titles
    field(page, 'startup_order').fill('-5')
    field(page, 'tags').fill('web')
    field(page, 'tags').press('Enter')
    field(page, 'description').fill('the web front end')
    if kind == 'Container':
        field(page, 'password').fill('secret1')
        field(page, 'password_again').fill('secret1')
    next_step(page)
    # a wrong value is marked in its card at once, no fold to open first
    assert page.locator(f'{WIZ} [data-cr-vc-sec="start"] [data-cr-cw-error="startup_order"]').is_visible()
    assert not app.errors, app.errors


def test_runtime_the_switch_that_opens_every_fold_is_not_named_like_one(cr_app):
    app = cr_app()
    page = open_cr(app)
    switch = page.locator(f'{DIALOG} .cr-cw-adv .cr-vc-switch-label')
    assert switch.inner_text() == 'Show all advanced options'
    to_step(page, 'os')
    field(page, 'iso').select_option(OTHER_ISO)
    titles = set()
    for sid in ('disks', 'cpu', 'memory', 'network'):
        to_step(page, sid)
        titles |= set(page.locator(f'{DIALOG} [data-cr-cw-fold] > button > span:not(.cr-vc-chip)').all_inner_texts())
    assert 'Advanced' in titles, titles
    assert switch.inner_text() not in titles, titles
    # it opens every fold of the step
    assert page.locator(f'{DIALOG} [data-cr-cw-fold][data-open="0"]').count() > 0
    field(page, 'advanced').check(force=True)
    assert page.locator(f'{DIALOG} [data-cr-cw-fold][data-open="0"]').count() == 0
    assert not app.errors, app.errors
