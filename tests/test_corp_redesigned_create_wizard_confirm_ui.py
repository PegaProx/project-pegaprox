"""Confirm of the Corporate Redesigned create wizard (web/src/cr_create.js): it shows what the server's
preview route says goes to Proxmox VE with a summary of the guest, Create sends that very body, an HA
group is said to come after the create, and a refusal stays inside the dialog with a way back to the
field it is about. The container's Confirm is in test_corp_redesigned_create_wizard_ct_ui.py.

A change on Confirm (the Start switch) made the preview stale only once the next one was asked, 300 ms
later: Create stayed enabled meanwhile and sent the body of the old preview, a VM created stopped while
the switch said started. The preview shown is the one of the body as it is now, else none: Create waits
for it, and sends the body of this moment. A refusal with a code of its own (a full OCFS2 datastore)
gets the headline its preview has; the classic wizard keeps the server's sentence alone.

The runtime tests drive the built bundle in headless Chromium against tests/_cr_create_rig.py and skip
where Playwright is not installed. MK Dec 2026
"""
from _cr_create_rig import (DIALOG, NODE, OTHER_ISO, browser, cr_app, created, error_of, field, kv,  # noqa: F401
                            open_cr, previews, step_id, to_step, wait_preview)


def _confirm(page):
    to_step(page, 'os')
    field(page, 'iso').select_option(OTHER_ISO)
    to_step(page, 'confirm')


def test_runtime_confirm_shows_the_previews_parameters_and_create_sends_its_body(cr_app):
    app = cr_app()
    page = open_cr(app)
    field(page, 'name').fill('web-01')
    _confirm(page)
    wait_preview(page)
    rows = kv(page)
    [body] = previews(app)
    from pegaprox.core.manager import vm_create_params
    params = {k: str(v) for k, v in vm_create_params(body, 105).items()}
    assert rows == params, (rows, params)
    # one card per step, with an Edit that leads back
    cards = page.locator(f'{DIALOG} [data-cr-cw-edit]').evaluate_all('bs => bs.map(b => b.dataset.crCwEdit)')
    assert cards == ['general', 'os', 'system', 'disks', 'cpu', 'memory', 'network'], cards
    page.locator(f'{DIALOG} [data-cr-cw-create]').click()
    page.locator(DIALOG).wait_for(state='detached', timeout=5000)
    assert created(app) == [body]
    page.get_by_text('VM 105 created').first.wait_for(timeout=3000)
    assert not app.errors, app.errors


def test_runtime_the_summary_reads_the_vm_and_an_ha_group_comes_after_the_create(cr_app):
    app = cr_app(ha_groups=(200, [{'group': 'lab', 'nodes': 'pve1', 'restricted': 0, 'nofailback': 0}]))
    page = open_cr(app)
    field(page, 'ha_enabled').check(force=True)
    field(page, 'ha_group').select_option('lab')
    _confirm(page)
    wait_preview(page)
    summary = page.locator(f'{DIALOG} [data-cr-cw-summary]').inner_text()
    for text in ('pve1', '105', 'vm-105', '2 vCPUs', '2 GiB', '1 disk · 32 GiB', 'vmbr0'):
        assert text in summary, (text, summary)
    # the type of CPU is in the CPU card, the summary keeps to short facts
    assert 'x86-64-v2-AES' not in summary and kv(page)['cpu'] == 'x86-64-v2-AES', summary
    assert page.locator(f'{DIALOG} [data-cr-cw-after="ha"]').inner_text() == 'vm:105 is added to HA as stopped (HA Group: lab)'
    assert 'ha-managed' not in kv(page)
    assert previews(app)[-1]['ha_group'] == 'lab'


def test_runtime_start_after_created_checks_again_and_goes_with_the_create(cr_app):
    app = cr_app()
    page = open_cr(app)
    _confirm(page)
    wait_preview(page)
    field(page, 'start').check(force=True)
    for _ in range(30):
        if len(previews(app)) == 2:
            break
        page.wait_for_timeout(100)
    wait_preview(page)
    assert [b['start'] for b in previews(app)] == [False, True]
    assert kv(page).get('start') is None          # the Start row says it, no card does
    page.locator(f'{DIALOG} [data-cr-cw-create]').click()
    page.locator(DIALOG).wait_for(state='detached', timeout=5000)
    assert created(app)[0]['start'] is True


def test_runtime_without_vm_start_the_start_switch_says_why(cr_app):
    app = cr_app(admin=False, permissions=['vm.view', 'vm.create', 'storage.view', 'node.view'])
    page = open_cr(app)
    assert page.locator(f'{DIALOG} [data-cr-cw-field="pool"]').count() == 0     # no pool.assign
    _confirm(page)
    wait_preview(page)
    assert field(page, 'start').is_disabled()
    assert 'Needs the vm.start permission' in page.locator(f'{DIALOG} .cr-cw-startrow').inner_text()


def test_runtime_a_refused_preview_leads_to_the_field_it_names(cr_app):
    refusal = {'error': 'Disk 2 size must be a size in GiB, at least 0.001', 'code': 'INVALID_CREATE',
               'field': 'additional_disks[0].size'}
    app = cr_app(preview=(400, refusal))
    page = open_cr(app)
    to_step(page, 'os')
    field(page, 'iso').select_option(OTHER_ISO)
    to_step(page, 'disks')
    page.locator(f'{DIALOG} [data-cr-cw-add="disk"]').click()
    to_step(page, 'confirm')
    note = page.locator(f'{DIALOG} [data-cr-cw-server-error="INVALID_CREATE"]')
    note.wait_for(timeout=5000)
    assert refusal['error'] in note.inner_text() and note.get_attribute('role') == 'alert'
    assert page.locator(f'{DIALOG} [data-cr-cw-create]').is_disabled()
    assert 'The server refused this' in page.locator(f'{DIALOG} [data-cr-cw-why]').inner_text()
    in_view = note.evaluate('''n => { const b = n.closest('.cr-sb-dbody').getBoundingClientRect(), r = n.getBoundingClientRect();
        return r.top >= b.top && r.bottom <= b.bottom; }''')
    assert in_view
    note.locator('[data-cr-cw-edit-in="disks"]').click()
    assert step_id(page) == 'disks'
    assert error_of(page, 'additional_disks[0].size').inner_text() == refusal['error']
    assert page.evaluate('() => document.activeElement.dataset.crCwField') == 'additional_disks[0].size'
    # the field changed: the server's word on it goes
    field(page, 'additional_disks[0].size').fill('16')
    assert error_of(page, 'additional_disks[0].size').count() == 0


def test_runtime_a_refused_create_says_why_in_the_dialog_and_takes_the_focus(cr_app):
    answer = (403, {'error': 'Putting the new guest into a resource pool needs the pool.assign permission',
                    'code': 'MISSING_PERMISSION', 'required': 'pool.assign'})
    app = cr_app(created=answer)
    page = open_cr(app)
    field(page, 'pool').select_option('prod')
    _confirm(page)
    wait_preview(page)
    page.locator(f'{DIALOG} [data-cr-cw-create]').click()
    note = page.locator(f'{DIALOG} [data-cr-cw-server-error="MISSING_PERMISSION"]')
    note.wait_for(timeout=5000)
    assert 'Needs the pool.assign permission' in note.inner_text()
    assert page.evaluate('() => document.activeElement.dataset.crCwServerError') == 'MISSING_PERMISSION'
    assert page.locator(f'{DIALOG} [data-cr-cw-create]').is_disabled()
    assert page.locator(DIALOG).count() == 1
    # one place says it: no toast besides
    assert page.evaluate('() => document.body.innerText').count(answer[1]['error']) == 1
    note.locator('[data-cr-cw-retry]').click()
    wait_preview(page)
    assert not page.locator(f'{DIALOG} [data-cr-cw-create]').is_disabled()


def test_runtime_a_cpu_affinity_proxmox_takes_from_root_only_is_greyed_out_with_the_reason(cr_app):
    answer = (403, {'error': 'Proxmox VE accepts the CPU affinity only from root@pam, and this cluster connects with an API token',
                    'code': 'PVE_ROOT_REQUIRED', 'reason': 'token'})
    app = cr_app(created=answer)
    page = open_cr(app)
    _confirm(page)
    page.locator(f'{DIALOG} [data-cr-step="cpu"] button').click()
    page.locator(f'{DIALOG} [data-cr-cw-fold="cpu-adv"] > button').click()
    field(page, 'cpu_affinity').fill('0-3')
    to_step(page, 'confirm')
    wait_preview(page)
    page.locator(f'{DIALOG} [data-cr-cw-create]').click()
    note = page.locator(f'{DIALOG} [data-cr-cw-server-error="PVE_ROOT_REQUIRED"]')
    note.wait_for(timeout=5000)
    note.locator('[data-cr-cw-edit-in="cpu"]').click()
    affinity = field(page, 'cpu_affinity')
    assert affinity.is_disabled() and affinity.input_value() == ''
    assert 'API token' in page.locator(f'{DIALOG} [data-cr-cw-fold="cpu-adv"]').inner_text()
    to_step(page, 'confirm')
    wait_preview(page)
    assert 'cpu_affinity' not in previews(app)[-1]


def test_runtime_the_create_is_not_sent_twice_and_cannot_be_left_while_it_runs(cr_app):
    app = cr_app()
    page = open_cr(app)
    _confirm(page)
    wait_preview(page)
    # the create answer held back: the wizard is busy until it comes
    held = []
    page.route(f'**{NODE}/qemu', lambda route: held.append(route))
    page.locator(f'{DIALOG} [data-cr-cw-create]').click()
    page.wait_for_timeout(300)
    assert page.locator(f'{DIALOG} [data-cr-cw-create]').is_disabled()
    assert page.locator(f'{DIALOG} [data-cr-cw-cancel]').is_disabled()
    page.keyboard.press('Escape')
    page.wait_for_timeout(200)
    assert page.locator(DIALOG).count() == 1
    assert len(held) == 1
    held[0].fulfill(status=200, body='{"success": true, "vmid": 105}', headers={'Content-Type': 'application/json'})
    page.locator(DIALOG).wait_for(state='detached', timeout=5000)


def test_runtime_a_change_on_confirm_holds_create_until_the_preview_of_the_new_body(cr_app):
    app = cr_app()
    page = open_cr(app)
    _confirm(page)
    wait_preview(page)
    create = page.locator(f'{DIALOG} [data-cr-cw-create]')
    held = []
    page.route(f'**{NODE}/qemu/preview', lambda route: held.append(route))
    field(page, 'start').check(force=True)
    # at once, not after the debounce: the preview of the body before is no preview of this one
    assert create.is_disabled()
    assert page.locator(f'{DIALOG} [data-cr-cw-preview="ok"]').count() == 0
    assert page.locator(f'{DIALOG} [data-cr-cw-preview="loading"]').count() == 1
    assert page.locator(f'{DIALOG} [data-cr-cw-why]').inner_text() == 'Checking with the server...'
    create.click(force=True)
    page.wait_for_timeout(600)
    assert len(held) == 1 and created(app) == []
    assert create.is_disabled()
    held[0].fallback()
    wait_preview(page)
    assert [b['start'] for b in previews(app)] == [False, True]
    create.click()
    page.locator(DIALOG).wait_for(state='detached', timeout=5000)
    assert created(app) == [previews(app)[-1]] and created(app)[0]['start'] is True
    assert not app.errors, app.errors


def test_runtime_switched_back_before_the_check_the_preview_shown_stands(cr_app):
    app = cr_app()
    page = open_cr(app)
    _confirm(page)
    wait_preview(page)
    field(page, 'start').check(force=True)
    field(page, 'start').uncheck(force=True)
    # the body is the one of the preview again
    assert not page.locator(f'{DIALOG} [data-cr-cw-create]').is_disabled()
    page.locator(f'{DIALOG} [data-cr-cw-create]').click()
    page.locator(DIALOG).wait_for(state='detached', timeout=5000)
    assert created(app) == [previews(app)[0]] and created(app)[0]['start'] is False


def test_runtime_a_full_ocfs2_datastore_gets_its_headline_on_create(cr_app):
    said = ('ocfsdata is 90.2 % full counting the local alloc windows of its nodes (limit 90 %): PegaProx puts '
            'no new disk, clone, copy, restore, import or snapshot on it.')
    app = cr_app(created=(409, {'error': said, 'code': 'OCFS2_FILL_LOCKED'}))
    page = open_cr(app)
    _confirm(page)
    wait_preview(page)
    page.locator(f'{DIALOG} [data-cr-cw-create]').click()
    note = page.locator(f'{DIALOG} [data-cr-cw-server-error="OCFS2_FILL_LOCKED"]')
    note.wait_for(timeout=5000)
    assert f'The OCFS2 datastore is over its fill limit: {said}' in note.inner_text(), note.inner_text()
    assert page.locator(DIALOG).count() == 1


def test_runtime_a_root_refusal_stays_on_confirm_until_it_is_taken(cr_app):
    """The body without the affinity passes its preview: the refusal stays, and Create with it,
    until Continue without the root@pam options says the smaller VM is wanted."""
    answer = (403, {'error': 'Proxmox VE accepts the CPU affinity only from root@pam, and this cluster connects with an API token',
                    'code': 'PVE_ROOT_REQUIRED', 'reason': 'token'})
    app = cr_app(created=answer)
    page = open_cr(app)
    _confirm(page)
    page.locator(f'{DIALOG} [data-cr-step="cpu"] button').click()
    page.locator(f'{DIALOG} [data-cr-cw-fold="cpu-adv"] > button').click()
    field(page, 'cpu_affinity').fill('0-3')
    to_step(page, 'confirm')
    wait_preview(page)
    page.locator(f'{DIALOG} [data-cr-cw-create]').click()
    note = page.locator(f'{DIALOG} [data-cr-cw-server-error="PVE_ROOT_REQUIRED"]')
    note.wait_for(timeout=5000)
    for _ in range(30):
        if 'cpu_affinity' not in previews(app)[-1]:
            break
        page.wait_for_timeout(100)
    assert 'cpu_affinity' not in previews(app)[-1]
    wait_preview(page)
    page.wait_for_timeout(400)
    assert note.is_visible()
    create = page.locator(f'{DIALOG} [data-cr-cw-create]')
    assert create.is_disabled()
    assert 'root@pam' in page.locator(f'{DIALOG} [data-cr-cw-why]').inner_text()
    note.locator('[data-cr-cw-root-accept]').click()
    assert note.count() == 0
    assert not create.is_disabled()
    assert not app.errors, app.errors


def test_runtime_a_bridge_list_that_cannot_be_read_takes_one_typed_in(cr_app):
    app = cr_app()
    app.server.extra[('GET', f'{NODE}/networks')] = (500, {'error': 'the network read failed'})
    page = open_cr(app)
    to_step(page, 'os')
    field(page, 'iso').select_option(OTHER_ISO)
    to_step(page, 'network')
    bridge = page.locator(f'{DIALOG} [data-cr-cw-bridge-typed]')
    bridge.wait_for(timeout=5000)
    assert bridge.input_value() == 'vmbr0'
    bridge.fill('vmbr7')
    to_step(page, 'confirm')
    wait_preview(page)
    assert previews(app)[-1]['net_bridge'] == 'vmbr7'
