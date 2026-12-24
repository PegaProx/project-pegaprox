"""Once the Incus wizard made its guest, the dashboard reads the guest list again (#542, phase 2):
the wizard sends the create itself and follows its task to the end, so the dashboard
heard nothing of it, and the new guest was missing from the tree and the list until the next poll
(every 15 s). It is read at once and once more two seconds later, when PegaProx has handed out the
vmid, in Modern, Corporate Redesigned and Cloud.

The built bundle in headless Chromium against the fake of test_incus_create_wizard_ui.py. LW Dec 2026
"""
import pytest

from test_ha_ui import browser  # noqa: F401
from test_incus_create_wizard_ui import FP_CT, LAYOUTS, _all, _clean, _next, _open_wizard, _q, _run, _wait, open_app  # noqa: F401
from test_incus_create_wizard_ui import url_adapter  # noqa: F401

RESOURCES = ('GET', '/api/clusters/i1/resources')


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_the_guest_list_is_read_again_once_the_guest_is_made(open_app, layout):
    app = open_app(layout=layout)
    page = _open_wizard(app, layout)
    rows = _all(page, '[data-incus-cw-image]')
    _wait(page, lambda: rows.count() == 2)
    _all(page, f'[data-incus-cw-image="{FP_CT}"]').click()
    _next(page)
    _q(page, '[data-incus-cw-field="name"]').fill('web-2')
    _next(page)
    _next(page)
    before = app.server.calls.count(RESOURCES)
    _run(page, app)
    assert page.locator('[data-incus-cw-run="done"]').count() == 1, app.server.created
    # at once and two seconds later; the poll of the page comes every 15 s and adds one at most here
    assert _wait(page, lambda: app.server.calls.count(RESOURCES) >= before + 2, 4.0), \
        (before, app.server.calls.count(RESOURCES))
    _clean(app)
