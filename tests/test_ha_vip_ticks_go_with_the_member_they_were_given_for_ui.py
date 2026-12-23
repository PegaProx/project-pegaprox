"""A tick on a virtual IP warning goes with the members the admin read it for.

The same code can be said about several members (VIP_NOT_EVERYWHERE for each one that may lead
and cannot hold the address). A save names each warning it goes ahead with by its code and its
member (accept_warnings); the code alone would also cover that code about a member nobody
looked at. When the save meets another warning set than the check showed (one member recovered,
another lost its readiness), the ticks are gone and the admin ticks the new set.

Driven in headless Chromium against the fake group server of test_ha_vip_ui.py, here with the
save checked the way pegaprox/api/ha.py checks it: every warning by code and member.
MK Dec 2026
"""
import pytest

from test_ha_ui import PASSWORD, _App, _member, _open_ha, _wait_for_toast, browser  # noqa: F401
from test_ha_vip_ui import B, C, OWN, VIP, _VipServer, _finding, _vip

WHY = 'may lead but cannot hold 192.0.2.100: it lacks CAP_NET_ADMIN and CAP_NET_RAW'


def _not_everywhere(member):
    return _finding('VIP_NOT_EVERYWHERE', 'warn', f'https://pegaprox-{member[0]}.example:5000 {WHY}', member)


class _MemberServer(_VipServer):
    """A check answers check_findings, a save save_findings; a save goes through only when
    accept_warnings names each warning of its own set with its member."""

    def __init__(self, check_findings=(), save_findings=None, **kw):
        super().__init__(**kw)
        self.check_findings = list(check_findings)
        self.save_findings = list(check_findings if save_findings is None else save_findings)

    def vip_route(self, body):
        dry = body.get('dry_run') is True
        self.vip_findings = self.check_findings if dry else self.save_findings
        if not dry:
            took = {(a.get('code'), a.get('member') or '') for a in body.get('accept_warnings') or []
                    if isinstance(a, dict)}
            if any(f['level'] == 'warn' and (f['code'], f['member'] or '') not in took for f in self.vip_findings):
                return 409, {'code': 'HA_VIP_CONFIRM', 'error': 'Confirm the warnings first',
                             'findings': self.vip_findings}
            # what is left is the fake's own order of checks; accept_warnings covered every warning
            body = dict(body, accept=sorted({f['code'] for f in self.vip_findings}))
        return super().vip_route(body)


@pytest.fixture
def open_vip(browser):  # noqa: F811
    apps = []

    def _open(**kw):
        app = _App(browser, _MemberServer(role='active', members=[_member('b'), _member('c')],
                                          vip=_vip(config=False, holder=None), **kw))
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def _checked(app):
    page = app.page
    card = _open_ha(app, 'active').locator('[data-ha-vip]')
    card.wait_for(timeout=5000)
    card.locator('[data-ha-vip-edit]').click()
    form = card.locator('[data-ha-vip-form]')
    form.wait_for(timeout=3000)
    page.fill('#pgha-vip-v4', VIP)
    form.locator('[data-ha-vip-check]').click()
    card.locator('[data-ha-vip-finding="VIP_NOT_EVERYWHERE"]').first.wait_for(timeout=3000)
    page.fill('#pgha-vip-password', PASSWORD)
    return card, form


def _saves(app):
    return [b for b in app.server.bodies.get('/api/ha/vip', []) if b.get('dry_run') is not True]


def test_runtime_a_tick_names_every_member_its_warning_was_shown_for(open_vip):
    app = open_vip(check_findings=[_not_everywhere(B), _not_everywhere(C)])
    card, form = _checked(app)
    assert card.locator('[data-ha-vip-finding="VIP_NOT_EVERYWHERE"]').count() == 2
    form.locator('[data-ha-vip-accept-code="VIP_NOT_EVERYWHERE"]').check()
    form.locator('[data-ha-vip-save]').click()
    assert _wait_for_toast(app.page, 'Virtual IP saved')
    sent = _saves(app)
    assert len(sent) == 1
    assert sorted(sent[0]['accept_warnings'], key=lambda a: a['member']) == [
        {'code': 'VIP_NOT_EVERYWHERE', 'member': B}, {'code': 'VIP_NOT_EVERYWHERE', 'member': C}]
    assert not app.errors, app.errors


def test_runtime_a_warning_about_another_member_at_the_save_wants_a_new_tick(open_vip):
    """The check said b cannot hold it; by the save b recovered and c lost its readiness. The
    tick for b does not cover c: the save is refused, the tick is gone, and the save after the
    admin ticked again names c."""
    app = open_vip(check_findings=[_not_everywhere(B)], save_findings=[_not_everywhere(C)])
    card, form = _checked(app)
    form.locator('[data-ha-vip-accept-code="VIP_NOT_EVERYWHERE"]').check()
    save = form.locator('[data-ha-vip-save]')
    save.click()
    card.locator('[data-ha-vip-refused="HA_VIP_CONFIRM"]').wait_for(timeout=3000)
    first = _saves(app)
    assert [a['member'] for a in first[0]['accept_warnings']] == [B]
    # the warning shown now is the one about c, and its tick is not given yet
    card.locator('[data-ha-vip-finding="VIP_NOT_EVERYWHERE"]:has-text("pegaprox-c")').wait_for(timeout=3000)
    tick = form.locator('[data-ha-vip-accept-code="VIP_NOT_EVERYWHERE"]')
    assert not tick.is_checked() and save.is_disabled()
    tick.check()
    save.click()
    assert _wait_for_toast(app.page, 'Virtual IP saved')
    last = _saves(app)[-1]
    assert last['accept_warnings'] == [{'code': 'VIP_NOT_EVERYWHERE', 'member': C}]
    assert last['interfaces'] == {OWN: '', B: '', C: ''}
    assert not app.errors, app.errors
