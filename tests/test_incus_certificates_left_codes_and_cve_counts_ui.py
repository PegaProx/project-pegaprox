"""What stays in the trust store of Incus, the codes of phase 4b with a headline, and the counts of a CVE scan, in
the web UI (#542, phase 4b).

- The cluster list names the old client certificates a rotation did not see leave the trust store of Incus
  (incus_old_certificates, null when that list could not be read) and the server each one is listed under when it is
  another than the one pinned now (incus_old_certificates_elsewhere). The Connection check shows them with the
  command that removes each on a member; a cluster without any shows nothing (counterproof).
- A delete of an Incus cluster says what it left there: incus_old_certificates_left with the server of each one
  listed elsewhere, and incus_old_certificates_unread; a delete refused while a rotation runs (409
  INCUS_ROTATE_BUSY) says so and deletes nothing.
- An add or a re-configure refused names the certificate it may have left trusted (incus_certificate_left) with
  the command for the CLI, and a re-configure while the cluster is deleted (409 CLUSTER_CHANGED) has its headline.
- The refusals of a rotation have a headline in the UI's language before the server's sentence:
  INCUS_ROTATE_BUSY, INCUS_ROTATION_NOT_STORED, INCUS_OLD_CERTIFICATES_FULL, INCUS_RESTRICTION_CHANGED,
  CLUSTER_CHANGED and INCUS_ROTATE_FAILED (500); a code without one keeps the sentence alone (counterproof).
- The CVE scan of an Incus cluster counts its members as the server does (nodes_ok, nodes_with_findings,
  nodes_not_checked) in Modern, Corporate Redesigned and Cloud; a scan already running (409 INCUS_SCAN_RUNNING) and
  a member without package lists (INCUS_APT_NO_LISTS) say their headline. A Proxmox VE scan has no such counts.
- The SSH controls of the hardening check of a member that were not checked for a Match block or an Include of
  sshd_config say that in the UI's words and list those lines; one not checked for another reason keeps the reason
  of the server (counterproof).
- A grant on a project refused while the project is being made, renamed or deleted (409 INCUS_PROJECT_BUSY) says
  its headline.

The built bundle in headless Chromium against the fakes of tests/_incus_ui4b_admin.py, tests/_incus_ui4b.py and
tests/test_ha_ui.py. LW Dec 2026
"""
import copy
import re

import pytest

from _incus_ui3b import Phase3bServer
from _incus_ui4b import HARDENING, ParityServer, hardening, say4b
from _incus_ui4b_admin import CVE, AdminServer, writes
from test_ha_ui import CLUSTER, _App, _FakeServer, browser  # noqa: F401
from test_incus_add_cluster_ui import TOKEN, _fill, _open_incus_tab, _submit
from test_incus_cluster_views_ui import INCUS, _wait
from test_incus_rotate_identity_ui import _check, _open

FP1 = '1a' * 32
FP2 = '2b' * 32
SRV = '9c' * 32


@pytest.fixture
def open_with(browser):
    apps = []

    def _open_app(server, **kw):
        app = _App(browser, server(**kw))
        app.page.on('dialog', lambda d: d.accept())
        apps.append(app)
        return app
    yield _open_app
    for app in apps:
        app.ctx.close()


def _no_errors(app, allowed=()):
    errors = [e for e in app.errors if '[Scripts] Failed to load' not in e and not any(a in e for a in allowed)]
    assert not errors, errors


def _head(code):
    return say4b({'INCUS_ROTATE_BUSY': 'apiErrIncusRotateBusy', 'INCUS_ROTATION_NOT_STORED': 'apiErrIncusRotationNotStored',
                  'INCUS_OLD_CERTIFICATES_FULL': 'apiErrIncusOldCertsFull', 'INCUS_RESTRICTION_CHANGED': 'apiErrIncusRestrictionChanged',
                  'CLUSTER_CHANGED': 'apiErrClusterChanged', 'INCUS_ROTATE_FAILED': 'apiErrIncusRotateFailed',
                  'INCUS_SCAN_RUNNING': 'apiErrIncusScanRunning', 'INCUS_APT_NO_LISTS': 'apiErrIncusAptNoLists',
                  'INCUS_APT_FAILED': 'apiErrIncusAptFailed', 'INCUS_PROJECT_BUSY': 'apiErrIncusProjectBusy'}[code])


# --- the old certificates in the Connection check ------------------------------------------------------------------

def test_runtime_the_check_names_the_old_certificates_with_their_command_and_server(open_with):
    lab = dict(INCUS, incus_old_certificates=[FP1, FP2], incus_old_certificates_elsewhere={FP2: SRV})
    app = open_with(AdminServer, layout='modern', clusters=[CLUSTER, lab])
    page, dialog = _check(app)
    box = dialog.locator('[data-incus-old-certs]')
    box.wait_for(timeout=5000)
    assert box.get_attribute('data-incus-old-certs') == '2'
    assert say4b('incusOldCertsHint') in box.inner_text()
    for fp in (FP1, FP2):
        assert box.locator(f'[data-incus-old-cert="{fp}"]').inner_text().splitlines()[0].strip() == f'incus config trust remove {fp}'
    # the one listed under the server pinned before says which
    assert box.locator(f'[data-incus-old-cert="{FP1}"] [data-incus-old-cert-server]').count() == 0
    srv = box.locator(f'[data-incus-old-cert="{FP2}"] [data-incus-old-cert-server]')
    assert srv.get_attribute('data-incus-old-cert-server') == SRV
    assert srv.inner_text().strip() == say4b('incusOldCertsElsewhere').replace('{server}', SRV)
    _no_errors(app)


def test_runtime_a_list_that_was_not_read_is_said(open_with):
    lab = dict(INCUS, incus_old_certificates=None, incus_old_certificates_elsewhere=None)
    app = open_with(AdminServer, layout='modern', clusters=[CLUSTER, lab])
    page, dialog = _check(app)
    box = dialog.locator('[data-incus-old-certs="unread"]')
    box.wait_for(timeout=5000)
    assert say4b('incusOldCertsUnread') in box.inner_text()
    _no_errors(app)


@pytest.mark.parametrize('name,row', [('Lab', dict(INCUS, incus_old_certificates=[], incus_old_certificates_elsewhere={})),
                                      ('Testi', None)], ids=['incus-none', 'proxmox'])
def test_runtime_no_old_certificate_is_no_list(open_with, name, row):
    """Counterproof: an Incus cluster with an empty list, and a Proxmox VE cluster, show nothing of it."""
    clusters = [CLUSTER, row] if row else [CLUSTER, INCUS]
    app = open_with(AdminServer, layout='modern', clusters=clusters)
    page, dialog = _check(app, name=name)
    page.wait_for_timeout(500)
    assert dialog.locator('[data-incus-old-certs]').count() == 0
    _no_errors(app)


# --- the refusals of a rotation ------------------------------------------------------------------------------------

ROTATE_REFUSALS = [
    ('INCUS_ROTATE_BUSY', 409, 'A rotation of this certificate is under way, or the outcome of the last one is not known yet'),
    ('INCUS_ROTATION_NOT_STORED', 409, 'PegaProx signs in with the pending certificate of a rotation and could not store '
                                       'it yet, so nothing was rotated: try again once it is stored'),
    ('INCUS_OLD_CERTIFICATES_FULL', 409, '16 old certificates of this cluster are listed: remove some in Incus and take them off the list'),
    ('INCUS_RESTRICTION_CHANGED', 409, 'Incus shows the certificate restricted while PegaProx stored it unrestricted: '
                                       're-configure the cluster with a new trust token'),
    ('CLUSTER_CHANGED', 409, 'The certificate was not rotated: The cluster was re-configured while its certificate was rotated. '
                             'The new certificate was not stored'),
    ('INCUS_ROTATE_FAILED', 500, 'The certificate was not rotated: PegaProx could not finish it. PegaProx still signs in with the '
                                 'old certificate'),
]


def _rotate(app):
    page, dialog = _check(app)
    rot = _open(dialog)
    rot.locator('[data-incus-rot-confirm]').fill('Lab')
    rot.locator('[data-incus-rot-go]').click()
    out = rot.locator('[data-incus-rot-out="refused"]')
    out.wait_for(timeout=6000)
    return out


@pytest.mark.parametrize('code,status,said', ROTATE_REFUSALS, ids=[c for c, _s, _e in ROTATE_REFUSALS])
def test_runtime_a_refused_rotation_says_its_headline_before_the_server_sentence(open_with, code, status, said):
    body = {'error': said, 'code': code, 'rotated': False}
    if code == 'INCUS_ROTATE_FAILED':
        body['signs_in'] = True
    app = open_with(AdminServer, layout='modern', rotate=(status, body))
    out = _rotate(app)
    assert out.locator('div').first.inner_text().strip() == f'{_head(code)}: {said}'
    _no_errors(app, allowed=(str(status),))


def test_runtime_a_refusal_without_a_headline_keeps_the_sentence_alone(open_with):
    """Counterproof: INCUS_UNTRUSTED has none, the server's sentence is said as it is."""
    said = 'The certificate was not rotated: Incus did not take the new certificate. PegaProx still signs in with the old certificate'
    app = open_with(AdminServer, layout='modern', rotate=(502, {'error': said, 'code': 'INCUS_UNTRUSTED', 'rotated': False,
                                                                'signs_in': True}))
    out = _rotate(app)
    assert out.locator('div').first.inner_text().strip() == said
    _no_errors(app, allowed=('502',))


# --- the delete of an Incus cluster ---------------------------------------------------------------------------------

def _delete_lab(page):
    page.get_by_text('Lab', exact=True).first.wait_for(timeout=8000)
    clicked = page.evaluate('''() => {
        const b = Array.from(document.querySelectorAll('button[title="Delete"]')).find(x => {
            let c = x; while (c && !/Lab/.test(c.textContent)) c = c.parentElement;
            return c && !/Testi/.test(c.textContent);
        });
        if (b) b.click();
        return !!b;
    }''')
    assert clicked


def test_runtime_a_delete_says_the_old_certificates_it_left_and_where(open_with):
    done = {'message': 'Cluster deleted successfully', 'incus_old_certificates_left': [FP1[:12], FP2[:12]],
            'incus_old_certificates_elsewhere': {FP2[:12]: SRV[:12]}, 'incus_old_certificates_unread': True}
    app = open_with(AdminServer, layout='modern', extra={('DELETE', '/api/clusters/i1'): (200, done)})
    page = app.page
    _delete_lab(page)
    listed = f"{FP1[:12]}..., " + say4b('incusDelOldOne').replace('{fp}', FP2[:12]).replace('{server}', SRV[:12])
    want = say4b('incusDelOldLeft').replace('{list}', listed)
    assert _wait(page, lambda: page.get_by_text(want).count() > 0, 8.0), page.inner_text('body')[:1500]
    assert page.get_by_text(say4b('incusDelOldUnread')).count() == 1
    _no_errors(app)


def test_runtime_a_delete_refused_while_a_rotation_runs_says_so(open_with):
    said = 'A rotation of the certificate of this cluster is under way, or the outcome of the last one is not known yet'
    app = open_with(AdminServer, layout='modern',
                    extra={('DELETE', '/api/clusters/i1'): (409, {'error': said, 'code': 'INCUS_ROTATE_BUSY'})})
    page = app.page
    _delete_lab(page)
    want = f"{_head('INCUS_ROTATE_BUSY')}: {said}"
    assert _wait(page, lambda: page.get_by_text(want).count() > 0, 8.0), page.inner_text('body')[:1500]
    # still listed: nothing was deleted
    assert page.get_by_text('Lab', exact=True).count() > 0
    _no_errors(app, allowed=('409',))


# --- an add or a re-configure that may leave a certificate in Incus -------------------------------------------------

def test_runtime_a_refused_add_names_the_certificate_it_may_have_left(open_with):
    refused = {'error': 'The trust token was refused', 'code': 'INCUS_TOKEN_REFUSED', 'incus_certificate_left': FP1}
    app = open_with(_FakeServer, role='standalone', layout='modern', clusters=[CLUSTER],
                    extra={('POST', '/api/clusters'): (400, refused)})
    page = _open_incus_tab(app)
    _fill(page)
    page.locator('[data-incus-token]').fill(TOKEN)
    _submit(page).click()
    box = page.locator('.bg-red-500\\/10.border-red-500\\/30').first
    box.wait_for(timeout=5000)
    text = box.inner_text()
    assert 'The trust token was refused' in text, text
    assert text.strip().endswith(say4b('incusCertLeft').replace('{fingerprint}', FP1)), text
    _no_errors(app)


EXPORT = {'name': 'Lab', 'host': '10.0.0.61', 'user': 'pegaprox', 'cluster_type': 'incus', 'api_port': 8443,
          'incus': {'server_fingerprint': SRV, 'client_fingerprint': 'ab' * 32, 'cert_name': 'pegaprox', 'restricted': False,
                    'projects': [], 'client_certificate': '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n'}}


@pytest.mark.parametrize('answer,head', [
    ({'error': 'The cluster is being deleted - nothing was re-configured', 'code': 'CLUSTER_CHANGED'}, 'CLUSTER_CHANGED'),
    ({'error': 'Incus said no', 'code': 'SOMETHING_ELSE'}, None)], ids=['cluster-changed', 'no-headline'])
def test_runtime_a_refused_re_configure_says_its_headline(open_with, answer, head):
    app = open_with(_FakeServer, role='standalone', layout='modern', clusters=[INCUS], extra={
        ('POST', '/api/auth/verify-password'): (200, {'success': True}),
        ('GET', '/api/clusters/i1/config/export'): (200, EXPORT),
        ('POST', '/api/clusters/i1/reconfigure'): (409, answer)})
    page = app.page
    page.locator('button[title="Re-configure Cluster"]').first.click()
    page.get_by_placeholder('Your Password').fill('correct horse')
    page.get_by_placeholder('Your Password').press('Enter')
    page.locator('[data-incus-pinned]').wait_for(timeout=5000)
    _submit(page).click()
    box = page.locator('.bg-red-500\\/10.border-red-500\\/30').first
    box.wait_for(timeout=5000)
    assert box.inner_text().strip() == (f"{_head(head)}: {answer['error']}" if head else answer['error']), box.inner_text()
    _no_errors(app, allowed=('409',))


# --- the CVE scan ---------------------------------------------------------------------------------------------------

def _scan(no_lists=False):
    """CVE of the admin fake with the summary of reports.py: incus-1 read with a CVE, incus-2 not checked, incus-3
    failed (as an offline member, or as one without package lists)."""
    res = copy.deepcopy(CVE)
    res['summary'].update(nodes_ok=0, nodes_with_findings=1, nodes_failed=1, nodes_not_checked=1)
    if no_lists:
        res['nodes'][2] = {'node': 'incus-3', 'code': 'INCUS_APT_NO_LISTS',
                           'error': 'incus-3 has no package lists: apt-get update never went through there'}
    return res


def _counts_text():
    return f"{say4b('incusCveCountFindingsOne')}, {say4b('incusCveCountUncheckedOne')}"


def _modern_cve(app, name='Lab'):
    from test_incus_admin_views_ui import _reports
    page = _reports(app, 'modern', name=name)
    page.locator('[data-report-sub="cve"]').click()
    page.locator('button', has_text=say4b('scanAllNodes')).first.click()
    return page


def test_runtime_modern_the_scan_counts_its_members_as_the_server_does(open_with):
    app = open_with(AdminServer, layout='modern', answers={('POST', r'^/reports/cve-scan$'): (200, _scan(no_lists=True))})
    page = _modern_cve(app)
    counts = page.locator('[data-incus-cve-counts]')
    counts.wait_for(timeout=8000)
    assert counts.inner_text().strip() == _counts_text()
    # the member row of a code with a headline says it first
    err = page.locator('[data-cve-node-error="incus-3"]')
    assert err.inner_text().strip() == f"{_head('INCUS_APT_NO_LISTS')}: incus-3 has no package lists: apt-get update never went through there"
    _no_errors(app)


def test_runtime_modern_a_scan_already_running_says_its_headline(open_with):
    said = 'A CVE scan of this cluster runs already: wait for its answer'
    app = open_with(AdminServer, layout='modern', answers={('POST', r'^/reports/cve-scan$'): (409, {'error': said, 'code': 'INCUS_SCAN_RUNNING'})})
    page = _modern_cve(app)
    want = f"{say4b('cveScanFailed')}: {_head('INCUS_SCAN_RUNNING')}: {said}"
    assert _wait(page, lambda: page.get_by_text(want).count() > 0, 8.0), page.inner_text('body')[:1500]
    _no_errors(app, allowed=('409',))


def _cr_cve(app):
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('[data-cr-tab="reports"]').first.click()
    page.locator('[data-report-sub="cve"]').first.click()
    root = page.locator('[data-cr-cve]').first
    root.wait_for(timeout=8000)
    page.locator('[data-cr-cve-scan]').click()
    return page, root


def test_runtime_corporate_the_clean_tile_is_the_count_of_the_server(open_with):
    app = open_with(AdminServer, layout='corporate-redesigned', answers={('POST', r'^/reports/cve-scan$'): (200, _scan(no_lists=True))})
    page, root = _cr_cve(app)
    assert _wait(page, lambda: root.get_attribute('data-cr-cve') == 'ok', 10)
    tile = root.locator('[data-cr-rp-stat="clean"]').inner_text()
    assert '0/2' in tile and _counts_text() in tile, tile
    page.locator('tr:has([data-cr-cve-row="incus-3"]) [data-cr-cve-state]').click()
    det = page.locator('[data-cr-cve-detail="incus-3"]')
    det.wait_for(timeout=5000)
    assert _head('INCUS_APT_NO_LISTS') in det.inner_text(), det.inner_text()
    _no_errors(app)


def test_runtime_corporate_a_scan_already_running_says_its_headline(open_with):
    said = 'A CVE scan of this cluster runs already: wait for its answer'
    app = open_with(AdminServer, layout='corporate-redesigned',
                    answers={('POST', r'^/reports/cve-scan$'): (409, {'error': said, 'code': 'INCUS_SCAN_RUNNING'})})
    page, root = _cr_cve(app)
    failed = page.locator('[data-cr-cve-error]')
    failed.wait_for(timeout=8000)
    assert f"{_head('INCUS_SCAN_RUNNING')}: {said}" in failed.inner_text(), failed.inner_text()
    _no_errors(app, allowed=('409',))


def test_runtime_cloud_the_scan_counts_and_a_running_scan_is_said(open_with):
    app = open_with(AdminServer, layout='cloud', clusters=[INCUS], answers={('POST', r'^/reports/cve-scan$'): (200, _scan())})
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    page.locator('.cloud-nav-item', has_text=say4b('cveScanner')).first.click()
    page.locator('.cloud-btn-primary').first.click()
    counts = page.locator('[data-incus-cve-counts]')
    counts.wait_for(timeout=8000)
    assert counts.inner_text().strip() == _counts_text()
    said = 'A CVE scan of this cluster runs already: wait for its answer'
    app.server.answers[('POST', r'^/reports/cve-scan$')] = (409, {'error': said, 'code': 'INCUS_SCAN_RUNNING'})
    page.locator('.cloud-btn-primary').first.click()
    assert _wait(page, lambda: page.get_by_text(f"{_head('INCUS_SCAN_RUNNING')}: {said}").count() > 0, 8.0)
    _no_errors(app, allowed=('409',))


def test_runtime_a_proxmox_scan_has_no_counts_of_incus(open_with):
    """Counterproof: the scan of the Proxmox VE cluster (with the same summary fields) shows its tiles as before."""
    scan = copy.deepcopy(_scan())
    for n in scan['nodes']:
        n['node'] = n['node'].replace('incus-', 'pve')
    app = open_with(AdminServer, layout='modern', extra={('POST', '/api/clusters/c1/reports/cve-scan'): (200, scan)})
    page = _modern_cve(app, 'Testi')
    page.locator('#cve-report-content').wait_for(timeout=8000)
    assert page.locator('[data-incus-cve-counts]').count() == 0
    _no_errors(app)


# --- the SSH controls of the hardening check ------------------------------------------------------------------------

UNDECIDED = ('sshd -T could not be read, or sshd_config has Match blocks or includes a file outside sshd_config.d/*.conf '
             '(see the evidence): sshd -T without -C does not show the settings of a Match block, and an included file is '
             'not searched for one, so what a connection gets is not checked')


def _cr_harden_detail(app, control):
    from test_incus_parity_ui import _cr_harden
    page, hd = _cr_harden(app)
    hd.locator('[data-cr-hd-node]').select_option('incus-1')
    hd.locator('[data-cr-hd-check-btn]').click()
    hd.locator('[data-cr-hd-report]').wait_for(timeout=8000)
    page.locator(f'tr:has([data-cr-hd-check="{control}"])').first.click()
    det = page.locator(f'[data-cr-hd-detail="{control}"]')
    det.wait_for(timeout=5000)
    return det


def _controls():
    out = dict(HARDENING)
    out['ssh_root_login'] = (None, 'permitrootlogin no\n/etc/ssh/sshd_config:Include /etc/ssh/sshd_config.d/*.conf\n'
                                   '/etc/ssh/sshd_config:Match User backup\n/etc/ssh/sshd_config.d/10-x.conf:Include /opt/ssh/more.conf',
                             HARDENING['ssh_root_login'][2], UNDECIDED)
    out['ssh_password_auth'] = (None, 'passwordauthentication no\n/etc/ssh/sshd_config:Include /etc/ssh/sshd_config.d/*.conf',
                                HARDENING['ssh_password_auth'][2], 'The answer of the member ended before this control')
    return out


def test_runtime_an_ssh_control_not_checked_for_a_match_block_says_so_with_its_lines(open_with):
    app = open_with(ParityServer, layout='corporate-redesigned',
                    answers={('GET', r'/nodes/incus-1/hardening$'): (200, hardening('incus-1', True, _controls()))})
    det = _cr_harden_detail(app, 'ssh_root_login')
    why = det.locator('[data-cr-hd-why="sshd"]')
    assert say4b('incusHardenSshdMatch') in why.inner_text()
    lines = why.locator('[data-cr-hd-sshd-line]').all_inner_texts()
    # the include of sshd_config.d/*.conf itself is searched, so it is not one of them
    assert lines == ['/etc/ssh/sshd_config:Match User backup', '/etc/ssh/sshd_config.d/10-x.conf:Include /opt/ssh/more.conf'], lines
    assert why.get_attribute('title') == UNDECIDED
    _no_errors(app)


def test_runtime_an_ssh_control_not_checked_for_another_reason_keeps_it(open_with):
    """Counterproof: the evidence has no Match block and no Include of its own: the server's reason as it is."""
    app = open_with(ParityServer, layout='corporate-redesigned',
                    answers={('GET', r'/nodes/incus-1/hardening$'): (200, hardening('incus-1', True, _controls()))})
    det = _cr_harden_detail(app, 'ssh_password_auth')
    assert det.locator('[data-cr-hd-why="sshd"]').count() == 0
    assert det.locator('[data-cr-hd-why]').inner_text().strip() == 'The answer of the member ended before this control'
    _no_errors(app)


# --- a grant on a busy project --------------------------------------------------------------------------------------

class GrantServer(Phase3bServer):
    """Phase3bServer whose grant on a project is answered as `answers` says, before anything is kept."""

    def _incus(self, method, sub, body):
        if method == 'POST' and re.fullmatch(r'/pools/[^/]+/permissions', sub):
            got = self._answer(method, sub, None)
            if got:
                self.writes.append((method, sub, self._q(), body))
                return got
        return super()._incus(method, sub, body)


def test_runtime_a_grant_on_a_busy_project_says_its_headline(open_with):
    from test_incus_projects_ui import _to_pools
    said = ('Project tenant-a is being made, renamed or deleted, or the outcome of such a write is not known yet: grant it '
            'once that is done')
    app = open_with(GrantServer, layout='modern',
                    answers={('POST', r'/pools/tenant-a/permissions$'): (409, {'error': said, 'code': 'INCUS_PROJECT_BUSY'})})
    page = _to_pools(app)
    page.locator('button', has_text='tenant-a').first.click()
    page.locator('button', has_text='Add Permission').first.click()
    page.locator('[data-incus-proj-create-hint]').wait_for(timeout=5000)
    page.locator('select:has(option[value="group"])').last.select_option('group')
    page.locator('input[placeholder]').last.fill('tenant-a-ops')
    page.locator('label', has_text='console').first.locator('input[type="checkbox"]').check()
    page.locator('button', has_text='Save').last.click()
    assert _wait(page, lambda: writes(app, 'POST', '/pools/tenant-a/permissions'))
    want = f"{_head('INCUS_PROJECT_BUSY')}: {said}"
    assert _wait(page, lambda: page.get_by_text(want).count() > 0, 8.0), page.inner_text('body')[:1500]
    assert not app.server.grants.get('tenant-a') or all(r['subject_id'] != 'tenant-a-ops' for r in app.server.grants['tenant-a'])
    _no_errors(app, allowed=('409',))
