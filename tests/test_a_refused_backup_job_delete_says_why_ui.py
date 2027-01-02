"""A backup job delete the server refuses says why, and the job stays in the list.

Deleting a backup job asks backup.schedule, as creating and changing one do. An account
that holds backup.delete alone, as the plain user role does, still sees the delete button,
and the view dropped a refused answer without a word: confirmed, nothing happened. The
server's reason is shown now.
"""
import re

from test_ha_ui import CLUSTER, NODE_METRICS, SSE_TOKEN, VM, browser, _App, _FakeServer  # noqa: F401

JOB = {'id': 'job-1', 'type': 'vzdump', 'storage': 's1', 'schedule': '02:00', 'node': 'n1',
       'vmid': '100', 'enabled': 1, 'mode': 'snapshot'}
BASE = '/api/clusters/c1/datacenter/backup'
# the sidebar has a Delete button of its own, for the cluster
ROW_DELETE = 'tr:has-text("snapshot") button[title="Delete"]'


def _delete(browser, answer):  # noqa: F811
    app = _App(browser, _FakeServer(role='standalone', layout='modern', clusters=[CLUSTER], resources=[VM],
                                    metrics=NODE_METRICS, extra={
        **SSE_TOKEN, ('GET', BASE): (200, [JOB]), ('GET', BASE + '/last-runs'): (200, {'jobs': {}}),
        ('DELETE', BASE + '/job-1'): answer}))
    page = app.page
    asked = []
    page.on('dialog', lambda d: (asked.append(d.message), d.accept()))
    page.get_by_text('Testi').first.click()
    page.locator('button', has_text='Datacenter').first.click()
    page.locator('button', has_text=re.compile(r'^\s*Backup\s*$')).first.click()
    page.locator(ROW_DELETE).click()
    page.wait_for_timeout(500)
    return app, asked


def _deleted(app, asked):
    assert asked == ['Really delete backup job?']
    assert [c for c in app.server.calls if c[0] == 'DELETE'] == [('DELETE', BASE + '/job-1')]


def test_runtime_a_refused_delete_shows_the_servers_reason(browser):  # noqa: F811
    app, asked = _delete(browser, (403, {'error': 'Permission denied: backup.schedule required'}))
    try:
        _deleted(app, asked)
        app.see('Permission denied: backup.schedule required')
        assert app.page.locator(ROW_DELETE).count() == 1
        assert not app.errors, app.errors
    finally:
        app.ctx.close()


def test_runtime_a_delete_that_goes_through_takes_the_job_off_the_list(browser):  # noqa: F811
    app, asked = _delete(browser, (200, {'success': True}))
    try:
        _deleted(app, asked)
        app.page.locator(ROW_DELETE).wait_for(state='detached', timeout=5000)
        assert app.page.get_by_text('Permission denied').count() == 0
        assert not app.errors, app.errors
    finally:
        app.ctx.close()
