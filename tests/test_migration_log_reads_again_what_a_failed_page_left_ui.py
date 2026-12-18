"""The log of an ESXi migration (dashboard.js EsxiMigrationLog) reads again what a failed page left.

Once a migration ended, a page of its log that failed after the pages before it came in is read
again while lines are known to be left, and the count shown is the total of the last page read, not
zero. Retries stop after a few, and the viewer then says the log is cut short. A server without the
log route keeps its fallback, as before.

In Chromium against the fake of the migration log tests; skips without Playwright. MK Dec 2026
"""
import json
import re

from test_v2p_migration_log_1278_ui import _log_lines, _open_run, _task, _tasks_tab, browser, open_app  # noqa: F401


def test_runtime_a_page_that_failed_after_the_run_ended_is_read_again(open_app):
    done = _task('m6', 'twopage01')
    app = open_app(layout='modern', extra={('GET', '/api/vmware/migrations'): (200, [done]),
                                           ('GET', '/api/vmware/migrations/m6'): (200, done)})
    page = app.page
    reads = []
    lines = [f'line {i}' for i in range(6)]

    def _log(route, request):
        offset = int(re.search(r'offset=(\d+)', request.url).group(1))
        reads.append(offset)
        # the second page fails once
        if offset == 5 and reads.count(5) == 1:
            return route.fulfill(status=502, body=json.dumps({'error': 'busy'}), headers={'Content-Type': 'application/json'})
        part = lines[offset:offset + 5]
        body = {'id': 'm6', 'offset': offset, 'lines': part, 'next': offset + len(part), 'total': 6, 'dropped': 0,
                'status': 'completed', 'running': False}
        return route.fulfill(status=200, body=json.dumps(body), headers={'Content-Type': 'application/json'})
    page.route(re.compile(r'.*/api/vmware/migrations/m6/log\?offset=\d+$'), _log)
    _tasks_tab(page)
    _open_run(page, 'twopage01')
    page.get_by_text('line 4').first.wait_for(timeout=8000)
    # the count is the total of the page read, not zero
    assert page.get_by_text('6 lines').first.is_visible()
    page.get_by_text('line 5').first.wait_for(timeout=12000)
    assert _log_lines(page) == lines
    assert reads == [0, 5, 5], reads
    assert page.locator('[data-v2p-log-cut]').count() == 0
    assert not app.errors, app.errors
