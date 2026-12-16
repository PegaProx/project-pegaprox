"""Answers of the dashboard that come back late say nothing over what came since.

- The ESXi migration list: Show older asks for a longer list. A read for the shorter one that was
  out at that moment and answers after it put the shorter list back, and Show older again with it.
- The fast clone follower: one read that never answers, or whose body never comes, held the
  follower past its ten minutes for good, and it never said that the end of the job was not seen.

The list runs in headless Chromium against the fake server of test_ha_ui (as
test_v2p_migration_log_1278_ui.py); the follower is dashboard.js followFastClone run in node with a
stand-in for authFetch that answers an aborted read with null, as the real one does.
MK Dec 2026
"""
import json
import re

import pytest

from test_ha_ui import ESXI_READS, SSE_TOKEN, _App, _FakeServer, browser  # noqa: F401
from test_ocfs2_fast_clone_offered_in_the_clone_dialog_ui import JOB, _handler, _node, _read, _t_js
from test_v2p_migration_log_1278_ui import CUT, DONE, READS, _task, _tasks_tab

ANCIENT = _task('m9', 'ancient01')


# --- the ESXi migration list --------------------------------------------------------------------

@pytest.fixture
def esxi(browser):  # noqa: F811
    apps = []

    def _open():
        extra = {**ESXI_READS, **SSE_TOKEN, **READS}
        app = _App(browser, _FakeServer(role='standalone', layout='modern', extra=extra))
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def test_runtime_a_read_for_the_shorter_list_that_answers_late_keeps_show_older(esxi):
    app = esxi()
    page = app.page
    asked, held = [], []

    def _list(route, request):
        limit = int(re.search(r'limit=(\d+)', request.url).group(1))
        asked.append(limit)
        if limit == 50 and asked.count(50) > 1:
            # the second read of the first page goes out before Show older and answers after it
            held.append(route)
            return
        rows = [DONE, CUT] + ([ANCIENT] if limit > 50 else [])
        route.fulfill(status=200, body=json.dumps(rows), headers={
            'Content-Type': 'application/json', 'X-History-More': '1' if limit == 50 else '0'})
    page.route(re.compile(r'.*/api/vmware/migrations\?limit=\d+&vmware_id=v1$'), _list)
    _tasks_tab(page)
    older = page.locator('button[data-v2p-older]')
    older.wait_for(timeout=8000)
    # away from the tab and back: the list is read again, and that read stays out
    page.locator('button', has_text='Hosts').first.click()
    page.wait_for_timeout(300)
    page.locator('button', has_text='Tasks & Events').first.click()
    for _ in range(50):
        if held:
            break
        page.wait_for_timeout(100)
    assert held, f'the list was not read again ({asked})'
    older.click()
    page.get_by_text('ancient01').first.wait_for(timeout=8000)
    assert page.locator('button[data-v2p-older]').count() == 0
    # now the read for the shorter list answers
    for route in held:
        route.fulfill(status=200, body=json.dumps([DONE, CUT]), headers={
            'Content-Type': 'application/json', 'X-History-More': '1'})
    page.wait_for_timeout(1000)
    assert page.get_by_text('ancient01').count() > 0, 'the late answer for the shorter list was taken'
    assert page.locator('button[data-v2p-older]').count() == 0
    assert asked.count(100) == 1, asked
    assert not app.errors, app.errors


# --- the fast clone follower --------------------------------------------------------------------

LOST = ('The fast clone to VM 201 could not be followed to its end (it did not end within 10 minutes). '
        'Check the VM in Proxmox VE before you delete anything.')


def _follow_stalled(stall):
    """followFastClone with every read stalled (`headers`: no answer at all; `body`: an answer whose
    body never comes), FAST_CLONE_FOLLOW_MS of 300 ms. A watchdog after 3 s says it hung."""
    fn = _handler(_read('web', 'src', 'dashboard.js'), 'const followFastClone = async (cId, jobId, newid) => {')
    code = (_read('web', 'src', 'api_errors.js') + '\n' + _t_js() + """
const FAST_CLONE_POLL_MS = 1, FAST_CLONE_FOLLOW_MS = 300;
const STALL = """ + json.dumps(stall) + """;
const toasts = [], asked = [];
const API_URL = '/api';
const addToast = (m, type = 'success') => toasts.push([m, type]);
const fetchClusterResources = () => {};
const aborted = (signal, then) => { if (signal) signal.addEventListener('abort', then); };
// the dashboard's authFetch answers an aborted read with null; a body read on an aborted
// signal rejects, as fetch does
const authFetch = (url, opts = {}) => new Promise((resolve) => {
    asked.push(url);
    if (STALL === 'headers') { aborted(opts.signal, () => resolve(null)); return; }
    resolve({ status: 200, ok: true, json: () => new Promise((_ok, fail) => aborted(opts.signal, () => fail(new Error('AbortError')))) });
});
""" + fn + """
let said = false;
const say = (out) => { if (said) return; said = true; process.stdout.write(JSON.stringify(out)); process.exit(0); };
setTimeout(() => say({ toasts, asked: asked.length, hung: true }), 3000);
followFastClone('cluster1', '""" + JOB + """', 201).then(() => say({ toasts, asked: asked.length, hung: false }));
""")
    return _node(code)


@pytest.mark.parametrize('stall', ['headers', 'body'])
def test_a_read_that_stalls_does_not_hold_the_follower_past_its_deadline(stall):
    out = _follow_stalled(stall)
    assert out['hung'] is False, f'the follower waited on one stalled read ({stall}) past its deadline'
    assert out['asked'] >= 1 and out['toasts'] == [[LOST, 'error']], out
