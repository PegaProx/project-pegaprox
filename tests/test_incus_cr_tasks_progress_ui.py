"""The progress of an Incus task in the task center of Corporate Redesigned.

Incus keeps no task log. Its task rows carry what Incus says of the operation as text
(core/incus_tasks.py progress_of: 'rootfs: 45% (12.30MB/s)'), and the log PegaProx makes of
it says the same after "Progress: ", which none of the PVE patterns reads. The task center
shows the percentage of that text on the meter, the whole text as its title, and a text
without a percentage next to the busy meter, in the list and in the detail dialog. Runs
against the fake server of the task center tests and skips without Playwright. LW Dec 2026
"""
from test_corp_redesigned_guard_ui import FIXED
from test_corp_redesigned_tasks_ui import (  # noqa: F401
    C1, C2, LOG_ERR, LOG_RUN, ERR, RUN, _need, _no_errors, _open, _pick_testi, _rows, browser, open_app, shaped,
)

PULL = {'upid': '0f6c0b5e-1d2a-4c55-8f0e-2b7c1a9d4e01', 'node': 'pve1', 'type': 'download', 'id': '',
        'status': 'running', 'starttime': FIXED - 30, 'user': '', 'pegaprox_user': 'admin',
        'progress': 'rootfs: 45% (12.30MB/s)'}
COPY = {'upid': '0f6c0b5e-1d2a-4c55-8f0e-2b7c1a9d4e02', 'node': 'pve1', 'type': 'vzcreate', 'id': '',
        'status': 'running', 'starttime': FIXED - 20, 'user': '', 'pegaprox_user': 'admin',
        'progress': 'Copying: 2.40GB (120.00MB/s)'}
PULL_LOG = ['Downloading image', f"Incus operation {PULL['upid']} on pve1", 'Started 2026-12-24 08:00:00 by admin',
            'Progress: rootfs: 45% (12.30MB/s)', 'Running, may be cancelled']

SAID = '''(key) => {
    const tr = Array.from(document.querySelectorAll('[data-cr-table="tasks"] tbody tr.cr-row'))
        .find(r => { const k = r.querySelector('[data-cr-tc-key]'); return k && k.dataset.crTcKey.endsWith('|' + key); });
    if (!tr) return null;
    const p = tr.querySelector('.cr-tc-progress');
    const s = tr.querySelector('[data-cr-tc-said]');
    return { title: p ? p.title : null, said: s ? s.innerText.trim() : null };
}'''


def _app(open_app):
    lists = {'c1': shaped(C1, 'real') + [dict(PULL), dict(COPY)], 'c2': shaped(C2, 'real')}
    logs = {RUN['upid']: list(LOG_RUN), ERR['upid']: list(LOG_ERR), PULL['upid']: list(PULL_LOG)}
    return open_app(lists=lists, logs=logs)


def _of(rows, task):
    hit = [r for r in rows if r.get('_key') == task['upid']]
    assert hit, f"no row for the Incus task {task['type']}"
    return hit[0]


def test_runtime_the_list_shows_what_incus_says_of_its_progress(open_app):
    app = _app(open_app)
    page = app.page
    _pick_testi(page)
    _open(page)
    page.wait_for_function('(k) => Array.from(document.querySelectorAll("[data-cr-tc-key]")).some(x => x.dataset.crTcKey.endsWith("|" + k))',
                           arg=COPY['upid'], timeout=8000)
    rows = _rows(page)
    pull, copy = _of(rows, PULL), _of(rows, COPY)
    # the percentage of the text on the meter, the text as its title
    assert pull['_pct'] == '45' and not pull['_busy'], pull
    assert page.evaluate(SAID, PULL['upid']) == {'title': PULL['progress'], 'said': None}
    # a text without a percentage stays text, next to the busy meter
    assert copy['_busy'] and copy['_pct'] is None, copy
    assert page.evaluate(SAID, COPY['upid']) == {'title': COPY['progress'], 'said': COPY['progress']}
    # a PVE task without a percentage in its log is as it was: a busy meter and nothing said
    run = _of(rows, RUN)
    assert run['_busy'] and run['_pct'] is None and page.evaluate(SAID, RUN['upid'])['said'] is None, run
    _no_errors(app)


def test_runtime_the_dialog_of_an_incus_task_shows_its_percentage(open_app):
    app = _app(open_app)
    page = app.page
    _pick_testi(page)
    _open(page)
    # by its key, not its text: the row is found whatever its progress cell shows
    row = f'[data-cr-table="tasks"] tbody tr.cr-row:has([data-cr-tc-key$="|{PULL["upid"]}"])'
    _need(page, row, 'the Incus task is listed')
    page.locator(row).first.click()
    _need(page, '[data-cr-tc-dialog]', 'a row opens the detail dialog')
    page.wait_for_function('() => document.querySelector("[data-cr-tc-dialog-progress] [data-cr-tc-pct]")', timeout=5000)
    assert page.locator('[data-cr-tc-dialog-progress] [data-cr-tc-pct]').get_attribute('data-cr-tc-pct') == '45'
    assert any(r[2] == PULL['upid'] for r in app.server.log_reads), app.server.log_reads
    _no_errors(app)


def test_runtime_a_figure_out_of_range_is_no_percentage(open_app):
    """The whole number before the % is the figure, with its sign: of 1000% no 000 is taken, of -5% no 5,
    and neither puts a meter at a percentage; the text stays as it came."""
    over = dict(PULL, upid='0f6c0b5e-1d2a-4c55-8f0e-2b7c1a9d4e03', progress='rootfs: 1000% (1.00MB/s)')
    under = dict(PULL, upid='0f6c0b5e-1d2a-4c55-8f0e-2b7c1a9d4e04', progress='rootfs: -5% (1.00MB/s)')
    lists = {'c1': shaped(C1, 'real') + [dict(PULL), over, under], 'c2': shaped(C2, 'real')}
    app = open_app(lists=lists, logs={RUN['upid']: list(LOG_RUN), ERR['upid']: list(LOG_ERR), PULL['upid']: list(PULL_LOG)})
    page = app.page
    _pick_testi(page)
    _open(page)
    page.wait_for_function('(k) => Array.from(document.querySelectorAll("[data-cr-tc-key]")).some(x => x.dataset.crTcKey.endsWith("|" + k))',
                           arg=under['upid'], timeout=8000)
    rows = _rows(page)
    assert _of(rows, PULL)['_pct'] == '45'
    for task in (over, under):
        row = _of(rows, task)
        assert row['_pct'] is None and row['_busy'], (task['progress'], row)
        assert page.evaluate(SAID, task['upid']) == {'title': task['progress'], 'said': task['progress']}
    _no_errors(app)
