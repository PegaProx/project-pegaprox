"""A guest name an ESXi host hands over is kept cut to 200 characters wherever a migration holds it.

The bulk submit cut the name to 200, but the guest is read again when its turn comes, and
that read went uncut into the V2PMigrationTask (kept until the process exits), its log and
the started and failed audit rows; the single migrate route did the same. A host that
answers with a name of many megabytes grew memory and database by that much per guest, and
every later start read the rows back in, details and all, only to count them. A task's
error (host and tool output) is kept cut to 4000 characters for the same reason, and an
audit row keeps no more than 16 KB of its details, whoever writes it.

Through the real routes, with the ESXi and Proxmox stand-ins of test_esxi_bulk.py.
"""
from pegaprox.utils import audit

from test_esxi_bulk import _audit, _body, _over, _started, _wait, env  # noqa: F401 (env is a fixture)

LONG = 'w' * 300000


def test_a_name_made_long_after_the_submit_is_cut_where_the_bulk_run_keeps_it(env):
    # vm-1 is read again when its turn comes, and by then the host gives it a name the submit never saw
    run = _started(env.post(vms=['vm-2', 'vm-1'], width=1))
    _wait(lambda: env.runner.names() == ['db01'])
    env.esxi.vms['vm-1']['name'] = LONG
    env.runner.end('db01')
    _wait(lambda: len(env.runner.names()) == 2)
    task = env.runner.tasks[1]
    assert task.vm_name == LONG[:200]
    listed = env.admin.get('/api/vmware/migrations').get_data(as_text=True)
    assert LONG[:201] not in listed and LONG[:200] in listed
    assert LONG[:201] not in env.admin.get(f"/api/vmware/bulk-migrate/{run['id']}").get_data(as_text=True)
    # a failure carries host and tool output, and the task and its audit row keep that too
    task.set_phase('failed', error='no SSH: ' + 'e' * 300000)
    _wait(lambda: _over(run['id']))
    assert len(task.error) == 4000
    rows = [r for r in _audit(env.seed) if '.migration.' in r[1] and not r[1].startswith('tenant.')]
    assert {r[1].rsplit('.', 1)[1] for r in rows} >= {'started', 'failed'}
    assert not [r for r in rows if LONG[:201] in r[2]] and [r for r in rows if LONG[:200] in r[2]]
    assert max(len(r[2]) for r in rows) < 5000
    assert not [line for line in task.log_lines if LONG[:201] in line or len(line) > 5000]


def test_the_single_migration_cuts_a_long_name_the_same(env):
    env.esxi.vms['vm-1']['name'] = LONG
    r = env.admin.post('/api/vmware/vw1/vms/vm-1/migrate', json=_body(vms=None))
    assert r.status_code == 202, r.get_data(as_text=True)
    assert LONG[:201] not in r.get_data(as_text=True)
    _wait(lambda: len(env.runner.tasks) == 1)
    assert env.runner.tasks[0].vm_name == LONG[:200]
    (start,) = [r for r in _audit(env.seed) if r[1].endswith('.migration.started')]
    assert LONG[:201] not in start[2] and LONG[:200] in start[2]


def test_an_audit_row_keeps_its_details_cut_and_its_chain_whole(db):
    audit.log_audit('alice', 'vm.start', 'x' * 65536)
    audit.log_audit('alice', 'vm.start', 'short')
    (long_row, short_row) = [r[0] for r in db.conn.execute('SELECT details FROM audit_log ORDER BY id')]
    assert long_row.startswith('x' * 16384) and len(long_row) < 16384 + 100
    assert f'{65536 - 16384} more characters cut' in long_row
    assert short_row == 'short'
    # the row is signed as it is stored
    assert all(e['integrity_verified'] for e in db.get_audit_log(verify_integrity=True))


def test_the_startup_count_reads_no_details(db, monkeypatch):
    for i in range(3):
        audit.log_audit('alice', 'vm.start', f'Started VM {100 + i}')

    def no_rows(*a, **kw):
        raise AssertionError('the rows were read to count them')
    monkeypatch.setattr(type(db), 'get_audit_log', no_rows)
    assert audit.load_audit_log() == 3
