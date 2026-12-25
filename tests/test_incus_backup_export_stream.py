"""The export of an Incus backup (core/incus_backups.py export_backup, IncusClient.stream and
the route GET .../incus/vms/<vmid>/backups/<name>/export): the tarball goes to the page as
Incus sends it and is never held here, with an idle and a total deadline, a file name of
our own, one export per user and PEGAPROX_INCUS_EXPORTS_MAX at once. A tarball that stops
coming ends the download short, never as a whole one. An admin's only, and only where the
consoles open.

On the lab fake, which makes the tarball as it is read. MK Dec 2026 (#542, phase 3a)
"""
import gc
import hashlib

import pytest

from _incus_backup_env import (ADMIN, CID, MIB, OTHER_ADMIN, USER, _go_like_sockets,  # noqa: F401
                               _nothing_held_after, app_lab, lab, listed, mgr, vmid_of)
from pegaprox.core import ha, incus_backups, incus_client
from pegaprox.core.incus_backups import ExportBroken, export_filename
from pegaprox.core.incus_client import IncusError, instance_path


def _rss():
    with open('/proc/self/status') as f:
        for line in f:
            if line.startswith('VmRSS:'):
                return int(line.split()[1]) * 1024
    raise AssertionError('no VmRSS')


def _url(vmid, name='nightly'):
    return f'/api/clusters/{CID}/incus/vms/{vmid}/backups/{name}/export'


def _drain(chunks):
    h, n = hashlib.sha256(), 0
    for piece in chunks:
        h.update(piece)
        n += len(piece)
    return h.hexdigest(), n


# -- the manager --------------------------------------------------------------------------

def test_the_tarball_streams_whole_with_a_name_of_our_own(mgr, lab):
    lab.add_backup('web1', 'nightly', size=3 * MIB + 17)
    vmid = vmid_of(mgr, 'web1')
    chunks, length, filename = mgr.export_backup(vmid, None, 'nightly', caller=ADMIN)
    assert length == 3 * MIB + 17 and filename == f'incus-{vmid}-web1-nightly.tar'
    assert incus_backups.exports_running() == 1
    digest, n = _drain(chunks)
    assert (digest, n) == (lab.backup_stream('web1', 'nightly').sha256(), length)
    assert chunks.complete and incus_backups.exports_running() == 0
    [row] = lab.exports
    assert (row['backup'], row['bytes'], row['complete']) == ('nightly', length, True)


def test_the_file_name_goes_by_the_compression():
    assert export_filename(101, 'web1', 'b0', b'\x1f\x8b\x08\x00') == 'incus-101-web1-b0.tar.gz'
    assert export_filename(101, 'web1', 'b0', b'\x28\xb5\x2f\xfd\x00') == 'incus-101-web1-b0.tar.zst'
    assert export_filename(101, 'web1', 'b0', b'\xfd7zXZ\x00\x00') == 'incus-101-web1-b0.tar.xz'
    assert export_filename(7, 'vm1', 'x', b'backup/index.yaml') == 'incus-7-vm1-x.tar'


def test_an_export_that_breaks_off_comes_short_and_gives_its_slot_back(mgr, lab):
    lab.add_backup('web1', 'nightly', size=2 * MIB)
    lab.cut_next_export()
    chunks, length, _f = mgr.export_backup(vmid_of(mgr, 'web1'), None, 'nightly', caller=ADMIN)
    got = 0
    with pytest.raises(ExportBroken) as ex:
        for piece in chunks:
            got += len(piece)
    # an OSError of EPIPE: the server ends the page's connection on it without a traceback
    assert isinstance(ex.value, OSError) and ex.value.errno == 32
    assert got < length and not chunks.complete and chunks.broken
    assert incus_backups.exports_running() == 0


def test_an_export_that_goes_quiet_is_cut_after_the_idle_time(mgr, lab, monkeypatch):
    monkeypatch.setattr(incus_client, 'STREAM_IDLE', 0.5)
    lab.add_backup('web1', 'nightly', size=MIB)
    lab.stall_next_export(256 * 1024, 5.0)
    chunks, _l, _f = mgr.export_backup(vmid_of(mgr, 'web1'), None, 'nightly', caller=ADMIN)
    with pytest.raises(ExportBroken) as ex:
        _drain(chunks)
    assert 'sent nothing' in str(ex.value)
    assert incus_backups.exports_running() == 0


def test_an_export_that_drips_ends_at_its_total(mgr, lab, monkeypatch):
    # every pause shorter than the idle time, all of them longer than the whole may take
    monkeypatch.setattr(incus_client, 'upload_total', lambda n: 0.6)
    lab.add_backup('web1', 'nightly', size=MIB)
    lab.stall_next_export(128 * 1024, 1.0)
    chunks, _l, _f = mgr.export_backup(vmid_of(mgr, 'web1'), None, 'nightly', caller=ADMIN)
    with pytest.raises(ExportBroken) as ex:
        _drain(chunks)
    assert 'took too long' in str(ex.value)


def test_one_export_per_user_and_exports_max_at_once(mgr, lab, monkeypatch):
    lab.add_backup('web1', 'nightly', size=MIB)
    vmid = vmid_of(mgr, 'web1')
    first, _l, _f = mgr.export_backup(vmid, None, 'nightly', caller=ADMIN)
    again = mgr.export_backup(vmid, None, 'nightly', caller=ADMIN)
    assert (again['http_status'], again['code']) == (409, 'INCUS_EXPORT_RUNNING')
    monkeypatch.setenv('PEGAPROX_INCUS_EXPORTS_MAX', '1')
    full = mgr.export_backup(vmid, None, 'nightly', caller=OTHER_ADMIN)
    assert (full['http_status'], full['code']) == (429, 'INCUS_EXPORTS_BUSY')
    # given back by close(), also when nobody read a byte of it
    first.close()
    assert incus_backups.exports_running() == 0
    other, _l, _f = mgr.export_backup(vmid, None, 'nightly', caller=OTHER_ADMIN)
    other.close()
    assert len(lab.exports) == 2


def test_only_an_admin_exports_and_nothing_is_asked_before(mgr, lab):
    lab.add_backup('web1', 'nightly')
    lab.clear_calls()
    for caller in (USER, None):
        r = mgr.export_backup(vmid_of(mgr, 'web1'), None, 'nightly', caller=caller)
        assert r['success'] is False and r['http_status'] == 403
    assert lab.exports == [] and not [c for c in lab.calls if c.path.endswith('/export')]


def test_a_backup_that_is_not_there_is_a_404_and_holds_no_slot(mgr, lab):
    r = mgr.export_backup(vmid_of(mgr, 'web1'), None, 'nightly', caller=ADMIN)
    assert (r['success'], r['http_status']) == (False, 404)
    assert incus_backups.exports_running() == 0


# -- the client ---------------------------------------------------------------------------

def test_the_stream_raises_the_error_of_incus_and_refuses_a_redirect(mgr, lab):
    client = mgr._client
    path = instance_path('web1', 'backups', 'nope', 'export')
    with pytest.raises(IncusError) as ex:
        client.stream(path)
    assert ex.value.status == 404 and 'Instance backup not found' in ex.value.message
    lab.add_backup('web1', 'nightly')
    lab.fail(instance_path('web1', 'backups', 'nightly', 'export'), kind='redirect')
    with pytest.raises(IncusError) as ex:
        client.stream(instance_path('web1', 'backups', 'nightly', 'export'))
    assert ex.value.code == 'INCUS_REDIRECT'


def test_a_body_short_of_its_length_is_no_whole_body(mgr, lab):
    lab.add_backup('web1', 'nightly', size=MIB)
    lab.cut_next_export(100 * 1024)
    st = mgr._client.stream(instance_path('web1', 'backups', 'nightly', 'export'))
    assert st.length == MIB
    with pytest.raises(IncusError) as ex:
        for _piece in st:
            pass
    assert ex.value.code == 'INCUS_STREAM_SHORT' and st.got < MIB
    assert st.closed


def test_a_body_is_bound_by_its_length_and_without_one_by_the_limit(mgr, lab):
    """A member that sends without end: a body with a length goes whole, also past the limit (the
    length is its bound), a body that says none stops just past the limit."""
    path = instance_path('web1', 'backups', 'nightly', 'export')
    lab.add_backup('web1', 'nightly', size=2 * MIB)
    st = mgr._client.stream(path, limit=MIB)
    assert st.length == 2 * MIB and sum(len(p) for p in st) == 2 * MIB
    lab.fail(path, kind='huge', size=3 * MIB, chunked=True)
    st = mgr._client.stream(path, limit=MIB)
    assert st.length is None
    with pytest.raises(IncusError) as ex:
        for _piece in st:
            pass
    assert ex.value.code == 'INCUS_TOO_LARGE' and MIB < st.got <= MIB + incus_client.STREAM_PIECE and st.closed


def test_a_piece_that_came_after_the_total_ran_out_is_not_handed_on(mgr, lab, monkeypatch):
    """A read may wait up to the idle time: what it brings once the total is over goes nowhere."""
    monkeypatch.setattr(incus_client, 'upload_total', lambda n: 2.0)
    lab.add_backup('web1', 'nightly', size=MIB)
    lab.stall_next_export(128 * 1024, 3.0)
    st = mgr._client.stream(instance_path('web1', 'backups', 'nightly', 'export'))
    got = 0
    with pytest.raises(IncusError) as ex:
        for piece in st:
            got += len(piece)
    assert ex.value.code == 'INCUS_TIMEOUT' and got <= 128 * 1024, got


def test_a_read_that_stalls_is_cut_when_the_total_runs_out(mgr, lab, monkeypatch):
    """Under gevent what is left of the total cuts a read that waits for the socket (up to the
    idle time), and a total asked for bounds the head too."""
    import time
    monkeypatch.setattr(incus_client, 'upload_total', lambda n: 1.0)
    lab.add_backup('web1', 'nightly', size=MIB)
    lab.stall_next_export(128 * 1024, 5.0)
    path = instance_path('web1', 'backups', 'nightly', 'export')
    st = mgr._client.stream(path)
    began = time.monotonic()
    with pytest.raises(IncusError) as ex:
        for _piece in st:
            pass
    assert ex.value.code == 'INCUS_TIMEOUT' and time.monotonic() - began < 3.5, time.monotonic() - began
    lab.fail(path, kind='timeout', delay=5.0)
    began = time.monotonic()
    with pytest.raises(IncusError) as ex:
        mgr._client.stream(path, total=0.8)
    assert ex.value.code == 'INCUS_TIMEOUT' and time.monotonic() - began < 3.5, time.monotonic() - began


def test_an_export_goes_whole_by_its_length_and_without_one_ends_at_the_import_cap(mgr, lab, monkeypatch):
    """A backup larger than what an import takes still downloads whole when Incus says its length;
    one Incus sends without a length ends just past the cap, short of a whole tarball."""
    monkeypatch.setenv('PEGAPROX_INCUS_BACKUP_MAX_GB', str(1 / 1024))       # 1 MiB
    lab.add_backup('web1', 'nightly', size=2 * MIB)
    out = mgr.export_backup(vmid_of(mgr, 'web1'), None, 'nightly', caller=ADMIN)
    assert isinstance(out, tuple), out
    chunks, length, _name = out
    assert length == 2 * MIB and _drain(chunks)[1] == 2 * MIB
    assert incus_backups.exports_running() == 0
    lab.fail(instance_path('web1', 'backups', 'nightly', 'export'), kind='huge', size=3 * MIB, chunked=True)
    chunks, length, _name = mgr.export_backup(vmid_of(mgr, 'web1'), None, 'nightly', caller=ADMIN)
    got = 0
    with pytest.raises(ExportBroken):
        for piece in chunks:
            got += len(piece)
    assert length is None and got <= MIB < 3 * MIB and not chunks.complete and 'more' in chunks.broken
    assert incus_backups.exports_running() == 0


# -- the route ----------------------------------------------------------------------------

def test_the_route_sends_the_tarball_as_a_download_never_cached(app_lab, seed):
    from test_ha_api import _admin
    api, m, lab = app_lab
    lab.add_backup('web1', 'nightly', size=MIB + 5)
    vmid = vmid_of(m, 'web1')
    r = _admin(api, seed).get(_url(vmid), buffered=False)
    assert r.status_code == 200
    assert r.headers['Content-Type'] == 'application/octet-stream'
    assert r.headers['Content-Length'] == str(MIB + 5)
    assert r.headers['Content-Disposition'] == f'attachment; filename="incus-{vmid}-web1-nightly.tar"'
    # the app's no-store of every /api/ answer holds for this one
    assert 'no-store' in r.headers['Cache-Control'] and 'Content-Encoding' not in r.headers
    digest, n = _drain(r.response)
    r.close()
    assert (digest, n) == (lab.backup_stream('web1', 'nightly').sha256(), MIB + 5)
    rows = seed.db.conn.execute("SELECT action, details FROM audit_log WHERE action = 'backup.exported'").fetchall()
    assert len(rows) == 1 and 'nightly' in rows[0][1]
    assert incus_backups.exports_running() == 0


def test_a_large_export_is_never_held_in_memory(app_lab, seed):
    from test_ha_api import _admin
    api, m, lab = app_lab
    size = 128 * MIB
    lab.add_backup('web1', 'big', size=size)
    # the sign-in first: its hash takes memory of its own
    admin = _admin(api, seed)
    gc.collect()
    base = _rss()
    r = admin.get(_url(vmid_of(m, 'web1'), 'big'), buffered=False)
    assert r.status_code == 200
    peak, n = 0, 0
    for piece in r.response:
        first = n == 0
        n += len(piece)
        if first or n % (8 * MIB) < len(piece):
            peak = max(peak, _rss())
    r.close()
    assert n == size and lab.exports[-1]['complete']
    # a piece at a time, not the tarball: a read of it whole (BODY_CAP or not) holds 128 MiB
    assert peak - base < 48 * MIB, (peak - base) // MIB


def test_the_route_is_an_admins_and_asks_the_manager_for_nobody_else(app_lab, seed, monkeypatch):
    api, m, lab = app_lab
    lab.add_backup('web1', 'nightly')
    url = _url(vmid_of(m, 'web1'))
    asked = []
    monkeypatch.setattr(m, 'export_backup', lambda *a, **kw: asked.append(kw) or {'success': False}, raising=False)
    assert api.anon().get(url).status_code == 401
    for role in ('user', 'viewer'):
        assert api.as_user(seed.user(f'{role}1', role=role)).get(url).status_code == 403, role
    assert asked == [] and lab.exports == []


def test_a_manager_without_the_export_is_not_on_incus(app_lab, seed, monkeypatch):
    from test_ha_api import _admin
    api, m, lab = app_lab
    for klass in type(m).__mro__:
        if 'export_backup' in vars(klass):
            monkeypatch.delattr(klass, 'export_backup')
    r = _admin(api, seed).get(_url(vmid_of(m, 'web1')))
    assert (r.status_code, r.get_json()['code']) == (400, 'NOT_ON_INCUS')


def test_the_route_opens_only_where_the_consoles_do(app_lab, seed, monkeypatch):
    from test_ha_api import _admin
    api, m, lab = app_lab
    lab.add_backup('web1', 'nightly')
    admin = _admin(api, seed)
    monkeypatch.setattr(ha, 'consoles_here', lambda: False)
    lab.clear_calls()
    r = admin.get(_url(vmid_of(m, 'web1')))
    assert (r.status_code, r.get_json()['code']) == (409, 'HA_STANDBY')
    assert lab.exports == [] and lab.calls == []


def test_the_route_answers_a_refusal_of_the_manager_with_its_status(app_lab, seed):
    from test_ha_api import _admin
    api, m, lab = app_lab
    r = _admin(api, seed).get(_url(vmid_of(m, 'web1'), 'nope'))
    assert r.status_code == 404 and r.get_json()['error'].startswith('Backup nope')
    r = _admin(api, seed).get(_url(99999))
    assert r.status_code == 404


def test_a_cluster_that_is_no_incus_cluster_gets_only_on_incus(api, seed):
    from test_ha_api import _admin
    api.set_manager('pve1', api.make_fake_manager('pve1'))
    seed.db.save_cluster('pve1', {'name': 'pve1', 'host': '10.0.0.1', 'user': 'root@pam', 'pass': 'x'})
    r = _admin(api, seed).get('/api/clusters/pve1/incus/vms/100/backups/b0/export')
    assert (r.status_code, r.get_json().get('code')) == (400, 'ONLY_ON_INCUS'), r.get_json()


def test_the_route_asks_the_guest_itself_as_every_guest_route_does(app_lab, seed, monkeypatch):
    """An admin's API token may be held to other guests: the export asks the per-guest check
    with vm.backup, and a refusal there asks the manager nothing."""
    from test_ha_api import _admin
    from pegaprox.api import incus_backups_api
    api, m, lab = app_lab
    lab.add_backup('web1', 'nightly')
    vmid = vmid_of(m, 'web1')
    seen = []
    monkeypatch.setattr(incus_backups_api, 'user_can_access_vm',
                        lambda user, cid, vid, perm, *a: seen.append((cid, vid, perm)) or False)
    lab.clear_calls()
    r = _admin(api, seed).get(_url(vmid))
    assert r.status_code == 403 and 'vm.backup' in r.get_json()['error']
    assert seen == [(CID, vmid, 'vm.backup')]
    assert lab.exports == [] and lab.calls == []
