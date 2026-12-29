"""The CVE scan of an Incus cluster (core/incus_hardening.py scan_node_packages) through
POST /api/clusters/<cid>/nodes/<node>/cve-scan and /reports/cve-scan, phase 4b (#542, D21),
and the cluster report summary on Incus.

  * the shape of the Proxmox VE scan plus incus_version: the pending updates of apt-get -s,
    the CVEs where debsecan is installed, bounded (4000 CVEs, 2000 packages, 2 MiB, 120 s)
  * debsecan missing, or there and not answering (no security tracker): not checked, never
    "no CVEs"; a plan of apt-get that failed is no member without updates; a scan cut short
    shows nothing of itself
  * the cluster scan: the members of the last read (503 while unread), an offline member a
    row with an error, at most eight at a time, a member that did not answer never counted
    with 0 CVEs; a CVE is marked resolved only after a whole read
  * node.view and an unconfined caller first, a name that is no member reaches nothing, no
    install route; a Proxmox VE cluster answers as before

On the lab's SSH side (tests/_incus_ssh_fake.py). MK Dec 2026
"""
import gevent
import pytest

from _incus_ssh_lab import CID, ssh_lab
from pegaprox.api import reports
from pegaprox.core import incus_hardening, incus_routes
from pegaprox.core.config import save_config
from pegaprox.core.manager import UnreadDict
from test_ha_api import _admin

ENDPOINTS = {'reports.scan_single_node_cves', 'reports.scan_all_nodes_cves', 'reports.get_cluster_report_summary'}


@pytest.fixture
def env(api, seed, db, tmp_path, monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | ENDPOINTS)
    with ssh_lab(db, tmp_path, monkeypatch) as (fake, ssh, mgr):
        api.set_manager(CID, mgr)
        save_config()
        yield _admin(api, seed), fake, ssh, mgr, db


def _one(client, node):
    return client.post(f'/api/clusters/{CID}/nodes/{node}/cve-scan', json={})


def _all(client):
    return client.post(f'/api/clusters/{CID}/reports/cve-scan', json={})


def _scans(ssh, member):
    return [r for r in ssh.runs_on(member) if r.sections]


def test_a_member_with_debsecan_in_the_shape_of_the_proxmox_scan(env):
    admin, fake, ssh, mgr, db = env
    ssh.set_updates('incus-2', [('openssl', '3.5.1-1', '3.5.4-1~deb13u1', 'stable-security'),
                                ('vim', '2:9.1-1', '2:9.1-2', 'stable')], refreshed=True)
    ssh.set_debsecan('incus-2', [('CVE-2026-0001', 'openssl', True, 'high', True),
                                 ('CVE-2026-0002', 'glibc', True, 'low'), ('CVE-2025-9999', 'zlib', False)])
    r = _one(admin, 'incus-2')
    assert r.status_code == 200, r.get_json()
    got = r.get_json()
    assert got['node'] == 'incus-2' and got['incus_version'] == '7.0.2' and got['pve_version'] == ''
    assert got['os'] == 'Debian GNU/Linux 13 (trixie)' and got['kernel'] and got['reboot_required'] is False
    assert got['debsecan_available'] is True and got['debsecan_installed'] is True and 'cve_error' not in got
    assert got['suite'] == 'trixie' and got['cve_mode'] == 'fixed' and got['cve_total'] == 2
    assert got['cve_truncated'] is False and got['cve_count'] == 2
    ossl = next(c for c in got['cves'] if c['cve'] == 'CVE-2026-0001')
    assert ossl['package'] == 'openssl' and ossl['urgency'] == 'high' and ossl['fixed'] and ossl['remote']
    assert ossl['fix_type'] == 'apt' and ossl['first_seen']
    assert next(c for c in got['cves'] if c['package'] == 'glibc')['fix_type'] == 'none'
    assert got['total_count'] == 2 and got['security_count'] == 1
    sec = next(p for p in got['packages'] if p['name'] == 'openssl')
    assert sec['current'] == '3.5.1-1' and sec['available'] == '3.5.4-1~deb13u1' and sec['severity'] == 'critical'
    assert got['timestamp'][-6] in '+-'
    # one command as the login, no sudo, the sections of the scan
    (run,) = _scans(ssh, 'incus-2')
    assert not run.sudo and run.sections == list(incus_hardening._SCAN_SECTIONS)
    assert 'timeout -k 5 110 sh -c ' in run.command


def test_without_debsecan_the_cves_are_not_checked(env):
    admin, fake, ssh, mgr, db = env
    got = _one(admin, 'incus-1').get_json()
    assert got['debsecan_available'] is False and got['debsecan_installed'] is False and got['cves'] == []
    assert 'cve_error' not in got and got['cve_count'] == 0


def test_a_debsecan_that_did_not_answer_is_not_checked_and_resolves_nothing(env):
    admin, fake, ssh, mgr, db = env
    # incus-3 has no internet: its debsecan cannot read the security tracker and prints nothing
    ssh.set_debsecan('incus-3', [('CVE-2026-0001', 'openssl', True, 'high')])
    db.upsert_cve(CID, 'incus-3', 'CVE-2026-0001', 'openssl', 'high')
    got = _one(admin, 'incus-3').get_json()
    assert got['debsecan_available'] is False and got['debsecan_installed'] is True and got['cves'] == []
    assert 'exit code 1' in got['cve_error'] and 'not known' in got['cve_error']
    row = db.query_one('SELECT resolved_at FROM cve_history WHERE cluster_id=? AND node=?', (CID, 'incus-3'))
    assert row['resolved_at'] is None
    summary = _all(admin).get_json()['summary']
    assert summary['nodes_not_checked'] == 3 and summary['nodes_ok'] == 0 and summary['total_cves'] == 0
    assert summary['debsecan_available'] is False


def test_a_cut_cve_list_is_marked_and_resolves_nothing(env, monkeypatch):
    admin, fake, ssh, mgr, db = env
    monkeypatch.setattr(incus_hardening, 'CVES_MAX', 5)
    ssh.set_debsecan('incus-1', [(f'CVE-2026-{i:04d}', f'pkg{i}', True, 'medium') for i in range(8)])
    db.upsert_cve(CID, 'incus-1', 'CVE-2020-0001', 'old', 'low')
    got = _one(admin, 'incus-1').get_json()
    assert got['cve_truncated'] is True and got['cve_count'] == 5 and got['cve_total'] == 8
    row = db.query_one('SELECT resolved_at FROM cve_history WHERE cve_id=?', ('CVE-2020-0001',))
    assert row['resolved_at'] is None
    # a whole read of every finding resolves what is gone (no fixed one: debsecan lists them all)
    ssh.set_debsecan('incus-1', [('CVE-2026-0001', 'pkg1', False, 'medium')])
    got = _one(admin, 'incus-1').get_json()
    assert got['cve_truncated'] is False and got['cve_mode'] == 'all'
    row = db.query_one('SELECT resolved_at FROM cve_history WHERE cve_id=?', ('CVE-2020-0001',))
    assert row['resolved_at'] is not None


def test_the_fixed_only_list_resolves_no_cve_it_leaves_out(env):
    """With a fixed CVE the scan reads debsecan --only-fixed, which leaves out what has no fix:
    a CVE of an earlier read of every finding that is not in it is not gone."""
    admin, fake, ssh, mgr, db = env
    ssh.set_debsecan('incus-1', [('CVE-2026-0100', 'zlib', False, 'low')])
    assert _one(admin, 'incus-1').get_json()['cve_mode'] == 'all'
    ssh.set_debsecan('incus-1', [('CVE-2026-0100', 'zlib', False, 'low'), ('CVE-2026-0200', 'curl', True, 'high')])
    got = _one(admin, 'incus-1').get_json()
    assert got['cve_mode'] == 'fixed' and [c['cve'] for c in got['cves']] == ['CVE-2026-0200']
    row = db.query_one('SELECT resolved_at FROM cve_history WHERE cluster_id=? AND cve_id=?', (CID, 'CVE-2026-0100'))
    assert row['resolved_at'] is None


def test_a_cve_found_again_is_not_resolved_any_more(env):
    admin, fake, ssh, mgr, db = env
    ssh.set_debsecan('incus-1', [('CVE-2026-0300', 'zlib', False, 'low')])
    first = _one(admin, 'incus-1').get_json()['cves'][0]['first_seen']
    ssh.set_debsecan('incus-1', [])
    assert _one(admin, 'incus-1').get_json()['cve_mode'] == 'all'
    q = 'SELECT first_seen, resolved_at FROM cve_history WHERE cluster_id=? AND cve_id=?'
    assert db.query_one(q, (CID, 'CVE-2026-0300'))['resolved_at'] is not None
    ssh.set_debsecan('incus-1', [('CVE-2026-0300', 'zlib', False, 'low')])
    got = _one(admin, 'incus-1').get_json()
    row = db.query_one(q, (CID, 'CVE-2026-0300'))
    assert row['resolved_at'] is None and row['first_seen'] == first == got['cves'][0]['first_seen']


def test_the_shared_upsert_clears_the_resolution_of_a_cve_seen_again(db):
    """db.upsert_cve is the Proxmox VE scan's too: a CVE that shows up again is open again."""
    db.upsert_cve('c9', 'pve1', 'CVE-2026-0400', 'zlib', 'low')
    db.mark_cves_resolved('c9', 'pve1', set())
    q = 'SELECT resolved_at FROM cve_history WHERE cluster_id=? AND cve_id=?'
    assert db.query_one(q, ('c9', 'CVE-2026-0400'))['resolved_at'] is not None
    db.upsert_cve('c9', 'pve1', 'CVE-2026-0400', 'zlib', 'low')
    assert db.query_one(q, ('c9', 'CVE-2026-0400'))['resolved_at'] is None


def test_the_history_of_a_scan_is_kept_in_one_go(env, monkeypatch):
    """One transaction for all CVEs of a member and one read of their first_seen, not two
    statements and a commit per CVE."""
    admin, fake, ssh, mgr, db = env

    def one_by_one(*a, **k):
        raise AssertionError('a CVE was kept on its own')
    monkeypatch.setattr(db, 'upsert_cve', one_by_one)
    monkeypatch.setattr(db, 'get_cve_first_seen', one_by_one)
    ssh.set_debsecan('incus-1', [(f'CVE-2026-{i:04d}', f'pkg{i}', False, 'low') for i in range(30)])
    got = _one(admin, 'incus-1').get_json()
    assert got['cve_count'] == 30 and all(c['first_seen'] for c in got['cves'])
    n = db.query_one('SELECT COUNT(*) AS n FROM cve_history WHERE cluster_id=? AND node=?', (CID, 'incus-1'))['n']
    assert n == 30


def test_the_member_side_cap_of_debsecan_is_kept(env):
    admin, fake, ssh, mgr, db = env
    ssh.set_debsecan('incus-1', [(f'CVE-2026-{i:05d}', 'pkg', True, 'low') for i in range(4100)])
    got = _one(admin, 'incus-1').get_json()
    assert got['cve_truncated'] is True and got['cve_total'] == 4100 and got['cve_count'] == 4000


def test_more_pending_updates_than_the_bound_are_marked(env, monkeypatch):
    admin, fake, ssh, mgr, db = env
    monkeypatch.setattr(incus_hardening, 'PACKAGES_MAX', 3)
    ssh.set_updates('incus-1', [(f'p{i}', '1', '2', 'stable') for i in range(6)], refreshed=True)
    got = _one(admin, 'incus-1').get_json()
    assert got['packages_truncated'] is True and got['total_count'] == 3


def test_a_plan_of_apt_get_that_failed_is_no_member_without_updates(env):
    admin, fake, ssh, mgr, db = env
    ssh.members['incus-2'].plan_rc = 100
    r = _one(admin, 'incus-2')
    body = r.get_json()
    assert r.status_code == 502 and body['code'] == 'INCUS_APT_FAILED' and 'exit code 100' in body['error'], body
    assert 'total_count' not in body and 'packages' not in body
    row = next(n for n in _all(admin).get_json()['nodes'] if n['node'] == 'incus-2')
    assert row['code'] == 'INCUS_APT_FAILED' and 'cve_count' not in row


def test_a_member_without_package_lists_is_no_member_without_updates(env):
    """apt-get update never went through there (no internet): the plan says "0 upgraded" and
    knows nothing. Not read, never "up to date"; a refresh that goes through makes it read."""
    admin, fake, ssh, mgr, db = env
    ssh.members['incus-1'].package_lists = False
    r = _one(admin, 'incus-1')
    body = r.get_json()
    assert r.status_code == 409 and body['code'] == 'INCUS_APT_NO_LISTS' and 'no package lists' in body['error']
    assert 'total_count' not in body and 'packages' not in body
    res = _all(admin).get_json()
    row = next(n for n in res['nodes'] if n['node'] == 'incus-1')
    assert row['code'] == 'INCUS_APT_NO_LISTS' and 'total_count' not in row
    assert res['summary']['nodes_failed'] == 1
    assert mgr.refresh_node_apt('incus-1')['success'] is True
    assert _one(admin, 'incus-1').status_code == 200


def test_the_buckets_of_the_summary_add_up(env):
    """A member whose CVEs were read and found is counted, beside the clean ones, the failed
    and the not checked ones (the lab, 27.12.: 3 scanned, 0 of each bucket but not checked)."""
    admin, fake, ssh, mgr, db = env
    ssh.set_debsecan('incus-2', [('CVE-2026-40170', 'ngtcp2', True, 'medium')])
    s = _all(admin).get_json()['summary']
    assert s['nodes_scanned'] == 3 and s['nodes_ok'] == 0 and s['nodes_with_findings'] == 1, s
    assert s['nodes_not_checked'] == 2 and s['nodes_failed'] == 0 and s['total_cves'] == 1
    assert s['nodes_ok'] + s['nodes_with_findings'] + s['nodes_failed'] + s['nodes_not_checked'] == 3


def test_one_scan_of_the_cluster_at_a_time(env):
    from pegaprox.core import incus_storage
    admin, fake, ssh, mgr, db = env
    claim = 'cve_scan'                 # reports.CVE_SCAN_CLAIM
    assert incus_storage.claim(CID, claim)
    try:
        before = len(ssh.runs)
        r = _all(admin)
        assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_SCAN_RUNNING', r.get_json()
        assert len(ssh.runs) == before
    finally:
        incus_storage.release(CID, claim)
    assert _all(admin).status_code == 200
    # and it let go of its claim
    assert incus_storage.claim(CID, claim)
    incus_storage.release(CID, claim)
    assert reports.CVE_SCAN_CLAIM == claim


def test_a_member_without_apt_is_refused(env):
    admin, fake, ssh, mgr, db = env
    ssh.members['incus-2'].apt = False
    r = _one(admin, 'incus-2')
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_NOT_APT', r.get_json()


def test_a_scan_cut_short_shows_nothing_of_itself(env, monkeypatch):
    admin, fake, ssh, mgr, db = env
    monkeypatch.setattr(incus_hardening, 'SCAN_TIMEOUT', 4)
    monkeypatch.setattr(incus_hardening, 'SCRIPT_GRACE', 2)
    ssh.members['incus-1'].script_takes = 4.0
    r = _one(admin, 'incus-1')
    body = r.get_json()
    assert r.status_code == 502 and body['code'] == 'INCUS_SCAN_INCOMPLETE' and 'within 2s' in body['error'], body
    assert set(body) == {'node', 'error', 'code'}


def test_an_answer_past_the_output_bound_shows_nothing(env, monkeypatch):
    admin, fake, ssh, mgr, db = env
    monkeypatch.setattr(incus_hardening, 'OUTPUT_MAX', 400)
    ssh.set_debsecan('incus-1', [(f'CVE-2026-{i:04d}', 'pkg', True, 'low') for i in range(50)])
    body = _one(admin, 'incus-1').get_json()
    assert body['code'] == 'INCUS_SCAN_INCOMPLETE' and 'more than' in body['error'], body


def test_no_ssh_is_a_row_with_an_error_never_zero_cves(env):
    admin, fake, ssh, mgr, db = env
    ssh.set_debsecan('incus-1', [])
    ssh.sshd_off('incus-2')
    r = _one(admin, 'incus-2')
    assert r.status_code == 502 and r.get_json()['code'] == 'INCUS_NO_SSH', r.get_json()
    out = _all(admin).get_json()
    rows = {n['node']: n for n in out['nodes']}
    assert set(rows) == {'incus-1', 'incus-2', 'incus-3'}
    assert set(rows['incus-2']) == {'node', 'error', 'code'} and rows['incus-2']['code'] == 'INCUS_NO_SSH'
    assert rows['incus-1']['debsecan_available'] is True and rows['incus-1']['cve_count'] == 0
    s = out['summary']
    assert s['nodes_scanned'] == 3 and s['nodes_failed'] == 1 and s['nodes_ok'] == 1 and s['nodes_not_checked'] == 1


def test_an_offline_member_is_a_row_and_is_not_dialled(env):
    admin, fake, ssh, mgr, db = env
    fake.member_down('incus-3')
    assert mgr.refresh_cache(force=True)
    rows = {n['node']: n for n in _all(admin).get_json()['nodes']}
    assert rows['incus-3'] == {'node': 'incus-3', 'error': 'incus-3 is offline', 'code': 'INCUS_MEMBER_OFFLINE'}
    assert ssh.dials('incus-3') == []


def test_members_that_were_not_read_are_a_503(env, monkeypatch):
    admin, fake, ssh, mgr, db = env
    monkeypatch.setattr(mgr, 'get_node_status', lambda: UnreadDict('the members were not read yet'))
    r = _all(admin)
    assert r.status_code in (502, 503) and 'members' in r.get_json()['error'], r.get_json()
    assert ssh.dials() == []


def test_at_most_eight_members_at_a_time_and_none_after_the_budget(env, monkeypatch):
    admin, fake, ssh, mgr, db = env
    names = [f'm{i:02d}' for i in range(20)]
    monkeypatch.setattr(mgr, 'get_node_status', lambda: {n: {'status': 'online', 'incus_status': 'Online'}
                                                         for n in names})
    live, peak = [0], [0]

    def scan(node):
        live[0] += 1
        peak[0] = max(peak[0], live[0])
        gevent.sleep(0.05)
        live[0] -= 1
        return {'node': node, 'timestamp': '2026-12-26T10:00:00', 'debsecan_available': True, 'cves': [],
                'packages': [], 'cve_count': 0, 'security_count': 0, 'total_count': 0}
    monkeypatch.setattr(mgr, 'scan_node_packages', scan)
    out = _all(admin).get_json()
    assert [n['node'] for n in out['nodes']] == names and peak[0] == reports.SCAN_PARALLEL == 8
    assert out['summary']['nodes_ok'] == 20
    monkeypatch.setattr(reports, 'SCAN_BUDGET', 0.01)
    out = _all(admin).get_json()
    done = [n for n in out['nodes'] if not n.get('error')]
    assert len(done) == 8 and all(n['code'] == 'INCUS_SCAN_INCOMPLETE' for n in out['nodes'][8:])


def test_rights_come_first_and_a_name_that_is_no_member_reaches_nothing(env, api, seed):
    admin, fake, ssh, mgr, db = env
    r = _one(admin, 'incus-9')
    assert r.status_code == 404 and r.get_json()['code'] == 'INCUS_NOT_A_MEMBER'
    assert _one(api.anon(), 'incus-1').status_code == 401
    nobody = api.as_user(seed.user('nobody', role='user', denied=['node.view']))
    assert _one(nobody, 'incus-1').status_code == 403 and _all(nobody).status_code == 403
    from pegaprox.utils import rbac
    tina = seed.user('tina', role='user', permissions=['node.view'])
    seed.pool(CID, 'tenant-a', 'tina', ['vm.view'])
    rbac.invalidate_pool_cache(CID)
    assert _one(api.as_user(tina), 'incus-2').status_code == 403
    assert _all(api.as_user(tina)).status_code == 403
    # debsecan is never installed from PegaProx on Incus: the route stays out of the gate
    r = admin.post(f'/api/clusters/{CID}/reports/install-debsecan', json={})
    assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS'
    assert ssh.dials() == []


def test_the_report_summary_of_an_incus_cluster(env):
    admin, fake, ssh, mgr, db = env
    r = admin.get(f'/api/clusters/{CID}/reports/summary')
    assert r.status_code == 200, r.get_json()
    rep = r.get_json()
    assert rep['cluster_id'] == CID and 'unread' not in rep['live']
    assert rep['live']['vms_running'] + rep['live']['cts_running'] == 4
    assert rep['cpu']['current'] is not None
    assert ssh.dials() == []


def test_a_proxmox_cluster_scans_as_before(api, seed):
    calls = []

    def scan(node):
        calls.append(node)
        return {'node': node, 'timestamp': '2026-12-26T10:00:00', 'cve_count': 2, 'security_count': 1,
                'total_count': 3, 'debsecan_available': True}
    fake = api.make_fake_manager('pvecl', get_node_status={'pve1': {'status': 'online'},
                                                           'pve2': {'status': 'offline'}})
    fake.is_connected = True
    fake.scan_node_packages.side_effect = scan
    fake.config.name = 'pvecl'
    api.set_manager('pvecl', fake)
    admin = _admin(api, seed)
    out = admin.post('/api/clusters/pvecl/reports/cve-scan', json={}).get_json()
    assert calls == ['pve1']
    assert out['nodes'][1] == {'node': 'pve2', 'error': 'Node offline'}
    assert out['summary'] == {'nodes_scanned': 2, 'nodes_ok': 0, 'nodes_with_findings': 1, 'nodes_failed': 1,
                              'nodes_not_checked': 0, 'total_cves': 2, 'total_security': 1,
                              'total_updates': 3, 'debsecan_available': True}
    r = admin.post('/api/clusters/pvecl/nodes/pve1/cve-scan', json={})
    assert r.status_code == 200 and r.get_json()['cve_count'] == 2
    fake.get_node_status.reset_mock()
    # its scan of a node it does not know is its own business, as before: no member check
    r = admin.post('/api/clusters/pvecl/nodes/whatever/cve-scan', json={})
    assert r.status_code == 200 and calls[-1] == 'whatever'


def test_a_member_scan_takes_the_claim_of_the_cluster_scan(env):
    """A scan of one member runs neither beside the cluster scan nor beside another scan of a
    member: an older one could mark resolved what a newer one found."""
    from pegaprox.core import incus_storage
    admin, fake, ssh, mgr, db = env
    assert incus_storage.claim(CID, reports.CVE_SCAN_CLAIM)
    try:
        before = len(ssh.runs)
        r = _one(admin, 'incus-1')
        assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_SCAN_RUNNING', r.get_json()
        assert len(ssh.runs) == before
    finally:
        incus_storage.release(CID, reports.CVE_SCAN_CLAIM)
    assert _one(admin, 'incus-1').status_code == 200
    # and it let go of it, a failed scan too
    ssh.members['incus-2'].package_lists = False
    assert _one(admin, 'incus-2').status_code == 409
    assert incus_storage.claim(CID, reports.CVE_SCAN_CLAIM)
    incus_storage.release(CID, reports.CVE_SCAN_CLAIM)


def test_a_member_whose_lists_could_not_be_refreshed_is_not_known(env):
    """apt-get update failed with the lists of before still there: as its package list, the
    scan of that member is not known until a refresh goes through, and it is not dialled."""
    admin, fake, ssh, mgr, db = env
    ssh.members['incus-1'].internet = False
    assert mgr.refresh_node_apt('incus-1')['success'] is False
    before = len(_scans(ssh, 'incus-1'))
    r = _one(admin, 'incus-1')
    body = r.get_json()
    assert r.status_code == 502 and body['code'] == 'INCUS_APT_FAILED', body
    assert 'could not be refreshed' in body['error'] and 'total_count' not in body
    res = _all(admin).get_json()
    row = next(n for n in res['nodes'] if n['node'] == 'incus-1')
    assert row['code'] == 'INCUS_APT_FAILED' and res['summary']['nodes_failed'] == 1
    assert len(_scans(ssh, 'incus-1')) == before
    ssh.members['incus-1'].internet = True
    assert mgr.refresh_node_apt('incus-1')['success'] is True
    assert _one(admin, 'incus-1').status_code == 200


def test_both_scans_write_an_audit_row_with_the_user_and_the_address(env):
    admin, fake, ssh, mgr, db = env
    ssh.set_debsecan('incus-2', [('CVE-2026-40170', 'ngtcp2', True, 'medium')])
    assert _one(admin, 'incus-2').status_code == 200
    ssh.members['incus-3'].package_lists = False
    assert _one(admin, 'incus-3').status_code == 409
    assert _all(admin).status_code == 200
    rows = db.conn.execute("SELECT user, action, details, ip_address FROM audit_log WHERE action LIKE '%cve_scanned' "
                           "ORDER BY id").fetchall()
    assert [(r['user'], r['action']) for r in rows] == [
        ('root', 'node.cve_scanned'), ('root', 'node.cve_scanned'), ('root', 'cluster.cve_scanned')]
    assert all(r['ip_address'] for r in rows)
    assert 'member incus-2 of' in rows[0]['details'] and '1 CVE(s)' in rows[0]['details']
    assert 'member incus-3 of' in rows[1]['details'] and 'failed (INCUS_APT_NO_LISTS)' in rows[1]['details']
    assert '3 member(s)' in rows[2]['details'] and '1 failed' in rows[2]['details']
