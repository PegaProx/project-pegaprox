"""The CVE scan of a Proxmox VE node (manager.scan_node_packages) and its cluster summary
(reports.scan_all_nodes_cves) say what they did not read.

  * debsecan that is installed and did not answer (no security tracker: nothing on stdout,
    exit 1; or killed half way through its list) was a node with 0 CVEs, and the CVE history
    marked every CVE of that node resolved. Now debsecan_available is false with cve_error
    (not checked), and the history keeps what it had. A list cut at its cap or the fixed-only
    list resolves nothing either; a whole list still does (counterproof).
  * apt-get -s that failed (dpkg interrupted, lists that do not parse) went through
    `2>/dev/null | grep '^Inst'` as a node without pending updates. Now it is a row with an
    error and a code, as is an answer that ended before its last section.
  * nodes_ok counted a node whose CVEs were never read. The summary counts as on Incus:
    ok, with findings, failed and not checked add up to nodes_scanned.

The shell block itself runs under bash with a debsecan, lsb_release and apt-get of the test
on PATH, and its answer goes through the parser. MK Dec 2026
"""
import os
import shutil
import subprocess

import pytest

from test_cve_scan_diagnosis_825_827 import _mgr, _scan_cmd

NODE = 'n1'
CID = 'c-test'          # the id of the manager stub of _mgr

_DEBSECAN = r'''#!/bin/bash
only_fixed=0
for a in "$@"; do [ "$a" = --only-fixed ] && only_fixed=1; done
case "$DEBSECAN" in
  offline)
    echo "error: while downloading https://security-tracker.debian.org/tracker/debsecan/release/1/trixie:" >&2
    echo "<urlopen error [Errno -3] Temporary failure in name resolution>" >&2
    exit 1;;
  killed)
    for i in $(seq 1 300); do echo "CVE-2026-$i libfoo$i (fixed, low urgency)"; done
    kill -9 $$;;
  whole)
    [ $only_fixed = 1 ] && exit 0
    echo "CVE-2026-1001 openssl (remotely exploitable, high urgency)"
    echo "CVE-2026-1002 vim (low urgency)"
    echo "TEMP-0000000-A1B2C3 bsdutils";;
  shorter)
    [ $only_fixed = 1 ] && exit 0
    echo "CVE-2026-1001 openssl (remotely exploitable, high urgency)";;
  fixed)
    echo "CVE-2026-1002 vim (fixed, low urgency)";;
esac
'''

_APT = r'''#!/bin/bash
case "$APT" in
  ok|warn)
    [ "$APT" = warn ] && echo "W: Target Packages (main/binary-amd64/Packages) is configured multiple times in /etc/apt/sources.list:1 and /etc/apt/sources.list.d/debian.sources:1" >&2
    cat <<'PLAN'
Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
The following packages will be upgraded:
  libssl3t64 openssl vim
3 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
Inst libssl3t64 [3.5.1-1] (3.5.4-1~deb13u1 Debian-Security:13/stable-security [amd64])
Inst openssl [3.5.1-1] (3.5.4-1~deb13u1 Debian-Security:13/stable-security [amd64])
Inst vim [2:9.1.1230-2] (2:9.1.1230-2+deb13u1 Debian:13.2/stable [amd64])
Conf libssl3t64 (3.5.4-1~deb13u1 Debian-Security:13/stable-security [amd64])
Conf openssl (3.5.4-1~deb13u1 Debian-Security:13/stable-security [amd64])
Conf vim (2:9.1.1230-2+deb13u1 Debian:13.2/stable [amd64])
PLAN
    ;;
  interrupted)
    echo "E: dpkg was interrupted, you must manually run 'dpkg --configure -a' to correct the problem." >&2
    exit 100;;
  lists)
    echo "Reading package lists..."
    echo "E: Encountered a section with no Package: header" >&2
    echo "E: Problem with MergeList /var/lib/apt/lists/deb.debian.org_debian_dists_trixie_main_binary-amd64_Packages" >&2
    echo "E: The package lists or status file could not be parsed or opened." >&2
    exit 100;;
esac
'''

needs_bash = pytest.mark.skipif(not shutil.which('bash'), reason='no bash')


def _answer(tmp_path, debsecan, apt='ok'):
    """What the scan block prints on a node with this debsecan and this apt-get."""
    bin_dir = tmp_path / f'bin-{debsecan}-{apt}'
    bin_dir.mkdir()
    (bin_dir / 'debsecan').write_text(_DEBSECAN)
    (bin_dir / 'apt-get').write_text(_APT)
    (bin_dir / 'lsb_release').write_text('#!/bin/bash\n[ "$1" = "-cs" ] && echo trixie\n')
    for f in bin_dir.iterdir():
        f.chmod(0o755)
    env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", DEBSECAN=debsecan, APT=apt)
    p = subprocess.run(['bash', '-c', _scan_cmd()], capture_output=True, text=True, env=env, timeout=60)
    return p.stdout


def _scan(tmp_path, debsecan, apt='ok'):
    return _mgr(_answer(tmp_path, debsecan, apt)).scan_node_packages(NODE)


def _history(db):
    rows = db.query('SELECT cve_id, resolved_at FROM cve_history WHERE cluster_id = ? AND node = ?', (CID, NODE))
    return {r['cve_id']: r['resolved_at'] for r in rows}


# --- debsecan that did not answer ------------------------------------------------------------

@needs_bash
@pytest.mark.parametrize('debsecan,rc', [('offline', 1), ('killed', 137)])
def test_a_debsecan_that_did_not_answer_is_not_checked_and_resolves_nothing(db, tmp_path, debsecan, rc):
    first = _scan(tmp_path, 'whole')
    assert first['debsecan_available'] is True and first['cve_count'] == 2
    before = _history(db)
    assert set(before) == {'CVE-2026-1001', 'CVE-2026-1002'} and not any(before.values())

    res = _scan(tmp_path, debsecan)
    assert 'error' not in res, res
    assert res['debsecan_available'] is False, "a debsecan without an answer read as one that found nothing"
    assert res['debsecan_installed'] is True
    assert f'exit code {rc}' in res['cve_error'], res.get('cve_error')
    assert res['cves'] == [] and res['cve_count'] == 0 and res['cve_mode'] == '' and res['cve_total'] == 0
    # the updates of the same answer still count
    assert res['total_count'] == 3 and res['security_count'] == 2
    assert _history(db) == before, "the CVEs of the node were marked resolved by a scan that read none"


def test_a_debsecan_without_an_exit_code_is_not_checked(db):
    """An answer of the old shape (no DEBSECAN_RC) proves nothing about debsecan."""
    res = _mgr("---DEBSECAN---\nSUITE=trixie\nMODE=all\nNO_RESULTS\n---UPDATES---\n---UPDATES_RC---\n0\n"
               "---END---").scan_node_packages(NODE)
    assert res['debsecan_available'] is False and 'exit code unknown' in res['cve_error']


@needs_bash
def test_a_whole_list_still_gives_its_cves_and_resolves_what_it_no_longer_names(db, tmp_path):
    """Counterproof: debsecan that answered with every finding (all mode, not cut)."""
    res = _scan(tmp_path, 'whole')
    assert res['debsecan_available'] is True and 'cve_error' not in res
    assert res['suite'] == 'trixie' and res['cve_mode'] == 'all' and res['cve_total'] == 3
    assert {c['cve'] for c in res['cves']} == {'CVE-2026-1001', 'CVE-2026-1002'}
    assert next(c for c in res['cves'] if c['package'] == 'openssl')['fix_type'] == 'apt'
    res = _scan(tmp_path, 'shorter')
    assert res['cve_count'] == 1
    hist = _history(db)
    assert hist['CVE-2026-1001'] is None and hist['CVE-2026-1002'] is not None


@needs_bash
def test_the_fixed_only_list_resolves_no_cve_it_leaves_out(db, tmp_path):
    _scan(tmp_path, 'whole')
    res = _scan(tmp_path, 'fixed')
    assert res['debsecan_available'] is True and res['cve_mode'] == 'fixed' and res['cve_count'] == 1
    # CVE-2026-1001 has no fix yet, so the fixed-only list cannot name it
    assert _history(db) == {'CVE-2026-1001': None, 'CVE-2026-1002': None}


def test_a_list_cut_at_its_cap_resolves_nothing(db):
    lines = '\n'.join(f'CVE-2026-{i} pkg{i} (low urgency)' for i in range(500))
    tail = '---DEBSECAN_RC---\n0\n---UPDATES---\n---UPDATES_RC---\n0\n---END---'
    _mgr(f"---DEBSECAN---\nSUITE=trixie\nMODE=all\nTOTAL=2\nCVE-2026-9001 zlib1g\nCVE-2026-9002 curl\n{tail}"
         ).scan_node_packages(NODE)
    res = _mgr(f"---DEBSECAN---\nSUITE=trixie\nMODE=all\nTOTAL=1043\nTRUNCATED=500\n{lines}\n{tail}"
               ).scan_node_packages(NODE)
    assert res['cve_truncated'] is True and res['cve_count'] == 500
    hist = _history(db)
    assert hist['CVE-2026-9001'] is None and hist['CVE-2026-9002'] is None, "CVEs past the cap read as fixed"


def test_without_debsecan_the_updates_count_and_nothing_says_it_failed(db):
    res = _mgr("---DEBSECAN---\nNOT_INSTALLED\n---DEBSECAN_RC---\n127\n---UPDATES---\n"
               "Inst vim [2:9.1.1230-2] (2:9.1.1230-2+deb13u1 Debian:13.2/stable [amd64])\n"
               "---UPDATES_RC---\n0\n---END---").scan_node_packages(NODE)
    assert res['debsecan_available'] is False and not res.get('debsecan_installed') and 'cve_error' not in res
    assert res['total_count'] == 1 and 'error' not in res


# --- apt-get -s that failed, an answer that was cut ------------------------------------------

@needs_bash
@pytest.mark.parametrize('apt,said', [
    ('interrupted', "E: dpkg was interrupted, you must manually run 'dpkg --configure -a'"),
    ('lists', 'E: Encountered a section with no Package: header'),
])
def test_a_plan_of_apt_get_that_failed_is_no_node_without_updates(db, tmp_path, apt, said):
    res = _scan(tmp_path, 'whole', apt)
    assert res.get('code') == 'CVE_SCAN_APT_FAILED', res
    assert 'exit code 100' in res['error'] and said in res['error'] and res['node'] == NODE
    assert 'total_count' not in res and 'security_count' not in res and 'cve_count' not in res
    assert _history(db) == {}, "a scan that failed wrote the CVE history"


@needs_bash
@pytest.mark.parametrize('apt', ['ok', 'warn'])
def test_a_plan_that_went_through_counts_its_updates(db, tmp_path, apt):
    """Counterproof: apt-get -s with exit 0, warnings on stderr or not."""
    res = _scan(tmp_path, 'whole', apt)
    assert 'error' not in res, res
    assert res['total_count'] == 3 and res['security_count'] == 2
    ossl = next(p for p in res['packages'] if p['name'] == 'openssl')
    assert ossl['current'] == '3.5.1-1' and ossl['available'] == '3.5.4-1~deb13u1' and ossl['severity'] == 'critical'


@needs_bash
def test_an_answer_cut_mid_line_shows_nothing_of_itself(db, tmp_path):
    whole = _answer(tmp_path, 'whole')
    cut = whole[:whole.index('CVE-2026-1002') + len('CVE-2026-10')]
    res = _mgr(cut).scan_node_packages(NODE)
    assert res.get('code') == 'CVE_SCAN_INCOMPLETE', res
    assert 'cves' not in res and 'cve_count' not in res
    assert _history(db) == {}


def test_an_empty_answer_is_an_error():
    res = _mgr('').scan_node_packages(NODE)
    assert res['error'] and 'cve_count' not in res


@needs_bash
def test_the_block_still_parses_as_shell():
    p = subprocess.run(['bash', '-n'], input=_scan_cmd(), text=True, capture_output=True)
    assert p.returncode == 0, p.stderr


# --- the summary -----------------------------------------------------------------------------

def test_the_summary_counts_a_node_whose_cves_were_not_read_as_not_checked(api, seed, tmp_path):
    from test_ha_api import _admin
    tail = '---UPDATES---\n---UPDATES_RC---\n0\n---END---'
    answers = {
        'clean': f'---DEBSECAN---\nSUITE=trixie\nMODE=all\nNO_RESULTS\n---DEBSECAN_RC---\n0\n{tail}',
        'found': f'---DEBSECAN---\nSUITE=trixie\nMODE=all\nTOTAL=1\nCVE-2026-1001 openssl\n---DEBSECAN_RC---\n0\n{tail}',
        'nodebsecan': f'---DEBSECAN---\nNOT_INSTALLED\n---DEBSECAN_RC---\n127\n{tail}',
        'offline': f'---DEBSECAN---\nSUITE=trixie\nMODE=fixed\nNO_RESULTS\n---DEBSECAN_RC---\n1\n{tail}',
        'aptfail': ('---DEBSECAN---\nSUITE=trixie\nMODE=all\nNO_RESULTS\n---DEBSECAN_RC---\n0\n---UPDATES---\n'
                    'E: The package lists or status file could not be parsed or opened.\n---UPDATES_RC---\n100\n---END---'),
    }
    fake = api.make_fake_manager('pvecl', get_node_status={**{n: {'status': 'online'} for n in answers},
                                                           'down': {'status': 'offline'}})
    fake.is_connected = True
    fake.config.name = 'pvecl'
    fake.scan_node_packages.side_effect = lambda node: _mgr(answers[node]).scan_node_packages(node)
    api.set_manager('pvecl', fake)
    out = _admin(api, seed).post('/api/clusters/pvecl/reports/cve-scan', json={}).get_json()
    s = out['summary']
    assert s['nodes_ok'] == 1, f"a node whose CVEs were not read counted as ok: {s}"
    assert (s['nodes_with_findings'], s['nodes_failed'], s['nodes_not_checked']) == (1, 2, 2), s
    assert s['nodes_ok'] + s['nodes_with_findings'] + s['nodes_failed'] + s['nodes_not_checked'] == s['nodes_scanned'] == 6
    assert s['total_cves'] == 1 and s['debsecan_available'] is True
    rows = {r['node']: r for r in out['nodes']}
    assert rows['aptfail']['code'] == 'CVE_SCAN_APT_FAILED' and rows['offline']['cve_error']
