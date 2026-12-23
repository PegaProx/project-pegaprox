"""The kernel log check of a kernel check (core/ocfs2_steps.py kq kmsg, core/ocfs2_kq.py) on
a node whose log is long, as every real one is: the SAN attach alone passes 64 KiB seconds
after boot.

  * the lines the check judges are picked before anything is capped, so an ERROR line at the
    very end of the log counts, a refused orphan still counts apart, and a clean boot passes
  * a log whose judged lines alone pass 64 KiB, or a dmesg that does not answer, is no
    answer: the job stops without a rating, it never rates the kernel bad for it

MK Dec 2026
"""
import os

import pytest

import _ocfs2_kq as KQ
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env, run_job
from _ocfs2_scripts import ScriptNode
from pegaprox.core import ocfs2_state, ocfs2_steps as T
from test_ocfs2_kernel_check_owns_its_pins_and_comes_back_on_every_way_out import _unrated_and_pinned

CANDIDATE = '7.0.14-26-pve'

ORPHAN = ['(kworker/u16:3,139348,3):ocfs2_validate_inode_block:1446 ERROR: Invalid dinode #8257858: Corrupt state '
          '(nlink = 0 or mode = 33188) detected!',
          '(kworker/u16:3,139348,3):ocfs2_read_locked_inode:599 ERROR: status = -117']
HB_ERROR = '(ksoftirqd/0,14,0):o2hb_bio_end_io:499 ERROR: IO Error 10'
NO_CONN = '(o2net,1234,0):o2net_connect_expired:1700 ERROR: no connection established with node 3 after 60.0 seconds'
# what the check leaves alone: the SAN and the bridge, another filesystem's ERROR, OCFS2
# lines that are no error
OTHER = ['sd 5:0:0:{k}: Attached scsi generic sg{k} type 0',
         'sd 5:0:0:{k}: [sdc] 2097152 512-byte logical blocks: (1.07 GB/1.00 GiB)',
         'audit: type=1400 audit(1764745325.123:{k}): apparmor="STATUS" operation="profile_load" name="lxc-{k}"',
         'vmbr0: port {k}(tap10{k}i0) entered forwarding state',
         'EXT4-fs ERROR (device sda1): ext4_lookup:1859: inode #{k}: comm ls: deleted inode referenced',
         'ocfs2: Mounting device (252,{k}) on (node 2, slot 1) with ordered data mode.']


def _boot_log(judged, n=3000):
    """Plain dmesg of a node some minutes after boot: n lines the check leaves alone, with
    `judged` spread through them and the last of those at the very end."""
    lines = [OTHER[k % len(OTHER)].format(k=k) for k in range(n)]
    every = max(1, n // max(1, len(judged)))
    for i, ln in enumerate(judged[:-1]):
        lines.insert(min(len(lines), (i + 1) * every + i), ln)
    if judged:
        lines.append(judged[-1])
    return ''.join(f'[{7 + i * 0.25:12.6f}] {ln}\n' for i, ln in enumerate(lines))


@pytest.fixture
def node(tmp_path):
    return ScriptNode(os.path.realpath(tmp_path / 'node'))


def _kmsg(node, log, body=None):
    """The real kq kmsg step on `node` with `log` as its dmesg: (rc, stdout, stderr)."""
    path = os.path.join(node.state, 'dmesg')
    with open(path, 'w') as fh:
        fh.write(log)
    node.rec('dmesg', body or f'cat "{path}"\n')
    out = node.run_text(T.script('kq'), data=T.kq('kmsg').data, timeout=120)
    return out.returncode, out.stdout, out.stderr


def _read(answer):
    return T.parse(T.kq('kmsg'), *answer)


# --- the step on the node ---------------------------------------------------------------------

def test_a_log_past_64_kib_is_judged_whole(node):
    log = _boot_log(['(o2hb-A0000000,4221,1):o2hb_do_disk_heartbeat:1119 ERROR: status = -5'] + ORPHAN + [NO_CONN])
    assert len(log) > 3 * 65536
    res = _read(_kmsg(node, log))
    assert res['ok'] and (res['errors'], res['orphans'], res['unread']) == (2, 1, None), res
    # the one at the end of the log too, past what a cap of the whole log keeps
    assert len(res['lines']) == 2 and 'o2net_connect_expired' in res['lines'][-1]
    assert not any('EXT4' in ln or 'Mounting' in ln or '#8257858' in ln for ln in res['lines'])


def test_a_clean_boot_past_64_kib_has_no_error(node):
    res = _read(_kmsg(node, _boot_log(ORPHAN * 3)))
    assert res['ok'] and (res['errors'], res['orphans'], res['lines']) == (0, 3, []), res
    res = _read(_kmsg(node, _boot_log([])))
    assert res['ok'] and (res['errors'], res['orphans']) == (0, 0), res
    # not one ERROR line at all
    res = _read(_kmsg(node, ''.join(f'[{i:12.6f}] sd 5:0:0:{i % 16}: [sdc] Attached SCSI disk\n' for i in range(3000))))
    assert res['ok'] and (res['errors'], res['orphans']) == (0, 0), res


def test_error_lines_that_alone_pass_the_cap_are_no_answer(node):
    log = _boot_log([HB_ERROR] * 1200)
    assert sum(len(ln) + 1 for ln in log.splitlines() if 'ERROR' in ln and 'o2hb' in ln) > 65536
    res = _read(_kmsg(node, log))
    assert res['ok'] and res['errors'] is None and res['lines'] == [], res
    assert 'pass 64 KiB' in res['unread']


def test_a_dmesg_that_does_not_answer_is_no_answer(node):
    res = _read(_kmsg(node, '', body='echo "dmesg: read kernel buffer failed: Operation not permitted" >&2\nexit 1\n'))
    assert res['ok'] and res['errors'] is None and res['unread'] == 'dmesg ended with exit 1', res


def test_an_unread_log_comes_alone():
    def read(lines, call=None):
        call = call or T.kq('kmsg')
        return T.parse(call, 0, '\n'.join(['~~pp-ocfs2-step kq 1'] + lines + ['~~end pp-ocfs2-step kq ok']) + '\n', '')
    assert read(['unread dmesg ended with exit 124'])['ok']
    for lines in (['unread x', 'errors 0'], ['unread x', 'orphans 1'], ['line a', 'unread x'],
                  ['unread x', 'unread y']):
        assert not read(lines)['ok'], lines
    assert not read(['cleaned', 'unread x'], T.kq('clean', 'ocfsdata', '0123456789abcdef'))['ok']


# --- the job ---------------------------------------------------------------------------------

@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain()
    return KQ.make(monkeypatch, e)


def _params():
    return {'node': 'node2', 'kernel': CANDIDATE, 'soak_minutes': 15, 'return_guests': False}


def test_a_long_log_with_refused_orphans_only_passes(env, node):
    env.c.kq_kmsg_answer = _kmsg(node, _boot_log(ORPHAN * 3))
    row = run_job(env, 'kernel-qualify', _params())
    assert row['state'] == 'done', row
    assert [e['result'] for e in ocfs2_state.list_kernel_checks(CID)] == ['ok']
    (km,) = [c for c in ocfs2_state.get_kernel_run(row['id'])['checks'] if c['name'] == 'kmsg']
    assert km['ok'] is True and '3 refused read(s) of a deleted inode' in km['detail']


def test_a_long_log_with_an_error_at_its_end_rates_bad_for_that_error(env, node):
    env.c.kq_kmsg_answer = _kmsg(node, _boot_log(ORPHAN + [NO_CONN]))
    row = run_job(env, 'kernel-qualify', _params())
    assert row['state'] == 'failed' and 'kmsg failed' in row['error'], row
    assert [e['result'] for e in ocfs2_state.list_kernel_checks(CID)] == ['bad']
    run = ocfs2_state.get_kernel_run(row['id'])
    (km,) = [c for c in run['checks'] if c['name'] == 'kmsg']
    assert km['ok'] is False and 'o2net_connect_expired' in km['detail'] and 'did not answer' not in km['detail']


def test_error_lines_past_the_cap_end_the_job_unrated_never_bad(env, node):
    env.c.kq_kmsg_answer = _kmsg(node, _boot_log([HB_ERROR] * 1200))
    row = run_job(env, 'kernel-qualify', _params())
    assert row['state'] == 'failed' and 'could not read its kernel log whole' in row['error'], row
    assert 'pass 64 KiB' in row['error'] and 'is not rated' in row['error'] and 'stays in maintenance' in row['error']
    _unrated_and_pinned(env, row)
    assert env.c.scratch == {}
