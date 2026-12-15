"""The node steps of a kernel check (core/ocfs2_steps.py, kernel and kq) through a real bash
on a made-up node:

  kernel  the running kernel pinned for good before the candidate gets its one-time pin,
          both read back (the pin files, and on plain GRUB the entry the pin file sets);
          anything off puts the pins back as they were and fails. A release that is not
          what the node runs, or that proxmox-boot-tool does not list, is refused, and so
          is a one-time pin already there, or a pin other than the one the caller read.
          unpin leaves a pin alone it did not set, a one-time pin too unless asked
  kq      the scratch files in <mountpoint>/.pegaprox/kq-<job>/ only, read back, and gone
          with clean; the kernel log counts ERROR lines of the cluster stack only

MK Dec 2026
"""
import os

import pytest

from pegaprox.core import ocfs2_steps as T
from _ocfs2_scripts import STOREID, ScriptNode

RUNNING = '7.0.14-26-pve'          # what node1 of _ocfs2_node runs
CANDIDATE = '7.0.6-2-pve'
JOB = '0123456789abcdef'


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    root, st = n.root, n.state
    os.makedirs(n.path('etc/kernel'), exist_ok=True)
    os.makedirs(n.path('etc/default/grub.d'), exist_ok=True)
    # proxmox-boot-tool as it behaves on plain GRUB: the pin files, and the GRUB default the
    # pin file sets (the one-time pin wins); grub-wrong makes that entry name another kernel
    n.rec('proxmox-boot-tool', f'''\
        K="{root}/etc/kernel"; G="{root}/etc/default/grub.d/proxmox-kernel-pin.cfg"
        regen() {{
          k=
          if [ -f "$K/next-boot-pin" ]; then k=$(cat "$K/next-boot-pin"); elif [ -f "$K/proxmox-boot-pin" ]; then k=$(cat "$K/proxmox-boot-pin"); fi
          [ ! -e "{st}/grub-wrong" ] || k=6.17.13-21-pve
          if [ -n "$k" ]; then echo "GRUB_DEFAULT=\\"gnulinux-advanced-x>gnulinux-$k-advanced-x\\"" > "$G"; else rm -f "$G"; fi
        }}
        case "$1 $2" in
          "kernel list") printf 'Manually selected kernels:\\nNone.\\n\\nAutomatically selected kernels:\\n7.0.14-26-pve\\n7.0.6-2-pve\\n6.17.13-21-pve\\n' ;;
          "kernel pin")
            [ ! -e "{st}/pin-fails" ] || exit 2
            if [ "$4" = --next-boot ]; then echo "$3" > "$K/next-boot-pin"; else echo "$3" > "$K/proxmox-boot-pin"; fi
            regen ;;
          "kernel unpin")
            if [ "$3" = --next-boot ]; then rm -f "$K/next-boot-pin"; else rm -f "$K/proxmox-boot-pin"; fi
            regen ;;
          "refresh "*|refresh) ;;
          *) exit 1 ;;
        esac
    ''')
    return n


def _run(node, call):
    out = node.run_text(T.script(call.step), data=call.data, timeout=120)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


def _pins(node):
    def one(name):
        p = node.path(f'etc/kernel/{name}')
        return open(p).read().strip() if os.path.exists(p) else '-'
    return one('proxmox-boot-pin'), one('next-boot-pin')


# --- kernel ----------------------------------------------------------------------------

def test_the_running_kernel_is_pinned_before_the_candidate_and_both_read_back(node):
    res = _run(node, T.kernel_pin(RUNNING, CANDIDATE))
    assert res['ok'], res
    assert node.called('proxmox-boot-tool') == ['kernel list', f'kernel pin {RUNNING}',
                                                f'kernel pin {CANDIDATE} --next-boot']
    assert (res['before'], res['pinned'], res['nextboot'], res['boots']) == ('-', RUNNING, CANDIDATE, CANDIDATE)
    assert _pins(node) == (RUNNING, CANDIDATE)


def test_pins_that_do_not_read_back_go_back_as_they_were(node):
    node.f('etc/kernel/proxmox-boot-pin', '6.17.13-21-pve\n')
    node.flag('grub-wrong')
    res = _run(node, T.kernel_pin(RUNNING, CANDIDATE))
    assert not res['ok'] and "GRUB's default names 6.17.13-21-pve, not 7.0.6-2-pve" in res['error'], res
    assert res['undone'] == '6.17.13-21-pve'
    calls = node.called('proxmox-boot-tool')
    assert calls[-2:] == ['kernel unpin --next-boot', 'kernel pin 6.17.13-21-pve']
    # the admin's pin is back, the one-time pin gone
    assert _pins(node) == ('6.17.13-21-pve', '-')


def test_a_pin_that_does_not_take_sends_no_one_time_pin(node):
    node.flag('pin-fails')
    res = _run(node, T.kernel_pin(RUNNING, CANDIDATE))
    assert not res['ok'] and 'did not take' in res['error']
    assert f'kernel pin {CANDIDATE} --next-boot' not in node.called('proxmox-boot-tool')
    assert _pins(node)[1] == '-'


@pytest.mark.parametrize('running,nxt,said', [
    (CANDIDATE, None, 'does not run 7.0.6-2-pve'), (RUNNING, '7.0.99-1-pve', 'does not list 7.0.99-1-pve')])
def test_a_kernel_that_is_not_running_or_not_listed_is_refused(node, running, nxt, said):
    res = _run(node, T.kernel_pin(running, nxt))
    assert res['status'] == 'refused' and said in res['error'], res
    assert not any(c.startswith('kernel pin') for c in node.called('proxmox-boot-tool'))


def test_a_one_time_pin_that_is_there_already_is_refused(node):
    node.f('etc/kernel/next-boot-pin', f'{CANDIDATE}\n')
    res = _run(node, T.kernel_pin(RUNNING, CANDIDATE))
    assert res['status'] == 'refused' and 'one-time pin is set already' in res['error']


def test_the_running_kernel_alone_gets_only_the_permanent_pin(node):
    res = _run(node, T.kernel_pin(RUNNING))
    assert res['ok'] and res['boots'] == RUNNING and res['nextboot'] == '-', res
    assert node.called('proxmox-boot-tool') == ['kernel list', f'kernel pin {RUNNING}']


def test_unpin_puts_back_the_pin_before_and_leaves_one_it_did_not_set(node):
    assert _run(node, T.kernel_pin(RUNNING, CANDIDATE))['ok']
    res = _run(node, T.kernel_unpin('-', expect=RUNNING, once=True))
    assert res['ok'] and _pins(node) == ('-', '-'), res
    # the admin pinned another kernel meanwhile: it stays
    node.f('etc/kernel/proxmox-boot-pin', '6.17.13-21-pve\n')
    res = _run(node, T.kernel_unpin('-', expect=RUNNING))
    assert res['status'] == 'refused' and 'not the one PegaProx set' in res['error']
    assert _pins(node) == ('6.17.13-21-pve', '-')


def test_a_pin_set_since_the_caller_read_it_is_not_replaced(node):
    node.f('etc/kernel/proxmox-boot-pin', '6.17.13-21-pve\n')
    res = _run(node, T.kernel_pin(RUNNING, before='-'))
    assert res['status'] == 'refused' and 'not - as read before' in res['error'], res
    assert not any(c.startswith('kernel pin') for c in node.called('proxmox-boot-tool'))
    assert _pins(node) == ('6.17.13-21-pve', '-')
    # the pin the caller read is still there: it goes ahead
    res = _run(node, T.kernel_pin(RUNNING, before='6.17.13-21-pve'))
    assert res['ok'] and res['before'] == '6.17.13-21-pve' and _pins(node) == (RUNNING, '-'), res


def test_unpin_leaves_a_one_time_pin_it_was_not_asked_to_take(node):
    node.f('etc/kernel/proxmox-boot-pin', f'{RUNNING}\n')
    node.f('etc/kernel/next-boot-pin', f'{CANDIDATE}\n')
    res = _run(node, T.kernel_unpin('-', expect=RUNNING))
    assert res['ok'] and _pins(node) == ('-', CANDIDATE), res
    assert 'kernel unpin --next-boot' not in node.called('proxmox-boot-tool')


def test_the_state_reads_what_the_node_runs_and_its_pins(node):
    node.f('etc/kernel/proxmox-boot-pin', f'{RUNNING}\n')
    res = _run(node, T.kernel_list())
    assert res['ok'] and res['running'] == RUNNING and res['pin'] == RUNNING and res['nextpin'] == '-'
    assert res['kernels'] == [RUNNING, CANDIDATE, '6.17.13-21-pve'] and res['esp'] is False
    node.f('etc/kernel/proxmox-boot-pin', '$(reboot)\n')
    assert _run(node, T.kernel_read())['pin'] == '?'


@pytest.mark.parametrize('bad', ['ACTION=pin\nRUNNING=7.0.14-26-pve;reboot', 'ACTION=unpin\nBEFORE=7.0',
                                 'ACTION=pin\nRUNNING=7.0.14-26-pve\nNEXT=../../x'])
def test_a_document_off_its_patterns_is_refused_before_anything_runs(node, bad):
    call = T.Call('kernel', f'pegaprox-ocfs2-step kernel 1\n{bad}\nend\n', 60, T.OUT_MAX, {'action': 'pin',
                                                                                              'running': RUNNING,
                                                                                              'next': None})
    res = _run(node, call)
    assert res['status'] == 'refused' and node.called('proxmox-boot-tool') == []


def test_the_calls_take_releases_only():
    for bad in ('7.0', '7.0.14-26-pve\nX=1', None, '7.0.14-26-pve ', '../7.0.14-26-pve'):
        with pytest.raises(T.StepError):
            T.kernel_pin(bad)
    with pytest.raises(T.StepError):
        T.kernel_unpin('7.0')


# --- kq --------------------------------------------------------------------------------------

@pytest.fixture
def kq(node):
    import shutil
    # cp --reflink=always as on a filesystem with refcount; the copy is a plain one here
    os.symlink(shutil.which('cp'), os.path.join(node.base, 'realcp'))
    node.rec('cp', 'for a; do shift; [ "$a" = --reflink=always ] || set -- "$@" "$a"; done\n'
                   f'exec "{node.base}/realcp" "$@"\n')
    if shutil.which('fallocate'):
        os.symlink(shutil.which('fallocate'), os.path.join(node.real, 'fallocate'))
    return node


def _dir(node):
    return node.path(f'mnt/pve/{STOREID}/.pegaprox/kq-{JOB}')


def test_a_file_written_reads_back_by_its_sum_and_its_clone_too(kq):
    w = _run(kq, T.kq('write', STOREID, JOB, name='node-file'))
    assert w['ok'] and len(w['sha']) == 64, w
    assert os.path.getsize(os.path.join(_dir(kq), 'node-file')) == 8 * 1024 * 1024
    v = _run(kq, T.kq('verify', STOREID, JOB, name='node-file', sha=w['sha']))
    assert v['ok'] and v['match'] is True
    assert _run(kq, T.kq('verify', STOREID, JOB, name='node-file', sha='0' * 64))['match'] is False
    r = _run(kq, T.kq('reflink', STOREID, JOB, name='node-file'))
    assert r['ok'] and r['cloned'], r
    assert _run(kq, T.kq('verify', STOREID, JOB, name='node-file.clone', sha=w['sha']))['match'] is True


def test_creates_and_renames_count_what_both_sides_left(kq):
    a = _run(kq, T.kq('pingpong', STOREID, JOB, side='a', turn=1, count=16))
    b = _run(kq, T.kq('pingpong', STOREID, JOB, side='b', turn=1, count=16))
    assert (a['seen'], b['seen']) == (16, 32)
    # a rename left half way is a failure, never a count
    open(os.path.join(_dir(kq), 'pingpong', 'a-2-1.new'), 'w').close()
    res = _run(kq, T.kq('pingpong', STOREID, JOB, side='a', turn=3, count=1))
    assert not res['ok'] and 'half way' in res['error']


def test_clean_takes_the_scratch_directory_and_nothing_beside_it(kq):
    keep = kq.path(f'mnt/pve/{STOREID}/images/101/vm-101-disk-0.qcow2')
    kq.f(f'mnt/pve/{STOREID}/images/101/vm-101-disk-0.qcow2', 'disk')
    kq.f(f'mnt/pve/{STOREID}/.pegaprox/kq-fedcba9876543210/x', 'another check')
    assert _run(kq, T.kq('write', STOREID, JOB, name='node-file'))['ok']
    res = _run(kq, T.kq('clean', STOREID, JOB))
    assert res['ok'] and res['cleaned'] and not os.path.exists(_dir(kq))
    assert os.path.exists(keep) and os.path.exists(kq.path(f'mnt/pve/{STOREID}/.pegaprox/kq-fedcba9876543210/x'))
    # nothing there: clean all the same
    assert _run(kq, T.kq('clean', STOREID, JOB))['ok']


def test_a_scratch_directory_that_is_a_link_is_not_followed(kq):
    os.makedirs(kq.path(f'mnt/pve/{STOREID}/.pegaprox'), exist_ok=True)
    os.makedirs(kq.path('etc/elsewhere'), exist_ok=True)
    os.symlink(kq.path('etc/elsewhere'), _dir(kq))
    res = _run(kq, T.kq('clean', STOREID, JOB))
    assert not res['ok'] and 'symbolic link' in res['error'] and os.path.isdir(kq.path('etc/elsewhere'))


def test_no_mount_no_scratch(kq):
    kq.set_mounts([('/etc/pve', 'fuse')])
    res = _run(kq, T.kq('write', STOREID, JOB, name='node-file'))
    assert not res['ok'] and 'no OCFS2 mount' in res['error'] and not os.path.exists(_dir(kq))


@pytest.mark.skipif(not __import__('shutil').which('fallocate'), reason='no fallocate on this host')
def test_a_punched_hole_frees_blocks_and_keeps_the_size(kq):
    res = _run(kq, T.kq('punch', STOREID, JOB, name='punch-file'))
    assert res['ok'], res
    p = res['punched']
    assert p['size_before'] == p['size_after'] == 64 * 1024 * 1024


def test_the_kernel_log_counts_errors_of_the_cluster_stack_only(kq):
    kq.rec('dmesg', "printf '%s\\n' 'ocfs2: Mounting device (252,10)' "
                    "'(o2hb-A0000000,4221,1):o2hb_do_disk_heartbeat:ERROR: status = -5' "
                    "'EXT4-fs ERROR (device sda1): bad block' "
                    "'(o2net,1234,0):o2net_connect_expired:ERROR: no connection established'\n")
    res = _run(kq, T.kq('kmsg'))
    assert res['ok'] and res['errors'] == 2 and len(res['lines']) == 2, res
    assert all('EXT4' not in ln for ln in res['lines'])


def test_a_refused_orphan_and_its_status_line_are_no_error(kq):
    # the orphan scan of kernels from 6.19 on: two lines each time, a note and no error
    kq.rec('dmesg', "printf '%s\\n' "
                    "'(kworker/u16:0,252354,2):ocfs2_validate_inode_block:1479 ERROR: Invalid dinode #8257858: "
                    "Corrupt state (nlink = 0 or mode = 33188) detected!' "
                    "'(kworker/u16:0,252354,2):ocfs2_read_locked_inode:632 ERROR: status = -117' "
                    "'(kworker/u16:3,1771,1):ocfs2_read_locked_inode:632 ERROR: status = -117' "
                    "'(kworker/u16:0,252354,2):ocfs2_validate_inode_block:1479 ERROR: Invalid dinode #77: "
                    "Corrupt state (nlink = 0 or mode = 0) detected!' "
                    "'(o2hb-A0000000,4221,1):o2hb_do_disk_heartbeat:ERROR: status = -5'\n")
    res = _run(kq, T.kq('kmsg'))
    # the status line of another task and an inode whose mode is 0 still count
    assert res['ok'] and (res['errors'], res['orphans']) == (3, 1), res
    assert not any('#8257858' in ln for ln in res['lines'])
    # only the reader of the refused inode logs its status line: another task's is an error
    kq.rec('dmesg', "printf '%s\\n' "
                    "'(kworker/u16:0,252354,2):ocfs2_validate_inode_block:1479 ERROR: Invalid dinode #8257858: "
                    "Corrupt state (nlink = 0 or mode = 33188) detected!' "
                    "'(kworker/u16:3,1771,1):ocfs2_read_locked_inode:632 ERROR: status = -117'\n")
    res = _run(kq, T.kq('kmsg'))
    assert res['ok'] and (res['errors'], res['orphans']) == (1, 1), res


def test_refused_orphans_come_with_the_kernel_log_alone_and_once():
    def read(call, lines):
        return T.parse(call, 0, '\n'.join(['~~pp-ocfs2-step kq 1'] + lines + ['~~end pp-ocfs2-step kq ok']) + '\n', '')
    assert read(T.kq('kmsg'), ['errors 0', 'orphans 2'])['orphans'] == 2
    assert read(T.kq('kmsg'), ['errors 0'])['ok']
    assert not read(T.kq('kmsg'), ['errors 0', 'orphans 1', 'orphans 1'])['ok']
    assert not read(T.kq('clean', STOREID, JOB), ['cleaned', 'orphans 1'])['ok']


def test_the_modules_answer_names_each_one(kq):
    for m in ('ocfs2', 'ocfs2_stack_o2cb', 'ocfs2_stackglue', 'ocfs2_nodemanager', 'ocfs2_dlm'):
        os.makedirs(kq.path(f'sys/module/{m}'), exist_ok=True)
    res = _run(kq, T.kq('modules'))
    assert res['ok'] and res['modules']['ocfs2'] is True and res['modules']['ocfs2_dlmfs'] is False
