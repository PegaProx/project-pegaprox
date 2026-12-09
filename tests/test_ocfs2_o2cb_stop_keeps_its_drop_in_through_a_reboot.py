"""o2cb stops through a runtime drop-in (core/ocfs2_steps.py, units): the drop-in in /etc
with RefuseManualStop, the SAN order and the live check never moves, so a node that reboots
between the stop and the start still has all of it.

The systemctl here does what systemd does with drop-ins: those of /etc and /run are merged
by file name, a later name wins, and only a daemon-reload makes a change count.

  * the stop goes through only while the runtime drop-in is there, and it is gone after
  * a reboot in between (/run emptied) leaves the drop-in in /etc, and the restore passes
  * a copy an older PegaProx held aside in /run is put back by the restore
  * discard drops both copies in /run, never the one in /etc

MK Dec 2026
"""
import os

import pytest

from pegaprox.core import ocfs2_steps as T
from _ocfs2_scripts import ScriptNode

DROPIN = 'etc/systemd/system/o2cb.service.d/50-pegaprox.conf'
STOPPABLE = 'run/systemd/system/o2cb.service.d/90-pegaprox-stop.conf'
HELD = 'run/pegaprox-ocfs2/o2cb-50-pegaprox.conf'


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    n.f(DROPIN, '[Unit]\nRequires=pegaprox-ocfs2-san.service\nRefuseManualStop=yes\n')
    n.f('proc/self/mounts', 'ocfs2_dlmfs /dlm ocfs2_dlmfs rw 0 0\n')
    st, root = n.state, n.root
    # RefuseManualStop as systemd reads it at the last reload: the drop-ins of /etc and /run in
    # the order of their names, the last one that sets it wins
    n.rec('systemctl', f'''\
        v=$1; shift
        for a; do u=$a; done
        case $v in
          daemon-reload)
            r=no
            for f in $(ls "{root}/etc/systemd/system/o2cb.service.d/" "{root}/run/systemd/system/o2cb.service.d/" \\
                       2>/dev/null | grep '\\.conf$' | sort); do
              for d in "{root}/etc/systemd/system/o2cb.service.d" "{root}/run/systemd/system/o2cb.service.d"; do
                [ -f "$d/$f" ] || continue
                x=$(sed -n 's/^RefuseManualStop=//p' "$d/$f" | tail -n 1)
                [ -z "$x" ] || r=$x
                break
              done
            done
            echo "$r" > "{st}/refuse" ;;
          stop)
            r=no
            [ -f "{st}/refuse" ] && read -r r < "{st}/refuse"
            [ "$r" = no ] || {{ echo "Operation refused, unit o2cb.service may be requested by dependency only" >&2; exit 1; }}
            echo inactive > "{st}/o2cb" ;;
          is-active)
            a=active
            [ -f "{st}/o2cb" ] && read -r a < "{st}/o2cb"
            echo "$a"; [ "$a" = active ] || exit 3 ;;
          is-enabled) echo enabled ;;
          show) echo loaded ;;
        esac
    ''')
    # what systemd loaded at boot: the drop-in in /etc
    n.run_text('systemctl daemon-reload')
    return n


def _run(node, call):
    out = node.run_text(T.script(call.step), data=call.data, timeout=120)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


def _reboot(node):
    """/run is a tmpfs: everything in it goes, and systemd reads the drop-ins anew."""
    import shutil
    shutil.rmtree(node.path('run'), ignore_errors=True)
    os.makedirs(node.path('run'))
    node.flag('o2cb', False)
    node.run_text('systemctl daemon-reload')


def test_o2cb_stops_through_the_runtime_drop_in_and_the_refusal_is_back_after(node):
    with open(os.path.join(node.state, 'refuse')) as fh:
        assert fh.read().strip() == 'yes'
    res = _run(node, T.units(['o2cb-stop']))
    assert res['ok'] and res['actions'][0]['detail'] == 'stopped', res
    with open(os.path.join(node.state, 'o2cb')) as fh:
        assert fh.read().strip() == 'inactive'
    assert os.path.exists(node.path(DROPIN)) and not os.path.exists(node.path(STOPPABLE))
    with open(os.path.join(node.state, 'refuse')) as fh:
        assert fh.read().strip() == 'yes'
    # the name sorts after ours, or the stop would stay refused
    assert sorted(['50-pegaprox.conf', os.path.basename(STOPPABLE)])[-1] == os.path.basename(STOPPABLE)


def test_without_the_runtime_drop_in_the_stop_stays_refused(node):
    # what the drop-in in /etc alone does: the stop of a script that wrote nothing in /run
    out = node.run_text('systemctl stop -- o2cb.service')
    assert out.returncode == 1 and 'refused' in out.stderr


def test_a_reboot_between_stop_and_start_keeps_the_drop_in_and_the_restore_passes(node):
    assert _run(node, T.units(['o2cb-stop']))['ok']
    _reboot(node)
    assert os.path.exists(node.path(DROPIN))
    res = _run(node, T.units(['o2cb-dropin-restore']))
    assert res['ok'] and res['actions'][0]['detail'] == 'in place', res
    with open(os.path.join(node.state, 'refuse')) as fh:
        assert fh.read().strip() == 'yes'


def test_a_stop_that_broke_off_leaves_nothing_the_restore_keeps(node):
    # the runtime drop-in written, then the connection gone before it was removed
    node.f(STOPPABLE, '[Unit]\nRefuseManualStop=no\n')
    node.run_text('systemctl daemon-reload')
    res = _run(node, T.units(['o2cb-dropin-restore']))
    assert res['ok'] and not os.path.exists(node.path(STOPPABLE))
    with open(os.path.join(node.state, 'refuse')) as fh:
        assert fh.read().strip() == 'yes'


def test_a_drop_in_an_older_pegaprox_held_aside_is_put_back(node):
    text = node.read(DROPIN)
    os.makedirs(os.path.dirname(node.path(HELD)), exist_ok=True)
    os.rename(node.path(DROPIN), node.path(HELD))
    res = _run(node, T.units(['o2cb-dropin-restore']))
    assert res['ok'] and res['actions'][0]['detail'] == 'restored', res
    assert node.read(DROPIN) == text and not os.path.exists(node.path(HELD))


def test_after_a_reboot_an_old_copy_held_aside_is_lost_and_the_restore_says_so(node):
    # the trouble of the old way, kept as it is: nothing is made up for a drop-in that went
    os.makedirs(os.path.dirname(node.path(HELD)), exist_ok=True)
    os.rename(node.path(DROPIN), node.path(HELD))
    _reboot(node)
    res = _run(node, T.units(['o2cb-dropin-restore']))
    assert not res['ok'] and 'neither in place nor held aside' in res['error']


def test_discard_drops_what_is_in_run_and_leaves_etc_alone(node):
    node.f(STOPPABLE, '[Unit]\nRefuseManualStop=no\n')
    node.f(HELD, '[Unit]\n')
    res = _run(node, T.units(['o2cb-dropin-discard']))
    assert res['ok']
    assert not os.path.exists(node.path(STOPPABLE)) and not os.path.exists(node.path(HELD))
    assert os.path.exists(node.path(DROPIN))
