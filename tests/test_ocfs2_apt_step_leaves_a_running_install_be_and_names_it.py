"""The install of the apt step (pegaprox/core/ocfs2_steps.py) on a made-up node, through a
real bash. apt-get install runs detached, so that a cut login does not cut dpkg short. When
it outlasts the wait, the step fails, names its pid and leaves it to finish: dpkg is never
killed. A later install refuses while that one still runs, instead of failing on its lock
and writing over its log.

MK Nov 2026
"""
import os
import time

import pytest

from pegaprox.core import ocfs2_steps as T
from _ocfs2_scripts import ScriptNode

PIDF = 'run/pegaprox-ocfs2-apt.pid'
RCF = 'run/pegaprox-ocfs2-apt.rc'
NAME = 'pegaprox-ocfs2-apt'


@pytest.fixture
def node(tmp_path):
    return ScriptNode(os.path.realpath(tmp_path))


def _run(node, call, script=None):
    out = node.run_text(script or T.script(call.step), data=call.data, timeout=120)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


def _installs(node):
    return [c for c in node.called('apt-get') if c.startswith('install -y')]


def _earlier(node, pid, name=NAME):
    node.f(PIDF, f'{pid}\n')
    node.f(f'proc/{pid}/cmdline', '\0'.join(['bash', '-c', 'apt-get install', name, '/var/log/x.log', '']))


def test_an_install_refuses_while_the_one_started_before_still_runs(node):
    _earlier(node, 4242)
    res = _run(node, T.apt('install', ['ocfs2-tools']))
    assert not res['ok'] and 'still runs (pid 4242)' in res['error'], res
    # not even simulated: nothing goes near apt while the other one has it
    assert node.called('apt-get') == []


@pytest.mark.parametrize('how', ['ended', 'pid-reused', 'gone'])
def test_an_earlier_install_that_is_over_is_no_hindrance(node, how):
    _earlier(node, 4242, name='/usr/sbin/cron' if how == 'pid-reused' else NAME)
    if how == 'ended':
        node.f(RCF, '0\n')
    elif how == 'gone':
        os.unlink(node.path('proc/4242/cmdline'))
    res = _run(node, T.apt('install', ['ocfs2-tools']))
    assert res['ok'], res
    assert len(_installs(node)) == 1
    # the pid file now names the install that ran, written by its own shell
    pid = node.read(PIDF).strip()
    assert pid.isdigit() and pid != '4242'


def test_an_install_that_outlasts_the_wait_is_named_and_left_to_finish(node):
    # the install runs until the test lets it go (a minute at most, should the test break
    # off before), so the second step meets it still running however slow the machine is
    release = os.path.join(node.state, 'apt-release')
    node.rec('apt-get', 'if [ "$1" = install ]; then\n'
                        '  n=0\n'
                        f'  while [ ! -e "{release}" ] && [ "$n" -lt 1200 ]; do sleep 0.05; n=$((n + 1)); done\n'
                        'fi\n')
    short = T.script('apt').replace(f'APT_RUN={T.APT_RUN}\n', 'APT_RUN=1\n')
    assert short != T.script('apt')
    try:
        res = _run(node, T.apt('install', ['ocfs2-tools']), short)
        pid = node.read(PIDF).strip()
        assert pid.isdigit()
        assert not res['ok'] and f'still runs after 1s (pid {pid}), it is left to finish' in res['error'], res
        # the real process behind the pid, seen through the node's /proc
        os.symlink(f'/proc/{pid}', node.path(f'proc/{pid}'))
        # the short wait again: a second install that went ahead would fail on it, not hang
        res = _run(node, T.apt('install', ['ocfs2-tools']), short)
        assert not res['ok'] and f'still runs (pid {pid})' in res['error'], res
        assert len(_installs(node)) == 1 and not os.path.exists(node.path(RCF))
    finally:
        open(release, 'w').close()
    # nothing killed it: let go, it ends on its own and writes its exit code
    end = time.monotonic() + 30
    while not os.path.exists(node.path(RCF)) and time.monotonic() < end:
        time.sleep(0.2)
    assert node.read(RCF).strip() == '0'
