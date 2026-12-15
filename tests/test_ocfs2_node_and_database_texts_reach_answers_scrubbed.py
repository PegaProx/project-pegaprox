"""What a node or the database said, on its way into a plan, a job log or an API answer of the
OCFS2 code, and the support bundle's own housekeeping.

  * the stderr a step's answer carries when the step did not start is scrubbed of keys first,
    and the bundle's node error goes through the bundle's own rules: neither the view nor
    MANIFEST.txt shows a password or a key a node printed
  * what the database said when it refused a row, or could not read a switch, stays in the
    log: the plan and the answer get a text of their own
  * a bundle whose worker does not start leaves no running entry behind, and the sweep tells
    whose a file is right before it deletes it, so a bundle started meanwhile keeps its files
  * a node command whose input broke off is no answer, whatever it exited with, and a command
    that fills stderr first is read to its end within its deadline

MK Dec 2026
"""
import os
import socket
import sqlite3
import threading
import time

import pytest

import _ocfs2_node as N
from _ocfs2_pve import CID, Pve, seed_domain
from pegaprox.core import nodejobs, ocfs2_bundle as B, ocfs2_state, ocfs2_steps
from pegaprox.core.dbcrypto import IntegrityError
from pegaprox.globals import cluster_managers

KEY = '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\nabcdef\n-----END PRIVATE KEY-----'


# --- texts ------------------------------------------------------------------------------------

def test_the_stderr_of_a_step_that_did_not_start_comes_without_the_key_it_printed():
    _st, _got, _log, error = ocfs2_steps._frame('mount', 1, '', f'bash: oops\n{KEY}\n')
    assert error.startswith('the step did not start (exit code 1): bash: oops')
    assert 'MIIEvQIBADANBgkqhkiG9w0BAQEF' not in error and '[private key]' in error


def test_a_bundle_node_error_shows_neither_a_password_nor_a_key_of_its_stderr():
    class Shell:
        node = 'node1'

        def run(self, script, data=None, timeout=None, limit=None):
            return 1, 'no header here', 'chap password = Sup3rS3cretChap\n' + KEY

        def close(self):
            pass
    out = B.collect(object(), ['node1'], opener=lambda mgr, node: Shell())
    err = out['node1']['error']
    assert out['node1']['state'] == 'unreadable' and 'the answer has no bundle header' in err
    assert 'Sup3rS3cretChap' not in err and 'MIIEvQIBADANBgkqhkiG9w0BAQEF' not in err


def test_a_row_the_database_refuses_names_no_table_or_constraint(db):
    def work(conn):
        raise IntegrityError('UNIQUE constraint failed: ocfs2_kernels.kernel')
    with pytest.raises(ocfs2_state.Ocfs2StateError) as got:
        ocfs2_state._write(work)
    assert str(got.value).startswith('The database refused it')
    assert 'UNIQUE' not in str(got.value) and 'ocfs2_kernels' not in str(got.value)


def test_a_switch_the_database_cannot_read_says_so_without_what_the_database_said(db, monkeypatch):
    class Broken:
        def get_server_setting(self, key, default=None):
            raise sqlite3.OperationalError('no such table: server_settings_9f3e')
    monkeypatch.setattr(ocfs2_state, 'get_db', lambda: Broken())
    with pytest.raises(ocfs2_state.Ocfs2StateError) as got:
        ocfs2_state.vm_start_guard_on()
    assert 'could not be read' in str(got.value) and 'server_settings_9f3e' not in str(got.value)


# --- the bundle's own housekeeping ----------------------------------------------------------------

@pytest.fixture
def world(db, monkeypatch):
    pve = Pve(offline=('node3',))
    monkeypatch.setitem(cluster_managers, CID, pve.manager())
    seed_domain()
    monkeypatch.setattr(B, '_bundles', {})
    monkeypatch.setattr(B, '_starts', {})
    return pve


def test_a_bundle_whose_worker_does_not_start_leaves_no_running_entry(world, monkeypatch):
    def broken(fn, *args):
        raise RuntimeError("can't start new thread")
    monkeypatch.setattr(B, '_spawn', broken)
    with pytest.raises(B.BundleRefused) as got:
        B.start(CID, N.CLUSTER)
    assert got.value.status == 503
    assert B._bundles == {} and CID not in B._starts
    # the next try is not told that one runs already
    monkeypatch.setattr(B, '_spawn', lambda fn, *args: None)
    assert B.start(CID, N.CLUSTER)['state'] == 'running'


def test_the_sweep_keeps_the_files_of_a_bundle_started_while_it_listed(world, monkeypatch):
    path = B._dir()
    late = 'abcdef0123456789'
    real = os.listdir

    def listing(where):
        names = real(where)
        if where == path:
            # a bundle is started and packs right after the listing
            B._bundles[late] = {'id': late, 'cid': CID, 'state': 'running', 'created_at': time.time(),
                                'expires_at': time.time() + 3600}
            for name in (f'.{late}.part', f'{late}.tar.gz'):
                with open(os.path.join(path, name), 'w') as fh:
                    fh.write('x')
            names += [f'.{late}.part', f'{late}.tar.gz']
        return names
    with open(os.path.join(path, 'stray.tar.gz'), 'w') as fh:
        fh.write('old')
    monkeypatch.setattr(B.os, 'listdir', listing)
    B.sweep()
    left = set(real(path))
    assert f'{late}.tar.gz' in left and f'.{late}.part' in left
    assert 'stray.tar.gz' not in left


def test_a_journal_read_that_failed_makes_the_section_partial():
    text = '== journal\njn | a line\njn rc 0\n== boot\njb rc 1'
    assert B._short_reads(text) == [('jb', 'exit 1')]
    assert B._short_reads('jb | first\njb rc 0') == []
    assert ('jb', 'timeout') in B._short_reads('jb rc 124')
    # head stops the read at its lines: SIGPIPE, which the read itself takes for a whole one
    assert 'case ${st[0]} in 0|141) return 0 ;; esac' in B.BUNDLE_SCRIPT


# --- node commands ------------------------------------------------------------------------------

class _Chan:
    def __init__(self, rc=0):
        self.rc, self.closed = rc, threading.Event()

    def close(self):
        self.closed.set()

    def shutdown_write(self):
        pass

    def recv_exit_status(self):
        return -1 if self.closed.is_set() else self.rc


class _Out:
    """stdout that gives its answer only once stderr was read to its end (the window the two
    share is full until then), or the end once the channel is closed."""

    def __init__(self, chan, drained):
        self.channel, self.drained, self.done = chan, drained, False

    def read(self, n=-1):
        if self.done:
            return b''
        while not self.drained.is_set() and not self.channel.closed.is_set():
            time.sleep(0.01)
        self.done = True
        return b'' if self.channel.closed.is_set() else b'ok\n'


class _Err:
    def __init__(self, chan, drained, blocks=50):
        self.channel, self.drained, self.left = chan, drained, blocks

    def read(self, n=-1):
        if self.left:
            self.left -= 1
            return b'e' * 1024
        self.drained.set()
        return b''


class _In:
    def __init__(self, chan, fail=None):
        self.channel, self.fail = chan, fail

    def write(self, b):
        if self.fail:
            raise self.fail

    def flush(self):
        pass


class _Client:
    def __init__(self, stdin_fails=None, noisy=True):
        self.stdin_fails, self.noisy = stdin_fails, noisy

    def exec_command(self, cmd, timeout=None):
        chan, drained = _Chan(), threading.Event()
        if not self.noisy:
            drained.set()
        return _In(chan, self.stdin_fails), _Out(chan, drained), _Err(chan, drained, 50 if self.noisy else 0)

    def close(self):
        pass


def test_a_command_that_fills_stderr_first_is_read_to_its_end():
    rc, out, err = nodejobs.exec_bounded(_Client(), 'noisy', None, 3, 1024)
    assert (rc, out) == (0, 'ok\n')
    assert err.startswith('e' * 100)


def test_input_that_did_not_reach_the_command_is_no_answer_whatever_it_exited_with():
    with pytest.raises(ConnectionError):
        nodejobs.exec_bounded(_Client(OSError('Socket is closed'), noisy=False), 'cat', b'x' * 10, 3, 1024)
    # without input to send there is nothing to break off
    rc, out, _err = nodejobs.exec_bounded(_Client(OSError('Socket is closed'), noisy=False), 'true', None, 3, 1024)
    assert (rc, out) == (0, 'ok\n')


def test_a_deadline_still_cuts_a_command_that_never_ends(monkeypatch):
    class Silent(_Client):
        def exec_command(self, cmd, timeout=None):
            chan, never = _Chan(), threading.Event()
            return _In(chan), _Out(chan, never), _Err(chan, threading.Event(), blocks=0)
    with pytest.raises(socket.timeout):
        nodejobs.exec_bounded(Silent(), 'hang', None, 1.0, 1024)
