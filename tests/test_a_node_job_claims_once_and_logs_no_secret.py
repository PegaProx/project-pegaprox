"""Jobs on the nodes (core/nodejobs.py): the claims a job holds, how it ends, and what its
step log may carry.
MK Nov 2026
"""
import base64
import hashlib
import json
import os
import threading
import time

import pytest

from pegaprox.core import nodejobs


def _busy(scope, key):
    return f'{scope} {key} is busy'


def _job(board, kind='setup'):
    return nodejobs.Job(board, kind, 'admin', '198.51.100.20')


# --- claims --------------------------------------------------------------------------------

def test_a_claim_another_job_holds_refuses_the_whole_job():
    board = nodejobs.Board('test')
    a = board.register(_job(board), [('cluster', 'c1'), ('host', 'h1')], _busy)
    b = _job(board)
    with pytest.raises(nodejobs.Busy, match='^cluster c1 is busy$'):
        board.register(b, [('cluster', 'c3'), ('cluster', 'c1')], _busy)
    # all or nothing: what came before the busy one is not held either
    assert board.holder(('cluster', 'c3')) is None and board.get(b.id) is None
    assert board.holder(('cluster', 'c3'), ('host', 'h1')) is a
    c = board.register(_job(board), [('cluster', 'c2')], _busy)
    assert board.holder(('cluster', 'c2')) is c and len(board.jobs()) == 2


def test_only_the_holder_lets_a_claim_go():
    board = nodejobs.Board('test')
    a = board.register(_job(board), [('cluster', 'c1')], _busy)
    stranger = _job(board)
    stranger.claims = (('cluster', 'c1'),)
    board.release(stranger)
    assert board.holder(('cluster', 'c1')) is a
    board.release(a)
    assert board.holder(('cluster', 'c1')) is None
    board.register(_job(board), [('cluster', 'c1')], _busy)


def test_two_greenlets_never_hold_the_same_claim():
    board = nodejobs.Board('test')

    class Slow(dict):
        # a yield between the look and the take: the other greenlets get to run there
        def __contains__(self, key):
            held = dict.__contains__(self, key)
            time.sleep(0.01)
            return held
    board._claims = Slow()
    won, lost = [], []

    def go():
        job = _job(board)
        try:
            board.register(job, [('cluster', 'c1')], _busy)
            won.append(job)
        except nodejobs.Busy:
            lost.append(job)
    threads = [threading.Thread(target=go) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert len(won) == 1 and len(lost) == 7
    assert board.holder(('cluster', 'c1')) is won[0]


@pytest.mark.parametrize('claims', [[], [('cluster', None)], [('cluster', '')], ['cluster'], [('', 'c1')],
                                    [('cluster', 'c1', 'x')], [['cluster', 'c1']]])
def test_a_job_has_to_name_what_it_claims(claims):
    board = nodejobs.Board('test')
    with pytest.raises(ValueError):
        board.register(_job(board), claims, _busy)
    assert board.jobs() == []


# --- how a job ends -------------------------------------------------------------------------

class _Cut(BaseException):
    """What a greenlet that is killed gets: no Exception."""


@pytest.fixture
def inline(monkeypatch):
    """Thread runs its target at start(), here."""
    raised = []

    class T:
        def __init__(self, target=None, **kw):
            self.target = target

        def start(self):
            try:
                self.target()
            except BaseException as e:
                raised.append(e)
    monkeypatch.setattr(nodejobs.threading, 'Thread', T)
    return raised


def _launch(board, fn):
    job = board.register(_job(board), [('cluster', 'c1')], _busy)
    board.launch(job, fn)
    return job


def test_a_job_that_returns_is_done_and_lets_go(inline):
    board = nodejobs.Board('test')
    job = _launch(board, lambda j: j.log('c1', 'start', 'ok', 'Started'))
    assert job.state == 'done' and job.finished and board.holder(('cluster', 'c1')) is None


def test_a_job_that_raises_has_failed_and_lets_go(inline):
    board = nodejobs.Board('test')

    def fn(j):
        raise RuntimeError('boom')
    job = _launch(board, fn)
    assert job.state == 'failed' and 'broke off' in job.error
    assert board.holder(('cluster', 'c1')) is None


def test_a_job_that_was_cut_off_is_not_done(inline):
    board = nodejobs.Board('test')

    def fn(j):
        raise _Cut()
    job = _launch(board, fn)
    assert job.state == 'failed' and job.error == 'The job was cut off'
    assert board.holder(('cluster', 'c1')) is None
    assert len(inline) == 1 and isinstance(inline[0], _Cut)


def test_a_job_that_cannot_start_leaves_nothing_claimed(monkeypatch):
    class T:
        def __init__(self, **kw):
            pass

        def start(self):
            raise RuntimeError("can't start new thread")
    monkeypatch.setattr(nodejobs.threading, 'Thread', T)
    board = nodejobs.Board('test')
    job = board.register(_job(board), [('cluster', 'c1')], _busy)
    with pytest.raises(RuntimeError):
        board.launch(job, lambda j: None)
    assert job.state == 'failed' and job.finished
    assert board.holder(('cluster', 'c1')) is None


# --- the step log ---------------------------------------------------------------------------

KEY = ('-----BEGIN OPENSSH PRIVATE KEY-----\n' + 'b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB\n' * 3
       + '-----END OPENSSH PRIVATE KEY-----')


def test_the_step_log_and_the_error_carry_no_secret():
    board = nodejobs.Board('test')
    job = _job(board)
    job.hide('S3cr3t-CHAP', 'hunter2 pass', '', None)
    blob = base64.b64encode(os.urandom(600)).decode()
    wrapped = '\n'.join(blob[i:i + 76] for i in range(0, len(blob), 76))
    job.log('c1', 'login', 'failed', 'CHAP secret S3cr3t-CHAP refused; password hunter2\npass did not work')
    job.log('c1', 'key', 'failed', f'the node printed {KEY} and stopped')
    job.log('c1', 'bundle', 'failed', f'the node printed {blob}')
    job.log('c1', 'bundle', 'failed', f'the node printed\n{wrapped}\nand stopped')
    job.error = 'the target refused S3cr3t-CHAP'
    text = json.dumps(job.view())
    for secret in ('S3cr3t-CHAP', 'hunter2', 'BEGIN OPENSSH', 'b3BlbnNzaC1rZXktdjEAAAAA'):
        assert secret not in text, secret
    pieces = [blob[i:i + 40] for i in range(0, len(blob) - 40, 40)] + wrapped.splitlines()
    assert not [p for p in pieces if p in text]
    msgs = [s['message'] for s in job.view()['steps']]
    assert msgs[0] == 'CHAP secret *** refused; password *** did not work'
    assert msgs[1] == 'the node printed [private key] and stopped'
    assert msgs[2] == 'the node printed [blob]' and msgs[3] == 'the node printed [blob] and stopped'
    assert job.view()['error'] == 'the target refused ***'


def test_a_secret_with_a_line_break_stays_hidden_in_the_error_short_folded():
    job = _job(nodejobs.Board('test'))
    job.hide('first-half\nsecond-half')
    # the error comes as a step message does: one line, its whitespace folded
    job.error = nodejobs.short('the target refused first-half\nsecond-half')
    assert job.view()['error'] == 'the target refused ***'


def test_a_secret_hidden_after_it_was_logged_leaves_the_log_too():
    job = _job(nodejobs.Board('test'))
    job.log('c1', 'login', 'failed', 'CHAP secret S3cr3t-CHAP refused')
    job.log('c1', 'login', 'ok', 'logged in')
    job.hide('S3cr3t-CHAP')
    assert [s['message'] for s in job.view()['steps']] == ['CHAP secret *** refused', 'logged in']


CERT = ('-----BEGIN CERTIFICATE-----\n' + 'MIIBszCCAVmgAwIBAgIUQk9yZ2FuaXphdGlvbkZha2VDZXJ0aWZpY2F0ZQ\n' * 5
        + '-----END CERTIFICATE-----')


class _LoginJob(nodejobs.Job):
    """A kind of job that shows more than its log: per node state of its own."""

    def __init__(self, board):
        super().__init__(board, 'login', 'admin', '198.51.100.20')
        self.nodes = {'pve1': {'error': 'iscsiadm: S3cr3t-CHAP\nrefused', 'tries': 2}}

    def _more(self):
        return {'nodes': {n: dict(v) for n, v in self.nodes.items()},
                'notes': ['S3cr3t-CHAP refused', 3, None], 'ca': CERT}


def test_what_a_kind_of_job_shows_besides_its_log_carries_no_hidden_secret():
    job = _LoginJob(nodejobs.Board('test'))
    assert job.view()['nodes']['pve1']['error'] == 'iscsiadm: S3cr3t-CHAP\nrefused'
    job.hide('S3cr3t-CHAP')
    view = job.view()
    assert 'S3cr3t' not in json.dumps(view)
    assert view['nodes'] == {'pve1': {'error': 'iscsiadm: ***\nrefused', 'tries': 2}}
    assert view['notes'] == ['*** refused', 3, None]
    # only the hidden values go: a certificate it shows stays as it is, the job's own
    # state is not touched
    assert view['ca'] == CERT
    assert job.nodes['pve1']['error'] == 'iscsiadm: S3cr3t-CHAP\nrefused'


def test_hashes_and_names_stay_readable_in_the_step_log():
    board = nodejobs.Board('test')
    job = _job(board)
    sums = ' '.join(hashlib.sha256(n.encode()).hexdigest() for n in ('pve1', 'pve2', 'pve3', 'pve4'))
    wwid = '3600a098038314d4a6d2b4f6a2f6b7a30'
    paths = ' '.join(f'/sys/kernel/config/cluster/ppq7k2m9x4ab/node/{n}/local' for n in ('pve1', 'pve2', 'PVE3',
                                                                                         'pve4', 'pve5'))
    job.log('c1', 'conf', 'ok', f'cluster.conf sha256 on every node: {sums}; LUN {wwid} on /dev/mapper/{wwid}')
    job.log('c1', 'conf', 'ok', f'read {paths}')
    first, second = (s['message'] for s in job.view()['steps'])
    assert sums in first and f'/dev/mapper/{wwid}' in first
    assert second == f'read {paths}'


def test_the_step_log_keeps_its_length_and_count():
    board = nodejobs.Board('test')
    job = _job(board)
    job.log('c1', 'long', 'failed', 'x ' * 2000)
    assert len(job.view()['steps'][0]['message']) == nodejobs.MESSAGE_MAX
    for i in range(nodejobs.LOG_MAX + 5):
        job.log('c1', 'many', 'ok', str(i))
    assert len(job.view()['steps']) == nodejobs.LOG_MAX


# --- the plan's digest ----------------------------------------------------------------------

def test_a_digest_is_the_canonical_json_and_only_a_digest_matches_one():
    body = {'nodes': ['pve2', 'pve1'], 'cluster_id': 'c1', 'opts': {'b': True, 'a': None}}
    want = hashlib.sha256(b'{"cluster_id":"c1","nodes":["pve2","pve1"],"opts":{"a":null,"b":true}}').hexdigest()
    got = nodejobs.digest(body)
    assert got == want and nodejobs.DIGEST_RE.match(got)
    assert nodejobs.same_digest(got, got)
    assert not nodejobs.same_digest(got, nodejobs.digest(dict(body, cluster_id='c2')))
    for agreed in (None, '', got.upper(), got[:-1], got + '\n', 'x' * 64, 42):
        assert not nodejobs.same_digest(got, agreed), agreed
    assert not nodejobs.same_digest('x', 'x')
