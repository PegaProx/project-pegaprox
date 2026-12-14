"""ocfs2-trim (packaging/ocfs2/ocfs2-trim) reads a stamp on the volume whose AT has a leading
zero as no stamp, the way it reads such a NEXT note.

The stamp <mountpoint>/.pegaprox-trim.last is written by every node of the domain, and also by
whoever writes the LUN outside the cluster, so the script reads it as it reads any file on the
volume: whole, key by key, each value against its pattern. The age of the stamp is counted in
$(( )), where a leading zero makes a number octal; an AT like 01764288000 stopped bash with
"value too great for base", which ended the whole loop over the datastores. Nothing more was
trimmed, no state was written, and the run still exited 0, every night on every node. The
pattern of AT now takes no leading zero: such a stamp is no stamp, the node trims and writes a
stamp of its own in its place. A stamp as the script writes it still counts as before.

MK Dec 2026
"""
import os

import pytest

from _ocfs2_node import stub
from _ocfs2_scripts import STOREID, ScriptNode

NOW = 1764547200
STAMP = f'mnt/pve/{STOREID}/.pegaprox-trim.last'
STATE = f'var/lib/pegaprox-ocfs2/ocfs2-trim/{STOREID}.state'


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    real_mv = os.path.join(n.real, 'mv')
    n.rec('mv', f'exec "{real_mv}" "$@"\n')
    # the run reads the clock once; the stamp ages are counted against this second
    stub(n.bin, 'date', f'echo {NOW}\n')
    n.rec('hostname', 'echo node1\n')
    return n


def _state(node):
    with open(node.path(STATE)) as fh:
        return dict(ln.split('=', 1) for ln in fh.read().splitlines())


@pytest.mark.parametrize('at', [
    f'0{NOW - 86400 * 3}',       # three days old, an 8 in it: not octal at all
    '01764277000',               # octal digits only: a different number in $(( ))
    f'0{NOW - 2401}',            # forty minutes old, a 9 in it; written plainly it would count
])
def test_a_stamp_with_a_leading_zero_is_no_stamp_and_the_node_trims(node, at):
    node.f(STAMP, f'FORMAT=1\nAT={at}\nNODE=node2\nBYTES=5\n')
    out = node.run_file('ocfs2-trim')
    assert out.returncode == 0, out.stdout + out.stderr
    assert 'value too great for base' not in out.stderr, out.stderr
    assert os.path.exists(node.path(STATE)), (
        f'the run wrote no state and trimmed nothing (fstrim calls {len(node.called("fstrim"))}): '
        f'{out.stderr.strip()[-200:]}')
    assert node.called('fstrim') and f'{STOREID}: trimmed' in out.stdout, out.stdout
    s = _state(node)
    assert s['RESULT'] == 'trimmed' and s['LAST_BY'] == 'node1'
    # the stamp in its place is one the script wrote
    assert node.read(STAMP).startswith(f'FORMAT=1\nAT={NOW}\nNODE=node1\n')


def test_a_stamp_as_the_script_writes_it_still_counts(node):
    # an hour old: another node trimmed tonight, this one does not
    node.f(STAMP, f'FORMAT=1\nAT={NOW - 3600}\nNODE=node2\nBYTES=5\n')
    out = node.run_file('ocfs2-trim')
    assert out.returncode == 0 and f'{STOREID}: done-elsewhere' in out.stdout, out.stdout + out.stderr
    assert not node.called('fstrim')
    s = _state(node)
    assert s['RESULT'] == 'done-elsewhere' and s['LAST_AT'] == str(NOW - 3600) and s['LAST_BY'] == 'node2'
    # three days old: this node trims
    os.unlink(node.path(STATE))
    node.f(STAMP, f'FORMAT=1\nAT={NOW - 86400 * 3}\nNODE=node2\nBYTES=5\n')
    out = node.run_file('ocfs2-trim')
    assert out.returncode == 0 and node.called('fstrim') and _state(node)['RESULT'] == 'trimmed', out.stdout
    # AT=0 is a number the pattern takes, and long past
    os.unlink(node.path(STATE))
    node.f(STAMP, 'FORMAT=1\nAT=0\nNODE=node2\nBYTES=5\n')
    out = node.run_file('ocfs2-trim')
    assert out.returncode == 0 and _state(node)['RESULT'] == 'trimmed', out.stdout + out.stderr
