"""pegaprox-ocfs2-san (packaging/ocfs2/ocfs2-san) while PegaProx rewrites the region list, on a
made-up node through a real bash.

Repair regions writes cluster.conf and domain.conf to a node whose o2cb is stopped. A node
whose SAN unit was waiting for the LUN that change drops used to wait it out with the list it
had read at its start, and came in one retry later (2 minutes in the lab):

  * each round of the wait reads the pair again and waits for the LUNs it names now
  * a pair whose cluster.conf is not the one domain.conf names by its hash is not taken: the
    unit waits on with the list it had and says why, once
  * a pair that changed and does not agree is no start either, even with every LUN there:
    o2cb would read a cluster.conf the unit never checked

The rewrite comes at the rescan of the first miss, as the iSCSI stub runs it.

MK Dec 2026
"""
import os

import pytest

from _ocfs2_node import DATA, DATA_UUID, HB, PORTALS, TARGET, dm_of
from _ocfs2_scripts import DOMAIN_ROW, ScriptNode
from pegaprox.core import ocfs2_files as F

SESSIONS = (f'tcp: [1] {PORTALS[0]}:3260,1 {TARGET} (non-flash)\n'
            f'tcp: [2] {PORTALS[1]}:3260,1 {TARGET} (non-flash)\n')
TARGETS = [(TARGET, f'{PORTALS[0]}:3260'), (TARGET, f'{PORTALS[1]}:3260')]


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    with open(os.path.join(n.state, 'sessions'), 'w') as fh:
        fh.write(SESSIONS)
    # hb2 is unmapped: its region holds the node out
    os.unlink(n.path(f'dev/disk/by-id/dm-uuid-mpath-{HB[1]}'))
    return n


def _without_hb2():
    """cluster.conf and domain.conf as Repair regions writes them once hb2 is dropped."""
    row = dict(DOMAIN_ROW, regions=[r for r in DOMAIN_ROW['regions'] if r['wwid'] != HB[1]])
    files = F.domain_files(row, TARGETS, held=['libc6', 'libglib2.0-0t64'])
    return files[F.CLUSTER_CONF], files[F.DOMAIN_CONF]


def _rewrite_at_rescan(node, cluster_conf=None, domain_conf=None, back=False):
    """PegaProx writes the files while the unit waits, at its first rescan; back: hb2 is mapped
    again by then."""
    st = node.state
    for name, text in (('new-cluster.conf', cluster_conf), ('new-domain.conf', domain_conf)):
        if text is not None:
            with open(os.path.join(st, name), 'w') as fh:
                fh.write(text)
    link = node.path(f'dev/disk/by-id/dm-uuid-mpath-{HB[1]}')
    node.rec('iscsiadm', f'''\
        case "$*" in
          *--rescan*)
            if [ ! -e "{st}/written" ]; then
              touch "{st}/written"
              [ ! -f "{st}/new-cluster.conf" ] || cp "{st}/new-cluster.conf" "{node.path('etc/ocfs2/cluster.conf')}"
              [ ! -f "{st}/new-domain.conf" ] || cp "{st}/new-domain.conf" "{node.path('etc/pegaprox/ocfs2/domain.conf')}"
              {'ln -sfn ../../' + dm_of(1, HB[1]) + ' "' + link + '"' if back else ':'}
            fi ;;
          *"-m session"*) cat "{st}/sessions" ;;
          *--login*) exit 0 ;;
        esac
    ''')


def test_a_list_rewritten_during_the_wait_is_taken_and_the_node_comes_in(node):
    cc, dc = _without_hb2()
    _rewrite_at_rescan(node, cc, dc)
    out = node.run_file('ocfs2-san', wait=6)
    assert out.returncode == 0, out.stdout
    assert 'domain.conf changed: waiting for the 2 region LUN(s) it names now' in out.stdout
    assert 'all 2 region LUNs' in out.stdout


def test_a_pair_whose_hash_does_not_hold_is_not_taken(node):
    cc, dc = _without_hb2()
    # domain.conf of the new list, cluster.conf still the old one: not a pair PegaProx wrote
    _rewrite_at_rescan(node, None, dc)
    out = node.run_file('ocfs2-san', wait=6)
    assert out.returncode == 1, out.stdout
    assert out.stdout.count('not taken yet: /etc/ocfs2/cluster.conf is not the one it names') == 1, out.stdout
    assert f'region LUNs still missing after 6s: {HB[1]}' in out.stdout
    assert 'waiting for the 2 region LUN(s)' not in out.stdout


def test_a_pair_that_changed_and_does_not_agree_is_no_start_even_with_every_lun_there(node):
    cc, _dc = _without_hb2()
    # cluster.conf without hb2, domain.conf as before, and hb2 back on the node
    _rewrite_at_rescan(node, cc, None, back=True)
    out = node.run_file('ocfs2-san', wait=6)
    assert out.returncode == 1, out.stdout
    assert 'domain.conf and cluster.conf changed and did not agree within 6s' in out.stdout
    assert 'all 3 region LUNs' not in out.stdout and 'all 2 region LUNs' not in out.stdout


def test_files_that_stay_as_they_were_change_nothing(node):
    # hb2 comes back at the rescan, nothing is rewritten: the list read at the start holds
    _rewrite_at_rescan(node, back=True)
    out = node.run_file('ocfs2-san', wait=6)
    assert out.returncode == 0, out.stdout
    assert 'changed' not in out.stdout and 'all 3 region LUNs' in out.stdout


# --- a rewrite while the unit reads the pair at its start ------------------------------------
# The pair was hashed only after both files were read: a rename that landed while they were
# read (some 0.2 s with 200 nodes in cluster.conf) gave the hash of the new pair to the list of
# the old one, so no round of the wait read them again. The pair is hashed before the first
# read now.

def _rewrite_at_first(node, command, cluster_conf, domain_conf):
    """PegaProx renames the new pair into place at the first call of `command`, which then
    runs as it would."""
    st = node.state
    for name, text in (('new-cluster.conf', cluster_conf), ('new-domain.conf', domain_conf)):
        with open(os.path.join(st, name), 'w') as fh:
            fh.write(text)
    run = {'hostname': 'echo node1', 'sha256sum': f'exec "{node.real}/sha256sum" "$@"'}[command]
    node.rec(command, f'''\
        if [ ! -e "{st}/written" ]; then
          touch "{st}/written"
          cp "{st}/new-cluster.conf" "{node.path('etc/ocfs2/cluster.conf')}"
          cp "{st}/new-domain.conf" "{node.path('etc/pegaprox/ocfs2/domain.conf')}"
        fi
        {run}
    ''')


def _hb3_on_the_data_lun():
    """The pair once the region of hb3 moved to the data LUN, in format 2 as a region change writes it."""
    regions = [dict(r) for r in DOMAIN_ROW['regions'] if r['wwid'] != HB[2]]
    regions.append({'wwid': DATA, 'uuid': DATA_UUID, 'role': 'data', 'position': 3})
    files = F.domain_files(dict(DOMAIN_ROW, regions=regions), TARGETS, held=['libc6', 'libglib2.0-0t64'], fmt=2)
    return files[F.CLUSTER_CONF], files[F.DOMAIN_CONF]


def test_a_pair_renamed_between_the_two_reads_is_read_again_and_taken(node):
    # domain.conf is read before the host name, cluster.conf after it
    os.symlink(f'../../{dm_of(1, HB[1])}', node.path(f'dev/disk/by-id/dm-uuid-mpath-{HB[1]}'))
    start = F.domain_files(DOMAIN_ROW, TARGETS, held=['libc6', 'libglib2.0-0t64'], fmt=2)
    node.f('etc/ocfs2/cluster.conf', start[F.CLUSTER_CONF])
    node.f('etc/pegaprox/ocfs2/domain.conf', start[F.DOMAIN_CONF])
    _rewrite_at_first(node, 'hostname', *_hb3_on_the_data_lun())
    out = node.run_file('ocfs2-san', wait=6)
    assert out.returncode == 0, out.stdout
    assert 'domain.conf changed: waiting for the 3 region LUN(s) it names now' in out.stdout
    assert 'all 3 region LUNs' in out.stdout


def test_a_pair_renamed_after_the_reads_never_passes_for_the_one_read(node):
    # hb2 is unmapped and the new pair drops it; the rename lands as the pair is hashed
    _rewrite_at_first(node, 'sha256sum', *_without_hb2())
    out = node.run_file('ocfs2-san', wait=6)
    assert out.returncode == 0, out.stdout
    assert 'all 2 region LUNs' in out.stdout
    assert 'still missing' not in out.stdout
