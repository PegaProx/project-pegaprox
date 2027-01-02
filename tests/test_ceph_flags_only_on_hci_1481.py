"""The ceph flags of a maintenance go to a Ceph that runs on the cluster, not to an external one.

A node that reaches an external Ceph with the ceph CLI (a ceph.conf and an admin key for
an RBD storage) ran `ceph osd set norebalance` there, for the whole external cluster. The
`add-noout <node>` after it failed, the node is no host of that CRUSH map, so the maintenance
said no Ceph, and leaving it failed the same way at `rm-noout` before `unset norebalance`.
The flag stayed. A node is a Ceph node of its own cluster when its name is a CRUSH bucket.

The commands run in a real shell against a stand-in ceph that answers like one.
"""
import os
import subprocess
from unittest.mock import MagicMock

import pytest

FAKE_CEPH = r"""#!/bin/sh
echo "$*" >> "$CEPH_CALLS"
case "$CEPH_REFUSES" in "$1 $2"*) echo "Error EACCES: access denied" >&2; exit 13 ;; esac
if [ "$1 $2" = "osd crush" ] && [ "$3" = "ls" ]; then
    case " $CEPH_HOSTS " in *" $4 "*) echo "osd.0"; exit 0 ;; esac
    echo "Error ENOENT: no such bucket '$4'" >&2; exit 2
fi
if [ "$2" = "add-noout" ] || [ "$2" = "rm-noout" ]; then
    case " $CEPH_HOSTS " in *" $3 "*) exit 0 ;; esac
    echo "Error EINVAL: unable to parse osd id or crush node or device class: $3" >&2; exit 22
fi
exit 0
"""


@pytest.fixture
def ceph(tmp_path, monkeypatch):
    """A node with the ceph CLI. hosts are the CRUSH hosts of the cluster it talks to."""
    binary = tmp_path / 'ceph'
    binary.write_text(FAKE_CEPH)
    binary.chmod(0o755)
    calls = tmp_path / 'calls'
    calls.write_text('')

    def node(hosts, refuses='none'):
        env = dict(os.environ, PATH=f"{tmp_path}:{os.environ['PATH']}",
                   CEPH_CALLS=str(calls), CEPH_HOSTS=' '.join(hosts), CEPH_REFUSES=refuses)

        def run(_node, cmd, **kw):
            return subprocess.run(['sh', '-c', cmd], env=env, capture_output=True, text=True).stdout
        fake = MagicMock()
        fake._get_node_ip.return_value = '10.0.0.5'
        fake._ssh_node_output.side_effect = run
        fake.get_node_status.return_value = {}
        return fake

    node.calls = lambda: calls.read_text().split('\n')[:-1]
    return node


def test_an_external_ceph_gets_no_flag_when_a_node_goes_into_maintenance(ceph):
    from pegaprox.core.manager import PegaProxManager
    result = PegaProxManager._set_ceph_maintenance_flags(ceph(hosts=['ceph1', 'ceph2']), 'pve1')
    assert result == {'present': False, 'flags_set': False, 'error': None}
    assert not [c for c in ceph.calls() if c.startswith('osd set') or 'noout' in c], ceph.calls()


def test_an_external_ceph_is_left_alone_when_a_node_leaves_maintenance(ceph):
    from pegaprox.core.manager import PegaProxManager
    PegaProxManager._unset_ceph_maintenance_flags(ceph(hosts=['ceph1', 'ceph2']), 'pve1')
    assert ceph.calls() == ['osd rm-noout pve1']   # refused, pve1 is no host there


def test_a_ceph_node_of_the_cluster_gets_both_flags_and_loses_them_again(ceph):
    from pegaprox.core.manager import PegaProxManager
    node = ceph(hosts=['pve1', 'pve2'])
    result = PegaProxManager._set_ceph_maintenance_flags(node, 'pve1')
    assert result == {'present': True, 'flags_set': True, 'error': None}
    PegaProxManager._unset_ceph_maintenance_flags(node, 'pve1')
    flags = [c for c in ceph.calls() if not c.startswith('osd crush ls')]
    assert flags == ['osd add-noout pve1', 'osd set norebalance',
                     'osd rm-noout pve1', 'osd unset norebalance'], ceph.calls()


def test_a_node_without_osds_in_a_ceph_cluster_sets_no_flag(ceph):
    """A node that runs no OSD holds no data, its maintenance moves none."""
    from pegaprox.core.manager import PegaProxManager
    result = PegaProxManager._set_ceph_maintenance_flags(ceph(hosts=['pve2']), 'pve1')
    assert result['flags_set'] is False
    assert 'osd set norebalance' not in ceph.calls()


def test_a_refused_norebalance_is_reported_and_noout_goes_with_the_maintenance(ceph):
    from pegaprox.core.manager import PegaProxManager
    node = ceph(hosts=['pve1'], refuses='osd set norebalance')
    result = PegaProxManager._set_ceph_maintenance_flags(node, 'pve1')
    assert result['present'] is True and result['flags_set'] is False
    assert 'access denied' in result['error']
    assert node.logger.warning.called
    assert 'osd rm-noout pve1' not in ceph.calls()
    PegaProxManager._unset_ceph_maintenance_flags(node, 'pve1')
    assert 'osd rm-noout pve1' in ceph.calls()


def test_leaving_maintenance_clears_the_flags_without_asking_for_the_crush_host(ceph):
    from pegaprox.core.manager import PegaProxManager
    PegaProxManager._unset_ceph_maintenance_flags(ceph(hosts=['pve1'], refuses='osd crush'), 'pve1')
    assert ceph.calls() == ['osd rm-noout pve1', 'osd unset norebalance']


def test_a_refused_noout_sets_no_norebalance(ceph):
    from pegaprox.core.manager import PegaProxManager
    result = PegaProxManager._set_ceph_maintenance_flags(ceph(hosts=['pve1'], refuses='osd add-noout'), 'pve1')
    assert result['flags_set'] is False and 'access denied' in result['error']
    assert 'osd set norebalance' not in ceph.calls()
