"""domain.conf (ocfs2_files.domain_conf) takes only iSCSI portals the node scripts read back:

  * a portal goes in only when iqn@portal fits the pattern the SAN unit, the gate and the
    mount script read TARGETS with (ocfs2_state.TARGET_RE), and its address and port are
    real ones
  * an IPv6 zone id, which Python's ipaddress takes with anything after the %, a comma, a
    line end or another KEY=value line in it, never reaches the file
  * what does go in stays one TARGETS line

MK Nov 2026
"""
import re

import pytest

from pegaprox.core import ocfs2_files as F
from pegaprox.core import ocfs2_state as S
from _ocfs2_node import CLUSTER, HB

IQN = 'iqn.2005-10.org.example:san-ocfs2'


def _conf(targets):
    return F.domain_conf(CLUSTER, HB, targets, conf_sha256='0' * 64, configfs_sha256='1' * 64)


@pytest.mark.parametrize('portal', [
    '[fe80::1%ens18]:3260', '[fe80::1%a,b]:3260', '[fe80::1%a\nCLUSTER=ppaaaaaaaaaa]:3260',
    '[fe80::1%a]:3260\nHA_MAINTENANCE=0', '[::ffff:192.0.2.50]:3260', '192.0.2.999:3260', '192.0.2.50:0',
    '192.0.2.50:65536', '192.0.2.50:03260', '[2001:db8::50]', 'san.example:3260', None,
])
def test_a_portal_the_node_scripts_would_not_read_never_reaches_domain_conf(portal):
    for target in ((IQN, portal), {'iqn': IQN, 'portal': portal}):
        with pytest.raises(F.Ocfs2FilesError):
            F.check_target(target)
        with pytest.raises(F.Ocfs2FilesError):
            _conf([target])
    if isinstance(portal, str):
        with pytest.raises(F.Ocfs2FilesError):
            _conf([f'{IQN}@{portal}'])


@pytest.mark.parametrize('portal', ['192.0.2.50:3260', '[2001:db8::50]:3260', '[fe80::1]:3260', '10.0.0.1:1'])
def test_a_plain_portal_goes_in_as_one_targets_line(portal):
    assert F.check_target((IQN, portal)) == (IQN, portal)
    text = _conf([(IQN, portal), (IQN, '192.0.2.51:3260')])
    lines = [ln for ln in text.splitlines() if ln.startswith('TARGETS=')]
    assert lines == [f'TARGETS={IQN}@{portal},{IQN}@192.0.2.51:3260']
    for t in lines[0][len('TARGETS='):].split(','):
        assert S.TARGET_RE.fullmatch(t), t
    assert len(text.splitlines()) == 9 and not re.search(r'[%\r]', text)
