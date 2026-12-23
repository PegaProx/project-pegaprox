"""Easy Setup's multipath.conf groups paths by priority (api/datacenter.py).

With detect_prio, which multipath-tools enables by default, group_by_prio puts an ALUA array's
optimized paths in the first group and gives a symmetric array one group of every path. The
former failover left all but one path idle on every array without a device entry of its own.
Only new Easy Setup runs write it; a vendor's device entry keeps its own policy.
"""
import re

import pytest

from pegaprox.api import datacenter as dc


def _defaults(conf):
    return conf.split('defaults {', 1)[1].split('}', 1)[0]


@pytest.mark.parametrize('vendor', ['default', 'netapp', 'pure'])
def test_the_defaults_group_by_priority(vendor):
    conf = dc.generate_multipath_conf(vendor, 'service-time')
    assert re.search(r'^\s*path_grouping_policy group_by_prio$', _defaults(conf), re.M)
    assert 'failover' not in _defaults(conf)


def test_a_vendor_entry_keeps_its_own_policy():
    conf = dc.generate_multipath_conf('netapp', 'service-time')
    assert conf.count('path_grouping_policy') >= 2
