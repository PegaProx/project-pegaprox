"""What holds the parts of Incus phase 4a together (#542): the federation relays no storage move
of an Incus cluster that is new in 4a and keeps Move Disk as Proxmox VE has it, and the guide
finds its headings and names the codes the 4a routes answer.

MK Dec 2026
"""
import os
import re

import pytest

from pegaprox.core import federation_relay as relay

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VOLUME_MOVE = '/api/clusters/<cluster_id>/incus/storage-pools/<pool>/volumes/<volume>/move'
MOVE_DISK = '/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/disks/<disk_id>/move'


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _rules(app):
    return {r.rule: r for r in app.url_map.iter_rules()}


def test_the_volume_move_starts_where_the_cluster_is_held_and_move_disk_crosses_as_before(_integration_app):
    rules = _rules(_integration_app)
    assert relay.rule_verdict(_integration_app, 'POST', rules[VOLUME_MOVE]) == 'move'
    assert relay.REASONS['move']
    # the route of Proxmox VE's Move Disk took an Incus arm; what crosses stays as it was
    assert relay.rule_verdict(_integration_app, 'POST', rules[MOVE_DISK]) is None
    # the moves to other clusters are no cluster routes: never relayed
    for rule in ('/api/xhm/plan', '/api/xhm/migrate', '/api/xhm/migrations/<mid>/cancel'):
        assert relay.rule_verdict(_integration_app, 'GET' if rule.endswith('plan') else 'POST', rules[rule]) == 'scope'


def _anchor(heading):
    return re.sub(r'[^a-z0-9 -]', '', heading.lower()).replace(' ', '-')


def _headings(text):
    plain = re.sub(r'^```.*?^```', '', text, flags=re.S | re.M)
    return {_anchor(h) for h in re.findall(r'^#+ (.+)$', plain, re.M)}


def test_the_links_of_the_guide_and_of_the_security_notes_find_their_headings():
    guide, security = _read('docs', 'incus.md'), _read('docs', 'SECURITY.md')
    names = _headings(guide)
    inside = set(re.findall(r'\]\(#([^)]+)\)', guide))
    from_security = set(re.findall(r'\]\(incus\.md#([^)]+)\)', security))
    assert {'moving-a-guest-to-another-cluster-hypervisor-migration', 'move-disk-of-an-incus-guest',
            'through-the-pegaprox-host'} <= inside | from_security
    assert not (inside | from_security) - names, sorted((inside | from_security) - names)
    # counterproof: a heading that is gone is seen
    assert 'moving-a-disk' not in names


@pytest.mark.parametrize('code', ['XHM_SOURCE_BUSY', 'XHM_NO_CANCEL', 'XHM_ENDED', 'XHM_SAME_CLUSTER',
                                  'INCUS_ADMIN_ONLY', 'XHM_INCUS_TOO_OLD', 'XHM_DISKS_REFUSED',
                                  'XHM_FIRMWARE_REFUSED', 'XHM_PRIVILEGED_REFUSED', 'INCUS_MOVE_KEEPS_NO_COPY',
                                  'INCUS_HAS_BACKUPS', 'INCUS_XHM_BACKUP', 'INCUS_VOLUME_IN_USE',
                                  'INCUS_VOLUME_EXISTS', 'INCUS_SPOOL_UNCHECKED', 'XHM_MOVE_UNKNOWN'])
def test_the_guide_names_each_code_a_4a_route_answers(code):
    # as itself or after its status, in code quotes (a line may break inside them)
    assert re.search(r'`(?:[0-9]{3}\s+)?' + code + '`', _read('docs', 'incus.md')), code
