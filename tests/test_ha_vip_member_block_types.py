"""What a member says about the virtual IP in its status answer counts only when its fields
have the types this release sends. The leader reads every member's block when the admin
checks or saves an address (ha_vip.check), on the HA page (ha_vip.status_block) and, as the
holder, for what each member observed next to it (ha_vip._check_observers). One field of
another type, from a member that says what it likes or from a later release that changed a
field under the same version, made all three fail for the whole group: a 500 on every save,
no virtual IP card, and a holder that never read what the other members heard.

Such a block now reads as not said, as a block of another version does: the admin sees
VIP_OLD_RELEASE for that member and may go ahead, the page keeps the card, and the holder
reads the others. A member's real block, and one of an older release that leaves fields
out, are read as before.

On the group of tests/test_ha_members.py with the fake segment of tests/_ha_vip_fake_net.py.

MK Dec 2026
"""
import logging

import pytest

from pegaprox.core import ha, ha_vip
from test_ha_members import IDS, _watch, group  # noqa: F401 - the fixture
from test_ha_vip_api import _codes, _group, _put
from test_ha_vip_manual import VIP, man  # noqa: F401 - the fixture
from _ha_vip_fake_net import mac_of


def _member_answers(man, monkeypatch, who, extra):
    """`who` answers the leader's status call with its real block, `extra` merged in. A
    route that raises answers 500, as in production (the test app would raise it into the
    test instead)."""
    monkeypatch.setitem(man.g.api.app.config, 'PROPAGATE_EXCEPTIONS', False)
    real = ha_vip.peer_block

    def block():
        out = real()
        if man.g.name() == who and extra:
            out = dict(out, **extra)
        return out
    monkeypatch.setattr(ha_vip, 'peer_block', block)


def _row(status, n):
    return next(m for m in status['members'] if m['instance_id'] == IDS[n])


REAL = pytest.param({}, id='real-block')
OTHER_TYPES = [
    pytest.param({'vips': 5}, id='held-addresses-not-a-list'),
    pytest.param({'gateways': 7}, id='gateways-not-a-list'),
    pytest.param({'cert_names': [1]}, id='certificate-name-not-text'),
    pytest.param({'nets': [{'iface': 'ens18', 'mac': '52:54:00:aa:00:11', 'up': True, 'v4': 5}]},
                 id='subnets-not-a-list'),
]


@pytest.mark.parametrize('extra', [REAL] + OTHER_TYPES)
def test_a_member_block_of_other_types_leaves_the_admin_a_decision_on_the_address(man, seed, monkeypatch, extra):
    """The dry run and the save with the password answer with a decision, never 500. The
    member whose block is of other types is one that has not said, which the admin may
    accept; with its real block it is read."""
    _group(man, seed)
    _member_answers(man, monkeypatch, 'b', extra)
    _watch(man.g, 'a')
    dry = _put(man, {'enabled': True, 'v4': VIP, 'dry_run': True}, password=False)
    r = _put(man, {'enabled': True, 'v4': VIP, 'accept_warnings': [{'code': c, 'member': IDS['b']}
                                                                   for c in ('VIP_NOT_EVERYWHERE', 'VIP_OLD_RELEASE')]})
    assert dry.status_code != 500 and r.status_code != 500, (
        f"dry run {dry.status_code}, save {r.status_code}: one member's status answer made the leader's "
        'virtual IP route fail')
    assert dry.status_code == 200, dry.data
    not_said = ('VIP_OLD_RELEASE', 'warn', IDS['b']) in _codes(dry)
    assert not_said is bool(extra), _codes(dry)
    assert r.status_code == 200 and man.g.file('a').get('vip', {}).get('v4') == VIP, r.data


@pytest.mark.parametrize('extra', [REAL, OTHER_TYPES[0], OTHER_TYPES[2]])
def test_a_member_block_of_other_types_leaves_the_virtual_ip_on_the_ha_page(man, seed, monkeypatch, extra):
    """The leader holds the address: its HA page shows it, and the member with a block of
    other types as not reported."""
    man.form(seed)
    _member_answers(man, monkeypatch, 'b', extra)
    _watch(man.g, 'a')
    with man.g.at('a'):
        r = man.admin.get('/api/ha/status')
    assert r.status_code == 200, r.data
    vip = r.get_json()['vip']
    assert vip is not None, "the leader holds the virtual IP and its HA page shows none after one member's answer"
    assert vip['state'] == 'held'
    assert _row(vip, 'b')['reported'] is not bool(extra)


@pytest.mark.parametrize('odd', [pytest.param(None, id='real-block'),
                                 pytest.param(['x'], id='observed-not-a-dict')])
def test_one_member_block_of_other_types_leaves_the_holder_reading_the_others(man, seed, monkeypatch, caplog, odd):
    """A member that hears a host that is no member answer next to the holder makes the
    holder ask the link at once (a VM resumed after its lease). The member the holder reads
    first sends 'observed' of another type: the holder still reads the one after it, and
    its tick does not fail on every pass."""
    man.form(seed, standbys='bc')
    with man.g.at('a'):
        order = list(ha_vip.runtime().seen)
    assert set(order) == {IDS['b'], IDS['c']}
    first = 'b' if order[0] == IDS['b'] else 'c'
    honest = 'c' if first == 'b' else 'b'
    _member_answers(man, monkeypatch, first, {'observed': odd} if odd is not None else {})
    stranger = '02:00:00:00:00:99'
    sent = ha_vip.peer_block

    def answer():
        out = sent()
        if man.g.name() == honest:
            out = dict(out, observed={'v4': [mac_of('a'), stranger]}, observed_at={'v4': '2026-12-14T10:00:00+00:00'},
                       observed_addr={'v4': VIP})
        return out
    monkeypatch.setattr(ha_vip, 'peer_block', answer)
    _watch(man.g, 'a')
    caplog.set_level(logging.WARNING)
    man.run(1)
    with man.g.at('a'):
        core = ha_vip.runtime().cores['v4']
    heard = [r.getMessage() for r in caplog.records if 'next to this instance' in r.getMessage()]
    failed = [r.getMessage() for r in caplog.records if r.getMessage().startswith('[HA] virtual IP: ')]
    assert heard or core.suspect is not None, (
        f'the holder never read what {honest} observed ({stranger} next to it); its tick failed '
        f'{len(failed)} times in one second instead: {failed[:1]}')
    assert not failed, failed


OTHER_FIELDS = [
    pytest.param({'families': {'v4': 'ens18'}}, id='family-not-a-dict'),
    pytest.param({'families': {'v4': {'iface': {'name': 'ens18'}}}}, id='family-interface-not-text'),
    pytest.param({'privileges': ['net_admin', 'net_raw']}, id='privileges-not-a-dict'),
    pytest.param({'observed_at': ['2026-12-14T10:00:00+00:00']}, id='observed-at-not-a-dict'),
    pytest.param({'observed_addr': VIP}, id='observed-address-not-a-dict'),
    pytest.param({'nets': {'ens18': {}}}, id='interfaces-not-a-list'),
    pytest.param({'nets': ['ens18']}, id='interface-not-a-dict'),
    pytest.param({'nets': [{'iface': 5, 'up': True, 'v4': ['192.0.2.10/24']}]}, id='interface-name-not-text'),
    pytest.param({'vips': [[VIP]]}, id='held-address-not-text'),
]


@pytest.mark.parametrize('odd', OTHER_FIELDS)
def test_a_member_block_with_any_field_of_another_type_reads_as_not_said(man, seed, odd):
    """Whichever field it is: the HA page shows the member as not reported, and the
    checklist of automatic failover names it as one that has not said."""
    man.form(seed)
    with man.g.at('b'):
        block = dict(ha_vip.peer_block(), **odd)
    with man.g.at('a'):
        ha_vip.note_seen(IDS['b'], block)
        st = ha._load()
        status = ha_vip.status_block(st)
        checklist = ha_vip.group_findings(st)
    assert _row(status, 'b')['reported'] is False, f'a block with {sorted(odd)} of another type was read as said'
    assert any(f['code'] == 'VIP_OLD_RELEASE' and f['member'] == IDS['b'] for f in checklist), checklist


@pytest.mark.parametrize('left_out', [pytest.param((), id='real-block'),
                                      pytest.param(('gateways', 'gateways_ok', 'vips', 'observed', 'observed_at',
                                                    'observed_addr', 'cert_names'), id='older-release'),
                                      pytest.param(('families', 'privileges', 'nets'), id='bare')])
def test_a_member_block_that_leaves_fields_out_is_still_read(man, seed, left_out):
    """A field a release does not send reads as not said by the readers themselves: the
    block counts, as before."""
    man.form(seed)
    with man.g.at('b'):
        block = {k: v for k, v in ha_vip.peer_block().items() if k not in left_out}
    with man.g.at('a'):
        ha_vip.note_seen(IDS['b'], block)
        st = ha._load()
        status = ha_vip.status_block(st)
        checklist = ha_vip.group_findings(st)
    assert _row(status, 'b')['reported'] is True
    assert not any(f['code'] == 'VIP_OLD_RELEASE' and f['member'] == IDS['b'] for f in checklist), checklist
