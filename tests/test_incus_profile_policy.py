"""Who writes a profile of an Incus cluster, and what goes into one (phase 4b, D14).

incus_policy.check_profile: only an admin's Caller writes a profile, whatever its keys, as a
change reaches every guest that uses it in every project that takes these profiles. The keys
and devices go by the diff through check_config and check_devices: volatile.* and raw.* are
refused for the admin as well, set or removed, and a key that stays as it is is not asked
about. The helpers of core/incus_profiles.py the writes go by: the confirm a write needs
(guests use the profile, or it lands in another project than asked), the ETag as Incus
sends it, and the state a read back is held against.

MK Dec 2026 (#542)
"""
import pytest

from pegaprox.core import incus_policy as pol
from pegaprox.core import incus_profiles as prf

CID = 'inc4b2po'
ADMIN = pol.Caller(pol.ADMIN, 'root', CID)
USER = pol.Caller(pol.USER, 'ops', CID)
CONFINED = pol.Caller(pol.CONFINED, 'tina', CID, 'tenant-a', frozenset({'tenant-a'}))
PORTAL = pol.Caller(pol.PORTAL, 'pat', CID)
ROOT = {'path': '/', 'pool': 'local', 'type': 'disk'}
NIC = {'name': 'eth0', 'network': 'incusbr0', 'type': 'nic'}


def _p(config=None, devices=None, description=''):
    return {'config': dict(config or {}), 'devices': dict(devices or {}), 'description': description}


def test_an_admin_writes_what_a_guest_of_an_admin_may_have():
    old = _p({'limits.cpu': '1'}, {'root': ROOT})
    new = _p({'limits.cpu': '2', 'security.nesting': 'true', 'cloud-init.user-data': '#cloud-config',
              'user.note': 'x'}, {'root': ROOT, 'eth0': NIC, 'gpu0': {'type': 'gpu'}},
             description='for the build guests')
    assert pol.check_profile(ADMIN, old, new) is None
    # a create is the diff from nothing
    assert pol.check_profile(ADMIN, {}, new) is None


@pytest.mark.parametrize('caller,code', [
    (USER, pol.ADMIN_ONLY), (CONFINED, pol.ADMIN_ONLY), (PORTAL, pol.NO_CALLER), (None, pol.NO_CALLER),
    ('root', pol.NO_CALLER),
])
def test_no_one_but_an_admin_writes_a_profile_not_even_a_harmless_key(caller, code):
    why = pol.check_profile(caller, _p(), _p({'user.note': 'x'}))
    assert why is not None and why.code == code and why.http == 403


@pytest.mark.parametrize('key', ['raw.lxc', 'raw.qemu', 'raw.apparmor', 'raw.idmap', 'volatile.eth0.hwaddr'])
def test_raw_and_volatile_keys_are_refused_for_the_admin_as_well(key):
    why = pol.check_profile(ADMIN, _p(), _p({key: 'x'}))
    assert why is not None and why.code == pol.KEY_REFUSED, why
    # taking one away is a write of it too
    why = pol.check_profile(ADMIN, _p({key: 'x'}), _p())
    assert why is not None and why.code == pol.KEY_REFUSED, why


def test_a_raw_key_that_stays_as_it_is_is_not_asked_about():
    """A profile made with the CLI may hold a raw.lxc: changing another key of it leaves that
    one as it is, and the diff does not ask about it."""
    old = _p({'raw.lxc': 'lxc.apparmor.profile=unconfined', 'limits.cpu': '1'})
    new = _p({'raw.lxc': 'lxc.apparmor.profile=unconfined', 'limits.cpu': '2'})
    assert pol.check_profile(ADMIN, old, new) is None


@pytest.mark.parametrize('new,text', [
    (_p(devices={'bad name': NIC}), 'Invalid device name'),
    (_p(devices={'eth0': {'name': 'eth0'}}), 'has a type'),
    (_p(devices={'eth0': {'type': 'nic', 'mtu': 1500}}), 'object of text fields'),
    (_p({'limits.cpu': 2}), 'is text'),
    (_p({'bad key!': 'x'}), 'Invalid config key'),
    (_p(description='x' * (pol.FIELD_MAX + 1)), 'description'),
    ({'config': [], 'devices': {}, 'description': ''}, 'Invalid config'),
])
def test_what_is_no_profile_is_a_400(new, text):
    why = pol.check_profile(ADMIN, _p(), new)
    assert why is not None and why.http == 400 and why.code == pol.BAD_REQUEST and text in why.message, why


def test_a_profile_has_bounded_sizes():
    many = {f'user.k{i}': 'v' for i in range(pol.PROFILE_KEYS_MAX + 1)}
    why = pol.check_profile(ADMIN, _p(), _p(many))
    assert why is not None and why.http == 400
    devs = {f'd{i}': {'type': 'none'} for i in range(pol.PROFILE_DEVICES_MAX + 1)}
    why = pol.check_profile(ADMIN, _p(), _p(devices=devs))
    assert why is not None and why.http == 400


def test_two_nics_on_one_network_are_refused_for_everyone():
    """Incus starts no guest with two NICs on one managed network (lab, Incus 7.0.2)."""
    new = _p(devices={'eth0': NIC, 'eth1': dict(NIC, name='eth1')})
    why = pol.check_profile(ADMIN, _p(), new)
    assert why is not None and why.code == pol.NIC_TWICE


@pytest.mark.parametrize('name,ok', [
    ('default', True), ('extra-nic', True), ('a.b_c-1', True), ('', False), ('-x', False), ('a/b', False),
    ('a' * 64, False), (None, False), (7, False), ('a?b', False), ('..', False),
])
def test_a_profile_name_goes_into_a_path_as_it_is(name, ok):
    assert pol.valid_profile_name(name) is ok


# -- the helpers of the write path ------------------------------------------------------------

def test_no_confirm_for_an_unused_profile_of_its_own_project():
    assert prf.confirm_refusal('web', 'default', 'default', 0, 'change') is None
    assert prf.confirm_refusal('web', 'tenant-c', 'tenant-c', 0, 'delete') is None


def test_a_used_profile_asks_and_says_the_running_guests_take_it():
    out = prf.confirm_refusal('extra-nic', 'default', 'default', 3, 'change')
    assert out['http_status'] == 409 and out['code'] == prf.CONFIRM
    assert out['confirm'] == {'used_by': 3, 'lands_in': 'default'}
    assert '3 guests use profile extra-nic' in out['error'] and 'running ones at once' in out['error']


def test_a_write_landing_in_default_asks_and_names_default():
    out = prf.confirm_refusal('web', 'tenant-a', 'default', 0, 'make')
    assert out['confirm'] == {'used_by': 0, 'lands_in': 'default'}
    assert 'Project tenant-a has no profiles of its own: this makes profile web of project default' in out['error']
    both = prf.confirm_refusal('web', 'tenant-a', 'default', 1, 'rename', 'www')
    assert both['confirm'] == {'used_by': 1, 'lands_in': 'default'}
    assert '1 guest uses profile web; their profile lists name it www' in both['error']
    assert 'this renames profile web of project default' in both['error']


@pytest.mark.parametrize('raw,hexed', [
    ('"' + 'a' * 64 + '"', 'a' * 64), ('a' * 64, 'a' * 64), ('W/"' + 'B' * 64 + '"', 'b' * 64),
    (' "' + '0' * 64 + '" ', '0' * 64), ('"abc"', None), ('', None), (None, None), ('g' * 64, None),
])
def test_an_etag_is_the_hex_incus_hashes(raw, hexed):
    assert prf.etag_hex(raw) == hexed


def test_the_state_a_read_back_is_held_against():
    """config, description and devices as the ETag covers them; an empty value is none, as
    Incus keeps none, and used_by is no part of it."""
    a = {'config': {'limits.cpu': '2', 'user.x': ''}, 'description': 'd', 'devices': {'eth0': NIC},
         'used_by': ['/1.0/instances/web1']}
    b = {'config': {'limits.cpu': '2'}, 'description': 'd', 'devices': {'eth0': dict(NIC)}, 'used_by': []}
    assert prf.state_of(a) == prf.state_of(b) == ({'limits.cpu': '2'}, 'd', {'eth0': NIC})
    assert prf.state_of(None) == ({}, '', {})
    assert prf.state_of({'config': 'x', 'devices': [], 'description': 3}) == ({}, '', {})
    assert prf.used_count(a) == 1 and prf.used_count(b) == 0 and prf.used_count({'used_by': None}) == 0
