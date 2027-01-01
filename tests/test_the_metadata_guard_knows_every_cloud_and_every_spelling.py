"""The SSRF guard refuses the metadata services of every cloud it lists, in every spelling.

Where a caller allows private targets (an image mirror, a registry on the LAN), the guard's
only metadata test was str(ip) looked up in a list whose one IPv4 entry was
169.254.169.254. A custom template image at 100.100.100.200 (Alibaba Cloud), 169.254.0.23
(Tencent Cloud) or [::ffff:169.254.169.254] was stored, and the deploy had the node fetch its
cloud role's keys and import them as the disk of the requester's VM.

The listed addresses are refused now in every mode, as they stand and inside an IPv6
transition address, with a zone id or without; a caller that fetches a user-supplied URL
(allow_loopback=False: the template image, its redirects, an OCI pull) gets all of
link-local refused as well. Admin-set targets on a direct link keep working. MK Jan 2027
"""
import ipaddress
import socket

import pytest

from pegaprox.utils import url_security
from pegaprox.utils.url_security import SsrfError, is_safe_outbound_url, resolve_and_pin_url

USER_URL = {'allowed_schemes': ('https', 'http'), 'allow_private': True, 'allow_loopback': False}
ADMIN_URL = {'allowed_schemes': ('https', 'http'), 'allow_private': True}


def _resolver(mapping):
    def go(host):
        if host in mapping:
            return [ipaddress.ip_address(a) for a in mapping[host]]
        raise socket.gaierror(host)
    return go


REFUSED = ['100.100.100.200', '169.254.0.23', '169.254.42.42', '169.254.170.2', '168.63.129.16',
           '192.0.0.192', '[::ffff:169.254.169.254]', '[::ffff:a9fe:a9fe]', '[::ffff:100.100.100.200]',
           '[2002:a9fe:a9fe::1]', '[64:ff9b::a9fe:a9fe]', '[64:ff9b:1:a9fe:a9:fe00:808:808]',
           '[::169.254.169.254]', '[fd00:ec2::254%25eth0]', '[fd20:ce::254]', '[fd00:42::42]',
           '[fd00:c1::a9fe:a9fe]']


@pytest.mark.parametrize('host', REFUSED + ['169.254.10.10', '[fe80::a9fe:a9fe]'])
def test_a_user_supplied_url_reaches_no_metadata_service(host):
    ok, why = is_safe_outbound_url(f'http://{host}/latest/meta-data/', **USER_URL)
    assert not ok, why
    assert 'metadata' in why


@pytest.mark.parametrize('host', REFUSED)
def test_an_admin_set_url_reaches_no_listed_metadata_service(host):
    ok, why = is_safe_outbound_url(f'https://{host}/', **ADMIN_URL)
    assert not ok, why


@pytest.mark.parametrize('host', ['169.254.10.10', '[fe80::1]'])
def test_an_admin_set_url_on_a_direct_link_still_works(host):
    ok, why = is_safe_outbound_url(f'https://{host}/', **ADMIN_URL)
    assert ok, why


@pytest.mark.parametrize('host', ['10.0.0.5', '[::ffff:10.0.0.5]', '[fd00::5]', '100.64.0.5', '192.168.1.20'])
def test_a_mirror_on_the_lan_still_works(host):
    ok, why = is_safe_outbound_url(f'http://{host}/images/debian.qcow2', **USER_URL)
    assert ok, why


@pytest.mark.parametrize('answer', [['100.100.100.200'], ['::ffff:169.254.169.254'], ['169.254.0.23']])
def test_a_name_that_resolves_to_one_is_refused_and_not_pinned(monkeypatch, answer):
    monkeypatch.setattr(url_security, '_resolve_all', _resolver({'mirror.example.org': answer}))
    ok, why = is_safe_outbound_url('http://mirror.example.org/x.qcow2', **USER_URL)
    assert not ok and 'metadata' in why, why
    with pytest.raises(SsrfError):
        resolve_and_pin_url('http://mirror.example.org/x.qcow2', **USER_URL)


def test_the_pin_skips_a_metadata_answer_of_the_second_lookup(monkeypatch):
    answers = iter([['10.0.0.5'], ['100.100.100.200', '10.0.0.5']])
    monkeypatch.setattr(url_security, '_resolve_all',
                        lambda host: [ipaddress.ip_address(a) for a in next(answers)])
    assert resolve_and_pin_url('http://mirror.example.org/x.qcow2', **USER_URL) == 'http://10.0.0.5/x.qcow2'


@pytest.mark.parametrize('url', ['http://100.100.100.200/latest/meta-data/ram/security-credentials/pve-node',
                                 'http://169.254.0.23/latest/meta-data/cam/security-credentials/pve-node',
                                 'http://[::ffff:169.254.169.254]/latest/meta-data/iam/'])
def test_a_custom_image_of_a_metadata_url_is_not_stored(api, seed, url):
    seed.tenant('acme', ['c1'])
    from pegaprox.utils import rbac
    assert rbac.save_custom_roles({'global': {}, 'tenants': {'acme': {'builder': {
        'name': 'builder', 'permissions': ['vm.create', 'vm.view', 'cluster.view']}}}})
    rbac.invalidate_roles_cache()
    try:
        bob = api.as_user(seed.user('bob', role='builder', tenant_id='acme'))
        r = bob.post('/api/templates/custom', json={'name': 'debian-13', 'image_url': url})
        assert r.status_code == 400 and 'SSRF' in r.get_json()['error'], r.get_data(as_text=True)
    finally:
        rbac.invalidate_roles_cache()
