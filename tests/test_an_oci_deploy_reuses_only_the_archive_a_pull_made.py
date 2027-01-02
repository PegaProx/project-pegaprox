"""An OCI deploy takes an archive again only when one of its pulls made it (api/oci_catalog.py).

The name of the archive follows from the image reference alone, and download-url lets an
account with storage.download and no right on any guest land a file under any name. A
file put there ahead of the first pull was taken for the image, and the container was
created from it with the environment of whoever deployed.

PVE is the fake of test_oci_catalog.py: the content listing shows size and ctime the way
pve-storage does for a file on a directory storage.

MK Jan 2027
"""
import re

import pytest

import pegaprox.api.oci_catalog as oci
from test_oci_catalog import (FakePve, NGINX_ARCHIVE, REF, _deploy, _job, _jobs_inline,  # noqa: F401
                              _pve_archive, _refused, admin)


def _pulls(pve):
    return [data for path, data in pve.posts if path.endswith('/oci-registry-pull')]


def test_a_file_of_the_archive_name_no_pull_made_is_not_taken_for_the_image(api, admin):
    planted = f'local:vztmpl/{NGINX_ARCHIVE}.tar'
    pve = FakePve(on_storage=[planted])
    pve.manager(api)
    job = _job(_deploy(admin, env=['API_KEY=s3cr3t']))
    assert job['status'] == 'completed', job['error']
    assert job['reused'] is False, 'the deploy took a file no pull made'
    (pull,) = _pulls(pve)
    # PVE overwrites nothing: the image lands next to that file under a name of its own
    assert pull['reference'] == REF
    assert re.fullmatch(re.escape(NGINX_ARCHIVE) + '_[0-9a-f]{8}', pull['filename'])
    create = pve.posts[-1][1]
    assert create['ostemplate'] == _pve_archive('local', pull['filename']) != planted
    assert create['env'] == 'API_KEY=s3cr3t'
    # the planted file is still there, nobody deleted it
    assert planted in [v['volid'] for v in pve.content['local']]

    # from here on the file the pull made is the archive of the reference
    del pve.posts[:]
    again = _job(_deploy(admin, hostname='second'))
    assert again['status'] == 'completed' and again['reused'] is True, again['error']
    assert not _pulls(pve) and pve.posts[-1][1]['ostemplate'] == create['ostemplate']


def test_a_pulled_archive_another_file_took_the_place_of_is_pulled_again(api, admin):
    """With storage.delete as well, the pulled archive can be deleted and a file of the
    same name and size put in its place. No pull made that one."""
    pve = FakePve()
    pve.manager(api)
    assert _job(_deploy(admin))['status'] == 'completed'
    (pulled,) = pve.content['local']
    del pve.content['local'][:]
    pve.put(pulled['volid'], size=pulled['size'])
    del pve.posts[:]
    job = _job(_deploy(admin, hostname='second'))
    assert job['status'] == 'completed', job['error']
    assert job['reused'] is False
    (pull,) = _pulls(pve)
    assert pve.posts[-1][1]['ostemplate'] == _pve_archive('local', pull['filename']) != pulled['volid']


def test_a_deleted_archive_is_pulled_again_under_its_own_name(api, admin):
    """What the page tells: delete the archive from the storage for a newer build."""
    pve = FakePve()
    pve.manager(api)
    assert _job(_deploy(admin))['status'] == 'completed'
    del pve.content['local'][:]
    del pve.posts[:]
    job = _job(_deploy(admin, hostname='second'))
    assert job['status'] == 'completed' and job['reused'] is False, job['error']
    assert _pulls(pve) == [{'reference': REF, 'filename': NGINX_ARCHIVE}]
    del pve.posts[:]
    assert _job(_deploy(admin, hostname='third'))['reused'] is True
    assert not _pulls(pve)


@pytest.mark.parametrize('field', ['size', 'ctime'])
def test_a_file_listed_without_size_or_ctime_is_never_the_pulled_one(api, admin, field):
    pve = FakePve()
    pve.manager(api)
    plain_put = pve.put

    def put(volid, size=7340032):
        plain_put(volid, size=size)
        del pve.content['local'][-1][field]
    pve.put = put
    assert _job(_deploy(admin))['status'] == 'completed'
    job = _job(_deploy(admin, hostname='second'))
    assert job['status'] == 'completed' and job['reused'] is False, job['error']
    assert len(_pulls(pve)) == 2


def test_a_pull_whose_file_could_not_be_listed_still_gets_its_container(api, admin):
    """The note is for the deploys that follow; the one that pulled has its archive anyway."""
    pve = FakePve()
    m = pve.manager(api)
    listings = []

    def get(url, params=None, **kw):
        if url.endswith('/content'):
            listings.append(url)
            if len(listings) == 2:
                return _refused('storage is not online', status=500)
        return pve.get(url, params=params, **kw)
    m._api_get.side_effect = get
    job = _job(_deploy(admin))
    assert job['status'] == 'completed', job['error']
    assert pve.posts[-1][1]['ostemplate'] == f'local:vztmpl/{NGINX_ARCHIVE}.tar'
    # nothing says a pull made this file, so the next deploy pulls next to it
    again = _job(_deploy(admin, hostname='second'))
    assert again['status'] == 'completed' and again['reused'] is False, again['error']
    assert len(_pulls(pve)) == 2


@pytest.mark.parametrize('shared,reused', [(1, True), (0, False)])
def test_another_node_takes_the_pulled_archive_from_a_shared_storage_only(api, admin, shared, reused):
    """A shared storage is one for every node. Any other is each node's own, and what pve1
    pulled says nothing about a file of that name on pve2."""
    pve = FakePve()
    pve.storages[0]['shared'] = shared
    pve.manager(api)
    assert _job(_deploy(admin))['status'] == 'completed'
    job = _job(_deploy(admin, node='pve2', hostname='second'))
    assert job['status'] == 'completed', job['error']
    assert job['reused'] is reused
    assert len(_pulls(pve)) == (1 if reused else 2)


def test_the_note_of_a_pull_is_kept_in_the_synced_table_per_cluster(api, admin):
    pve = FakePve()
    pve.manager(api)
    assert _job(_deploy(admin))['status'] == 'completed'
    (pulled,) = pve.content['local']
    where = ('cluster_1', 'pve1', pulled['volid'])
    assert oci._pulled(where) == {k: pulled[k] for k in ('volid', 'size', 'ctime')}
    assert oci._pulled(('cluster_2',) + where[1:]) == {}
    from pegaprox.core import ha
    assert 'pegaprox_kv' in ha.SYNC_TABLES


def test_a_reference_leaves_room_for_the_longer_name():
    body = {'node': 'pve1', 'storage': 'local', 'rootfs_storage': 'local-lvm'}
    longest = None
    for n in range(180, 256):
        spec, problem = oci.parse_deploy(dict(body, reference='a' * n + ':1'))
        if problem:
            assert 'too long' in problem
            break
        longest = spec
    assert longest and len(longest['ostemplate']) + 9 == 255
