"""The colour of a tag in the cluster's tag list comes only from the guests the caller may see.

GET /api/clusters/<id>/tags counts a tag only on guests the caller holds vm.view on, and
looked its colour up in a map filled from the stored tags of every guest of the cluster.
An account held to its own guest put a guessed tag name on it and read back the colour a
hidden guest stores for that name, and so learnt that some guest it may not see carries
the tag. The colours are learnt from the guests in view now; a name whose only colour sits
on a hidden guest gets the default colour. MK Jan 2027
"""
from pegaprox.api.search import TAG_COLORS, save_vm_tags

SECRET = '#123456'


def _cluster(api, seed):
    m = api.make_fake_manager(cluster_id='cluster_1', get_vm_resources=[
        {'vmid': 100, 'name': 'mine', 'node': 'n1', 'type': 'qemu', 'status': 'running', 'tags': ''},
        {'vmid': 200, 'name': 'theirs', 'node': 'n1', 'type': 'qemu', 'status': 'running', 'tags': ''}])
    m.is_connected = True
    m.config.name = 'shared'
    api.set_manager('cluster_1', m)
    # the guessed name on the caller's own guest, the same name with its colour on a hidden one
    save_vm_tags({'cluster_1': {'100': [{'name': 'payroll'}],
                                '200': [{'name': 'payroll', 'color': SECRET}, {'name': 'hidden-only'}]}})


def _listed(client):
    r = client.get('/api/clusters/cluster_1/tags')
    assert r.status_code == 200, r.get_data(as_text=True)
    return {t['name']: (t['color'], t['count']) for t in r.get_json()}


def test_a_confined_caller_gets_no_colour_of_a_hidden_guest(api, seed):
    _cluster(api, seed)
    seed.tenant('globex', clusters=[])
    seed.vm_acl('cluster_1', 100, ['mallory'])
    mallory = api.as_user(seed.user('mallory', role='user', tenant_id='globex'))
    assert mallory.get('/api/clusters/cluster_1/vms/200/tags').status_code == 403

    listed = _listed(mallory)

    assert listed == {'payroll': (TAG_COLORS[hash('payroll') % len(TAG_COLORS)], 1)}, \
        "the colour of the hidden guest's tag came back"


def test_an_admin_still_gets_every_stored_colour(api, seed):
    _cluster(api, seed)
    listed = _listed(api.as_user(seed.user('root', role='admin')))
    assert listed['payroll'] == (SECRET, 2) and listed['hidden-only'][1] == 1
