"""The ISO download by URL names its source in the audit trail without the URL's query.

The node needs the URL as typed and still gets it. The audit line, read with cluster.view,
kept the query and left it to redact_url, which knows a credential only by the name of its
parameter (?pass= was none it knew, nor ?k=), stops reading at a blank, a quote or an angle
bracket, and matches no upper-case scheme; what was past that stood in the line as typed.
The line leaves the query and the fragment out now, whatever they are called, and a row
stored with them is handed out without them. The task log of the download blanks the
values it knows by name.
"""
import ipaddress
import json

import pytest

import pegaprox.utils.url_security as url_security
from pegaprox.utils.audit import masked_details

from test_iso_download_audit_names_no_login import CID, _fake_cluster

SECRET = 'm1rror-Kx9vT2mLq8'
HOST = '93.184.216.34'


def _trail(api, seed):
    """What a viewer reads of the download rows: the cluster trail, the timeline and both raw."""
    viewer = api.as_user(seed.user('vera', role='viewer'))
    r = viewer.get(f'/api/clusters/{CID}/audit?limit=50')
    assert r.status_code == 200, r.get_data(as_text=True)
    rows = [e['details'] for e in r.get_json() if e['action'] == 'storage.download']
    t = viewer.get(f'/api/timeline?cluster={CID}&kinds=audit')
    assert t.status_code == 200, t.get_data(as_text=True)
    return rows, r.get_data(as_text=True) + t.get_data(as_text=True)


@pytest.mark.parametrize('path', [
    f'/isos/debian.iso?user=acme&pass={SECRET}',
    f'/isos/debian.iso?k={SECRET}',
    f'/isos/debian.iso?jwt={SECRET}&session={SECRET}',
    f'/projects/42/Windows Server 2022.iso?private_token={SECRET}',
    f"/projects/42/admin's/W.iso?private_token={SECRET}",
    f'/isos/w.iso?name=Windows Server&X-Amz-Signature={SECRET}',
    f'/isos/debian.iso#{SECRET}',
])
def test_no_part_of_the_query_reaches_the_trail(api, seed, monkeypatch, path):
    monkeypatch.setattr(url_security, '_resolve_all', lambda h: [ipaddress.ip_address(HOST)])
    sess = _fake_cluster(api)
    writer = api.as_user(seed.user('opsuser', role='user'))
    r = writer.post(f'/api/clusters/{CID}/datastores/local/download-url',
                    json={'url': f'http://mirror.example{path}', 'filename': 'debian.iso', 'node': 'pve1'})
    assert r.status_code == 200, r.get_data(as_text=True)
    # the node gets it as typed
    assert sess.post.call_args.kwargs['data']['url'] == f'http://{HOST}{path}'

    rows, text = _trail(api, seed)

    assert len(rows) == 1 and rows[0].startswith(f'Started download: debian.iso from http://{HOST}/'), rows
    assert SECRET not in text
    assert '?' not in rows[0] and '#' not in rows[0], rows


@pytest.mark.parametrize('stored', [
    f'Started download: d.iso from http://{HOST}/images/[REDACTED]?user=acme&pass={SECRET} [lab]',
    f'Started download: d.iso from http://{HOST}:8080/projects/[REDACTED] Server 2022.iso?private_token={SECRET} [lab]',
    f"Started download: d.iso from http://{HOST}:8080/projects/[REDACTED]'s/W.iso?private_token={SECRET} [lab]",
    f'Started download: d.iso from HTTP://{HOST}/p/42/W.iso?private_token={SECRET} [lab]',
    f'Started download: d.iso from http://{HOST}/w.iso?name=Windows Server&sig={SECRET} (via standby b) [lab]',
])
def test_a_row_stored_with_its_query_is_handed_out_without_it(api, seed, stored):
    _fake_cluster(api)
    seed.db.add_audit_entry('opsuser', 'storage.download', stored, '10.0.0.7', 'lab', cluster_id=CID)

    rows, text = _trail(api, seed)

    assert SECRET not in text
    (row,) = rows
    assert row.endswith(' [lab]') and row.startswith('Started download: d.iso from '), row
    assert masked_details(stored, 'lab') == row
    # the table keeps the row as it was signed
    assert [r['details'] for r in seed.db.conn.execute(
        "SELECT details FROM audit_log WHERE action = 'storage.download'")] == [stored]


def test_a_row_without_a_query_stays_as_it_is():
    for row in (f'Started download: d.iso from http://{HOST}/isos/[REDACTED] [lab]',
                f'Started download: d.iso from http://{HOST}/isos/[REDACTED] (via site b) [lab]',
                'Started download: d.iso? from nowhere [lab]'):
        assert masked_details(row, 'lab') == row


def test_the_task_log_blanks_a_password_it_knows_by_name(api, seed):
    m = api.make_fake_manager(CID)
    m.cluster_type = 'proxmox'
    m.get_node_task_log.return_value = [
        f'downloading http://{HOST}/isos/debian.iso?user=acme&pass={SECRET} to /var/lib/vz/debian.iso']
    api.set_manager(CID, m)
    admin = api.as_user(seed.user('root', role='admin'))

    r = admin.get(f'/api/clusters/{CID}/nodes/pve1/tasks/UPID:pve1:00001:0002:6789ABCD:download::root@pam:/log')

    assert r.status_code == 200, r.get_data(as_text=True)
    body = json.dumps(r.get_json())
    assert SECRET not in body and 'pass=[REDACTED]' in body and 'user=acme' in body
