"""The notes of a bulk migration run name no other guest and no node figures.

The preflight has a short wording for a confined caller: no guest besides theirs, no memory
or CPU figures of a node. _start_bulk_run ran it as the account that started the run and kept
that account's wording as the note of every guest it skipped. A run's rows go to every
account that may see their guest (_bulk_view), so a customer confined to two guests read, in
the notes of a run an administrator started over them, the VMID of another tenant's guest in
an HA rule and the memory of a node they may not see. The notes are worded for a confined
reader now; the verdicts are the same, and the dry run keeps the full wording for its caller.

On the Proxmox VE fake of tests/test_migration_preflight.py. MK Jan 2027
"""
import re

import test_migration_preflight as mp
from test_migration_preflight import _fresh  # noqa: F401 - the autouse fixture by name

CID = mp.CID
BM = mp.BM
OTHER = re.compile(r'(?<![0-9])555(?![0-9])')


def _cluster(api, seed):
    seed.tenant('acme', clusters=[CID])
    seed.vm_acl(CID, 100, users=['portal'])
    seed.vm_acl(CID, 101, users=['portal'])
    # 100 is kept apart from 555, another tenant's guest on pve2; 101 does not fit pve2; 102 moves
    return mp._Pve(api, guests=[mp._guest(100), mp._guest(101, mem_gb=200), mp._guest(102),
                                mp._guest(555, node='pve2')],
                   configs={v: mp.CFG for v in (100, 101, 102, 555)},
                   ha_resources=[{'sid': f'vm:{v}', 'state': 'started'} for v in (100, 555)],
                   ha_rules=[{'rule': 'apart', 'type': 'resource-affinity', 'affinity': 'negative',
                              'resources': 'vm:100,vm:555'}])


def test_a_confined_reader_of_the_run_reads_no_other_guest_and_no_node_figures(api, seed):
    m = _cluster(api, seed)
    admin = api.as_user(seed.user('root', role='admin'))
    r = admin.post(BM, json={'vms': [100, 101, 102], 'target': 'pve2', 'mode': 'all'})
    assert r.status_code == 202, r.get_data(as_text=True)
    run_id = r.get_json()['run']['id']
    mp._wait_started(m, [102])
    portal = api.as_user(seed.user('portal', role='user', tenant_id='acme'))
    r = portal.get(f'/api/bulk-migrations/{run_id}')
    assert r.status_code == 200, r.get_data(as_text=True)
    notes = {x['vmid']: x['note'] for x in r.get_json()['run']['rows']}
    assert set(notes) == {100, 101}, notes
    assert notes[100].startswith('HA rule apart keeps it apart from other guests that are on pve2'), notes
    assert notes[101] == 'pve2 runs out of memory with it (counting the guests before it in this set)', notes
    text = r.get_data(as_text=True) + portal.get('/api/bulk-migrations').get_data(as_text=True)
    assert not OTHER.search(text.replace(run_id, '')) and 'GB of' not in text


def test_the_verdicts_are_the_same_and_the_dry_run_keeps_the_full_wording(api, seed):
    m = _cluster(api, seed)
    admin = api.as_user(seed.user('root', role='admin'))
    dry = admin.post(BM, json={'vms': [100, 101, 102], 'target': 'pve2', 'mode': 'all', 'dry_run': True})
    rows = mp._rows(dry.get_json()['preflight'])
    assert 'vm:555' in ' '.join(x['text'] for x in rows[100]['reasons'])
    assert 'GB of 64.0 GB' in ' '.join(x['text'] for x in rows[101]['reasons'])
    r = admin.post(BM, json={'vms': [100, 101, 102], 'target': 'pve2', 'mode': 'all'})
    states = {x['vmid']: x['state'] for x in r.get_json()['run']['rows']}
    assert states[100] == states[101] == 'skipped' and states[102] != 'skipped', states
    mp._wait_started(m, [102])
