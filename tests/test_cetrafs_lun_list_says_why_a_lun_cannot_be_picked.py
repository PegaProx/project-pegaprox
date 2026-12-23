"""What the LUN list of the guided cetrafs add says of each LUN (core/cetrafs.py lun_list): its
state (cetrafs, empty, blocked), the stable path PegaProx picks, max_writers, and every reason
and warning, from the answers of the nodes, the storages of the cluster, the datastores PegaProx
keeps, the OCFS2 domains and other clusters; sorted cetrafs, empty, blocked, the largest first.

node_text() writes a LUN read answer as LUNS_SCRIPT prints it, LUN by LUN; the route tests take it.

MK Dec 2026
"""
import itertools

import pytest

from pegaprox.core import cetrafs

GIB = 1024 ** 3
LAB = '36589cfc000000380d72d5fec9e217399'
OTHER = '36001405aa11bb22cc33dd44ee55ff66'
BIG = '36001405bbbbbbbbbbbbbbbbbbbbbbbb'
UUID = '42a939d3-7a86-4e3f-aad4-03e8130999b7'
IQN = 'iqn.2005-10.org.freenas.ctl:cetra'


def path_of(wwid):
    return f'/dev/disk/by-id/wwn-0x{wwid[1:]}'


def node_text(luns=(), confs=(), tool=True, pvs=(), cut=False, mounted=()):
    """A LUN read answer. Each LUN: {wwid, size, paths (the SCSI disks), map (dm-N: the paths are
    its slaves), links (by-id names; default the wwn link), state of the paths, blkid, cid
    ({KEY: value} the tool prints), parts, holders, target, stray (a disk of the WWID outside the
    map), down (the paths' state is not running)}."""
    minor = itertools.count(16, 16)
    lines, sigs = [], ['tool yes' if tool else 'tool no']
    for x in luns:
        w, size, paths = x['wwid'], x.get('size', 4 * GIB), list(x.get('paths', ['sdo']))
        dm = x.get('map')
        if dm:
            lines += [f'link dm-uuid-mpath-{w} ../../{dm}', f'map {dm} {w} 252:{dm[3:]} {size // 512} {w}']
            lines += [f'slave {dm} {p}' for p in paths]
        for p in paths + list(x.get('stray', ())):
            dev = f'8:{next(minor)}'
            state = 'transport-offline' if x.get('down') else 'running'
            lines += [f'disk {p} {dev} {x.get("sizes", {}).get(p, size) // 512} {state} -', f'vendor {p} TrueNAS',
                      f'model {p} iSCSI Disk', f'udev {p} ID_SERIAL {w}']
            if dm and p in paths:
                lines.append(f'holder {p} {dm}')
            lines += [f'part {p} {q}' for q in x.get('parts', ())]
            lines += [f'holder {p} {h}' for h in x.get('holders', ())]
            if x.get('target'):
                lines.append(f'target {p} {x["target"]}')
            if x.get('mounted'):
                lines.append(f'mnt {dev}')
        if not dm:
            for name in x.get('links', [f'wwn-0x{w[1:]}']):
                lines.append(f'link {name} ../../{paths[-1]}')
        for d in ([dm] if dm else paths):
            if x.get('down') and not dm:
                sigs.append(f'down {d}')
                continue
            b = x.get('blkid') or {}
            sigs += [f'dev {d}', 'wipefs rc 0'] + [f'blkid | {k}={v}' for k, v in b.items()] + \
                [f'blkid rc {0 if b else 2}']
            if tool:
                c = x.get('cid') or {}
                sigs += [f'cid | {k}={v}' for k, v in c.items()] + [f'cid rc {0 if c else 1}']
    lines += [f"conf {c['storage']} {c['device']} {c['uuid']} {c.get('kname', '-')}" for c in confs]
    lines += [f'mnt {m}' for m in mounted]
    if cut:
        lines.append('more devices')
    lines.append('done')
    sigs.append('done')
    out = [cetrafs.LUNS_HEADER]
    for name, body in (('luns', lines), ('sigs', sigs), ('pvs', [f'pvs | {p}' for p in pvs] + ['pvs rc 0'])):
        out += [f'~~s {name}'] + [f'|{ln}' for ln in body] + [f'~~e {name} 0']
    out.append(cetrafs.LUNS_SENTINEL)
    return '\n'.join(out) + '\n'


def facts_of(per_node):
    return {n: cetrafs.lun_facts(n, node_text(**kw)) for n, kw in per_node.items()}


def listed(per_node, **kw):
    facts = facts_of(per_node)
    kw.setdefault('cluster_size', len(facts))
    luns, cut = cetrafs.lun_list(sorted(facts), facts, **kw)
    return {x['wwid']: x for x in luns}, [x['wwid'] for x in luns], cut


def codes(lun, key='reasons'):
    return sorted((i['code'], i['node']) for i in lun[key])


EMPTY = {'wwid': LAB, 'paths': ['sdo']}
VOLUME = {'wwid': LAB, 'paths': ['sdo'], 'cid': {'ID_FS_TYPE': 'cetrafs', 'ID_FS_UUID': UUID.upper(),
                                                 'ID_FS_LABEL': 'vmstore'}}


def test_an_empty_lun_both_nodes_see_can_be_formatted():
    luns, _o, cut = listed({'n1': {'luns': [EMPTY]}, 'n2': {'luns': [EMPTY]}})
    lab = luns[LAB]
    assert cut is False
    assert lab == {'wwid': LAB, 'size': 4 * GIB, 'vendor': 'TrueNAS', 'model': 'iSCSI Disk', 'path': path_of(LAB),
                   'multipath': False, 'seen_on': ['n1', 'n2'], 'state': 'empty', 'uuid': None, 'label': None,
                   'max_writers': 4, 'reasons': [], 'warnings': []}


def test_a_cetrafs_volume_comes_first_with_its_uuid_then_the_empty_ones_by_size_then_the_blocked():
    big = {'wwid': BIG, 'paths': ['sdq'], 'size': 100 * GIB}
    small = {'wwid': OTHER, 'paths': ['sdr'], 'size': 3 * GIB, 'blkid': {'TYPE': 'ext4'}}
    luns, order, _c = listed({n: {'luns': [VOLUME, big, small]} for n in ('n1', 'n2')})
    assert order == [LAB, BIG, OTHER]
    assert luns[LAB]['state'] == 'cetrafs' and luns[LAB]['uuid'] == UUID and luns[LAB]['label'] == 'vmstore'
    assert luns[BIG]['state'] == 'empty' and luns[BIG]['max_writers'] == 64
    assert luns[OTHER]['state'] == 'blocked' and codes(luns[OTHER]) == [('signature', 'n1'), ('signature', 'n2')]
    assert 'ext4' in luns[OTHER]['reasons'][0]['text']


def test_a_node_that_does_not_see_it_or_could_not_be_read_blocks_it():
    luns, _o, _c = listed({'n1': {'luns': [EMPTY]}, 'n2': {'luns': [EMPTY]}, 'n3': {'luns': []}})
    assert luns[LAB]['state'] == 'blocked' and codes(luns[LAB]) == [('not_seen', 'n3')]
    facts = facts_of({'n1': {'luns': [EMPTY]}, 'n2': {'luns': [EMPTY]}})
    facts['n3'] = cetrafs.lun_unreadable('n3', 'no SSH login')
    lab = cetrafs.lun_list(['n1', 'n2', 'n3'], facts, cluster_size=3)[0][0]
    assert codes(lab) == [('node_unreadable', 'n3')] and 'no SSH login' in lab['reasons'][0]['text']


def test_a_disk_one_node_sees_alone_is_a_local_disk():
    luns, _o, _c = listed({'n1': {'luns': [EMPTY]}, 'n2': {'luns': []}})
    assert codes(luns[LAB]) == [('local_disk', None)]
    # one node picked: whether another sees it is not known, so it is no shared LUN to format
    luns, _o, _c = listed({'n1': {'luns': [EMPTY]}})
    assert luns[LAB]['state'] == 'blocked' and codes(luns[LAB]) == [('local_disk', None)]


@pytest.mark.parametrize('n2, code', [
    ({'links': []}, 'no_stable_path'),
    ({'sizes': {'sdo': 5 * GIB}}, 'size_differs'),
    ({'mounted': True}, 'mounted'),
    ({'holders': ['dm-9']}, 'holders'),
    ({'parts': ['sdo1']}, 'partitions'),
    ({'blkid': {'PTTYPE': 'gpt'}}, 'partitions'),
    ({'blkid': {'TYPE': 'LVM2_member'}}, 'lvm_pv'),
    ({'blkid': {'TYPE': 'ocfs2', 'LABEL': 'ds1'}}, 'ocfs2'),
    ({'down': True}, 'signature_unread'),
])
def test_what_one_node_says_blocks_the_lun_with_that_node(n2, code):
    luns, _o, _c = listed({'n1': {'luns': [EMPTY]}, 'n2': {'luns': [dict(EMPTY, **n2)]}})
    assert luns[LAB]['state'] == 'blocked'
    assert code in [c for c, _n in codes(luns[LAB])], luns[LAB]['reasons']


def test_an_lvm_pv_pvs_names_blocks_it():
    luns, _o, _c = listed({'n1': {'luns': [EMPTY]}, 'n2': {'luns': [EMPTY], 'pvs': ['pv sdo vg_san']}})
    assert codes(luns[LAB]) == [('lvm_pv', 'n2')] and 'vg_san' in luns[LAB]['reasons'][0]['text']


def test_too_small_for_cetrafs_and_too_small_for_every_node():
    tiny = dict(EMPTY, size=GIB)
    luns, _o, _c = listed({'n1': {'luns': [tiny]}, 'n2': {'luns': [tiny]}})
    assert codes(luns[LAB]) == [('too_small', None)] and luns[LAB]['max_writers'] == 1
    three = dict(EMPTY, size=3 * GIB)
    luns, _o, _c = listed({'n1': {'luns': [three]}, 'n2': {'luns': [three]}}, cluster_size=5)
    assert luns[LAB]['state'] == 'empty' and luns[LAB]['max_writers'] == 3
    assert codes(luns[LAB], 'warnings') == [('few_writers', None)]
    assert '5' in luns[LAB]['warnings'][0]['text']


def test_the_warnings_of_the_paths_do_not_block():
    two = dict(EMPTY, paths=['sdo', 'sdp'])
    one = {'wwid': LAB, 'map': 'dm-3', 'paths': ['sdo'], 'stray': ['sdz']}
    luns, _o, _c = listed({'n1': {'luns': [two]}, 'n2': {'luns': [two]}})
    assert luns[LAB]['state'] == 'empty' and codes(luns[LAB], 'warnings') == [('no_multipath', 'n1'),
                                                                               ('no_multipath', 'n2')]
    luns, _o, _c = listed({'n1': {'luns': [one]}, 'n2': {'luns': [one]}})
    lab = luns[LAB]
    assert lab['state'] == 'empty' and lab['multipath'] is True and lab['path'] == f'/dev/disk/by-id/dm-uuid-mpath-{LAB}'
    assert codes(lab, 'warnings') == [('path_outside_map', 'n1'), ('path_outside_map', 'n2'), ('single_path', 'n1'),
                                      ('single_path', 'n2')]


def test_a_path_that_is_down_is_a_warning_while_another_one_reads():
    luns, _o, _c = listed({'n1': {'luns': [EMPTY]},
                           'n2': {'luns': [dict(EMPTY, paths=['sdo', 'sdp'])]}})
    assert luns[LAB]['state'] == 'empty'
    facts = facts_of({'n1': {'luns': [EMPTY]}, 'n2': {'luns': [dict(EMPTY, paths=['sdo'], down=True)]}})
    lab = cetrafs.lun_list(['n1', 'n2'], facts, cluster_size=2)[0][0]
    assert ('path_down', 'n2') in codes(lab, 'warnings') and ('signature_unread', 'n2') in codes(lab)


def test_a_storage_of_this_cluster_that_names_the_lun_blocks_it():
    per = {'n1': {'luns': [VOLUME]}, 'n2': {'luns': [VOLUME]}}
    plugin = {'storage': 'old1', 'type': 'cetrafs', 'cetrafs-device': path_of(LAB), 'path': '/mnt/pve/old1'}
    luns, _o, _c = listed(per, storages=[plugin])
    assert luns[LAB]['state'] == 'blocked' and codes(luns[LAB]) == [('in_storage_cfg', None)]
    assert 'old1' in luns[LAB]['reasons'][0]['text']
    base = {'storage': 'lvm1', 'type': 'lvm', 'base': f'san:0.0.1.scsi-{LAB}', 'vgname': 'vg1'}
    luns, _o, _c = listed(per, storages=[base])
    assert codes(luns[LAB]) == [('in_storage_cfg', None)]


def test_an_iscsi_storage_that_hands_its_luns_to_guests_blocks_its_target_and_another_one_warns():
    lun = dict(EMPTY, target=IQN)
    per = {'n1': {'luns': [lun]}, 'n2': {'luns': [lun]}}
    iscsi = {'storage': 'san', 'type': 'iscsi', 'target': IQN, 'portal': '192.0.2.5', 'content': 'images'}
    luns, _o, _c = listed(per, storages=[iscsi])
    assert codes(luns[LAB]) == [('pve_iscsi', None)]
    luns, _o, _c = listed(per, storages=[dict(iscsi, content='none')])
    assert luns[LAB]['state'] == 'empty' and codes(luns[LAB], 'warnings') == [('pve_iscsi', None)]


def test_a_datastore_of_pegaprox_blocks_its_lun_here_and_in_another_cluster():
    per = {'n1': {'luns': [VOLUME]}, 'n2': {'luns': [VOLUME]}}
    here = {'here': True, 'storage': 'san1', 'device': path_of(LAB), 'uuid': '', 'where': 'san1'}
    luns, _o, _c = listed(per, rows=[here])
    assert codes(luns[LAB]) == [('datastore', None)] and 'san1' in luns[LAB]['reasons'][0]['text']
    # another cluster's datastore on the same volume, by its UUID
    there = {'here': False, 'storage': 'x', 'device': '/dev/disk/by-id/scsi-other', 'uuid': UUID,
             'where': 'x of the cluster prod'}
    luns, _o, _c = listed(per, rows=[there])
    assert codes(luns[LAB]) == [('used_elsewhere', None)] and 'prod' in luns[LAB]['reasons'][0]['text']
    # a conf on a node of a datastore whose row is gone
    conf = {'storage': 'san9', 'device': path_of(LAB), 'uuid': UUID, 'kname': 'sdo'}
    luns, _o, _c = listed({'n1': {'luns': [VOLUME], 'confs': [conf]}, 'n2': {'luns': [VOLUME]}})
    assert codes(luns[LAB]) == [('datastore', 'n1')]


def test_an_ocfs2_domain_lun_another_cluster_and_an_unread_cluster_block_it():
    per = {'n1': {'luns': [EMPTY]}, 'n2': {'luns': [EMPTY]}}
    luns, _o, _c = listed(per, ocfs2_luns=[LAB], foreign={LAB: 'datastore ds1 of the OCFS2 domain pp1'})
    assert codes(luns[LAB]) == [('ocfs2_domain', None)] and 'ds1' in luns[LAB]['reasons'][0]['text']
    luns, _o, _c = listed(per, foreign={LAB: 'named in the storage lvm1 of the cluster prod'})
    assert codes(luns[LAB]) == [('used_elsewhere', None)]
    luns, _o, _c = listed(per, unread_clusters=['prod'])
    assert codes(luns[LAB]) == [('others_unread', None)]


def test_a_list_past_its_cap_says_it_was_cut(monkeypatch):
    many = [{'wwid': f'36001405{i:024x}', 'paths': [f'sd{chr(97 + i)}']} for i in range(5)]
    monkeypatch.setattr(cetrafs, 'LUNS_MAX', 3)
    facts = facts_of({'n1': {'luns': many}, 'n2': {'luns': many}})
    luns, cut = cetrafs.lun_list(['n1', 'n2'], facts, cluster_size=2)
    assert len(luns) == 3 and cut is True
    # one WWID: the one a format asks for, never cut away
    only, _cut = cetrafs.lun_list(['n1', 'n2'], facts, cluster_size=2, only=many[4]['wwid'])
    assert [x['wwid'] for x in only] == [many[4]['wwid']]


def test_a_node_whose_list_was_cut_does_not_count_as_one_that_does_not_see_it():
    luns, _o, cut = listed({'n1': {'luns': [EMPTY]}, 'n2': {'luns': [EMPTY]}, 'n3': {'luns': [], 'cut': True}})
    assert cut is True and codes(luns[LAB]) == [('list_cut', 'n3')]


def test_every_code_has_its_meaning_and_none_is_left_without_one():
    import re
    src = open(cetrafs.__file__, encoding='utf-8').read()
    used = set(re.findall(r"_why_item\(\s*'([a-z0-9_]+)'", src))
    assert used == set(cetrafs.LUN_REASONS) | set(cetrafs.LUN_WARNINGS)
    for text in list(cetrafs.LUN_REASONS.values()) + list(cetrafs.LUN_WARNINGS.values()):
        assert text.endswith('.') and chr(0x2014) not in text


def test_mkfs_is_made_for_the_nodes_of_the_cluster_two_to_sixty_four():
    assert [cetrafs.mkfs_nodes(n) for n in (0, 1, 2, 3, 64, 65, 200)] == [2, 2, 2, 3, 64, 64, 64]
