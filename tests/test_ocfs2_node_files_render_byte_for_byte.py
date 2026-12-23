"""The node files PegaProx renders for an OCFS2 domain, byte for byte (pegaprox/core/ocfs2_files.py):

  * cluster.conf in the layout `o2cb add-heartbeat` writes: cluster first, the regions in the
    order o2cb learnt them, the nodes by number, a tab before each key, an empty line after
    each stanza; its sha256 does not depend on the order the rows come in
  * /etc/default/o2cb as o2cb.init writes it, all seven keys, so stopping and starting o2cb
    leaves the same bytes and the same hash
  * the canonical configfs text, domain.conf, <storeid>.conf and the fstab line
  * every value is checked again: an IPv6 address, a newline, a shell word, a second node
    with the same number, a storage id PegaProx keeps for itself are refused
  * the bundle carries one version in every file and one sha256 over all of them; the version
    is 4 since the SAN unit reads a region list rewritten while it waits (3 brought its rescans
    and the stop before blk-availability), and every unit a node runs has its way up in
    NODE_UNITS
  * a node script that changes without a new version fails here: a node that ran the old one
    would read as current by its number while its stamp says otherwise

MK Nov 2026
"""
import hashlib
import os
import re

import pytest

from pegaprox.core import ocfs2_files as F
from _ocfs2_node import CLUSTER, CLUSTER_NODES, DATA, DATA_UUID, HB, NODES, O2CB_DEFAULT, REGIONS, cluster_conf

NODE_ROWS = [{'node': n, 'number': num, 'ip': ip} for n, (ip, num) in NODES.items()]


def test_cluster_conf_is_the_layout_the_o2cb_tool_writes():
    text = F.cluster_conf(CLUSTER, NODE_ROWS, REGIONS)
    assert text == (
        'cluster:\n'
        f'\tname = {CLUSTER}\n'
        '\theartbeat_mode = global\n'
        '\tnode_count = 3\n'
        '\n'
        'heartbeat:\n'
        f'\tcluster = {CLUSTER}\n'
        f'\tregion = {REGIONS[0]}\n'
        '\n'
        'heartbeat:\n'
        f'\tcluster = {CLUSTER}\n'
        f'\tregion = {REGIONS[1]}\n'
        '\n'
        'heartbeat:\n'
        f'\tcluster = {CLUSTER}\n'
        f'\tregion = {REGIONS[2]}\n'
        '\n'
        'node:\n'
        f'\tcluster = {CLUSTER}\n'
        '\tnumber = 1\n'
        '\tip_port = 7777\n'
        '\tip_address = 192.0.2.11\n'
        '\tname = node1\n'
        '\n'
        'node:\n'
        f'\tcluster = {CLUSTER}\n'
        '\tnumber = 2\n'
        '\tip_port = 7777\n'
        '\tip_address = 192.0.2.12\n'
        '\tname = node2\n'
        '\n'
        'node:\n'
        f'\tcluster = {CLUSTER}\n'
        '\tnumber = 3\n'
        '\tip_port = 7777\n'
        '\tip_address = 192.0.2.13\n'
        '\tname = node3\n'
        '\n')
    # the same file the probe's made-up nodes carry, and the probe reads it back
    assert text == '\n'.join(cluster_conf()) + '\n'


def test_the_hash_of_cluster_conf_does_not_depend_on_the_order_of_the_rows():
    a = F.cluster_conf(CLUSTER, NODE_ROWS, REGIONS)
    b = F.cluster_conf(CLUSTER, list(reversed(NODE_ROWS)), [r.lower() for r in REGIONS])
    assert a == b and F.sha256(a) == hashlib.sha256(a.encode()).hexdigest()
    # nodes by number, not by name: node10 with number 4 comes after node3
    rows = NODE_ROWS + [{'node': 'node10', 'number': 4, 'ip': '192.0.2.20'}]
    names = re.findall(r'\tname = (node\d+)', F.cluster_conf(CLUSTER, rows, REGIONS))
    assert names == ['node1', 'node2', 'node3', 'node10']
    # the regions keep the order o2cb learnt them in, which a sort would change
    swapped = F.cluster_conf(CLUSTER, NODE_ROWS, [REGIONS[2], REGIONS[0], REGIONS[1]])
    assert re.findall(r'region = (\w+)', swapped) == [REGIONS[2], REGIONS[0], REGIONS[1]]
    regions = [{'wwid': w, 'uuid': r, 'position': i} for i, (w, r) in enumerate(zip(HB, REGIONS), 1)]
    assert F.generation(dict(name=CLUSTER, nodes=NODE_ROWS, regions=regions)) == F.sha256(a)


@pytest.mark.parametrize('rows, field', [
    ([{'node': 'node1', 'number': 1, 'ip': '2001:db8::1'}], 'ip'),
    ([{'node': 'node1', 'number': 1, 'ip': '192.0.2.011'}], 'ip'),
    ([{'node': 'node1', 'number': 1, 'ip': '127.0.0.1'}], 'ip'),
    ([{'node': 'node1', 'number': 255, 'ip': '192.0.2.11'}], 'nodes'),
    ([{'node': 'node1', 'number': True, 'ip': '192.0.2.11'}], 'nodes'),
    ([{'node': 'node1\n\tname = x', 'number': 1, 'ip': '192.0.2.11'}], 'node'),
    ([{'node': 'node.example', 'number': 1, 'ip': '192.0.2.11'}], 'node'),
    ([{'node': 'node1', 'number': 1, 'ip': '192.0.2.11'}, {'node': 'node2', 'number': 1, 'ip': '192.0.2.12'}], 'nodes'),
    ([{'node': 'node1', 'number': 1, 'ip': '192.0.2.11'}, {'node': 'node1', 'number': 2, 'ip': '192.0.2.12'}], 'nodes'),
    ([{'node': 'node1', 'number': 1, 'ip': '192.0.2.11'}, {'node': 'node2', 'number': 2, 'ip': '192.0.2.11'}], 'nodes'),
    ([], 'nodes'),
])
def test_cluster_conf_refuses_a_node_o2cb_would_not_take(rows, field):
    with pytest.raises(F.Ocfs2FilesError) as e:
        F.cluster_conf(CLUSTER, rows, REGIONS)
    assert e.value.field == field


@pytest.mark.parametrize('name, regions', [
    ('PPQ7W2E9R4T1', REGIONS), ('pp$(reboot)xx', REGIONS), (CLUSTER + '\n', REGIONS),
    (CLUSTER, ['not-a-uuid']), (CLUSTER, [REGIONS[0], REGIONS[0].lower()]),
    (CLUSTER, ['A%031d' % i for i in range(33)]),
])
def test_cluster_conf_refuses_a_name_or_region_that_is_none(name, regions):
    with pytest.raises(F.Ocfs2FilesError):
        F.cluster_conf(name, NODE_ROWS, regions)


def test_etc_default_o2cb_is_what_o2cb_init_writes_on_enable():
    assert F.o2cb_defaults(CLUSTER, 61) == O2CB_DEFAULT + '\n'
    text = F.o2cb_defaults(CLUSTER, 31)
    keys = re.findall(r'^(O2CB_[A-Z_]+)=(.*)$', text, re.M)
    assert keys == [('O2CB_ENABLED', 'true'), ('O2CB_STACK', 'o2cb'), ('O2CB_BOOTCLUSTER', CLUSTER),
                    ('O2CB_HEARTBEAT_THRESHOLD', '31'), ('O2CB_IDLE_TIMEOUT_MS', '60000'),
                    ('O2CB_KEEPALIVE_DELAY_MS', '2000'), ('O2CB_RECONNECT_DELAY_MS', '2000')]
    assert 'PegaProx' not in text
    for bad in (2, 62, '61', 61.0, True):
        with pytest.raises(F.Ocfs2FilesError):
            F.o2cb_defaults(CLUSTER, bad)


def test_the_configfs_text_is_canonical():
    text = F.configfs_text(CLUSTER, 61, list(reversed(NODE_ROWS)), list(reversed(REGIONS)))
    assert text == (f'cluster {CLUSTER}\nmode global\ndead_threshold 61\nidle_timeout_ms 60000\n'
                    'keepalive_delay_ms 2000\nreconnect_delay_ms 2000\n'
                    'node 1 node1 192.0.2.11 7777\nnode 2 node2 192.0.2.12 7777\nnode 3 node3 192.0.2.13 7777\n'
                    + ''.join(f'region {r}\n' for r in sorted(REGIONS)))


def test_domain_conf_and_datastore_conf_hold_only_checked_values():
    conf = F.cluster_conf(CLUSTER, NODE_ROWS, REGIONS)
    cfs = F.configfs_text(CLUSTER, 61, NODE_ROWS, REGIONS)
    text = F.domain_conf(CLUSTER, HB, [('iqn.2005-10.org.example:san-ocfs2', '192.0.2.50:3260'),
                                       'iqn.2005-10.org.example:san-ocfs2@[2001:db8::50]:3260'],
                         conf_sha256=F.sha256(conf), configfs_sha256=F.sha256(cfs), held=['libc6'])
    assert text == (F.HEADER + '\nFORMAT=1\n'
                    f'CLUSTER={CLUSTER}\nHB_WWIDS={",".join(HB)}\n'
                    'TARGETS=iqn.2005-10.org.example:san-ocfs2@192.0.2.50:3260,'
                    'iqn.2005-10.org.example:san-ocfs2@[2001:db8::50]:3260\n'
                    f'HA_MAINTENANCE=1\nCONF_SHA256={F.sha256(conf)}\nCONFIGFS_SHA256={F.sha256(cfs)}\nHELD=libc6\n')
    off = F.domain_conf(CLUSTER, HB, (), ha_maintenance=False, conf_sha256='0' * 64, configfs_sha256='1' * 64)
    assert 'HA_MAINTENANCE=0\n' in off and 'TARGETS=\n' in off and 'HELD=\n' in off
    ds = F.datastore_conf('ocfsdata', wwid=DATA, fs_uuid='d0000000-0000-0000-0000-000000000001', cluster=CLUSTER,
                          min_size=100 * 1024 ** 3)
    assert ds == (F.HEADER + f'\nFORMAT=1\nSTOREID=ocfsdata\nWWID={DATA}\nUUID={DATA_UUID}\nCLUSTER={CLUSTER}\n'
                  'MOUNTPOINT=/mnt/pve/ocfsdata\nMIN_SIZE=107374182400\n')


@pytest.mark.parametrize('kw', [
    {'hb_wwids': ['3600a,b']}, {'hb_wwids': ['$(reboot)']}, {'hb_wwids': []}, {'hb_wwids': [HB[0], HB[0]]},
    {'targets': ['iqn.2005-10.org.example:x@192.0.2.50']}, {'targets': ['iqn.2005-10.org.example:a,b@192.0.2.50:3260']},
    {'targets': ['iqn.2005-10.org.example:x@192.0.2.50:3260\nCLUSTER=ppaaaaaaaaaa']},
    {'targets': [('nope', '192.0.2.50:3260')]}, {'targets': [('iqn.2005-10.org.example:x', '[::1:3260')]},
    {'held': ['libc6 ocfs2-tools']}, {'held': ['Libc6']}, {'ha_maintenance': 'yes'},
    {'conf_sha256': 'A' * 64}, {'configfs_sha256': '0' * 63},
])
def test_domain_conf_refuses_values_a_node_script_would_not_take(kw):
    args = dict(hb_wwids=HB, targets=(), ha_maintenance=True, conf_sha256='0' * 64, configfs_sha256='1' * 64,
                held=())
    args.update(kw)
    with pytest.raises(F.Ocfs2FilesError):
        F.domain_conf(CLUSTER, args.pop('hb_wwids'), args.pop('targets'), **args)


def test_the_fstab_line_names_the_lun_by_wwid_and_orders_the_mount_before_the_guests():
    line = F.fstab_line('ocfsdata', DATA, 4096)
    assert line == (f'/dev/disk/by-id/dm-uuid-mpath-{DATA} /mnt/pve/ocfsdata ocfs2 _netdev,noauto,noatime,nointr,'
                    'errors=remount-ro,localalloc=4096,x-systemd.requires=o2cb.service,x-systemd.after=o2cb.service,'
                    'x-systemd.before=pve-guests.service,x-systemd.before=pve-ha-lrm.service,X-fstrim.notrim 0 0')
    for la in (0, 32769, '4096', None):
        with pytest.raises(F.Ocfs2FilesError):
            F.fstab_line('ocfsdata', DATA, la)


def test_an_fstab_line_of_an_older_pegaprox_is_no_line_it_sends():
    # the trim marker keeps the node's own fstrim.timer off the volume; a line without it
    # is what "Update node scripts" replaces, never what a manifest carries
    line = F.fstab_line('ocfsdata', DATA, 4096)
    assert F._fstab_fields('ocfsdata', line) == line
    for old in (line.replace(',X-fstrim.notrim', ''), line.replace(',X-fstrim.notrim', ',x-fstrim.notrim'),
                line.replace('X-fstrim.notrim', 'X-fstrim.notrim,discard')):
        with pytest.raises(F.Ocfs2FilesError, match='options other than'):
            F._fstab_fields('ocfsdata', old)
        with pytest.raises(F.Ocfs2FilesError):
            F.manifest(fstab_set={'ocfsdata': old})


@pytest.mark.parametrize('storeid', ['domain', 'bundle', 'a', '-x', 'x/../y', 'x y', 'ocfs data', 'x' * 65])
def test_a_storage_id_that_is_none_or_one_pegaprox_keeps_is_refused(storeid):
    for fn in (F.mountpoint, F.datastore_conf_path, F.mount_unit):
        with pytest.raises(F.Ocfs2FilesError):
            fn(storeid)
    if storeid not in F.RESERVED_STOREIDS:
        assert F.mode_of(f'/etc/pegaprox/ocfs2/{storeid}.conf') is None
    # the two names are the domain's own files, never a datastore's
    assert F.mode_of('/etc/pegaprox/ocfs2/Domain.conf') == 0o644 and F.mountpoint('Domain') == '/mnt/pve/Domain'


def test_the_domain_and_datastore_files_come_from_the_rows_of_the_database():
    domain = {'name': CLUSTER, 'threshold': 61, 'nodes': NODE_ROWS,
              'regions': [{'wwid': w, 'uuid': r, 'role': 'heartbeat', 'position': i}
                          for i, (w, r) in enumerate(zip(HB, REGIONS), 1)]}
    files = F.domain_files(domain, ha_maintenance=False)
    assert set(files) == {F.CLUSTER_CONF, F.O2CB_DEFAULTS, F.DOMAIN_CONF}
    assert files[F.CLUSTER_CONF] == F.cluster_conf(CLUSTER, NODE_ROWS, REGIONS)
    assert f'CONF_SHA256={F.sha256(files[F.CLUSTER_CONF])}' in files[F.DOMAIN_CONF]
    assert f'CONFIGFS_SHA256={F.sha256(F.configfs_text(CLUSTER, 61, NODE_ROWS, REGIONS))}' in files[F.DOMAIN_CONF]
    # a domain without a region has nothing to write yet
    with pytest.raises(F.Ocfs2FilesError):
        F.domain_files(dict(domain, regions=[]))
    conf, line = F.datastore_files(CLUSTER, {'storeid': 'ocfsdata', 'wwid': DATA, 'fs_uuid': DATA_UUID,
                                             'size_bytes': 5 * 1024 ** 3, 'localalloc_mb': 256})
    assert list(conf) == ['/etc/pegaprox/ocfs2/ocfsdata.conf'] and 'MIN_SIZE=5368709120\n' in conf[
        '/etc/pegaprox/ocfs2/ocfsdata.conf']
    assert line == F.fstab_line('ocfsdata', DATA, 256)
    # the nodes PegaProx reads from corosync are not o2cb rows: they never get this far unchecked
    with pytest.raises(F.Ocfs2FilesError):
        F.cluster_conf(CLUSTER, CLUSTER_NODES, REGIONS)


# the sha256 of each bundle version as it ships. A change to a file of packaging/ocfs2 that
# BUNDLE_FILES names: raise the version line in every one of them and put the new sum here
SHIPPED = {3: '0b34cba32edc34d5517e9434c4be675714765d454fcd66824d24044b84fc3e6e',
           4: '59b01b33327143c0f90f5c1f077248ff3ff9188ce251976f1f264dfbd42b65a5',
           5: '7a4168aacd20840c7ab748f17ec16fc667a82ce396a74f23ef8bbd1d5273cf13',
           6: '900bfb3e45396d31dcb7419df0a61b3e693bfe246c2524a3f80d6d75d3efb88f',
           7: '268d313583b7149a174314d0430507406552512381e66862ea8d20fdfb7a2589',
           8: 'a0eb3919e7963c6d741f5431ca11c85ea9a039fca6fe54c66b9ae2bd9145c92e',
           9: 'e7c2051afc47ccdfd27414e4ebffca01db7e4b538fce3593c4cacb535877eec7',
           10: '896aa33b53965e87e7b10947e2d2bca9abd06a45fe65b2d2bb47f2a9ac7b597e',
           11: 'ea2e8686f78650302c34171652f3ec895fd2272325ef955bafaadb475e8c7440',
           12: '19671fd5b44d6c2d4b0e3e0c7ee941238f8706c9d5289e0e88a7c942596ce7dd',
           13: 'd442966b3a88e91c2f70b3491fd249bcc318b6ee0b9cf750f9b387c94c3398d3',
           14: '9cd49698e0cb0fc0bbcdf9856caf9cd0d86669d99dfe2e31724dffbba6b9c88c',
           15: '670de16a5a8c520803932a6842abb8a479d5ae47f4eb8d18e385b09243a9959b',
           16: '946add3dfc3470def192cc1a3a111950db06bf90168232af2236703d18e112f2',
           17: '1fa5b74267beba67ac890ed848cff4148687cf4b20e8b8c0575eeb450f5e2ee5',
           18: '204cd111025cde04c3799c50afc71ddef8b20ad18f24568105761aabf5806fc7',
           19: 'ec74a2b3c0b0169b0487cbe7f66510fc1216945ab41012aef7b9e2b39f8a4ff4'}


def test_a_changed_node_script_comes_with_a_new_version():
    b = F.bundle()
    assert b['version'] in SHIPPED, f"bundle version {b['version']} has no sha256 here yet: {b['sha256']}"
    assert b['sha256'] == SHIPPED[b['version']], \
        f"packaging/ocfs2 changed under version {b['version']}: raise the version and record {b['sha256']}"
    assert b['version'] == max(SHIPPED)


def test_the_bundle_has_one_version_in_every_file_and_one_sha256():
    b = F.bundle()
    assert b['version'] == 19
    assert len(b['files']) == len(F.BUNDLE_FILES) and re.fullmatch(r'[0-9a-f]{64}', b['sha256'])
    for src, path, mode in F.BUNDLE_FILES:
        with open(os.path.join(F.packaging_dir(), src), 'rb') as fh:
            head = fh.read().decode('ascii').split('\n')[:3]
        assert any(re.fullmatch(rf'(#|//) PegaProx OCFS2 node bundle {b["version"]}', ln) for ln in head), src
        assert F.ALLOWED[path] == mode
    listing = ''.join(f"{f['path']} {f['mode']:04o} {f['sha256']}\n" for f in sorted(b['files'], key=lambda f: f['path']))
    assert b['sha256'] == hashlib.sha256(listing.encode()).hexdigest()
    stamp = F.bundle_stamp(b)
    assert stamp == F.HEADER + f"\nFORMAT=1\nVERSION={b['version']}\nSHA256={b['sha256']}\n"
    assert F.bundle_files(b)[F.BUNDLE_CONF] == stamp.encode()
    assert F.installer_script().startswith('#!/bin/bash\n')


def test_a_bundle_file_without_its_version_or_with_another_is_refused(tmp_path, monkeypatch):
    for src, _p, _m in F.BUNDLE_FILES:
        with open(os.path.join(F.packaging_dir(), src), 'rb') as a, open(tmp_path / src, 'wb') as b:
            b.write(a.read())
    monkeypatch.setattr(F, 'packaging_dir', lambda: str(tmp_path))
    v = F.bundle()['version']
    text = (tmp_path / 'ocfs2-gate').read_text().replace(f'node bundle {v}', f'node bundle {v + 1}')
    (tmp_path / 'ocfs2-gate').write_text(text)
    with pytest.raises(F.Ocfs2FilesError, match='different versions'):
        F.bundle()
    (tmp_path / 'ocfs2-gate').write_text(text.replace(f'# PegaProx OCFS2 node bundle {v + 1}\n', ''))
    with pytest.raises(F.Ocfs2FilesError, match='no version line'):
        F.bundle()
    os.unlink(tmp_path / 'ocfs2-gate')
    with pytest.raises(F.Ocfs2FilesError, match='not part of this install'):
        F.bundle()


def _sections(src):
    with open(os.path.join(F.packaging_dir(), src)) as fh:
        return re.findall(r'^\[([A-Za-z]+)\]$', fh.read(), re.M)


def test_every_unit_a_node_runs_has_its_way_up_and_no_other_is_listed():
    shipped = {src for src, _p, _m in F.BUNDLE_FILES}
    names = [u for u, _how in F.NODE_UNITS]
    assert len(set(names)) == len(names)
    assert {how for _u, how in F.NODE_UNITS} <= set(F.NODE_UNIT_MODES)
    # every unit of the bundle that can be enabled, templates aside, is brought up; a unit only
    # ever started by another (its timer, a job) is not
    installable = {s for s in shipped if s.endswith(('.service', '.timer')) and '@' not in s
                   and 'Install' in _sections(s)}
    assert set(names) == installable
    assert dict(F.NODE_UNITS)['pegaprox-ocfs2-hbwatch.service'] == 'restart-on-update'
    # the journal fence runs a script all the time as well: an update restarts it onto the new one
    assert dict(F.NODE_UNITS)['pegaprox-ocfs2-jfence.service'] == 'restart-on-update'
    assert dict(F.NODE_UNITS)['pegaprox-ocfs2-trim.timer'] == 'enable-now'
    # the reconcile of the VM start guard runs from its timer, which comes up at once
    assert dict(F.NODE_UNITS)['pegaprox-ocfs2-vmlock.timer'] == 'enable-now'
    for u in ('pegaprox-ocfs2-trim.service', 'pegaprox-ocfs2-retry.service', 'pegaprox-ocfs2-vmlock.service'):
        assert u in shipped and 'Install' not in _sections(u)
    # the new files reach the nodes with the rest of the bundle, with the modes the installer gives
    for path, mode in (('/usr/lib/pegaprox/ocfs2-hbwatch', 0o755), ('/usr/lib/pegaprox/ocfs2-fsck', 0o755),
                       ('/usr/lib/pegaprox/ocfs2-trim', 0o755), ('/usr/lib/pegaprox/ocfs2-jfence', 0o755),
                       ('/etc/systemd/system/pegaprox-ocfs2-jfence.service', 0o644),
                       ('/usr/lib/pegaprox/ocfs2-vmlock', 0o755), ('/usr/lib/pegaprox/pegaprox-ocfs2-vmlock.sh', 0o755),
                       ('/etc/systemd/system/pegaprox-ocfs2-vmlock.service', 0o644),
                       ('/etc/systemd/system/pegaprox-ocfs2-vmlock.timer', 0o644),
                       ('/etc/systemd/system/pegaprox-ocfs2-hbwatch.service', 0o644),
                       ('/etc/systemd/system/pegaprox-ocfs2-fsck@.service', 0o644),
                       ('/etc/systemd/system/pegaprox-ocfs2-trim.service', 0o644),
                       ('/etc/systemd/system/pegaprox-ocfs2-trim.timer', 0o644)):
        assert F.ALLOWED[path] == mode and path in F.bundle_files()


def test_the_manifest_names_each_record_once_and_only_allowed_paths():
    text, keys = F.manifest({F.DOMAIN_CONF: 'FORMAT=1\n', '/usr/lib/pegaprox/ocfs2-san': b'#!/bin/bash\n'},
                            removals=['/etc/pegaprox/ocfs2/old.conf'],
                            fstab_set={'ocfsdata': F.fstab_line('ocfsdata', DATA, 4096)}, fstab_remove=['old'])
    lines = text.splitlines()
    assert lines[0] == 'pegaprox-ocfs2-manifest 1' and lines[1] == 'mode apply' and lines[-1] == 'end 5'
    assert lines[2] == (f'file {F.DOMAIN_CONF} 0644 {F.sha256("FORMAT=1" + chr(10))} Rk9STUFUPTEK')
    assert lines[3].startswith('file /usr/lib/pegaprox/ocfs2-san 0755 ')
    assert lines[4] == 'remove /etc/pegaprox/ocfs2/old.conf'
    assert lines[5] == 'fstab-set ocfsdata ' + F.fstab_line('ocfsdata', DATA, 4096)
    assert lines[6] == 'fstab-remove old'
    assert keys == [F.DOMAIN_CONF, '/usr/lib/pegaprox/ocfs2-san', '/etc/pegaprox/ocfs2/old.conf', 'fstab ocfsdata',
                    'fstab old']
    assert F.manifest({F.DOMAIN_CONF: 'x'}, check=True)[0].splitlines()[1] == 'mode check'
    text, keys = F.manifest(removals=[F.DOMAIN_CONF], releases=[F.O2CB_DEFAULTS])
    assert text.splitlines()[2:4] == [f'remove {F.DOMAIN_CONF}', f'release {F.O2CB_DEFAULTS}']
    assert keys == [F.DOMAIN_CONF, F.O2CB_DEFAULTS]
    for kw in ({'files': {'/etc/passwd': 'x'}}, {'files': {'/etc/pegaprox/ocfs2/domain.conf.d': 'x'}},
               {'removals': ['/etc/fstab']}, {'files': {F.DOMAIN_CONF: 'x'}, 'removals': [F.DOMAIN_CONF]},
               {'releases': ['/etc/fstab']}, {'removals': [F.DOMAIN_CONF], 'releases': [F.DOMAIN_CONF]},
               {'fstab_set': {'ocfsdata': F.fstab_line('ocfsdata', DATA, 4096).replace('noatime,', '')}},
               {'fstab_set': {'other': F.fstab_line('ocfsdata', DATA, 4096)}},
               {'fstab_set': {'ocfsdata': F.fstab_line('ocfsdata', DATA, 4096) + '\n/dev/sda / ext4 rw 0 0'}},
               {'fstab_set': {'ocfsdata': F.fstab_line('ocfsdata', DATA, 4096).replace('=4096', '=04096')}},
               {'fstab_set': {'ocfsdata': F.fstab_line('ocfsdata', DATA, 4096).replace(DATA, DATA + '$(reboot)')}},
               {'files': {F.DOMAIN_CONF: b'x' * (F.BUNDLE_FILE_MAX + 1)}}, {}):
        with pytest.raises(F.Ocfs2FilesError):
            F.manifest(**kw)
