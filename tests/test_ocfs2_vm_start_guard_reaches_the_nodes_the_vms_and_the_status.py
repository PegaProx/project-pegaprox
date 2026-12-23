"""ocfs2_vm_start_guard: a VM with disks on an OCFS2 datastore runs on one node at a time
(core/ocfs2_state.py, core/ocfs2_files.py, core/ocfs2_flows.py, core/ocfs2_steps.py,
core/ocfs2_probe.py, core/ocfs2_vmguard.py, background/ocfs2_health.py).

  * a server switch next to the journal fence, on until an admin saves it and the nodes' own:
    it reaches them as /etc/pegaprox/ocfs2/vmlock with every write of the node scripts, and a
    switch that cannot be read stops that write instead of writing it off
  * node bundle 15 ships the guard, its hookscript snippet and the reconcile timer; the timer
    comes up with the other units. The hookscript is pegaprox-snippets:snippets/..., a copy on
    each node, never on a datastore: the storage of a new datastore takes images alone again,
    and a copy of node bundle 15 left there counts as a volume when the datastore goes
  * the step vmguard puts the snippet in place through the node's guard (node bundle 16), checks
    that pvesm path leads the volume to it, and sets the hookscript with qm set and the digest
    of the config, only where it is still what PegaProx read, through a real bash
  * Guard VM starts: the storage pegaprox-snippets for the domain nodes, every VM with disks
    there and no hookscript or the copy of node bundle 15 gets it over the node login, then the
    datastore storages take images alone again; a VM with its own keeps it, nothing moves while
    a domain node runs an older node bundle, a storage of that name that is not PegaProx's is
    refused; vm.config on each VM, the password
  * a VM PegaProx creates, clones, moves or imports there gets it once its task ended; a fast
    clone does not copy the source's hookscript through the API token, it gets its own
  * the status: a VM that runs on two nodes or whose image another node holds is critical,
    a migration is not; VMs that run without the hookscript, VMs on the copy of a datastore, a
    storage pegaprox-snippets that is missing while VMs name it, a node without the snippet,
    holders or the reconcile that do not run, a migration that waits long and a node switched
    otherwise are warnings, own hookscripts and the switch off are notes

MK Dec 2026
"""
import hashlib
import os
import shutil
import stat
import types

import pytest

import _ocfs2_node as N
from _ocfs2_fake_clone import QemuPve, digest
from _ocfs2_scripts import PKG, ScriptNode
from pegaprox.background import ocfs2_aio, ocfs2_health as H
from pegaprox.core import ocfs2_bundle, ocfs2_clone, ocfs2_eval as E, ocfs2_files as F, ocfs2_flows as FL
from pegaprox.core import ocfs2_probe as P, ocfs2_state as st, ocfs2_steps as T, ocfs2_vmguard as G
from tests.conftest import _seed_user

CID = 'cluster_1'
SETTINGS = '/api/settings/server'
HS = 'pegaprox-snippets:snippets/pegaprox-ocfs2-vmlock.sh'
# where node bundle 15 put it
OLD_HS = 'ocfsdata:snippets/pegaprox-ocfs2-vmlock.sh'
SNIPPET_STORE = {'storage': 'pegaprox-snippets', 'type': 'dir', 'path': '/var/lib/pegaprox-ocfs2/hookscripts',
                 'content': 'snippets', 'nodes': 'node1,node2,node3'}


# --- the switch ---------------------------------------------------------------------------------

def test_it_is_on_until_an_admin_saves_it_and_reaches_the_nodes_as_their_own(api, db):
    admin = api.as_user(_seed_user(db, 'root', role='admin'))
    body = admin.get(SETTINGS).get_json()
    assert body['ocfs2_vm_start_guard'] is True and body['ocfs2_enabled'] is False
    assert st.SWITCH_VM_START_GUARD in st.SWITCHES and st.SWITCH_DEFAULTS[st.SWITCH_VM_START_GUARD] is True
    assert st.vm_start_guard_on() is True
    assert FL.vmlock_file() == {F.VMLOCK_CONF: F.vmlock_conf(True)}
    r = admin.post(SETTINGS, json={'ocfs2_vm_start_guard': False})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert st.vm_start_guard_on() is False and FL.vmlock_file() == {F.VMLOCK_CONF: F.vmlock_conf(False)}
    audit = [e['details'] for e in db.get_audit_log(limit=10, action='settings.ocfs2')]
    assert audit == ['OCFS2 VM start guard switched off']


@pytest.mark.parametrize('stored', ['true', 1, 'yes', 'false', 0])
def test_anything_stored_but_true_is_off(db, stored):
    db.save_server_setting('ocfs2_vm_start_guard', stored)
    assert st.vm_start_guard_on() is False


def test_a_switch_that_cannot_be_read_raises_and_the_look_leaves_it_out(db, monkeypatch):
    def broken(*a, **kw):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(type(db), 'get_server_setting', broken)
    with pytest.raises(st.Ocfs2StateError, match='ocfs2_vm_start_guard could not be read'):
        FL.vmlock_file()
    assert H._vm_start_guard() is None
    # nothing is set on a VM while the switch cannot be told
    assert G._switched_on() is False


def test_the_bulk_save_leaves_it_alone(db):
    from pegaprox.api.helpers import save_server_settings
    db.save_server_setting('ocfs2_vm_start_guard', False)
    assert save_server_settings({'ocfs2_vm_start_guard': True, 'domain': 'x'})
    assert db.get_server_setting('ocfs2_vm_start_guard') is False


def test_the_switch_file_is_rendered_byte_for_byte_and_every_write_of_the_scripts_takes_it():
    assert F.VMLOCK_CONF == '/etc/pegaprox/ocfs2/vmlock' and not F.VMLOCK_CONF.endswith('.conf')
    assert F.vmlock_conf(True) == F.HEADER + '\nFORMAT=1\nGUARD=1\n'
    assert F.vmlock_conf(False) == F.HEADER + '\nFORMAT=1\nGUARD=0\n'
    for bad in (None, 1, 'false'):
        with pytest.raises(F.Ocfs2FilesError):
            F.vmlock_conf(bad)
    assert F.RENDERED[F.VMLOCK_CONF] == 0o644 and F.mode_of(F.VMLOCK_CONF) == 0o644
    with open(os.path.join(PKG, F.INSTALLER)) as fh:
        assert '/etc/pegaprox/ocfs2/vmlock|' in fh.read()
    # a new domain, the undo of a teardown, Update node scripts and a node add
    src = open(FL.__file__, encoding='utf-8').read()
    assert src.count('files.update(vmlock_file())') == 3
    from pegaprox.core import ocfs2_members
    assert open(ocfs2_members.__file__, encoding='utf-8').read().count('files.update(ocfs2_flows.vmlock_file())') == 1


# --- node bundle 15 ---------------------------------------------------------------------------------

def test_bundle_15_ships_the_guard_its_snippet_and_the_reconcile_timer():
    b = F.bundle()
    assert b['version'] >= 15
    paths = {f['path']: f['mode'] for f in b['files']}
    assert paths['/usr/lib/pegaprox/ocfs2-vmlock'] == 0o755
    assert paths['/usr/lib/pegaprox/pegaprox-ocfs2-vmlock.sh'] == 0o755
    assert paths['/etc/systemd/system/pegaprox-ocfs2-vmlock.service'] == 0o644
    assert paths['/etc/systemd/system/pegaprox-ocfs2-vmlock.timer'] == 0o644
    assert ('pegaprox-ocfs2-vmlock.timer', 'enable-now') in F.NODE_UNITS
    assert 'enable-now:pegaprox-ocfs2-vmlock.timer' in FL.units_up() and \
        'enable-now:pegaprox-ocfs2-vmlock.timer' in FL.units_refresh()
    assert 'stop:pegaprox-ocfs2-vmlock.timer' in FL.units_down()
    T.units(['start:pegaprox-ocfs2-vmlock.timer', 'stop:pegaprox-ocfs2-vmlock.service'])
    assert 'pegaprox-ocfs2-vmlock.timer' in P.UNITS
    assert ocfs2_bundle.BUNDLE_SCRIPT.count('pegaprox-ocfs2-vmlock.service') == 2
    with open(os.path.join(os.path.dirname(PKG), '..', 'version.json')) as fh:
        listed = fh.read()
    for name in ('ocfs2-vmlock', 'pegaprox-ocfs2-vmlock.sh', 'pegaprox-ocfs2-vmlock.service',
                 'pegaprox-ocfs2-vmlock.timer'):
        assert f'"packaging/ocfs2/{name}"' in listed, name
    assert F.SNIPPET == 'pegaprox-ocfs2-vmlock.sh' and F.HOOKSCRIPT == HS
    assert F.SNIPPET_PATH == '/var/lib/pegaprox-ocfs2/hookscripts/snippets/pegaprox-ocfs2-vmlock.sh'
    assert F.SNIPPET_DIR == SNIPPET_STORE['path'] and F.SNIPPET_STORAGE == SNIPPET_STORE['storage']


def test_the_storage_of_a_new_datastore_takes_images_alone_and_snippets_there_are_unsupported():
    # a hookscript root runs at every start never lies where a host outside the cluster can write
    src = open(FL.__file__, encoding='utf-8').read()
    assert "'path': ocfs2_files.mountpoint(sid), 'content': 'images'," in src and 'STORAGE_CONTENT' not in src
    on = E.storages_on_mounts([dict(N.STORAGES[4], content='images,snippets')], ['/mnt/pve/ocfsdata'])
    (it,) = [i for i in E.storage_items(on, {}) if i['code'] == 'storage_content_unsupported']
    assert 'also takes snippets; on OCFS2 only images are supported' in it['message']


def test_a_datastore_delete_counts_a_copy_left_there_as_a_volume():
    class Reads:
        def list(self, path):
            if path.endswith('/content'):
                return [{'volid': OLD_HS, 'content': 'snippets'}]
            return []
    got = FL._references(None, Reads(), ['node1'], ['ocfsdata'], [N.STORAGES[4]])
    assert got['found']['volumes'] == [OLD_HS]
    assert [i for i in got['items'] if i['code'] == 'storage_has_volumes']


# --- the step, through a real bash -----------------------------------------------------------------

@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    os.symlink(shutil.which('sha1sum'), os.path.join(n.real, 'sha1sum'))
    N.dirs(n.path('usr/lib/pegaprox'))
    with open(os.path.join(PKG, F.SNIPPET)) as fh:
        n.f(f'usr/lib/pegaprox/{F.SNIPPET}', fh.read(), 0o755)
    n.f('usr/lib/pegaprox/ocfs2-vmlock', f'#!/bin/bash\n# PegaProx OCFS2 node bundle 16\nexec bash "{PKG}/ocfs2-vmlock" "$@"\n',
        0o755)
    N.dirs(n.path('etc/pve/local/qemu-server'))
    n.f('mnt/pve/ocfsdata/images/100/vm-100-disk-0.qcow2', 'QFI')
    # Proxmox VE resolves the volume through storage.cfg
    n.rec('pvesm', f'[ "$*" = "path {HS}" ] && echo {F.SNIPPET_PATH}\n')
    for v, extra in ((100, ''), (101, 'hookscript: local:snippets/backup-hook.pl\n'), (102, f'hookscript: {HS}\n'),
                     (103, 'hookscript: other:snippets/pegaprox-ocfs2-vmlock.sh\n'), (105, f'hookscript: {OLD_HS}\n')):
        n.f(f'etc/pve/local/qemu-server/{v}.conf', f'cores: 2\n{extra}scsi0: ocfsdata:{v}/vm-{v}-disk-0.qcow2\n'
                                                   f'\n[snap]\nhookscript: local:snippets/old.pl\n')
    # qm set writes the hookscript into the config, as Proxmox VE does, after the digest check
    root = n.root
    n.rec('qm', f'''\
        [ "$1" = set ] || exit 2
        v=$2; shift 2
        while [ $# -gt 0 ]; do case $1 in --hookscript) hs=$2; shift ;; --digest) dg=$2; shift ;; esac; shift; done
        f="{root}/etc/pve/local/qemu-server/$v.conf"
        [ "$(sha1sum < "$f" | cut -d' ' -f1)" = "$dg" ] || {{ echo "detected modified configuration" >&2; exit 25; }}
        grep -v '^hookscript:' "$f" | sed "1i hookscript: $hs" > "$f.new" && mv "$f.new" "$f"
    ''')
    return n


def _guard(node, vms):
    call = T.vmguard(vms)
    out = node.run_text(T.script('vmguard'), data=call.data)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


def test_the_step_puts_the_snippet_and_sets_the_hookscript_only_where_it_is_what_was_read(node):
    conf = node.path('etc/pve/local/qemu-server/100.conf')
    before = hashlib.sha1(open(conf, 'rb').read()).hexdigest()
    res = _guard(node, {100: None, 101: None, 102: None, 103: 'other', 104: None, 105: 'ocfsdata'})
    assert res['ok'], res
    assert res['snippet'] is True
    assert res['vms'] == {100: ('set', ''), 101: ('other', 'local:snippets/backup-hook.pl'), 102: ('already', ''),
                          103: ('set', ''), 104: ('gone', ''), 105: ('set', '')}
    # the snippet through the node's guard, on the node and executable; nothing on the datastore
    snip = node.path(F.SNIPPET_PATH.lstrip('/'))
    assert stat.S_IMODE(os.stat(snip).st_mode) == 0o755
    assert not os.path.exists(node.path('mnt/pve/ocfsdata/snippets'))
    assert node.called('pvesm') == [f'path {HS}']
    # qm set with the digest of the config as read; the snapshot's own line is not the VM's
    assert f'set 100 --hookscript {HS} --digest {before}' in node.called('qm')
    assert open(conf).read().startswith(f'hookscript: {HS}\ncores: 2\n')
    assert 'hookscript: local:snippets/backup-hook.pl' in node.read('etc/pve/local/qemu-server/101.conf')
    assert [c.split()[1] for c in node.called('qm')] == ['100', '103', '105']
    assert f'hookscript: {HS}\n' in node.read('etc/pve/local/qemu-server/105.conf')


def test_a_config_that_changed_after_the_digest_fails_that_vm_alone(node):
    node.rec('qm', 'echo "400 Parameter verification failed. digest: detected modified configuration" >&2\nexit 25\n')
    res = _guard(node, {100: None})
    assert res['ok'] and res['vms'][100][0] == 'failed' and 'qm set ended with exit 25' in res['vms'][100][1]


@pytest.mark.parametrize('pvesm, why', [
    ('echo /mnt/pve/ocfsdata/snippets/pegaprox-ocfs2-vmlock.sh', 'is /mnt/pve/ocfsdata/snippets/pegaprox-ocfs2-vmlock.sh'),
    ('echo "storage \'pegaprox-snippets\' does not exist" >&2; exit 255', 'is not there'),
])
def test_a_storage_that_leads_the_volume_elsewhere_refuses_the_step(node, pvesm, why):
    # a storage of that name somewhere else is not PegaProx's: no VM gets a hookscript it does not know
    node.rec('pvesm', pvesm + '\n')
    res = _guard(node, {100: None})
    assert res['ok'] is False and res['error'].startswith('storage_differs ') and why in res['error'], res
    assert node.called('qm') == []


def test_a_node_without_the_guard_of_bundle_16_refuses_the_step(node):
    # node bundle 15 would put the snippet onto the datastores
    node.f('usr/lib/pegaprox/ocfs2-vmlock', f'#!/bin/bash\n# PegaProx OCFS2 node bundle 15\nexec bash "{PKG}/ocfs2-vmlock" "$@"\n',
           0o755)
    res = _guard(node, {100: None})
    assert res['ok'] is False and res['error'].startswith('no_guard ') and '(node bundle 15)' in res['error']
    assert node.called('qm') == [] and not os.path.exists(node.path(F.SNIPPET_PATH.lstrip('/')))
    os.unlink(node.path('usr/lib/pegaprox/ocfs2-vmlock'))
    res = _guard(node, {100: None})
    assert res['ok'] is False and res['error'].startswith('no_guard ') and node.called('qm') == []


def test_the_builder_refuses_what_the_step_would():
    for vms in ({}, {0: None}, {'100': None}, {100: 'bad id!'}, {100: 'pegaprox-snippets'},
                {v: None for v in range(1, T.VMGUARD_MAX + 2)}):
        with pytest.raises(T.StepError):
            T.vmguard(vms)
    call = T.vmguard({101: 'ocfsdata', 100: None})
    assert call.data == 'pegaprox-ocfs2-step vmguard 1\nVMS=100=-,101=ocfsdata\nend\n'
    assert call.timeout <= T.STEP_MAX


# --- Guard VM starts ---------------------------------------------------------------------------------

class GuardShell:
    """A node login that answers the vmguard step from the configs of a QemuPve."""

    def __init__(self, pve, node, refuse=None, sent=None):
        self.pve, self.node, self.refuse, self.closed = pve, node, refuse, False
        self.sent = sent if sent is not None else []

    def close(self):
        self.closed = True

    def run(self, script, data=None, timeout=None, limit=None):
        assert script == T.script('vmguard'), 'a script that is not the vmguard step went to the node'
        lines = data.rstrip('\n').split('\n')
        doc = dict(ln.split('=', 1) for ln in lines[1:-1])
        self.sent.append((self.node, doc))
        head = ['~~pp-ocfs2-step vmguard 1']
        if self.refuse:
            return 3, '\n'.join(head + [f'refused {self.refuse} said the test', '~~end pp-ocfs2-step vmguard refused']), ''
        hs = HS
        out = ['snippet ok']
        for pair in doc['VMS'].split(','):
            v, was = pair.split('=')
            g = self.pve.guests.get(int(v))
            if g is None or g['node'] != self.node:
                out.append(f'vm {v} gone')
                continue
            cur = g['config'].get('hookscript')
            if cur == hs:
                out.append(f'vm {v} already')
            elif cur != (None if was == '-' else f'{was}:snippets/{F.SNIPPET}'):
                out.append(f'vm {v} other {cur}')
            else:
                g['config']['hookscript'] = hs
                out.append(f'vm {v} set')
        return 0, '\n'.join(head + out + ['~~end pp-ocfs2-step vmguard ok']) + '\n', ''


class GuardPve(QemuPve):
    """QemuPve with the storage contents the plan lists and storage writes."""

    def read(self, path):
        if path.startswith('/nodes/') and path.endswith('/content'):
            sid = path.split('/')[4]
            return [{'volid': f'{sid}:{v}/vm-{v}-disk-0.qcow2', 'vmid': v, 'content': 'images', 'format': 'qcow2'}
                    for v, g in sorted(self.guests.items()) if f'{sid}:{v}/' in str(g['config'].get('scsi0'))]
        return super().read(path)

    def write(self, method, url, data=None, params=None, **kw):
        path = url.split('/api2/json', 1)[1]
        if method == 'POST' and path == '/storage':
            self.calls.append((method, path, dict(data or {})))
            self.storages.append({k: v for k, v in (data or {}).items()})
            return types.SimpleNamespace(status_code=200, text='{"data": null}', json=lambda: {'data': None})
        if method == 'PUT' and path.startswith('/storage/'):
            self.calls.append((method, path, dict(data or {})))
            e = next(e for e in self.storages if e['storage'] == path.split('/')[2])
            e.update(data or {})
            return types.SimpleNamespace(status_code=200, text='{"data": null}', json=lambda: {'data': None})
        return super().write(method, url, data=data, params=params, **kw)


def _vm(node, sid='ocfsdata', status='running', **cfg):
    return {'node': node, 'status': status, 'config': dict({'name': 'g', 'scsi0': f'{sid}:VMID/disk'}, **cfg)}


@pytest.fixture
def world(db, monkeypatch):
    from _ocfs2_flows import db_domain
    from pegaprox.globals import cluster_managers
    db_domain()
    st.save_switch('ocfs2_enabled', True)
    # a look read the node scripts of every node: without one no node counts as having the snippet
    monkeypatch.setitem(H._cache, (CID, N.CLUSTER), {'scripts': {n: G.LOCAL_BUNDLE for n in ('node1', 'node2', 'node3')}})
    # 103 still names the copy node bundle 15 put on the datastore, 106 has the hookscript already
    guests = {100: _vm('node1'), 101: _vm('node2', hookscript='local:snippets/backup-hook.pl'),
              102: _vm('node2', status='stopped'), 103: _vm('node3', hookscript=OLD_HS),
              104: _vm('node1', scsi0='local-lvm:vm-104-disk-0'), 105: _vm('node3', sid='ocfsbase'),
              106: _vm('node1', hookscript=HS)}
    for v, g in guests.items():
        g['config']['scsi0'] = g['config']['scsi0'].replace('VMID', f'{v}/vm-{v}-disk-0.qcow2')
    storages = [dict(e, content='images,snippets') if e['storage'] == 'ocfsdata' else dict(e) for e in N.STORAGES]
    pve = GuardPve(guests, storages=storages)
    mgr = pve.manager()
    mgr.get_task_status.side_effect = lambda node, upid: pve.tasks.get(upid)
    sent, shells = [], []

    def opener(_mgr, n):
        s = GuardShell(pve, n, sent=sent, refuse=world_refuse.get(n))
        shells.append(s)
        return s
    world_refuse = {}
    monkeypatch.setattr(G, '_opener', opener)
    monkeypatch.setitem(cluster_managers, CID, mgr)
    return types.SimpleNamespace(pve=pve, mgr=mgr, sent=sent, shells=shells, refuse=world_refuse)


def _plan(w):
    return FL.make_plan('vm-guard', CID, w.mgr, {})


def test_the_plan_names_what_gets_the_hookscript_and_leaves_an_own_one(world):
    p = _plan(world)
    assert p.ok, p.public()['refusals']
    assert p.facts['guard'] == [{'vmid': 100, 'node': 'node1', 'was': None}, {'vmid': 102, 'node': 'node2', 'was': None},
                                {'vmid': 103, 'node': 'node3', 'was': 'ocfsdata'}]
    assert p.facts['own'] == [101] and p.facts['guarded'] == 1
    assert p.facts['storage'] == ('create', ['node1', 'node2', 'node3']) and p.facts['storages'] == ['ocfsdata']
    assert [s['id'] for s in p.steps] == ['storage', 'guard-node1', 'guard-node2', 'guard-node3', 'datastores']
    (own,) = [i for i in p.items if i['code'] == 'vm_start_own_hookscript']
    assert own['severity'] == 'info' and 'VM 101 have a hookscript of their own, which stays' in own['message']
    pub = p.public()
    assert pub['confirm']['password'] is True and pub['confirm']['type_text'] == []
    assert p.ctx['guests'] == [{'vmid': 100, 'type': 'qemu'}, {'vmid': 102, 'type': 'qemu'},
                               {'vmid': 103, 'type': 'qemu'}]


def test_the_job_makes_the_storage_on_the_nodes_and_sets_the_hookscript_over_the_node_login(world, db):
    from pegaprox.core import ocfs2_jobs as J
    p = _plan(world)
    run = J.Run(CID, 'vm-guard', domain=N.CLUSTER, digest=p.digest(), user='root')
    run.start()
    FL.runners()['vm-guard'](run, p)
    row = run.row()
    assert row['state'] == 'done', row
    # a directory storage on each node, not shared, for the domain nodes
    assert ('POST', '/storage', dict(SNIPPET_STORE, shared=0)) in world.pve.wrote('POST')
    assert [c[0] for c in world.pve.wrote() if c[1] == '/storage' or c[1] == '/storage/ocfsdata'] == ['POST', 'PUT']
    for v in (100, 102, 103):
        assert world.pve.guests[v]['config']['hookscript'] == HS, v
    assert world.pve.guests[101]['config']['hookscript'] == 'local:snippets/backup-hook.pl'
    assert sorted((n, d['VMS']) for n, d in world.sent) == [('node1', '100=-'), ('node2', '102=-'),
                                                           ('node3', '103=ocfsdata')]
    # the datastore takes images alone again once nothing names the copy there
    assert ('PUT', '/storage/ocfsdata', {'content': 'images'}) in world.pve.wrote('PUT')
    # never through the API token: no config write of a hookscript went to Proxmox VE
    assert not [c for c in world.pve.wrote() if 'hookscript' in (c[2] or {})]
    assert all(s.closed for s in world.shells)
    steps = {s['step']: s for s in row['steps']}
    assert steps['VM 100']['state'] == 'ok' and 'hookscript of the VM start guard is set' in steps['VM 100']['message']
    audit = [a['details'] for a in db.get_audit_log(limit=20, action='ocfs2.vm.guard')]
    assert any(a.startswith(f'VM 100 on node1: hookscript {HS} set') for a in audit)
    # nothing left: the next plan refuses
    p = _plan(world)
    assert [i['code'] for i in p.refusals] == ['vm_guard_nothing']


def test_a_node_whose_scripts_have_no_guard_fails_its_vms_and_the_rest_goes_on(world):
    from pegaprox.core import ocfs2_jobs as J
    world.refuse['node2'] = 'no_guard'
    world.refuse['node3'] = 'storage_differs'
    p = _plan(world)
    run = J.Run(CID, 'vm-guard', domain=N.CLUSTER, digest=p.digest(), user='root')
    run.start()
    FL.runners()['vm-guard'](run, p)
    row = run.row()
    assert row['state'] == 'partial', row
    assert world.pve.guests[100]['config']['hookscript'] == HS and 'hookscript' not in world.pve.guests[102]['config']
    steps = {s['step']: s for s in row['steps']}
    assert steps['VM 102']['state'] == 'failed' and 'no_guard' in steps['VM 102']['message']
    # VM 103 still names the copy on ocfsdata: that storage keeps snippets
    assert world.pve.guests[103]['config']['hookscript'] == OLD_HS
    assert steps['datastores']['state'] == 'failed' and 'ocfsdata keeps snippets' in steps['datastores']['message']
    assert not [c for c in world.pve.wrote('PUT') if c[1] == '/storage/ocfsdata']


def test_nothing_moves_while_a_domain_node_runs_an_older_node_bundle(world, monkeypatch):
    # a node without the snippet on it could not start a guarded VM that moves there
    monkeypatch.setitem(H._cache, (CID, N.CLUSTER), {'scripts': {'node1': 16, 'node2': 15, 'node3': 16}})
    p = _plan(world)
    assert p.facts['guard'] == [] and p.facts['left'] == [100, 102, 103]
    (old,) = [i for i in p.items if i['code'] == 'scripts_outdated']
    assert old['message'].startswith('node2 runs node scripts older than node bundle 16')
    # the storage still comes, and no datastore loses snippets while VM 103 names the copy there
    assert [s['id'] for s in p.steps] == ['storage'] and p.facts['storages'] == []
    assert G.guard_vm(world.mgr, CID, 100, 'create') == 'skipped' and world.sent == []



def test_a_node_the_last_look_could_not_read_holds_the_vms_back_too(world, monkeypatch):
    # node2 was unreadable at the last look: it may still run scripts without the snippet
    monkeypatch.setitem(H._cache, (CID, N.CLUSTER), {'scripts': {'node1': 16, 'node2': None, 'node3': 16}})
    p = _plan(world)
    assert p.facts['guard'] == [] and p.facts['left'] == [100, 102, 103]
    (old,) = [i for i in p.items if i['code'] == 'scripts_outdated']
    assert old['message'].startswith('node2 runs node scripts older than node bundle 16, or the last look')
    assert G.guard_vm(world.mgr, CID, 100, 'create') == 'skipped' and world.sent == []
    # a node missing from the look's map counts the same
    monkeypatch.setitem(H._cache, (CID, N.CLUSTER), {'scripts': {'node1': 16, 'node3': 16}})
    assert _plan(world).facts['left'] == [100, 102, 103]

def test_a_storage_of_that_name_that_is_not_pegaproxs_is_refused(world):
    world.pve.storages.append(dict(SNIPPET_STORE, path='/mnt/pve/ocfsdata'))
    p = _plan(world)
    (it,) = [i for i in p.refusals if i['code'] == 'vm_start_guard_storage']
    assert 'not a directory storage on /var/lib/pegaprox-ocfs2/hookscripts' in it['message']
    world.pve.storages[-1] = dict(SNIPPET_STORE, shared=1)
    assert 'marked shared' in [i for i in _plan(world).refusals if i['code'] == 'vm_start_guard_storage'][0]['message']
    assert G.guard_vm(world.mgr, CID, 100, 'create') == 'failed' and world.sent == []
    # one that is PegaProx's but lacks a domain node is offered there
    world.pve.storages[-1] = dict(SNIPPET_STORE, nodes='node1,node9')
    p = _plan(world)
    assert p.ok and p.facts['storage'] == ('nodes', ['node1', 'node2', 'node3', 'node9'])


def test_the_switch_off_refuses_the_plan(world):
    st.save_switch(st.SWITCH_VM_START_GUARD, False)
    assert 'vm_guard_off' in [i['code'] for i in _plan(world).refusals]


def test_the_route_wants_the_digest_the_password_and_vm_config_on_each_vm(api, db, world, monkeypatch):
    from pegaprox.api import ocfs2 as R
    api.set_manager(CID, world.mgr)
    admin = api.as_user(_seed_user(db, 'root', role='admin'))
    url = f'/api/clusters/{CID}/ocfs2/vm-guard'
    r = admin.post(url, json={'password': 'x'})
    assert r.status_code == 400 and r.get_json()['code'] == 'consent_required'
    r = admin.post(url, json={'digest': 'a' * 64})
    assert r.status_code == 401
    seen = {}

    def start(cid, mgr, op, params, data, vet=None):
        seen.update(op=op, params=params, vet=vet)
        return R.jsonify({'success': True}), 202
    monkeypatch.setattr(R, '_start', start)
    monkeypatch.setattr(R, '_password', lambda data, action: None)
    r = admin.post(url, json={'digest': 'a' * 64, 'password': 'pw'})
    assert r.status_code == 202 and seen['op'] == 'vm-guard' and seen['params'] == {}
    assert seen['vet'] is not None


# --- what PegaProx makes there gets it by itself -------------------------------------------------------

def test_a_vm_pegaprox_made_there_gets_the_hookscript_once_its_task_ended(world):
    world.pve.guests[100]['config'].pop('hookscript', None)
    upid, _ok = world.pve._task('node1', 'qmcreate', 100)
    started = []
    real = G._launch

    def launch(key, target, *args):
        started.append(key)
        target(*args)
        return True
    G._launch = launch
    try:
        assert G.guard_after(CID, upid, 100, 'create', mgr=world.mgr) is True
    finally:
        G._launch = real
    assert started == [(CID, upid)]
    assert world.pve.guests[100]['config']['hookscript'] == HS
    # own hookscript, a template, a VM off the datastores: left as they are
    assert G.guard_vm(world.mgr, CID, 101, 'clone') == 'skipped'
    assert G.guard_vm(world.mgr, CID, 104, 'create') == 'skipped'
    assert G.guard_vm(world.mgr, CID, 100, 'create') == 'already'


def test_a_vm_on_the_copy_of_bundle_15_gets_the_hookscript_on_the_node(world):
    world.pve.storages.append(dict(SNIPPET_STORE))
    world.pve.guests[103]['config']['scsi0'] = 'ocfsdata:103/vm-103-disk-0.qcow2'
    assert G.guard_vm(world.mgr, CID, 103, 'disk move') == 'set'
    assert world.pve.guests[103]['config']['hookscript'] == HS
    assert ('node3', {'VMS': '103=ocfsdata'}) in world.sent
    # the storage was there with every domain node: nothing written to it, nor to the datastore
    assert not [c for c in world.pve.wrote() if c[1].startswith('/storage')]


def test_nothing_is_set_with_either_switch_off(world):
    st.save_switch(st.SWITCH_VM_START_GUARD, False)
    assert G.guard_after(CID, 'UPID:node1:0:0:0:qmcreate:100:root@pam:', 100, 'create') is False
    assert G.guard_vm(world.mgr, CID, 100, 'create') == 'skipped'
    st.save_switch(st.SWITCH_VM_START_GUARD, True)
    st.save_switch('ocfs2_enabled', False)
    assert G.guard_vm(world.mgr, CID, 100, 'create') == 'skipped'
    assert world.sent == []


def test_the_copies_pegaprox_follows_and_its_create_ask_for_the_guard(monkeypatch):
    asked = []
    monkeypatch.setattr(G, 'guard_after', lambda *a, **kw: asked.append(a) or True)
    upid = 'UPID:node1:00001234:00005678:6789ABCD:qmclone:200:root@pam:'
    assert ocfs2_aio.follow(CID, upid, 200, None, 'clone')
    assert asked == [(CID, upid, 200, 'clone')]
    with ocfs2_aio._lock:
        ocfs2_aio._follow[:] = [f for f in ocfs2_aio._follow if f['upid'] != upid]
    from pegaprox.core import manager
    src = open(manager.__file__, encoding='utf-8').read()
    assert "ocfs2_vmguard.guard_after(self.id, task_data.get('data'), vmid, 'create', mgr=self)" in src
    from pegaprox.core import v2p, xhm
    assert "ocfs2_vmguard.guard_soon(self.target_cluster, self.proxmox_vmid, 'import')" in \
        open(v2p.__file__, encoding='utf-8').read()
    # MK Dec 2026 - the cross-hypervisor import sets the guard before it starts the VM
    assert "ocfs2_vmguard.guard_vm(tgt_mgr, cid, new_vmid, 'import')" in open(xhm.__file__, encoding='utf-8').read()


def test_a_fast_clone_takes_no_hookscript_through_the_token_and_gets_its_own():
    create, _attach, _pairs = ocfs2_clone.clone_config(
        {'name': 'src', 'hookscript': HS, 'scsi0': 'ocfsdata:100/vm-100-disk-0.qcow2,aio=native'}, 100, 200, 'ocfsdata')
    assert 'hookscript' not in create
    src = open(ocfs2_clone.__file__, encoding='utf-8').read()
    assert "ocfs2_vmguard.guard_vm(mgr, cid, newid, 'fast clone')" in src


# --- the probe ------------------------------------------------------------------------------------------

def sec(lines):
    return {'state': 'ok', 'rc': 0, 'lines': list(lines)}


HOLDER = {'FORMAT': '1', 'VMID': '100', 'MODE': 'take', 'PID': '4242', 'STARTED': str(N.CLOCK - 900),
          'STATE': 'holding', 'HELD': str(N.CLOCK - 899), 'HERE': '', 'IMAGES': '2', 'BUSY': '', 'BUSY_COUNT': '0'}


def test_the_probe_reads_the_switch_as_the_guard_does_the_holders_and_what_runs():
    r = P.parse_vmlock(sec(N.vmlock_lines()))
    assert r == {'state': 'ok', 'error': None, 'switch_file': False, 'switch': True, 'now': N.CLOCK, 'snippet': 'ok',
                 'holders': {}, 'running': {}, 'more': False}
    for how in ('missing', 'differs'):
        assert P.parse_vmlock(sec(N.vmlock_lines(snippet=how)))['snippet'] == how
    r = P.parse_vmlock(sec(N.vmlock_lines(switch=F.vmlock_conf(False).splitlines(), holders={100: (True, HOLDER)},
                                          running={100: N.CLOCK - 901, 101: None})))
    assert (r['switch_file'], r['switch']) == (True, False)
    assert r['holders'] == {100: {'alive': True, 'mode': 'take', 'state': 'holding', 'started': N.CLOCK - 900,
                                  'held': N.CLOCK - 899, 'here': None, 'images': 2, 'busy': [], 'busy_count': 0}}
    assert r['running'] == {100: N.CLOCK - 901, 101: None}
    for text in ([], ['GUARD=0'], ['FORMAT=2', 'GUARD=0'], ['FORMAT=1', 'GUARD=0', 'X=1'], ['FORMAT=1', 'GUARD=no']):
        assert P.vmlock_switch(text) is True, text
    assert P.vmlock_switch(['# x', 'GUARD=0', 'FORMAT=1']) is False


@pytest.mark.parametrize('mutate', [
    lambda f: f[:-1],
    lambda f: ['switch 2'] + f[1:],
    lambda f: f[:1] + ['s GUARD=0'] + f[1:],
    lambda f: f[:-1] + ['holder 100 2', 'done'],
    lambda f: f[:-1] + ['run 100 x', 'done'],
    lambda f: f[:-1] + ['hello', 'done'],
    lambda f: [ln for ln in f if not ln.startswith('snippet ')],
    lambda f: [('snippet maybe' if ln.startswith('snippet ') else ln) for ln in f],
])
def test_a_vmlock_answer_that_is_not_whole_is_unknown(mutate):
    r = P.parse_vmlock(sec(mutate(N.vmlock_lines())))
    assert r['state'] == 'unknown' and r['holders'] == {} and r['switch'] is None


def test_the_probe_script_reads_the_real_files_on_a_node(tmp_path):
    n = N.NodeRoot(tmp_path)
    n.probe_parts()
    n.f('etc/pegaprox/ocfs2/vmlock', F.vmlock_conf(False))
    N.dirs(os.path.join(n.root, 'run/pegaprox-ocfs2/vmlock'))
    n.f('run/pegaprox-ocfs2/vmlock/100.state', ''.join(f'{k}={v}\n' for k, v in HOLDER.items()))
    N.dirs(os.path.join(n.root, 'proc/4242'))
    n.f('run/qemu-server/100.pid', '5151\n')
    n.f('proc/5151/cmdline', '\x00'.join(['/usr/bin/kvm', '-id', '100', '']))
    # a pid file whose process is another VM's QEMU (the pid went to it)
    n.f('run/qemu-server/102.pid', '5152\n')
    n.f('proc/5152/cmdline', '\x00'.join(['/usr/bin/kvm', '-id', '999', '']))
    res = P.parse_probe(n.run(n.rooted(P.HEALTH_SCRIPT)).stdout, node='node1')
    v = res['vmlock']
    assert v['state'] == 'ok', v
    assert v['switch'] is False and v['holders'][100]['alive'] is True and v['holders'][100]['images'] == 2
    assert list(v['running']) == [100] and isinstance(v['running'][100], int)
    assert res['units']['units']['pegaprox-ocfs2-vmlock.timer']['active'] is not None
    # the snippet in the storage of the node, against the one of the node scripts
    assert v['snippet'] == 'missing'
    with open(os.path.join(PKG, F.SNIPPET)) as fh:
        text = fh.read()
    n.f(f'usr/lib/pegaprox/{F.SNIPPET}', text, 0o755)
    n.f(F.SNIPPET_PATH.lstrip('/'), text, 0o755)
    assert P.parse_probe(n.run(n.rooted(P.HEALTH_SCRIPT)).stdout, node='node1')['vmlock']['snippet'] == 'ok'
    n.f(F.SNIPPET_PATH.lstrip('/'), text + '# changed\n', 0o755)
    assert P.parse_probe(n.run(n.rooted(P.HEALTH_SCRIPT)).stdout, node='node1')['vmlock']['snippet'] == 'differs'


# --- the status -----------------------------------------------------------------------------------------

GUESTS = [
    {'node': 'node1', 'vmid': 100, 'type': 'qemu', 'status': 'running', 'template': False,
     'config': {'scsi0': 'ocfsdata:100/vm-100-disk-0.qcow2', 'hookscript': HS}},
    {'node': 'node2', 'vmid': 101, 'type': 'qemu', 'status': 'running', 'template': False,
     'config': {'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2'}},
    {'node': 'node2', 'vmid': 102, 'type': 'qemu', 'status': 'stopped', 'template': False,
     'config': {'scsi0': 'ocfsdata:102/vm-102-disk-0.qcow2'}},
    {'node': 'node3', 'vmid': 103, 'type': 'qemu', 'status': 'running', 'template': False,
     'config': {'scsi0': 'ocfsdata:103/vm-103-disk-0.qcow2', 'hookscript': 'local:snippets/mine.pl'}},
]
STORAGES = N.STORAGES + [SNIPPET_STORE]


def _items(per_node=None, guard=True, guests=GUESTS, storages=STORAGES):
    domain = dict(N.DOMAIN, managed=True, vm_start_guard=guard)
    look = E.Look(domain, N.domain(per_node=per_node), guests=[dict(g) for g in guests], now=N.CLOCK,
                  storages=storages)
    look.on_mounts = E.storages_on_mounts(N.STORAGES, ['/mnt/pve/ocfsdata'])
    its, unknown, view, _carry = G.items(look)
    return its, unknown, view


def _held(**kw):
    return {'holders': {100: (True, HOLDER)}, 'running': {100: N.CLOCK - 901}, **kw}


def test_a_vm_without_the_hookscript_that_runs_is_a_warning_and_an_own_one_a_note():
    its, unknown, view = _items({1: {'vmlock': _held()}, 2: {'vmlock': {'holders': {101: (True, dict(
        HOLDER, VMID='101', MODE='adopt'))}, 'running': {101: N.CLOCK - 901}}}})
    assert unknown == []
    by = {i['code']: i for i in its}
    assert set(by) == {'vm_start_unguarded', 'vm_start_own_hookscript'}, its
    assert by['vm_start_unguarded']['severity'] == 'warning' and by['vm_start_unguarded']['vmids'] == [101]
    assert '"Guard VM starts" gives them the hookscript' in by['vm_start_unguarded']['message']
    assert by['vm_start_own_hookscript']['severity'] == 'info' and by['vm_start_own_hookscript']['vmids'] == [103]
    assert view['unguarded'] == [101, 102] and view['running_unguarded'] == 1 and view['guarded'] == 1
    assert G.public(view) == {'switch': True, 'unguarded': 2, 'running_unguarded': 1, 'own': 1, 'guarded': 1,
                              'on_datastore': 0, 'twice': 0}


def test_a_vm_on_the_copy_of_a_datastore_and_a_storage_that_is_not_there_are_warnings():
    old = [dict(GUESTS[1], config=dict(GUESTS[1]['config'], hookscript=OLD_HS))] + GUESTS[2:]
    its, _u, view = _items(guests=GUESTS[:1] + old)
    (it,) = [i for i in its if i['code'] == 'vm_start_hookscript_on_datastore']
    assert (it['severity'], it['vmids'], it['count']) == ('warning', [101], 1)
    assert 'a host that has the LUN outside the cluster can change it there' in it['message']
    assert view['on_datastore'] == [101] and view['unguarded'] == [102] and G.public(view)['on_datastore'] == 1
    assert not [i for i in its if i['code'] == 'vm_start_unguarded']
    # VM 100 names the storage, which is not there, or is somebody else's
    for storages, why in ((N.STORAGES, 'it is not there'),
                          (N.STORAGES + [dict(SNIPPET_STORE, type='nfs')], 'not a directory storage')):
        (it,) = [i for i in _items(storages=storages)[0] if i['code'] == 'vm_start_guard_storage']
        assert it['vmids'] == [100] and why in it['message'], why
    # without a VM that names it, or without the storage list, nothing to say
    assert not [i for i in _items(guests=GUESTS[1:], storages=N.STORAGES)[0] if i['code'] == 'vm_start_guard_storage']
    assert not [i for i in _items(storages=None)[0] if i['code'] == 'vm_start_guard_storage']


def test_a_node_of_bundle_16_without_the_snippet_in_place_is_a_warning():
    its, _u, _v = _items({2: {'vmlock': {'snippet': 'missing'}}, 3: {'vmlock': {'snippet': 'differs'}}})
    got = {i['node']: i['message'] for i in its if i['code'] == 'vm_start_snippet_missing'}
    assert sorted(got) == ['node2', 'node3']
    assert got['node2'].startswith('The hookscript snippet of the VM start guard is not there on node2 '
                                   '(/var/lib/pegaprox-ocfs2/hookscripts/snippets/pegaprox-ocfs2-vmlock.sh)')
    assert 'is not the one of its node scripts on node3' in got['node3']
    # node bundle 15 kept no snippet there; with the guard off nothing starts it anyway
    old = {'conf_extra': {'bundle.conf': {'VERSION': '15'}}, 'vmlock': {'snippet': 'missing'}}
    assert not [i for i in _items({2: old})[0] if i['code'] == 'vm_start_snippet_missing']
    assert not [i for i in _items({2: {'vmlock': {'snippet': 'missing'}}}, guard=False)[0]
                if i['code'] == 'vm_start_snippet_missing']


def test_a_vm_on_two_nodes_is_critical_and_a_migration_is_not():
    two = {1: {'vmlock': _held()}, 2: {'vmlock': {'running': {100: N.CLOCK - 30}}}}
    its, _u, view = _items(two)
    (it,) = [i for i in its if i['code'] == 'vm_runs_twice']
    assert (it['severity'], it['vmid'], it['nodes']) == ('critical', 100, ['node1', 'node2'])
    assert it['message'].startswith('VM 100 runs on node1 and node2.') and 'A VM runs on two nodes' in it['message']
    assert view['twice'] == [100]
    # a live migration: the config is locked, or the target follows
    locked = [dict(GUESTS[0], config=dict(GUESTS[0]['config'], lock='migrate'))] + GUESTS[1:]
    assert not [i for i in _items(two, guests=locked)[0] if i['code'] == 'vm_runs_twice']
    follow = {1: {'vmlock': _held()}, 2: {'vmlock': {'holders': {100: (True, dict(
        HOLDER, MODE='follow', STATE='waiting', HELD=''))}, 'running': {100: N.CLOCK - 30}}}}
    assert not [i for i in _items(follow)[0] if i['code'] == 'vm_runs_twice']


def test_an_image_another_node_holds_is_critical_with_the_images_named():
    img = '/mnt/pve/ocfsdata/images/101/vm-101-disk-0.qcow2'
    busy = dict(HOLDER, VMID='101', MODE='adopt', BUSY=img, BUSY_COUNT='1', IMAGES='0')
    its, _u, _v = _items({1: {'vmlock': _held()}, 2: {'vmlock': {'holders': {101: (True, busy)},
                                                                 'running': {101: N.CLOCK - 900}}}})
    (it,) = [i for i in its if i['code'] == 'vm_runs_twice']
    assert it['vmid'] == 101 and it['images'] == [img]
    assert f'on node2 the VM start guard finds its image(s) {img} held by another node' in it['message']


def test_a_running_vm_without_holder_and_a_timer_that_does_not_run_are_warnings():
    its, _u, _v = _items({1: {'vmlock': {'running': {100: N.CLOCK - 900}}, 'vmlock_unit': 'enabled inactive'},
                          2: {'vmlock': {'running': {101: N.CLOCK - 60}}}})
    got = [(i['node'], i.get('vmids')) for i in its if i['code'] == 'vm_start_guard_not_running']
    # node1: the timer and VM 100; node2's VM 101 started a minute ago, the reconcile has it
    assert sorted(got, key=str) == [('node1', None), ('node1', [100])], its


def test_a_migration_that_waits_long_for_its_source_is_a_warning():
    img = '/mnt/pve/ocfsdata/images/100/vm-100-disk-0.qcow2'
    waiting = dict(HOLDER, MODE='follow', STATE='waiting', HELD='', HERE=str(N.CLOCK - 600), BUSY=img, BUSY_COUNT='1')
    its, _u, _v = _items({2: {'vmlock': {'holders': {100: (True, waiting)}, 'running': {100: N.CLOCK - 700}}}})
    (it,) = [i for i in its if i['code'] == 'vm_start_guard_waiting']
    assert (it['severity'], it['node'], it['vmid'], it['images']) == ('warning', 'node2', 100, [img])
    assert it['message'].startswith('VM 100 was migrated to node2 10 min ago, and the holder there still waits for')
    fresh = dict(waiting, HERE=str(N.CLOCK - 30))
    its, _u, _v = _items({2: {'vmlock': {'holders': {100: (True, fresh)}, 'running': {100: N.CLOCK - 700}}}})
    assert not [i for i in its if i['code'] == 'vm_start_guard_waiting']


def test_a_node_switched_otherwise_and_the_switch_off():
    its, _u, _v = _items({3: {'vmlock': {'switch': F.vmlock_conf(False).splitlines()}}})
    (it,) = [i for i in its if i['code'] == 'vm_start_guard_differs']
    assert it['node'] == 'node3' and it['message'] == (
        'The VM start guard is on on this PegaProx (ocfs2_vm_start_guard), but off on node3: "Update node scripts" '
        'writes it to the nodes.')
    its, _u, _v = _items({n: {'vmlock': {'switch': F.vmlock_conf(False).splitlines()}} for n in (1, 2, 3)}, guard=False)
    assert [i['code'] for i in its] == ['vm_start_guard_off', 'vm_start_own_hookscript']
    # a switch the look could not read compares nothing
    its, _u, _v = _items({3: {'vmlock': {'switch': F.vmlock_conf(False).splitlines()}}}, guard=None)
    assert not [i for i in its if i['code'].startswith('vm_start_guard')]


def test_a_node_of_an_older_bundle_is_left_to_scripts_outdated_and_an_unread_part_is_unknown():
    old = {'conf_extra': {'bundle.conf': {'VERSION': '14'}}, 'override': {'vmlock': []}}
    its, unknown, _v = _items({2: old})
    assert unknown == []
    its, unknown, _v = _items({2: {'override': {'vmlock': ['switch 0']}}})
    assert [(u['node'], u['what']) for u in unknown] == [('node2', 'VM start guard')]


def test_the_codes_have_their_titles_and_the_look_the_switch(db):
    titles, infos = H.titles(), H.info_titles()
    for code in ('vm_runs_twice', 'vm_start_unguarded', 'vm_start_guard_not_running', 'vm_start_guard_waiting',
                 'vm_start_guard_differs', 'vm_start_hookscript_on_datastore', 'vm_start_guard_storage',
                 'vm_start_snippet_missing'):
        assert code in titles, code
    assert {'vm_start_own_hookscript', 'vm_start_guard_off'} <= set(infos)
    from _ocfs2_flows import db_domain
    db_domain()
    (d,) = st.list_domains()
    assert H._managed_target(d)['domain']['vm_start_guard'] is True
    st.save_switch(st.SWITCH_VM_START_GUARD, False)
    assert [t['domain']['vm_start_guard'] for t in H.targets([d])] == [False]
