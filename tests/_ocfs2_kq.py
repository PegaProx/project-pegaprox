"""A domain of _ocfs2_flows whose nodes know kernels and pins, and a manager that puts them
into maintenance and reboots them, for the kernel check (core/ocfs2_kq.py).

Each node keeps {'running', 'pin', 'nextpin', 'kernels', 'boot'} in Cluster.kstate; the probe,
the kernel step and the reboot read and change it. A reboot starts the one-time pin (and drops
it, as proxmox-boot-cleanup does once userspace runs), else the pin, else the newest kernel,
gives the node a new boot id and brings it back into its domain the way its units do at boot.
A node in Cluster.dies never comes back and takes no login; one in Cluster.stays takes the
reboot and goes on as it was.

MK Dec 2026
"""
import types

import _ocfs2_flows as FF
import _ocfs2_node as N
from pegaprox.core import ocfs2_kq as K, ocfs2_maint as M, ocfs2_probe

NEWEST = '7.0.14-26-pve'
EPOCH = 1764590400


def _kernel(shell, doc):
    c, node = shell.c, shell.node
    st = c.kstate[node]
    a = doc['ACTION']
    c.calls.append((node, f'kernel:{a}', dict(doc)))
    why = shell._failed(f'kernel:{a}')
    if why:
        return shell._frame('kernel', [f'failed {why}'], 'failed')

    def state():
        return [f"running {st['running']}", f"pin {st['pin']}", f"nextpin {st['nextpin']}",
                f"grubpin {st['nextpin'] if st['nextpin'] != '-' else st['pin']}", 'esp 0']
    if a == 'list':
        return shell._frame('kernel', state() + [f'kernel {k}' for k in st['kernels']] + ['done'])
    if a == 'read':
        return shell._frame('kernel', state() + ['done'])
    if a == 'pin':
        before, running, nxt = st['pin'], doc['RUNNING'], doc.get('NEXT')
        if 'BEFORE' in doc and before != doc['BEFORE']:
            return shell._frame('kernel', [f"refused the pin is {before} now, not {doc['BEFORE']} as read before"],
                                'refused')
        st['pin'] = running
        lines = [f'before {before}', f'pinned {running}']
        if nxt:
            st['nextpin'] = nxt
        if shell._failed('kernel:readback'):
            st['pin'], st['nextpin'] = before, '-'
            return shell._frame('kernel', lines + ['nextboot -', 'esp 0', f'undone {before}',
                                                   "failed GRUB's default names ?, not " + (nxt or running)], 'failed')
        return shell._frame('kernel', lines + [f"nextboot {st['nextpin']}", 'esp 0', f'boots {nxt or running}',
                                               'done'])
    before, expect = doc['BEFORE'], doc.get('EXPECT')
    if expect and st['pin'] not in (expect, before):
        return shell._frame('kernel', [f"refused the pin is {st['pin']} now, not the one PegaProx set ({expect})"],
                            'refused')
    st['pin'] = before
    # a one-time pin goes only for a caller that set one itself
    if doc.get('ONCE') == '1':
        st['nextpin'] = '-'
    return shell._frame('kernel', [f'pin {before}', 'done'])


def _kq(shell, doc):
    c, node = shell.c, shell.node
    a = doc['ACTION']
    c.calls.append((node, f'kq:{a}', dict(doc)))
    why = shell._failed(f'kq:{a}')
    if why:
        return shell._frame('kq', [f'failed {why}'], 'failed')
    if a == 'modules':
        return shell._frame('kq', [f'module {m} {0 if m in c.kq_unloaded else 1}' for m in ocfs2_probe.BOOT_MODULES])
    if a == 'kmsg':
        # what the real step printed on a made-up node, where a test ran it there
        if c.kq_kmsg_answer is not None:
            return c.kq_kmsg_answer
        lines = [f'line {ln}' for ln in c.kq_kmsg[:5]]
        return shell._frame('kq', lines + [f'errors {len(c.kq_kmsg)}', f'orphans {c.kq_orphans}'])
    key = (doc['STOREID'], doc['JOB'])
    files = c.scratch.setdefault(key, {})
    if a == 'clean':
        c.scratch.pop(key, None)
        return shell._frame('kq', ['cleaned'])
    name = doc.get('NAME')
    if a == 'write':
        files[name] = FF.sha(f'{node}:{name}')
        return shell._frame('kq', [f'sum {files[name]}'])
    if a == 'verify':
        seen = files.get(name)
        if seen is None:
            return shell._frame('kq', [f'failed {name} is not there on this node'], 'failed')
        if node in c.kq_stale:
            seen = '0' * 64
        return shell._frame('kq', [f"match {1 if seen == doc['SUM'] else 0}"])
    if a == 'reflink':
        files[name + '.clone'] = files[name]
        return shell._frame('kq', ['cloned'])
    if a == 'punch':
        files[name] = 'hole'
        return shell._frame('kq', ['punched 131072 67108864 98304 67108864'])
    pp = files.setdefault('pingpong', 0) + int(doc['COUNT'])
    files['pingpong'] = pp
    return shell._frame('kq', [f'seen {pp}'])


FF.register_answer('kernel', _kernel)
FF.register_answer('kq', _kq)


def make(monkeypatch, env):
    """Kernels and pins on the nodes of env, a clock for the soak, and the manager's part."""
    c, mgr = env.c, env.mgr
    c.kstate = {n: {'running': N.KERNELS[FF.IDX[n]], 'pin': '-', 'nextpin': '-', 'kernels': list(N.VMLINUZ),
                    'boot': N.BOOT_ID} for n in FF.NODES}
    c.scratch, c.kq_unloaded, c.kq_kmsg, c.kq_stale = {}, set(), [], set()
    # refused reads of a deleted inode the kmsg check counts apart
    c.kq_orphans = 0
    c.kq_kmsg_answer = None
    c.dies, c.stays, c.boots_other = set(), set(), {}
    real = N.bodies

    def bodies(i, **kw):
        st = c.kstate[f'node{i}']
        kw.setdefault('kernel', st['running'])
        boot = dict(kw.get('boot') or {})
        boot.setdefault('pin', st['pin'])
        boot.setdefault('nextpin', st['nextpin'])
        boot.setdefault('kernels', {k: (0 if k in st.get('noinitrd', ()) else 1, '-') for k in st['kernels']})
        boot.setdefault('grubdefault', st.get('grub', '0'))
        kw['boot'] = boot
        b = real(i, **kw)
        b['dmstat'] = [f"boot {st['boot']}" if ln.startswith('boot ') else ln for ln in b['dmstat']]
        return b
    monkeypatch.setattr(N, 'bodies', bodies)
    clock = [EPOCH]
    monkeypatch.setattr(K, '_now', lambda: clock[0])
    monkeypatch.setattr(K, '_mono', lambda: clock[0])
    monkeypatch.setattr(K, '_sleep', lambda s: clock.__setitem__(0, clock[0] + s))
    mgr.nodes_in_maintenance = {}
    env.left, env.moved = {}, []

    def enter(node, who='system', **kw):
        c.calls.append((node, 'maintenance:enter', None))
        # the end of the evacuation: the node leaves its domain, unless a check does that
        env.left[node] = M.leave(mgr, node)
        task = types.SimpleNamespace(status='completed', failed_vms=list(env.__dict__.get('stuck', [])),
                                     error=None)
        mgr.nodes_in_maintenance[node] = task
        return task

    def exit_(node, who='system', ocfs2='async'):
        c.calls.append((node, f'maintenance:exit:{ocfs2}', None))
        mgr.nodes_in_maintenance.pop(node, None)
        return True

    def reboot(node):
        c.calls.append((node, 'reboot', None))
        st, n = c.kstate[node], c.nodes[node]
        if node in c.stays:
            return True, ''
        if node in c.dies:
            c.fail[(node, 'login')] = 'No route to host'
            return True, ''
        st['boot'] = f"{sum(1 for x in c.calls if x[1] == 'reboot'):08x}-0000-4000-8000-000000000000"
        st['running'] = c.boots_other.pop(node, None) or (
            st['nextpin'] if st['nextpin'] != '-' else st['pin'] if st['pin'] != '-' else NEWEST)
        st['nextpin'] = '-'
        # the marker lived in /run; the units bring o2cb and the datastores back
        n.maint_marker = None
        n.online = True
        n.units['o2cb.service'][1] = 'active'
        n.mounts['ocfsdata'] = N.DATA
        return True, ''

    mgr.enter_maintenance_mode.side_effect = enter
    mgr.exit_maintenance_mode.side_effect = exit_
    mgr._count_vms_on_node.side_effect = lambda node: 0
    mgr.reboot_node_now.side_effect = reboot
    mgr._wait_for_node_online.side_effect = lambda node, timeout=600, since=None: node not in c.dies | c.stays
    mgr.maintenance_capacity_preview.side_effect = lambda node, threshold=90.0: {'headroom_sufficient': True}
    mgr.get_vm_resources.side_effect = lambda max_age=0: [
        {'vmid': 101, 'node': 'node3', 'type': 'qemu', 'status': 'running', 'name': 'web'}]

    def migrate(vm, target, dry_run=None, wait_timeout=600):
        env.moved.append((vm['vmid'], target, dry_run))
        return True
    mgr.migrate_vm.side_effect = migrate
    env.pve.data['/cluster/resources?type=vm'] = [
        {'vmid': 101, 'node': 'node2', 'type': 'qemu', 'status': 'running', 'name': 'web'}]
    env.clock_kq = clock
    return env


def kinds(env, node=None):
    """The calls of the check, in their order: maintenance, units, mounts, kernel, kq, reboot."""
    keep = ('maintenance:', 'units:', 'mount:', 'unmount:', 'kernel:', 'kq:', 'reboot')
    return [c[1] for c in env.c.calls if c[1].startswith(keep) and (node is None or c[0] == node)]
