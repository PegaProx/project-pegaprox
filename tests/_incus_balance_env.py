"""What the healing and balancer tests of Incus phase 3b share (core/incus_ha.py,
core/incus_balancer.py): the lab of seed_lab on the protocol fake with one clock for the
fake and the manager that a test moves on (a load is worked out from two samples of the
counters, ten seconds apart), and a load put on incus-2 that the balancer evens out.

    fake, mgr, clock = lab(db, 'inc0bal1')
    loaded(fake, mgr, clock)        # vm1 and vm2 busy on incus-2, both stateful VMs

MK Dec 2026 (#542)
"""
import time

from _incus_env import lab_fake, manager_from_db, store, trusted_identity

GUEST_CORES = '4'


class Clock:
    """time.monotonic() and an offset a test adds to: it keeps running, so the operations
    of the fake end as they would."""

    def __init__(self):
        self.off = 0.0

    def __call__(self):
        return time.monotonic() + self.off

    def advance(self, seconds):
        self.off += seconds


def lab(db, cid, incus3='Online', **row):
    """(fake, manager, clock): the lab with all three members up, the manager connected and
    read once. The fake is started, the manager not."""
    fake = lab_fake(incus3=incus3).start()
    clock = Clock()
    fake.clock = clock
    store(db, cid, fake, trusted_identity(fake), **row)
    mgr = manager_from_db(db, cid)
    mgr._mono = clock
    assert mgr.connect(), mgr.connection_error
    assert mgr.refresh_cache(force=True)
    return fake, mgr, clock


def read_twice(mgr, clock):
    """Two passes ten seconds apart on the clock: the rates of the guests, and so the CPU of
    each member, come from the second."""
    assert mgr.refresh_cache(force=True)
    clock.advance(10)
    assert mgr.refresh_cache(force=True)


def stateful_vm(fake, name, location='incus-2', cpu=3.0, memory='512MiB', **config):
    cfg = {'migration.stateful': 'true', 'limits.cpu': GUEST_CORES, 'limits.memory': memory,
           'security.secureboot': 'false'}
    cfg.update(config)
    return fake.add_instance(name, itype='virtual-machine', location=location, config=cfg, load={'cpu': cpu},
                             agent=True)


def loaded(fake, mgr, clock, cpu=3.0):
    """vm1 (the lab's) and vm2 on incus-2, stateful with 4 cores each and `cpu` of them busy:
    incus-2 scores some 100 (75 % CPU of its 8 cores, 25 % RAM), incus-1 some 37 (web1 has a
    core busy) and incus-3 some 28, the lightest."""
    fake.instance('web1')['_load']['cpu'] = 1.0
    vm1 = fake.instance('vm1')
    vm1['config'].update({'migration.stateful': 'true', 'limits.cpu': GUEST_CORES})
    vm1['_load']['cpu'] = cpu
    stateful_vm(fake, 'vm2', cpu=cpu)
    read_twice(mgr, clock)
    return {r['name']: r['vmid'] for r in mgr.get_vm_resources() if r['project'] == 'default'}


def writes(fake):
    return [(c.method, c.path, c.query.get('target'), c.json) for c in fake.calls if c.method != 'GET']
