"""Four edges of the virtual IP's claim, renewal and boot cleanup.

  * An add whose answer was lost (no acknowledgement) while a release ran from a signal
    handler: the release had returned, saying nothing is held, and the address the add may
    have put in place stayed until its kernel lifetime ended. It goes at once now, as one
    added with an answer does.
  * The note of a claim is written before the address goes on. A directory that could not
    be synced (EIO) was logged and the claim went on: after a crash the next start could not
    count on the note to take the address away. The claim waits for a synced note now.
  * A renewal sent after another family waited on its lease confirmation used the lease
    read before that wait. A lease shortened meanwhile was overshot by the kernel lifetime.
    The cutoff is read again right before the send.
  * The boot cleanup took an address of the note's on its interface with any prefix: the
    same IPv4 address set up as a /24 with a finite lifetime went at boot, while the runtime
    left it alone. Both ask the same question now.

MK Dec 2026
"""
import errno
import os
import stat

from pegaprox.core import ha, ha_vip

from _ha_vip_fake_net import IFINDEX
from test_ha_vip_core import VIP4, box  # noqa: F401 - the fixture by name


def test_an_add_whose_answer_was_lost_while_a_release_ran_goes_again(box):  # noqa: F811
    real = box.host.add

    def add(ifindex, addr, valid):
        real(ifindex, addr, valid)
        # a release from a signal handler on this thread, while the answer is on its way
        ha_vip.release_now('shutting down', final=False)
        raise OSError(errno.ENOBUFS, 'No buffer space available')
    box.host.add = add
    box.tick(2)
    assert not box.held(), 'the address stayed after the release had said nothing is held'


def test_a_claim_waits_for_a_note_synced_to_disk(box, monkeypatch):  # noqa: F811
    real = os.fsync

    def fsync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, 'Input/output error')
        return real(fd)
    monkeypatch.setattr(ha.os, 'fsync', fsync)
    box.tick(2)
    assert not box.held()
    assert 'note' in (box.core().error or '')
    # the disk takes the sync again: the claim goes through
    monkeypatch.setattr(ha.os, 'fsync', real)
    for _ in range(20):
        box.tick()
        if box.held():
            break
    assert box.held()


def test_a_renewal_gives_no_lifetime_past_a_lease_shortened_meanwhile(box):  # noqa: F811
    box.renewing = False
    box.tick(2)
    assert box.held()
    core, rt = box.core(), box.rt()
    until = box.view['lease_until'] - box.view['margin']
    # the lease as it is when the renewal is sent: 3 s of lease time left after the margin
    box.view['lease_until'] = box.t + box.view['margin'] + 3
    assert ha_vip._renew(rt, 'v4', core, until, until + box.view['margin'], rt.gen) == 'renewed'
    sent = [c for c in box.host.calls if c[0] == 'renew'][-1]
    assert sent[2] <= 3, f'renewed for {sent[2]} s past the shortened lease'


def test_boot_cleanup_leaves_the_same_address_with_another_prefix(box, monkeypatch):  # noqa: F811
    real = box.host.addresses
    put = [{'family': 'v4', 'addr': VIP4, 'prefixlen': 24, 'flags': 0, 'scope': 0, 'index': IFINDEX,
            'preferred': 100, 'valid': 100, 'cstamp': 9}]
    monkeypatch.setattr(box.host, 'addresses', lambda: real() + put)
    deleted = []
    monkeypatch.setattr(box.host, 'delete', lambda ifindex, addr: deleted.append(addr) or True)
    ha_vip._write_note([{'family': 'v4', 'addr': VIP4, 'ifindex': IFINDEX, 'cstamp': None}])
    assert ha_vip.boot_cleanup() == [] and deleted == []
    # counterproof: the /32 the note names goes
    put[0]['prefixlen'] = 32
    ha_vip._write_note([{'family': 'v4', 'addr': VIP4, 'ifindex': IFINDEX, 'cstamp': None}])
    assert ha_vip.boot_cleanup() == [VIP4] and deleted == [VIP4]
