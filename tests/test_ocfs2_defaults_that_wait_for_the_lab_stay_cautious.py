"""The data path defaults that change only once the lab has measured them, each a single
constant: metadata preallocation (each image at its full length, which the lab measured to
keep guests clear of the kernel issue of growing images), internal snapshots (volume chains
only after Proxmox VE 9.3 runs on every node of the domain), guest discard off on a new
datastore, fast clones switched off, guests not paused on an I/O error. A change of one of these is a decision, not a side effect.

MK Dec 2026
"""
from pegaprox.api import ocfs2 as R
from pegaprox.core import ocfs2_eval, ocfs2_flows, ocfs2_state


def test_the_defaults_stay_where_they_are_until_they_are_decided(db):
    assert ocfs2_flows.DEFAULT_PREALLOCATION == 'metadata' == ocfs2_state.PREALLOC_DEFAULT
    assert ocfs2_flows.DEFAULT_SNAPSHOT_MODE == 'internal'
    assert ocfs2_flows.CHAIN_DEFAULT_MIN_PVE == (9, 3, 0)
    assert ocfs2_eval.GUEST_TRIM_DEFAULT is False
    assert ocfs2_state.fast_clone_enabled() is False
    ocfs2_state.save_switch('ocfs2_enabled', True)
    assert ocfs2_state.fast_clone_enabled() is False
    d = R._defaults()
    assert (d['preallocation'], d['snapshot_mode'], d['guest_trim'], d['pause_on_error']) == \
        ('metadata', 'internal', False, False)
