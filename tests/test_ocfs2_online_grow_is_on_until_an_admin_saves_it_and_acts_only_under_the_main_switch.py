"""ocfs2_online_grow on a new installation (core/ocfs2_state.py, api/helpers.py).

The lab grew a datastore online under fio on every node, with the array saturated: the
rescan resized the maps one node after the other and tunefs.ocfs2 ran 9 s, and no write
waited longer than under the load alone; the filesystem check after it was clean. A
tunefs.ocfs2 killed half way left the same consistent size on every node, and the next Grow
finished it. What that grow then said and left behind (the size it named, the lock domain in
dlmfs) is fixed. So online grow is on until an admin saves it, like online region changes,
and it acts only while ocfs2_enabled is on, which stays off. A saved value, on or off, is
what counts; the other switches keep their defaults.

MK Dec 2026
"""
from pegaprox.core import ocfs2_state as st
from tests.conftest import _seed_user

SETTINGS = '/api/settings/server'


def test_a_new_installation_reads_it_on_and_the_main_switch_off(api, db):
    admin = api.as_user(_seed_user(db, 'root', role='admin'))
    body = admin.get(SETTINGS).get_json()
    assert body['ocfs2_online_grow'] is True and body['ocfs2_enabled'] is False
    assert st.SWITCH_DEFAULTS[st.SWITCH_ONLINE_GROW] is True
    assert st.switch_on(st.SWITCH_ONLINE_GROW) is True
    # it acts only under the main switch
    assert st.online_grow_enabled() is False and st.switches()['online_grow'] is False
    db.save_server_setting('ocfs2_enabled', True)
    assert st.online_grow_enabled() is True and st.switches()['online_grow'] is True


def test_saved_off_it_stays_off_and_saved_on_it_stays_on(db):
    db.save_server_setting('ocfs2_enabled', True)
    st.save_switch(st.SWITCH_ONLINE_GROW, False)
    assert st.online_grow_enabled() is False
    st.save_switch(st.SWITCH_ONLINE_GROW, True)
    assert st.online_grow_enabled() is True


def test_the_other_switches_keep_their_defaults(db):
    # the journal fence and the VM start guard are on until saved too; they are the nodes' own
    # (test_ocfs2_journal_fence_*, test_ocfs2_vm_start_guard_*)
    assert st.SWITCH_DEFAULTS == {st.SWITCH_ONLINE_REGIONS: True, st.SWITCH_ONLINE_GROW: True,
                                  st.SWITCH_JOURNAL_FENCE: True, st.SWITCH_VM_START_GUARD: True}
    assert st.switch_on(st.SWITCH_ENABLED) is False and st.switch_on(st.SWITCH_FAST_CLONE) is False
    from pegaprox.api.helpers import load_server_settings
    got = load_server_settings()
    assert (got['ocfs2_enabled'], got['ocfs2_online_grow'], got['ocfs2_online_regions'], got['ocfs2_fast_clone']) == \
        (False, True, True, False)
