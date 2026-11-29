"""The switches as the status shows them never have online grow on next to the main switch off.

switches() read the main switch, then online grow, which reads the main switch a second
time. An admin turning the main switch on between the two reads gave enabled false and
online grow true, a state the switches cannot be in.

MK Nov 2026
"""
from pegaprox.core import ocfs2_state as st


def test_the_main_switch_turned_on_between_two_reads_shows_neither(db, monkeypatch):
    db.save_server_setting('ocfs2_online_grow', True)
    real = type(db).get_server_setting
    reads = []

    def turned_on_after_the_first_read(self, key, default=None):
        if key == 'ocfs2_enabled':
            reads.append(key)
            return len(reads) > 1
        return real(self, key, default)
    monkeypatch.setattr(type(db), 'get_server_setting', turned_on_after_the_first_read)
    assert st.switches() == {'enabled': False, 'online_grow': False}


def test_both_on_still_show_both(db):
    db.save_server_setting('ocfs2_enabled', True)
    db.save_server_setting('ocfs2_online_grow', True)
    assert st.switches() == {'enabled': True, 'online_grow': True}
    db.save_server_setting('ocfs2_enabled', False)
    assert st.switches() == {'enabled': False, 'online_grow': False}
