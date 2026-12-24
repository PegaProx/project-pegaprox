"""What teardown puts back for the HA files is a throwaway dir, not the checkout's config/.
A timer a test leaves running writes there after the test has ended, and a fake standby
state in a worktree's config/ turned that checkout's test_ha_orphans red."""
import os

from pegaprox.core import ha

import conftest  # the module pytest loaded, not a second copy of it

# test_federation imports tests.conftest, a second copy that sets them to a boot dir of its own
BOOT_PREFIX = 'pp_test_boot_'

NAMES = ('STATE_FILE', 'AES_KEY_FILE', 'KNOWN_HOSTS_FILE', 'BRANDING_DIR', 'PLUGINS_DIR',
         'ORPHANS_DIR')


def test_after_a_test_the_ha_files_point_out_of_the_checkout(monkeypatch):
    # the autouse fixture patched them on this monkeypatch: undo is what the end of a test does
    monkeypatch.undo()
    checkout = os.path.realpath(conftest._CHECKOUT_CONFIG)
    for name in NAMES:
        path = os.path.realpath(getattr(ha, name))
        assert path != checkout and not path.startswith(checkout + os.sep), (name, path)
        assert os.path.basename(os.path.dirname(path)).startswith(BOOT_PREFIX), (name, path)
