"""A pool that drops while a confined caller's CD image is checked gets the refusal, not a 500.

XcpngManager.vdi_on_iso_sr gates the CD drive of a scoped caller: only a VDI on an ISO SR may
go in. Taking the XAPI proxy sat outside its try, so a disconnect between _api()'s check and
its proxy raised through the route instead of the refusal.

MK Dec 2026
"""
import types
from unittest.mock import MagicMock

from pegaprox.core.xcpng import XcpngManager
from test_confined_backup_paths_and_disks import _FakeXapi, _xcp_manager, _xcp_who, XVM, ISO_VDI


def test_an_xcp_pool_that_drops_while_the_iso_is_checked_gets_the_refusal(api, seed):
    who = _xcp_who(api, seed)
    xapi = _FakeXapi()
    m = _xcp_manager(api, xapi)

    def _gone():
        raise AttributeError("'NoneType' object has no attribute 'xenapi'")
    me = types.SimpleNamespace(_api=_gone, logger=MagicMock())
    m.vdi_on_iso_sr = lambda uuid: XcpngManager.vdi_on_iso_sr(me, uuid)
    r = who['acl'].put(f'{XVM}/cdrom', json={'iso': ISO_VDI})
    assert r.status_code == 403 and r.get_json()['code'] == 'FOREIGN_VOLUME', r.data
    assert not xapi.inserted


def test_the_check_reads_none_when_the_proxy_cannot_be_had():
    def _gone():
        raise AttributeError("'NoneType' object has no attribute 'xenapi'")
    assert XcpngManager.vdi_on_iso_sr(types.SimpleNamespace(_api=_gone, logger=MagicMock()), 'x') is None
