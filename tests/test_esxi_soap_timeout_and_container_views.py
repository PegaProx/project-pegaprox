"""The SOAP side of an ESXi host: a timeout the socket layer takes, and no container view left
on the host when its read fails.

PEGAPROX_VMWARE_SOAP_TIMEOUT took any finite positive number, and the socket layer refuses one
past about 9.2e9 s: with 1e100 set every SOAP connect failed. A read of a container view that
timed out skipped its Destroy(), and every retry made one more view for the life of the session.

MK Dec 2026
"""
import socket
import types

from pegaprox.core import vmware


def test_a_huge_soap_timeout_is_one_the_socket_takes(monkeypatch):
    for huge in ('1e100', '1e10'):
        monkeypatch.setenv('PEGAPROX_VMWARE_SOAP_TIMEOUT', huge)
        got = vmware._soap_call_timeout()
        assert got == vmware.SOAP_TIMEOUT_MAX, huge
        with socket.socket() as s:
            s.settimeout(got)
    monkeypatch.setenv('PEGAPROX_VMWARE_SOAP_TIMEOUT', '45')
    assert vmware._soap_call_timeout() == 45.0


def _manager(view):
    mgr = vmware.VMwareManager.__new__(vmware.VMwareManager)
    mgr.id, mgr.connected = 'esx1', True
    mgr._si = object()
    mgr._soap_content = types.SimpleNamespace(
        rootFolder='root', viewManager=types.SimpleNamespace(CreateContainerView=lambda *a: view))
    return mgr


def test_a_container_view_whose_read_fails_is_destroyed_on_the_host():
    gone = []

    class _View:
        @property
        def view(self):
            raise TimeoutError('timed out')

        def Destroy(self):
            gone.append('destroyed')

    assert _manager(_View())._soap_get_container('VirtualMachine') == []
    assert gone == ['destroyed']


def test_a_view_that_cannot_be_destroyed_still_hands_out_what_it_read():
    class _View:
        view = ['vm-1', 'vm-2']

        def Destroy(self):
            raise ConnectionResetError('reset')

    assert _manager(_View())._soap_get_container('VirtualMachine') == ['vm-1', 'vm-2']
