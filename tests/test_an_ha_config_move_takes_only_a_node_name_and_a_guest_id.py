"""The HA recovery moves a guest's config between node directories of /etc/pve with a root
shell command on a node. Both node names and the guest id come from the cluster's own API
(/nodes, /cluster/resources) and went into that command as they were: a node the API names
`x;id>/tmp/m;echo ` ran `id` as root on the node the command went to.

The move now goes out only for names that are host names and an id that is a number. A
name that is not one gets no SSH step at all, and a quoted `../..` would still have left
/etc/pve/nodes, so it is refused, not quoted.
"""
import types

import pytest


def _manager(sent):
    from pegaprox.core.manager import PegaProxManager
    from pegaprox.models.tasks import PegaProxConfig
    m = PegaProxManager.__new__(PegaProxManager)
    m.config = PegaProxConfig({'name': 'c', 'host': '10.0.0.1', 'user': 'root@pam', 'pass': 'pw'})
    m.id = 'c1'
    m.current_host = None
    m._using_api_token = False
    m._last_ssh_block_logged = None
    errors = []
    quiet = lambda *a, **k: None
    m.logger = types.SimpleNamespace(info=quiet, debug=quiet, warning=quiet,
                                     error=lambda msg, *a, **k: errors.append(msg), critical=quiet)
    m.errors = errors
    m._ha_claimed = lambda cmd, exact=True: cmd
    looked_up = []
    m._ha_get_node_ip = lambda node: looked_up.append(node) or '10.0.0.7'
    m.looked_up = looked_up
    m.ssh_password_to_offer = lambda *a, **k: 'pw'
    m._ssh_run_command = lambda ip, user, cmd, **kw: sent.append(('key', ip, cmd)) or True
    m._ssh_run_command_with_password = lambda ip, user, cmd, pw, **kw: sent.append(('pw', ip, cmd)) or True
    return m


@pytest.mark.parametrize('source, target, vmid', [
    ('x;id>/tmp/m;echo ', 'pve2', 100),
    ('pve1', 'x;touch /tmp/mk;#', 100),
    ('pve1', 'pve2', '100;id'),
    ('../../root', 'pve2', 100),
    ('pve1', '../../../tmp/a', 100),
    ('pve1', 'pve2', '1 00'),
    ('pve1', 'pve$(id)', 100),
    ('', 'pve2', 100),
])
def test_a_name_or_id_that_is_none_moves_nothing(source, target, vmid):
    sent = []
    m = _manager(sent)

    assert m._ha_move_vm_config(vmid, 'qemu', source, target) is False

    assert sent == [] and m.looked_up == []
    assert len(m.errors) == 1


@pytest.mark.parametrize('vm_type, folder', [('qemu', 'qemu-server'), ('lxc', 'lxc')])
def test_a_move_between_two_nodes_goes_out_as_before(vm_type, folder):
    sent = []
    m = _manager(sent)

    assert m._ha_move_vm_config(100, vm_type, 'pve1', 'pve2.example.org') is True

    assert sent == [('key', '10.0.0.7',
                     f'mv /etc/pve/nodes/pve1/{folder}/100.conf '
                     f'/etc/pve/nodes/pve2.example.org/{folder}/100.conf')]
    assert m.looked_up == ['pve2.example.org'] and m.errors == []


def test_the_copy_fallback_keeps_to_the_same_paths():
    sent = []
    m = _manager(sent)
    m._ssh_run_command = lambda ip, user, cmd, **kw: sent.append(('key', ip, cmd))

    def with_password(ip, user, cmd, pw, **kw):
        sent.append(('pw', ip, cmd))
        return cmd.startswith('cp ')
    m._ssh_run_command_with_password = with_password

    assert m._ha_move_vm_config('101', 'qemu', 'pve1', 'pve2') is True

    src, dst = '/etc/pve/nodes/pve1/qemu-server/101.conf', '/etc/pve/nodes/pve2/qemu-server/101.conf'
    assert [cmd for _how, _ip, cmd in sent] == [f'mv {src} {dst}', f'mv {src} {dst}',
                                                f'cp {src} {dst} && rm {src}',
                                                f'cp {src} {dst} && rm {src}']
