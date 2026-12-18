"""A Proxmox VE node as the SSH client of the multipath routes sees it, and a cluster of them.

FakeNode stands in for the paramiko client that manager._ssh_connect hands out, so the real
NodeShell runs on top of it: its `id -u`, the `sudo -n bash -c` it puts in front for a login
that is not root, and the deadline of each command. Every command is recorded as it was
sent, with what came on stdin. The node answers the commands of the multipath section from
its own state; anything else gets exit code 99, so an unexpected command shows up in the
test that sent it. Like multipathd it answers a list of no maps or no paths with the one
line "ok".
"""
import shlex
import time
import types

CID = 'cluster_1'
BASE = f'/api/clusters/{CID}'


class _Chan:
    def __init__(self, rc):
        self.rc = rc

    def shutdown_write(self):
        pass

    def recv_exit_status(self):
        return self.rc


class _File:
    def __init__(self, data=b'', chan=None):
        self._data, self.channel, self.written = data, chan, b''

    def read(self, n=-1):
        out, self._data = self._data, b''
        return out

    def write(self, b):
        self.written += b if isinstance(b, bytes) else b.encode()

    def flush(self):
        pass


def letters(n):
    """mpatha .. mpathz, mpathaa, mpathab, ... as multipath names them"""
    out = []
    for i in range(n):
        s, k = '', i
        while True:
            s = chr(ord('a') + k % 26) + s
            k = k // 26 - 1
            if k < 0:
                break
        out.append(s)
    return out


class FakeNode:
    def __init__(self, uid=0, sudo=True, pkg=True, active=True, conf=False, conf_d=(),
                 pvefs=True, pvecfg=False, maps=(), paths=(), sizes=(), maps_rc=0, hang=0.0,
                 delay=0.0, gauge=None, write_rc=0, service='active', apt_rc=0, apt_installs=True,
                 service_rc=None, pkg_status=None, write_raises=None, scan_rc=0):
        """`pkg_status`: what dpkg says of multipath-tools, when not the plain installed or
        not; `write_raises`: an exception the write of multipath.conf raises in the SSH
        session (socket.timeout for the deadline, EOFError for a login that broke)."""
        self.uid, self.sudo, self.pkg, self.active = uid, sudo, pkg, active
        self.pkg_status, self.write_raises = pkg_status, write_raises
        self.conf, self.conf_d, self.pvefs, self.pvecfg = conf, list(conf_d), pvefs, pvecfg
        self.maps, self.paths, self.sizes, self.maps_rc = list(maps), list(paths), list(sizes), maps_rc
        self.hang, self.delay, self.gauge = hang, delay, gauge
        self.write_rc, self.service, self.apt_rc, self.apt_installs = write_rc, service, apt_rc, apt_installs
        self.service_rc, self.scan_rc = service_rc, scan_rc
        self.cmds, self.stdins, self.closed = [], [], False

    # --- what the tests read --------------------------------------------------------------

    def scripts(self):
        """The scripts that went through `bash -c`, unwrapped."""
        out = []
        for c in self.cmds:
            if c.startswith(('bash -c ', 'sudo -n bash -c ')):
                out.append(shlex.split(c)[-1])
        return out

    def sent(self, word):
        return [c for c in self.cmds if word in c]

    def stdin_of(self, word):
        return [f.written for c, f in zip(self.cmds, self.stdins) if word in c]

    # --- the client ------------------------------------------------------------------------

    def exec_command(self, cmd, timeout=None):
        self.cmds.append(cmd)
        if self.gauge is not None:
            self.gauge.enter()
        try:
            rc, out, err = self._answer(cmd)
        finally:
            if self.gauge is not None:
                self.gauge.leave()
        chan = _Chan(rc)
        stdin = _File(chan=chan)
        self.stdins.append(stdin)
        return stdin, _File(out.encode(), chan), _File(err.encode(), chan)

    def close(self):
        self.closed = True

    def _answer(self, cmd):
        if cmd == 'id -u':
            return 0, f'{self.uid}\n', ''
        if cmd.startswith('sudo -n bash -c '):
            if not self.sudo:
                return 1, '', 'sudo: a password is required\n'
            uid = 0
        elif cmd.startswith('bash -c '):
            uid = self.uid
        else:
            return 99, '', f'not a command this node knows: {cmd[:40]}'
        script = shlex.split(cmd)[-1]
        if script == 'id -u':
            return 0, f'{uid}\n', ''
        if "echo '#end'" in script:
            if self.hang:
                time.sleep(self.hang)
            if self.delay:
                time.sleep(self.delay)
            return 0, self.probe(script, uid), ''
        if 'apt-get' in script:
            if self.apt_rc == 0 and self.apt_installs:
                self.pkg, self.pkg_status = True, None
            return self.apt_rc, 'Setting up multipath-tools ...\n', ''
        if 'mktemp' in script:
            if self.write_raises is not None:
                raise self.write_raises
            if self.write_rc:
                said = {72: 'the configuration arrived damaged\n',
                        74: 'could not back up /etc/multipath.conf\n'}
                return self.write_rc, '', said.get(self.write_rc, 'mktemp: failed to create file\n')
            out = 'backup=/etc/multipath.conf.bak.20261128120000.Qx7KpA\n' if self.conf else ''
            self.conf = True
            return 0, out + 'written\n', ''
        if 'systemctl enable multipathd' in script:
            self.active = self.service == 'active'
            rc = self.service_rc if self.service_rc is not None else (0 if self.active else 3)
            return rc, f'{self.service}\n', ''
        if 'multipathd reconfigure' in script:
            if self.scan_rc:
                return self.scan_rc, '', 'error receiving packet\n'
            return 0, 'mpatha (36589cfc000000aaa) dm-0 TrueNAS,iSCSI Disk\n', ''
        return 99, '', 'not a script this node knows'

    def probe(self, script, uid):
        pkg = self.pkg_status if self.pkg_status is not None else ('install ok installed' if self.pkg else '')
        lines = [f'uid={uid}', f'bin={int(self.pkg)}', f'pkg={pkg}',
                 f"active={'active' if self.pkg and self.active else 'inactive'}",
                 f'conf={int(self.conf)}', f'pvefs={int(self.pvefs)}', f'pvecfg={int(self.pvecfg)}']
        lines += [f'confd={int(marked)} {name}' for name, marked in self.conf_d]
        if '#maps' in script and self.pkg and self.active:
            lines += ['#maps', *(self.maps or ['ok']), '', f'#maps_rc={self.maps_rc}',
                      '#paths', *(self.paths or ['ok']), '', '#paths_rc=0',
                      '#sizes', *self.sizes]
        lines.append('#end')
        return '\n'.join(lines) + '\n'


class Concurrency:
    """How many commands run at once over all nodes."""

    def __init__(self):
        self.active = self.peak = 0

    def enter(self):
        self.active += 1
        self.peak = max(self.peak, self.active)

    def leave(self):
        self.active -= 1


def _resp(status, data):
    return types.SimpleNamespace(status_code=status, text='', json=lambda: {'data': data})


def cluster(api, nodes, offline=(), listing_status=200, listed=None):
    """A fake manager whose nodes are the FakeNodes of `nodes` ({name: FakeNode}); names in
    `offline` are listed as offline and have no node. Returns the manager."""
    m = api.make_fake_manager(CID)
    m.is_connected = True
    m.host, m.api_port = '192.0.2.10', 8006
    m.config = types.SimpleNamespace(name=CID, ssh_user='')
    names = list(nodes) + list(offline)
    rows = listed if listed is not None else (
        [{'node': n, 'status': 'online'} for n in nodes] + [{'node': n, 'status': 'offline'} for n in offline])
    m._create_session.return_value.get.side_effect = lambda url, **k: _resp(listing_status, rows)
    m._api_get.side_effect = lambda url, **k: _resp(200, [{'node': n} for n in names])
    ips = {n: f'10.0.0.{i + 1}' for i, n in enumerate(names)}
    by_ip = {ips[n]: node for n, node in nodes.items()}
    m.member_node_ip.side_effect = lambda n: ips.get(n)
    m._ssh_connect.side_effect = lambda ip, **k: by_ip.get(ip)
    return api.set_manager(CID, m)


def all_scripts(nodes):
    return [s for n in nodes.values() for s in n.scripts()]
