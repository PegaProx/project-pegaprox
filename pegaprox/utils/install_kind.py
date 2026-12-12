"""How this instance was installed, for the updater and for what the HA page tells an
admin to run on this host (the virtual IP's capabilities, #625).

detect() is what the updater went by in api/settings.py: docker, apt or source (git,
deploy.sh). kind() adds rpm, whose package runs PegaProx as root from /usr/libexec.
in_lxc() says whether the host is an LXC container, where the same systemd drop-in works
on the container's own interfaces.

MK Dec 2026
"""
import os
import subprocess

RPM_ROOT = '/usr/libexec/pegaprox'


def detect(install_dir):
    """How was THIS running instance installed? Governs how it may self-update.

    NS 2026-08-11 - the built-in updater is a git-tree download + pip run and only fits the
    deploy.sh / source layout. It must NOT run on:
      - 'apt'   : files are owned by the pegaprox .deb and deps are system python3-* packages;
                  the correct update is `apt upgrade`. A git+pip run diverges from dpkg and
                  can't lift the dpkg-owned crypto libs -> fail-closed TLS on restart.
      - 'docker': the image is immutable; a file-level update is discarded on the next image
                  pull / container recreate, so it's pointless (and misleading).
    Anything else -> 'source' (deploy.sh / git checkout, optionally a venv) = the updater's turf.
    Docker wins over apt: our images are built by apt-installing pegaprox, but a container is
    still updated by pulling a new image, never by apt inside it.
    """
    try:
        if os.path.exists('/.dockerenv'):
            return 'docker'
        with open('/proc/1/cgroup', 'r') as _cg:
            # read once: a second read() of the same file is empty
            text = _cg.read()
        if any(k in text for k in ('docker', 'containerd', 'kubepods')):
            return 'docker'
    except Exception:
        pass
    try:
        probe = os.path.join(install_dir, 'pegaprox_multi_cluster.py')
        r = subprocess.run(['dpkg', '-S', probe], capture_output=True, text=True, timeout=5)
        # dpkg -S prints "pegaprox: /usr/lib/pegaprox/pegaprox_multi_cluster.py" when tracked
        if r.returncode == 0 and 'pegaprox' in (r.stdout.split(':', 1)[0] if ':' in r.stdout else ''):
            return 'apt'
    except Exception:
        pass
    return 'source'


def code_root():
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


_kind = {'value': None}


def kind():
    """docker, apt, rpm or source, worked out once per process."""
    if _kind['value'] is None:
        root = code_root()
        if root == RPM_ROOT or root.startswith(RPM_ROOT + os.sep):
            _kind['value'] = 'rpm'
        else:
            _kind['value'] = detect(root)
    return _kind['value']


def in_lxc():
    """Whether this host is an LXC container. systemd writes what it detected to
    /run/systemd/container; PID 1's environment says so too where it can be read."""
    try:
        with open('/run/systemd/container') as fh:
            if fh.read().strip() == 'lxc':
                return True
    except OSError:
        pass
    try:
        with open('/proc/1/environ', 'rb') as fh:
            return b'container=lxc' in fh.read().split(b'\0')
    except OSError:
        return False
