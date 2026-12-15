"""Another user racing root in a directory it can change, as the service user of a PegaProx
package could in /var/lib/pegaprox (its own, 0750) or anyone in a directory open to all: inotify
on the directory, and each entry that turns up there that is no directory (a temporary file
mktemp made, one renamed into place) is swapped at once for a symbolic link to `victim`.
swapped counts what it swapped.

The node scripts and steps run as the same user as the test, so the test decides what counts
as such a directory: the racer runs only where a test says another user could change it.

MK Dec 2026
"""
import ctypes
import os
import select
import struct
import threading

IN_CREATE = 0x100
IN_MOVED_TO = 0x80
IN_ISDIR = 0x40000000


class Racer:
    def __init__(self, directory, victim):
        self.directory, self.victim = str(directory), str(victim)
        self.swapped = []
        self._libc = ctypes.CDLL(None, use_errno=True)
        self._fd = self._libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if self._fd < 0 or self._libc.inotify_add_watch(self._fd, self.directory.encode(),
                                                        IN_CREATE | IN_MOVED_TO) < 0:
            raise OSError(ctypes.get_errno(), f'no inotify watch on {self.directory}')
        self._stop_r, self._stop_w = os.pipe()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _swap(self, name):
        path = os.path.join(self.directory, name)
        try:
            if os.path.islink(path) or os.path.isdir(path):
                return
            os.unlink(path)
            os.symlink(self.victim, path)
            self.swapped.append(name)
        except OSError:
            pass

    def _run(self):
        while True:
            ready, _w, _x = select.select([self._fd, self._stop_r], [], [])
            if self._stop_r in ready:
                return
            try:
                buf = os.read(self._fd, 65536)
            except BlockingIOError:
                continue
            i = 0
            while i < len(buf):
                _wd, mask, _cookie, ln = struct.unpack_from('iIII', buf, i)
                name = buf[i + 16:i + 16 + ln].rstrip(b'\0').decode(errors='replace')
                i += 16 + ln
                if not mask & IN_ISDIR:
                    self._swap(name)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        os.write(self._stop_w, b'x')
        self._thread.join(10)
        for fd in (self._fd, self._stop_r, self._stop_w):
            os.close(fd)
        return False


def victim(path, text='root only\n'):
    """A 0600 file outside the node, which a write through a link would change."""
    with open(path, 'w') as fh:
        fh.write(text)
    os.chmod(path, 0o600)
    return str(path)


def untouched(path, text='root only\n'):
    with open(path) as fh:
        got = fh.read()
    return got == text and os.stat(path).st_mode & 0o777 == 0o600
