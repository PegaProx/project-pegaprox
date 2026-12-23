"""A resumed XCP-ng export whose answer starts somewhere else is not written at all.

The copy of an XCP-ng disk to Proxmox VE resumes a broken export with a Range request. An
answer that began at another offset set the count back to 0 and was then written at byte 0:
a later, correctly ranged answer filled the rest, the byte count matched, and the disk had a
wrong prefix. Such an answer goes unread now and the next request asks for the disk from 0.

MK Dec 2026
"""
import test_xhm_xapi_calls_follow_the_pools_current_session as base

MIB = base.MIB


class _ElsewhereExport(base._BrokenExport):
    """The first resume is answered from half a MiB before the asked offset"""
    count = 0

    def __init__(self, url, headers, on_first):
        super().__init__(url, headers, on_first)
        if self.range:
            _ElsewhereExport.count += 1
            if _ElsewhereExport.count == 1:
                self.headers = {'Content-Range': f'bytes {MIB // 2}-{2 * MIB - 1}/{2 * MIB}'}

    def iter_content(self, chunk_size=None):
        if self.range and self.headers['Content-Range'].startswith(f'bytes {MIB // 2}-'):
            yield b'X' * (MIB + MIB // 2)
            return
        yield from super().iter_content(chunk_size)


def test_an_answer_from_another_offset_is_dropped_and_the_disk_starts_over(monkeypatch):
    _ElsewhereExport.count = 0
    monkeypatch.setattr(base, '_BrokenExport', _ElsewhereExport)
    task, pool, pve, exports = base._xcpng_to_pve(monkeypatch, 'keepalive')
    assert [e.range for e in exports][:3] == [None, f'bytes={MIB}-', None], [e.range for e in exports]
    assert any('-> a new export from 0' in ln for ln in task.log_lines), task.log_lines[-8:]


def test_a_partial_answer_without_its_range_is_not_taken_either(monkeypatch):
    class _NoRange(base._BrokenExport):
        def __init__(self, url, headers, on_first):
            super().__init__(url, headers, on_first)
            if self.range:
                self.headers = {}
    monkeypatch.setattr(base, '_BrokenExport', _NoRange)
    task, pool, pve, exports = base._xcpng_to_pve(monkeypatch, 'keepalive')
    assert exports[1].range == f'bytes={MIB}-' and exports[2].range is None, [e.range for e in exports]
