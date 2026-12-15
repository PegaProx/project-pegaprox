"""The kernels an administrator marked as tested with OCFS2, as the database keeps them.

  a) An entry is an exact `uname -r` or a series like 7.0, with a short note, who added
     it and when. The list reads back sorted; adding one that is there says False and
     changes nothing, removing one that is not there says False.
  b) Anything a kernel release cannot be is refused before the database sees it: no
     leading digit, a space, a comma, a line end, a slash, more than 64 characters. The
     note is short text without control characters.

MK Dec 2026
"""
import pytest

from pegaprox.core import ocfs2_state as S


def test_a_release_or_a_series_is_kept_once_and_read_back_sorted(db):
    assert S.add_kernel('7.0.14-26-pve', 'ran a week on three nodes', 'root') is True
    assert S.add_kernel('7.0', 'the whole series', 'alice') is True
    assert S.add_kernel('7.0', 'again', 'bob') is False
    listed = S.list_kernels()
    assert [(k['kernel'], k['note'], k['added_by']) for k in listed] == [
        ('7.0', 'the whole series', 'alice'), ('7.0.14-26-pve', 'ran a week on three nodes', 'root')]
    assert all(k['added_at'].endswith('+00:00') for k in listed)
    assert S.delete_kernel('7.0') is True and S.delete_kernel('7.0') is False
    assert S.delete_kernel(None) is False
    assert [k['kernel'] for k in S.list_kernels()] == ['7.0.14-26-pve']


@pytest.mark.parametrize('kernel, note, by', [
    ('pve-7.0', '', ''), ('', '', ''), ('7.0 x', '', ''), ('7.0,7.1', '', ''), ('7.0\n', '', ''),
    ('7.0/../x', '', ''), ('7' * 65, '', ''), (7.0, '', ''), (None, '', ''),
    ('7.0', 'x' * 201, ''), ('7.0', 'line\nbreak', ''), ('7.0', None, ''), ('7.0', '', 'x' * 129),
])
def test_what_no_kernel_release_can_be_is_refused(db, kernel, note, by):
    with pytest.raises(S.Ocfs2StateError):
        S.add_kernel(kernel, note, by)
    assert S.list_kernels() == []


def test_the_longest_release_and_note_still_fit(db):
    assert S.add_kernel('7' + 'a' * 63, 'x' * 200, 'y' * 128) is True
    assert S.list_kernels()[0]['kernel'] == '7' + 'a' * 63
