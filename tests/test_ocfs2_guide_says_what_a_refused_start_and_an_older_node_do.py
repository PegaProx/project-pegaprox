"""The guide says what PegaProx makes of a start the VM start guard refused, that a guest with
an identity moves to an older node not even offline, when vm_start_unguarded says the disks are
held, and that the storage the guard of one VM makes is audited (docs/ocfs2.md).

MK Dec 2026
"""
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _guide():
    with open(os.path.join(ROOT, 'docs', 'ocfs2.md'), encoding='utf-8') as fh:
        return fh.read()


def _section(head):
    text = _guide()
    at = text.index(f'\n{head}\n')
    end = text.find('\n### ', at + len(head) + 2)
    return text[at:end if end != -1 else len(text)]


def _row(code):
    (row,) = [ln for ln in _guide().splitlines() if ln.startswith(f'| `{code}` |')]
    return row


def test_the_guard_section_says_how_a_start_and_its_refusal_are_audited():
    sec = _section('### The VM start guard')
    for word in ('`vm.start_requested`', '`vm.start_refused`', '`vm.start_failed`'):
        assert word in sec, word
    assert "with the guard's line, for whoever asked for it" in sec
    # the storage made after a create is audited as the job audits it
    assert 'audited as **Guard VM starts** audits it\n(`ocfs2.vm.guard`)' in sec


def test_mixed_versions_say_offline_too_and_where_pegaprox_keeps_the_move_back():
    sec = _section('### Mixed Proxmox VE versions and HA')
    assert 'neither live nor offline' in sec and '9.2.33' in sec
    assert '`refused_targets`' in sec and '`guest_identity`' in sec
    assert 'not even offline' in _row('mixed_pve_versions')


def test_the_unguarded_row_says_held_only_where_a_holder_holds_them():
    row = _row('vm_start_unguarded')
    assert 'their node holds their disks, but' not in row
    assert 'older than node bundle 16' in row and 'where nothing holds them' in row
    assert '**Update node scripts** where they are older' in row
