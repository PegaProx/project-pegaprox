"""The copy of /etc/fstab the OCFS2 node installer (packaging/ocfs2/ocfs2-install) keeps as
/etc/fstab.pegaprox-orig, run for real in a root of its own.

  * the first PegaProx entry takes a fresh copy of the file as it is right then, through a
    temporary file next to it, over a copy an earlier domain left behind; a later entry or
    a changed one leaves the copy alone
  * once the last PegaProx entry is out, the copy goes when it holds the same lines as the
    file now, and stays when other lines changed meanwhile; either way the answer says so,
    and a removal that finds nothing to take out does the same for a copy left over
  * the lines are compared as the installer reads them: a copy whose last line has no
    newline is the same file, an extra empty line is not
  * check mode answers as before and changes nothing; a copy that is a symbolic link still
    stops every fstab edit
  * the fstab-orig record a teardown sends asks after the copy alone: it goes where no
    PegaProx entry is left and the file matches it, stays and is named where the file
    differs, and is left alone while an entry still uses it or in check mode
  * parse_install() takes the copy's word only on the lines that can carry it

MK Nov 2026
"""
import os

import pytest

from pegaprox.core import ocfs2_files as F
from _ocfs2_node import DATA, FREE
from _ocfs2_scripts import STOREID
from test_ocfs2_node_installer_writes_only_its_paths import Box

ROOT_LINE = '/dev/pve/root / ext4 errors=remount-ro 0 1\n'
OTHER = 'ocfsother'
ORIG = '/etc/fstab.pegaprox-orig'


@pytest.fixture
def box(tmp_path):
    return Box(os.path.realpath(tmp_path))


def _line(sid=STOREID, wwid=DATA):
    return F.fstab_line(sid, wwid, 4096)


def _orig_of(res):
    return [(e['key'], e['result'], e['fstab_orig']) for e in res['entries']]


def test_the_first_entry_takes_a_fresh_copy_and_a_later_one_leaves_it(box):
    os.chmod(box.p('etc/fstab'), 0o640)
    out, res = box.install(fstab_set={STOREID: _line()})
    assert res['ok'] and _orig_of(res) == [(f'fstab {STOREID}', 'set', 'kept')], out.stdout
    assert res['entries'][0]['original_kept'] and res['changed'] == 1
    assert box.read(ORIG) == ROOT_LINE and oct(os.stat(box.p(ORIG)).st_mode & 0o777) == '0o640'
    # a second datastore finds an entry of PegaProx there: the copy is no longer the file as it was
    out, res = box.install(fstab_set={OTHER: _line(OTHER, FREE)})
    assert res['ok'] and _orig_of(res) == [(f'fstab {OTHER}', 'set', None)], out.stdout
    assert box.read(ORIG) == ROOT_LINE
    assert not [f for f in os.listdir(box.p('etc')) if f.startswith('.fstab.pegaprox')]


def test_a_copy_an_earlier_domain_left_is_replaced_by_a_fresh_one(box):
    box.f('etc/fstab.pegaprox-orig', '# the fstab of last year\n')
    box.f('etc/fstab', ROOT_LINE + '/dev/sdb1 /srv ext4 defaults 0 2\n')
    out, res = box.install(fstab_set={STOREID: _line()})
    assert res['ok'] and _orig_of(res) == [(f'fstab {STOREID}', 'set', 'kept')], out.stdout
    assert box.read(ORIG) == ROOT_LINE + '/dev/sdb1 /srv ext4 defaults 0 2\n'


def test_the_copy_goes_with_the_last_entry_when_the_file_matches_it(box):
    box.install(fstab_set={STOREID: _line(), OTHER: _line(OTHER, FREE)})
    out, res = box.install(fstab_remove=[STOREID])
    # another datastore still has its entry: the copy stays and nothing is said of it
    assert res['ok'] and _orig_of(res) == [(f'fstab {STOREID}', 'removed', None)], out.stdout
    assert box.read(ORIG) == ROOT_LINE
    out, res = box.install(fstab_remove=[OTHER])
    assert res['ok'] and _orig_of(res) == [(f'fstab {OTHER}', 'removed', 'dropped')], out.stdout
    # the copy does not count as a change of its own
    assert res['changed'] == 1
    assert box.read('etc/fstab') == ROOT_LINE and not os.path.exists(box.p(ORIG))


def test_a_copy_that_differs_from_the_file_stays_and_is_named(box):
    box.install(fstab_set={STOREID: _line()})
    # the admin adds a line while the datastore is there
    with open(box.p('etc/fstab'), 'a') as fh:
        fh.write('/dev/sdc1 /backup ext4 defaults 0 2\n')
    out, res = box.install(fstab_remove=[STOREID])
    assert res['ok'] and _orig_of(res) == [(f'fstab {STOREID}', 'removed', 'differs')], out.stdout
    assert box.read(ORIG) == ROOT_LINE
    assert box.read('etc/fstab') == ROOT_LINE + '/dev/sdc1 /backup ext4 defaults 0 2\n'
    # a second removal finds nothing to take out and says the same of the copy
    out, res = box.install(fstab_remove=[STOREID])
    assert res['ok'] and _orig_of(res) == [(f'fstab {STOREID}', 'absent', 'differs')] and res['changed'] == 0
    # once the file is as the copy again, the copy goes with the next removal
    box.f('etc/fstab', ROOT_LINE)
    out, res = box.install(fstab_remove=[STOREID])
    assert res['ok'] and _orig_of(res) == [(f'fstab {STOREID}', 'absent', 'dropped')] and res['changed'] == 0
    assert not os.path.exists(box.p(ORIG))


def test_a_copy_left_behind_goes_where_no_entry_is_left_to_take_out(box):
    box.f('etc/fstab.pegaprox-orig', ROOT_LINE)
    out, res = box.install(fstab_remove=[STOREID])
    assert res['ok'] and _orig_of(res) == [(f'fstab {STOREID}', 'absent', 'dropped')], out.stdout
    assert not os.path.exists(box.p(ORIG))
    # without a copy nothing is said
    out, res = box.install(fstab_remove=[STOREID])
    assert res['ok'] and _orig_of(res) == [(f'fstab {STOREID}', 'absent', None)]


def test_a_last_line_without_its_newline_is_still_the_same_file(box):
    box.f('etc/fstab', ROOT_LINE + '/dev/sdb1 /srv ext4 defaults 0 2')
    box.install(fstab_set={STOREID: _line()})
    assert box.read(ORIG) == ROOT_LINE + '/dev/sdb1 /srv ext4 defaults 0 2'
    out, res = box.install(fstab_remove=[STOREID])
    assert res['ok'] and _orig_of(res) == [(f'fstab {STOREID}', 'removed', 'dropped')], out.stdout
    assert box.read('etc/fstab') == ROOT_LINE + '/dev/sdb1 /srv ext4 defaults 0 2\n'


def test_an_empty_fstab_goes_in_and_out_with_its_empty_copy(box):
    box.f('etc/fstab', '')
    out, res = box.install(fstab_set={STOREID: _line()})
    assert res['ok'] and _orig_of(res) == [(f'fstab {STOREID}', 'set', 'kept')] and box.read(ORIG) == ''
    out, res = box.install(fstab_remove=[STOREID])
    assert res['ok'] and _orig_of(res) == [(f'fstab {STOREID}', 'removed', 'dropped')], out.stdout
    assert box.read('etc/fstab') == '' and not os.path.exists(box.p(ORIG))


@pytest.mark.parametrize('copy', [ROOT_LINE + '\n', '', ROOT_LINE.rstrip('\n') + ' \n', '# x\n' + ROOT_LINE],
                         ids=['extra-empty-line', 'empty', 'trailing-blank', 'extra-comment'])
def test_any_other_line_is_a_difference(box, copy):
    box.install(fstab_set={STOREID: _line()})
    box.f('etc/fstab.pegaprox-orig', copy)
    out, res = box.install(fstab_remove=[STOREID])
    assert res['ok'] and _orig_of(res) == [(f'fstab {STOREID}', 'removed', 'differs')], out.stdout
    assert box.read(ORIG) == copy


def test_check_mode_answers_as_before_and_changes_nothing(box):
    box.f('etc/fstab.pegaprox-orig', '# the fstab of last year\n')
    before = box.tree()
    out, res = box.install(fstab_set={STOREID: _line()}, check=True)
    assert res['ok'] and _orig_of(res) == [(f'fstab {STOREID}', 'missing', None)], out.stdout
    out, res = box.install(fstab_remove=[STOREID], check=True)
    assert res['ok'] and _orig_of(res) == [(f'fstab {STOREID}', 'absent', None)], out.stdout
    assert box.tree() == before
    box.install(fstab_set={STOREID: _line()})
    before = box.tree()
    out, res = box.install(fstab_remove=[STOREID], check=True)
    assert res['ok'] and _orig_of(res) == [(f'fstab {STOREID}', 'present', None)], out.stdout
    assert box.tree() == before


def test_a_copy_that_is_a_link_stops_the_removal_too(box, tmp_path):
    box.install(fstab_set={STOREID: _line()})
    elsewhere = tmp_path / 'elsewhere'
    elsewhere.write_text(ROOT_LINE)
    os.unlink(box.p(ORIG))
    os.symlink(str(elsewhere), box.p(ORIG))
    before = box.read('etc/fstab')
    for kw in ({'fstab_remove': [STOREID]}, {'fstab_remove': [STOREID], 'check': True}):
        out, res = box.install(**kw)
        assert not res['ok'] and 'fstab.pegaprox-orig is a symbolic link' in res['error'], out.stdout
    assert box.read('etc/fstab') == before and os.path.islink(box.p(ORIG)) and elsewhere.read_text() == ROOT_LINE


# --- the fstab-orig record of a teardown -------------------------------------------------

def test_a_copy_left_behind_goes_where_the_file_matches_it(box):
    box.f('etc/fstab', ROOT_LINE + '/dev/sdb1 /srv ext4 defaults 0 2')
    box.f('etc/fstab.pegaprox-orig', ROOT_LINE + '/dev/sdb1 /srv ext4 defaults 0 2\n')
    out, res = box.install(fstab_orig=True)
    assert res['ok'] and _orig_of(res) == [('fstab-orig', 'checked', 'dropped')] and res['changed'] == 0, out.stdout
    assert not os.path.exists(box.p(ORIG))
    assert box.read('etc/fstab') == ROOT_LINE + '/dev/sdb1 /srv ext4 defaults 0 2'
    # nothing left to ask after
    out, res = box.install(fstab_orig=True)
    assert res['ok'] and _orig_of(res) == [('fstab-orig', 'checked', None)], out.stdout


def test_a_copy_left_behind_that_differs_stays_and_is_named(box):
    box.f('etc/fstab.pegaprox-orig', '# the fstab of last year\n')
    before = box.tree()
    out, res = box.install(fstab_orig=True)
    assert res['ok'] and _orig_of(res) == [('fstab-orig', 'checked', 'differs')], out.stdout
    assert box.tree() == before


def test_a_copy_an_entry_still_uses_is_left_alone(box):
    box.install(fstab_set={STOREID: _line()})
    before = box.tree()
    out, res = box.install(fstab_orig=True)
    assert res['ok'] and _orig_of(res) == [('fstab-orig', 'checked', None)], out.stdout
    assert box.tree() == before and box.read(ORIG) == ROOT_LINE


def test_the_record_goes_last_after_the_releases_of_a_teardown(box):
    box.f('etc/fstab.pegaprox-orig', ROOT_LINE)
    text, keys = F.manifest(releases=[F.DOMAIN_CONF], fstab_orig=True)
    assert text.splitlines()[-2:] == ['fstab-orig', 'end 2'] and keys == [F.DOMAIN_CONF, 'fstab-orig']
    out, res = box.install(releases=[F.DOMAIN_CONF], fstab_orig=True)
    assert res['ok'] and _orig_of(res) == [(F.DOMAIN_CONF, 'absent', None), ('fstab-orig', 'checked', 'dropped')]


def test_check_mode_and_a_link_for_the_record(box, tmp_path):
    box.f('etc/fstab.pegaprox-orig', ROOT_LINE)
    before = box.tree()
    out, res = box.install(fstab_orig=True, check=True)
    assert res['ok'] and _orig_of(res) == [('fstab-orig', 'checked', None)], out.stdout
    assert box.tree() == before
    elsewhere = tmp_path / 'elsewhere'
    elsewhere.write_text(ROOT_LINE)
    os.unlink(box.p(ORIG))
    os.symlink(str(elsewhere), box.p(ORIG))
    out, res = box.install(fstab_orig=True)
    assert not res['ok'] and 'fstab.pegaprox-orig is a symbolic link' in res['error'], out.stdout
    assert os.path.islink(box.p(ORIG)) and elsewhere.read_text() == ROOT_LINE


@pytest.mark.parametrize('record', ['fstab-orig now', 'fstab-orig\nfstab-orig'], ids=['field', 'twice'])
def test_a_record_not_as_python_writes_it_changes_nothing(box, record):
    box.f('etc/fstab.pegaprox-orig', ROOT_LINE)
    before = box.tree()
    n = record.count('\n') + 1
    out = box.run(f'pegaprox-ocfs2-manifest 1\nmode apply\n{record}\nend {n}\n')
    assert out.returncode == 3 and 'refused' in out.stdout, out.stdout
    assert box.tree() == before


@pytest.mark.parametrize('line, ok', [
    (f'set fstab {STOREID} original-kept', True),
    (f'removed fstab {STOREID} original-dropped', True),
    (f'removed fstab {STOREID} original-differs', True),
    (f'absent fstab {STOREID} original-differs', True),
    (f'set fstab {STOREID} original-dropped', False),
    (f'removed fstab {STOREID} original-kept', False),
    (f'unchanged fstab {STOREID} original-differs', False),
    (f'present fstab {STOREID} original-dropped', False),
    (f'removed fstab {STOREID} original-gone', False),
    (f'removed fstab {STOREID}  original-dropped', False),
])
def test_the_copy_is_read_only_where_the_installer_can_name_it(line, ok):
    changed = 1 if line.split(' ', 1)[0] in ('set', 'removed') else 0
    res = F.parse_install(0, f'~~pp-ocfs2-install 1\n{line}\n~~end pp-ocfs2-install ok {changed}\n', '',
                          [f'fstab {STOREID}'])
    assert res['ok'] is ok, res
    if not ok:
        assert 'none it prints' in res['error']


@pytest.mark.parametrize('line, ok', [
    ('checked fstab-orig', True),
    ('checked fstab-orig original-dropped', True),
    ('checked fstab-orig original-differs', True),
    ('checked fstab-orig original-kept', False),
    ('removed fstab-orig', False),
    ('checked fstab-orig  original-dropped', False),
])
def test_the_record_answers_only_as_the_installer_prints_it(line, ok):
    res = F.parse_install(0, f'~~pp-ocfs2-install 1\n{line}\n~~end pp-ocfs2-install ok 0\n', '', ['fstab-orig'])
    assert res['ok'] is ok, res
    if ok:
        assert res['entries'][0]['key'] == 'fstab-orig' and not res['entries'][0]['original_kept']
