"""The tables of docs/ocfs2.md are the codes PegaProx gives: one status row per alert and info
code with the severity the code is emitted with, a runbook for every code that can be
critical, one row per reason a LUN is refused, and one per reason a kernel check does not
start.

MK Dec 2026
"""
import glob
import inspect
import os
import re

import pytest

from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_datapath, ocfs2_eval, ocfs2_watch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEVERITIES = ('info', 'warning', 'critical')


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


@pytest.fixture(scope='module')
def guide():
    return _read('docs', 'ocfs2.md')


def _table(text, marker):
    """The rows between <!-- marker --> and <!-- /marker -->, each a list of its cells."""
    m = re.search(rf'<!-- {marker} -->\n(.*?)\n<!-- /{marker} -->', text, re.S)
    assert m, marker
    lines = [ln for ln in m.group(1).splitlines() if ln.startswith('|')]
    rows = [[c.strip() for c in ln.strip().strip('|').split(' | ')] for ln in lines[2:]]
    assert all(len(r) == len(rows[0]) for r in rows), marker
    return rows


def _code(cell):
    m = re.fullmatch(r'`([a-z0-9_]+)`', cell)
    assert m, cell
    return m.group(1)


def _missing(rows, codes):
    """(codes without a row, rows without a code)."""
    have = [_code(r[0]) for r in rows]
    return sorted(set(codes) - set(have)), sorted(set(have) - set(codes))


def _words(cell):
    assert re.fullmatch(r'(info|warning|critical)( or (info|warning|critical))*', cell), cell
    return set(cell.split(' or '))


def _runbooks(text):
    part = text[text.index('\n## Runbooks\n'):]
    part = part[:part.index('\n## ', 1)]
    return {re.sub(r'[^a-z0-9 -]', '', h.lower()).replace(' ', '-') for h in re.findall(r'^### (.+)$', part, re.M)}


def test_every_status_code_has_a_row_and_every_row_a_code(guide):
    rows = _table(guide, 'status-codes')
    codes = set(H.titles()) | set(H.info_titles())
    assert _missing(rows, codes) == ([], [])
    # one row each
    assert len(rows) == len({_code(r[0]) for r in rows})
    # the check itself sees a code that has no row, and a row whose code went
    assert _missing(rows, codes | {'made_up_code'}) == (['made_up_code'], [])
    assert _missing(rows, codes - {'fill_level'}) == ([], ['fill_level'])


# ---------------------------------------------------------------------------
# severities, read from where the status emits each code
# ---------------------------------------------------------------------------

_ITEM = re.compile(r"(?<![A-Za-z0-9_])item\(\s*'([a-z0-9_]+)',\s*")


def _argument(src, i):
    """The source of the call argument that starts at i, up to its comma."""
    depth, j, quote = 0, i, None
    while j < len(src):
        c = src[j]
        if quote:
            if c == quote:
                quote = None
        elif c in '\'"':
            quote = c
        elif c in '([{':
            depth += 1
        elif c in ')]}':
            if depth == 0:
                break
            depth -= 1
        elif c == ',' and depth == 0:
            break
        j += 1
    return src[i:j].strip()


def emitted(sources):
    """{code: (literal severities, whether any call works one out)}; a plan refusal that reuses
    a status code is no severity of it."""
    out = {}
    for src in sources:
        for m in _ITEM.finditer(src):
            arg = _argument(src, m.end())
            if arg == "'refusal'":
                continue
            lits, var = out.get(m.group(1), (set(), False))
            lits = lits | (set(re.findall(r"'(info|warning|critical)'", arg)))
            var = var or not re.fullmatch(r"'(info|warning|critical)'", arg)
            out[m.group(1)] = (lits, var)
    return out


def _sources():
    files = glob.glob(os.path.join(ROOT, 'pegaprox', 'core', 'ocfs2_*.py')) + \
        glob.glob(os.path.join(ROOT, 'pegaprox', 'background', 'ocfs2_*.py'))
    return [open(f, encoding='utf-8').read() for f in sorted(files)]


def severity_drift(cells, found):
    """Rows whose severity cell disagrees with what the code emits."""
    bad = []
    for code, (lits, var) in sorted(found.items()):
        if code not in cells:
            continue
        words = _words(cells[code])
        if not lits <= words or (not var and words != lits):
            bad.append((code, cells[code], sorted(lits), var))
    return bad


def test_the_severity_column_says_what_the_code_emits(guide):
    cells = {_code(r[0]): r[1] for r in _table(guide, 'status-codes')}
    assert severity_drift(cells, emitted(_sources())) == []
    # an alarm code can be a warning or critical, an info code is info
    for code in H.titles():
        assert _words(cells[code]) & {'warning', 'critical'}, code
    for code in H.info_titles():
        assert _words(cells[code]) == {'info'}, code


def test_the_codes_emitted_from_tables_say_so_too(guide):
    cells = {_code(r[0]): _words(r[1]) for r in _table(guide, 'status-codes')}
    # kernel lines: their own weight while new, a warning for a day, then a note
    aged = {'critical': {'critical', 'warning', 'info'}, 'warning': {'warning', 'info'}, 'day': {'critical', 'info'}}
    for _kind, code, gravity, *_rest in ocfs2_watch.KMSG_WATCH:
        assert cells[code] == aged[gravity], code
    eval_src = _read('pegaprox', 'core', 'ocfs2_eval.py')
    block = eval_src[eval_src.index('for kind, code, what in ('):]
    block = block[:block.index('return items')]
    assert "items.append(item(code, 'warning'," in block
    for code in re.findall(r"'(kmsg_[a-z_]+)'", block):
        assert cells[code] == {'warning'}, code
    dp_src = _read('pegaprox', 'core', 'ocfs2_datapath.py')
    assert "item(code, 'warning' if code in MP_WARN else 'info'" in dp_src
    for code in set(ocfs2_datapath.TITLES) | set(ocfs2_datapath.INFO_TITLES):
        if code.startswith('mp_') and code != 'mp_queue_without_daemon':
            assert cells[code] == ({'warning'} if code in ocfs2_datapath.MP_WARN else {'info'}), code
    # the per-storage disk counts come out at counted_items' default
    assert "def counted_items(found, texts, severity='info')" in eval_src
    for code in set(ocfs2_eval.HINT_TEXT) | set(ocfs2_datapath.DISK_TEXT):
        assert cells[code] == {'info'}, code
    fill = dict(re.findall(r"return '(fill_[a-z]+)', '(info|warning|critical)'", _read('pegaprox', 'core',
                                                                                       'ocfs2_fill.py')))
    assert fill['fill_locked'] == 'critical' and cells['fill_locked'] == {'critical'}
    assert cells['fill_level'] == set(re.findall(r"return 'fill_level', '(\w+)'",
                                                 _read('pegaprox', 'core', 'ocfs2_fill.py')))


def test_a_cell_that_leaves_out_a_severity_is_found():
    found = {'a': ({'critical'}, False), 'b': ({'warning'}, True), 'c': ({'info', 'warning'}, False)}
    assert severity_drift({'a': 'critical', 'b': 'warning or info', 'c': 'warning or info'}, found) == []
    assert [b[0] for b in severity_drift({'a': 'warning', 'b': 'info', 'c': 'warning'}, found)] == ['a', 'b', 'c']
    # a severity the code never gives is drift as well, where every call names its own
    assert [b[0] for b in severity_drift({'a': 'critical or info', 'b': 'warning', 'c': 'warning or info'},
                                         found)] == ['a']


def test_every_critical_row_links_a_runbook(guide):
    books = _runbooks(guide)
    assert len(books) >= 15
    for row in _table(guide, 'status-codes'):
        if 'critical' in _words(row[1]):
            links = set(re.findall(r'\]\(#([^)]+)\)', row[3]))
            assert links & books, (row[0], links)


# ---------------------------------------------------------------------------
# the LUN refusals
# ---------------------------------------------------------------------------

def lun_codes(src):
    codes = set(re.findall(r"item\(\s*'((?:lun|deep)_[a-z0-9_]+)'", src))
    # the check names the first and the last 16 MiB by one f-string
    if "f'deep_{key}_not_zero'" in src:
        codes |= {f'deep_{k}_not_zero' for k in re.findall(r"\('(head|tail)', '(?:first|last)'\)", src)}
    return codes


def test_every_lun_refusal_has_a_row(guide):
    src = _read('pegaprox', 'core', 'ocfs2_eval.py') + _read('pegaprox', 'core', 'ocfs2_flows.py')
    codes = lun_codes(src)
    assert {'deep_head_not_zero', 'deep_tail_not_zero', 'lun_is_lvm_pv'} <= codes
    rows = _table(guide, 'lun-refusals')
    assert _missing(rows, codes) == ([], [])
    assert _missing(rows, codes | {'lun_made_up'}) == (['lun_made_up'], [])


# ---------------------------------------------------------------------------
# what keeps a kernel check from starting
# ---------------------------------------------------------------------------

def kq_plan_codes(src):
    """{code: 'refusal' or 'warning'} of the items the kernel check's plan gives by a code of its
    own; the info notes and a code it hands on from the gate are not among them."""
    return dict(re.findall(r"_item\(\s*'([a-z0-9_]+)',\s*'(refusal|warning)'", src))


def _kq_section(text):
    part = text[text.index('\n## Kernel checks\n'):]
    return part[:part.index('\n## ', 1)]


def test_every_kernel_check_refusal_has_a_row(guide):
    from pegaprox.core import ocfs2_kq as Q
    codes = kq_plan_codes(inspect.getsource(Q._plan_qualify) + inspect.getsource(Q._kernel_list))
    assert {'kq_too_few_members', 'kq_kernel_bad', 'kq_next_boot_pinned', 'node_unreadable'} <= set(codes)
    assert codes['kq_capacity'] == 'warning'
    rows = _table(guide, 'kq-refusals')
    assert len(rows) == len({_code(r[0]) for r in rows})
    assert _missing(rows, codes) == ([], [])
    assert _missing(rows, set(codes) | {'kq_made_up'}) == (['kq_made_up'], [])
    # a warning lets the check start, and its row says so
    for r in rows:
        assert (codes[_code(r[0])] == 'warning') == r[1].startswith('A warning'), r[0]


def test_the_reading_of_the_plan_codes():
    src = ("p.add(_item('kq_a', 'refusal', 'x'))\n"
           "p.add(_item('kq_b', 'warning', f'y'))\n"
           "p.add(_item('kq_c', 'info', 'z'))\n"
           "p.add(_item(v['code'], 'refusal', v['message']))\n")
    assert kq_plan_codes(src) == {'kq_a': 'refusal', 'kq_b': 'warning'}


def test_the_codes_a_kernel_check_shares_with_the_gate_are_named(guide):
    from pegaprox.core import ocfs2_flows as FL, ocfs2_kq as Q, ocfs2_maint as M
    plan = inspect.getsource(Q._plan_qualify)
    # the plan asks the maintenance gate without its job check, and lets the two codes pass
    # that its own kq_too_few_members says better
    assert 'jobs=False' in plan
    let = re.search(r"v\['code'\] not in \(([^)]*)\)", plan)
    assert let
    let = set(re.findall(r"'([a-z0-9_]+)'", let.group(1)))
    assert let == {'ocfs2_domain_degraded', 'ocfs2_domain_small'}
    gate = inspect.getsource(M._domain_verdict)
    assert "if jobs:" in gate and "'ocfs2_job_running'" in gate[gate.index('if jobs:'):]
    shared = set(re.findall(r"'(ocfs2_[a-z0-9_]+)'", gate)) - let - {'ocfs2_job_running'}
    assert {'ocfs2_second_node', 'ocfs2_fsck_running', 'ocfs2_unreadable'} <= shared
    # and what every plan on a domain refuses
    assert "'scripts_outdated'" in inspect.getsource(FL.scripts_refusals)
    assert "'domain_change_pending'" in inspect.getsource(FL._plan_on_domain)
    shared |= {'scripts_outdated', 'domain_change_pending'}
    section = _kq_section(guide)
    assert sorted(c for c in shared if f'`{c}`' not in section) == []
