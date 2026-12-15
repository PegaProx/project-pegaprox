"""Every line the SAN unit and the datastore units stop a node with has a row in the message
table of docs/ocfs2.md, so whoever reads the journal of a node that does not mount finds it.

MK Dec 2026
"""
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = ('ocfs2-san', 'ocfs2-mount')


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def die_lines(text):
    """The text of every die "..." of a bash script, a $(...) inside it included."""
    out = []
    for m in re.finditer(r'\bdie "', text):
        i, depth, buf = m.end(), 0, []
        while i < len(text):
            c = text[i]
            if c == '\\' and depth == 0:
                buf.append(text[i:i + 2])
                i += 2
                continue
            if text.startswith('$(', i):
                depth += 1
                buf.append('$(')
                i += 2
                continue
            if c == ')' and depth:
                depth -= 1
            elif c == '"' and depth == 0:
                break
            buf.append(c)
            i += 1
        out.append(''.join(buf))
    return out


def _variable_end(s, i):
    """Where the expansion that starts at s[i] ('$') ends."""
    if s.startswith('$(', i) or s.startswith('${', i):
        close = ')' if s[i + 1] == '(' else '}'
        depth, j = 0, i + 1
        while j < len(s):
            if s[j] in '({':
                depth += 1
            elif s[j] in ')}':
                depth -= 1
                if depth == 0:
                    return j + 1
            j += 1
        raise ValueError(f'unclosed {close} in {s!r}')
    m = re.match(r'\$[A-Za-z_][A-Za-z0-9_]*', s[i:])
    if not m:
        raise ValueError(f'a $ that expands nothing in {s!r}')
    return i + m.end()


def pattern(line):
    """A regex the message matches whatever the expansions hold."""
    out, i, literal = [], 0, ''
    while i < len(line):
        if line[i] == '$':
            out.append(re.escape(literal))
            literal = ''
            i = _variable_end(line, i)
            out.append('.+?')
            continue
        literal += line[i]
        i += 1
    out.append(re.escape(literal))
    return re.compile(''.join(out))


def _messages():
    guide = _read('docs', 'ocfs2.md')
    m = re.search(r'<!-- unit-messages -->\n(.*?)\n<!-- /unit-messages -->', guide, re.S)
    assert m
    rows = [ln for ln in m.group(1).splitlines() if ln.startswith('|')][2:]
    out = []
    for ln in rows:
        cell = ln.strip().strip('|').split(' | ')[0].strip()
        assert cell.startswith('`') and cell.endswith('`'), cell
        out.append(cell[1:-1])
    return out


def unexplained(lines, messages):
    return [ln for ln in lines if ln != '$CONF_ERR' and not any(pattern(ln).fullmatch(m) for m in messages)]


@pytest.mark.parametrize('script', SCRIPTS)
def test_every_die_line_has_a_row(script):
    lines = die_lines(_read('packaging', 'ocfs2', script))
    assert len(lines) >= 15
    assert unexplained(lines, _messages()) == []


def test_the_reading_of_a_die_line():
    text = 'x || die "region LUNs still missing after ${WAIT}s: ${missing[*]}"\n' \
           'die "mount $MP failed (exit $RC): $(printf \'%s\' "$OUT" | tr \'\\n\' \' \')"\n' \
           'die "$CONF_ERR"\n'
    lines = die_lines(text)
    assert lines[0] == 'region LUNs still missing after ${WAIT}s: ${missing[*]}'
    assert lines[1].startswith('mount $MP failed (exit $RC): $(printf') and lines[1].endswith(")")
    assert pattern(lines[0]).fullmatch('region LUNs still missing after <seconds>s: <wwids>')
    assert pattern(lines[1]).fullmatch('mount <mountpoint> failed (exit <rc>): <output>')
    assert pattern('a ${hbs[${carrier[$u]}]} b').fullmatch('a <wwid> b')
    assert unexplained(lines, ['region LUNs still missing after <seconds>s: <wwids>']) == [lines[1]]


def test_a_changed_wording_is_found():
    lines = ['the multipath map of $WWID did not show up within ${WAIT}s']
    assert unexplained(lines, _messages()) == []
    assert unexplained(['the multipath map of $WWID never showed up within ${WAIT}s'], _messages())
