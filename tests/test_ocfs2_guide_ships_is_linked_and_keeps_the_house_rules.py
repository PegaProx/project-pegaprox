"""docs/ocfs2.md ships with every install, the README links it, every link inside it lands on
a heading, and it keeps the house rules: no long dashes, no vendor names but ESXi and VMFS,
no lab hosts or addresses, no handles, nothing promised for later.

MK Dec 2026
"""
import json
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


@pytest.fixture(scope='module')
def guide():
    return _read('docs', 'ocfs2.md')


def _readme_line():
    lines = [ln for ln in _read('README.md').splitlines() if '(docs/ocfs2.md)' in ln]
    assert len(lines) == 1, lines
    return lines[0]


def anchor(heading):
    """The anchor of a heading, as the other guides' tests compute it."""
    return re.sub(r'[^a-z0-9 -]', '', heading.lower()).replace(' ', '-')


def headings(text):
    # a fenced block holds commands, not headings
    plain = re.sub(r'^```.*?^```', '', text, flags=re.S | re.M)
    return re.findall(r'^#+ (.+)$', plain, re.M)


def test_the_guide_ships_and_the_readme_links_it():
    manifest = json.loads(_read('version.json'))['update_files']
    assert 'docs/ocfs2.md' in manifest
    assert manifest.count('docs/ocfs2.md') == 1
    assert _readme_line().startswith('- ')


def test_every_link_inside_the_guide_finds_its_heading(guide):
    names = [anchor(h) for h in headings(guide)]
    # GitHub numbers a second heading of the same text, which no link here expects
    assert len(names) == len(set(names)), sorted({n for n in names if names.count(n) > 1})
    targets = re.findall(r'\]\(#([^)]+)\)', guide)
    assert len(targets) >= 30
    missing = sorted({t for t in targets if t not in set(names)})
    assert not missing, missing
    for rel in re.findall(r'\]\(([^)#:]+\.md)\)', guide):
        assert os.path.isfile(os.path.join(ROOT, 'docs', rel)), rel


def test_a_link_to_a_heading_that_is_gone_is_found():
    text = '# Top\n\n## Runbooks\n\nSee [the runbook](#one-path-lost).\n'
    names = {anchor(h) for h in headings(text)}
    assert 'one-path-lost' not in names
    assert set(re.findall(r'\]\(#([^)]+)\)', text)) - names == {'one-path-lost'}


FORBIDDEN = (
    ('em or en dash', '[' + chr(0x2014) + chr(0x2013) + ']'),
    # the hypervisor is ESXi and its filesystem VMFS; no vendor, manager or feature brand
    ('vendor', r'(?i)\b(?:vm' + r'ware|v' + r'center|v' + r'sphere|v' + r'motion|va' + r'ai|vm' + r'cp|esx' + r'top|vo'
     + r'ma|vm' + r'dk)\b'),
    ('array product', r'(?i)\b(?:true' + r'nas|free' + r'nas)\b'),
    ('lab host', r'\bpve[0-9]\b'),
    ('lab address', '192' + r'\.168\.' + '|198' + r'\.18\.'),
    # a domain name has this shape; the guide writes <cluster>
    ('domain name', r'\bpp[a-z0-9]{10}\b'),
    ('lab storage', r'\bpp(?:' + '|'.join(('h' + 'b[a-z]*', 'data[0-9]', 'ds[0-9]', 'chain', 'fsck')) + r')\b'),
    ('note to self', r'\b(?:TO' + r'DO|FIX' + r'ME|XXX)\b'),
    ('handle', r'(?<![\w.`/])@[A-Za-z][\w-]{2,}'),
    ('promise', r'(?i)\b(?:coming soon|road' + r'map|future release|later release|will support)\b'),
)


def _hits(text):
    return [(name, m.group(0)) for name, rx in FORBIDDEN for m in re.finditer(rx, text)]


def test_the_guide_and_the_readme_line_keep_the_house_rules(guide):
    for text in (guide, _readme_line()):
        assert _hits(text) == []


@pytest.mark.parametrize('bad', [chr(0x2014), 'vm' + 'ware', 'pve' + '2', '192' + '.168.1.2', 'TO' + 'DO',
                                 chr(64) + 'some' + 'one', 'on the road' + 'map', 'v' + 'Sphere', 'pp' + 'hbt',
                                 'pp' + 'abcdefghij', 'true' + 'nas', 'v' + 'motion', 'VM' + 'DK'])
def test_each_rule_bites(bad):
    assert _hits(f'A line with {bad} in it.')


def test_the_support_statement_and_the_switch_come_first(guide):
    intro = guide[:guide.index('## Contents')]
    assert 'Proxmox VE neither ships nor documents OCFS2' in intro
    assert 'ocfs2-tools comes from Debian' in intro
    assert 'Ask your Proxmox support' in intro
    assert '**off by default**' in intro
