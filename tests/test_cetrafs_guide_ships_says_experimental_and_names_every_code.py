"""docs/cetrafs.md ships with every install, the README links it, it says first that cetrafs
is highly experimental and not for production use, its tables are the status codes, the error
codes of every node script and refusal, and the permissions the routes have, every link lands
on a heading, it keeps the house rules of the OCFS2 guide and says what it must about backups.

MK Dec 2026
"""
import json
import os
import re

import pytest

from pegaprox.core import cetrafs
from test_ocfs2_guide_ships_is_linked_and_keeps_the_house_rules import FORBIDDEN, anchor, headings

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


@pytest.fixture(scope='module')
def guide():
    return _read('docs', 'cetrafs.md')


def _readme_lines():
    return [ln for ln in _read('README.md').splitlines() if '(docs/cetrafs.md)' in ln]


def test_the_guide_ships_and_the_readme_links_it_once():
    manifest = json.loads(_read('version.json'))['update_files']
    assert manifest.count('docs/cetrafs.md') == 1
    for mod in ('pegaprox/core/cetrafs.py', 'pegaprox/core/cetrafs_flows.py', 'pegaprox/core/cetrafs_state.py',
                'pegaprox/api/cetrafs.py',
                'pegaprox/api/cetrafs_openapi.py'):
        assert manifest.count(mod) == 1, mod
    lines = _readme_lines()
    assert len(lines) == 1 and lines[0].startswith('- ')
    assert 'experimental' in lines[0] and 'not for production' in lines[0]


def test_the_warning_comes_before_anything_else(guide):
    intro = guide[:guide.index('## Contents')]
    assert '**Highly experimental.**' in intro
    assert '**not\n> recommended for production use**' in intro or '**not recommended for production use**' in intro


def test_every_link_finds_its_heading(guide):
    names = [anchor(h) for h in headings(guide)]
    assert len(names) == len(set(names))
    targets = re.findall(r'\]\(#([^)]+)\)', guide)
    assert targets
    assert sorted({t for t in targets if t not in set(names)}) == []
    for rel in re.findall(r'\]\(([^)#:]+\.md)\)', guide):
        assert os.path.isfile(os.path.join(ROOT, 'docs', rel)), rel


def test_the_guide_and_the_readme_line_keep_the_house_rules(guide):
    for text in [guide] + _readme_lines():
        hits = [(name, m.group(0)) for name, rx in FORBIDDEN for m in re.finditer(rx, text)]
        assert hits == []


def test_every_status_code_is_in_the_table_with_its_severity(guide):
    rows = dict(re.findall(r'^\| `(cetrafs_[a-z_]+)` \| (info|warning|critical) \|', guide, re.M))
    assert rows == cetrafs.ITEMS


def test_every_error_code_a_node_or_route_can_answer_is_in_the_guide(guide):
    rows = set(re.findall(r'^\| `([a-z0-9_-]+)` \| [A-Z]', guide, re.M))
    for code in (list(cetrafs._INSTALL_ERRORS) + list(cetrafs._CAW_ERRORS) + list(cetrafs._BUNDLE_ERRORS)
                 + list(cetrafs._NODE_ERRORS) + list(cetrafs._FORMAT_ERRORS) + list(cetrafs.LUN_REASONS)
                 + list(cetrafs.LUN_WARNINGS)):
        assert code in rows, code
    for code in ('offline', 'no_login', 'timeout', 'not_started', 'unexpected', 'bundle-failed'):
        assert code in rows, code
    flows = _read('pegaprox', 'core', 'cetrafs_flows.py')
    refusals = set(re.findall(r"_refusal\([a-z]+, '([a-z_]+)'", flows))
    assert refusals and refusals <= rows, sorted(refusals - rows)
    # the route codes are named in the text under the tables
    api_src = _read('pegaprox', 'api', 'cetrafs.py')
    codes = set(re.findall(r"'error_code': '(cetrafs_[a-z_]+)'", api_src))
    codes |= set(re.findall(r"fail\([0-9]{3}, '(cetrafs_[a-z_]+)'", flows))
    codes |= set(re.findall(r"'(cetrafs_[a-z_]+)'\)", _read('pegaprox', 'core', 'cetrafs.py')))
    codes |= {'cetrafs_experimental_needs_ack', 'cetrafs_use_datastores'}
    assert len(codes) > 15
    for code in codes:
        assert f'`{code}`' in guide, code


def test_the_permission_table_is_what_the_routes_ask_for(guide, api):
    want = {}
    for rule in api.app.url_map.iter_rules():
        if '/storage/cetrafs/' in rule.rule:
            path = re.sub(r'<(?:[a-z]+:)?([a-z_]+)>', r'{\1}', rule.rule)
            perms = api.app.view_functions[rule.endpoint]._pp_auth['perms']
            for method in rule.methods - {'HEAD', 'OPTIONS'}:
                want[f'{method} {path}'] = perms
    # MK Dec 2026 - the LUN list and the format of the guided add are two more
    assert len(want) == 11
    for route, perms in want.items():
        row = next((ln for ln in guide.splitlines() if ln.startswith(f'| `{route}`')), None)
        assert row, route
        assert row.split('|')[2].strip().startswith(f'`{perms[0]}`'), row
        assert all(f'`{p}`' in row.split('|')[2] for p in perms), row


def test_the_guide_says_what_proxmox_sees_and_what_the_backup_tools_do(guide):
    backups = guide[guide.index('## Backups'):]
    backups = backups[:backups.index('\n## ', 4)]
    assert 'vzdump' in backups and 'Veeam' in backups and 'Commvault' in backups
    assert 'neither vendor' in backups and 'custom storage type' in backups
    assert 'directory storage' in guide and 'is_mountpoint yes' in guide and 'nofilelock' in guide
    # no VM start guard, and why
    assert 'There is no VM start guard for cetrafs' in guide and 'live migration' in guide
    assert 'pve-storage-cetrafs` (the storage type' in guide and 'PegaProx installs neither' in guide


def test_the_pinned_fingerprint_in_the_guide_is_the_one_the_install_checks(guide):
    shown = re.search(r'fingerprint `([0-9A-F ]{49})`', guide).group(1)
    assert shown.replace(' ', '') == cetrafs.KEY_FINGERPRINT
