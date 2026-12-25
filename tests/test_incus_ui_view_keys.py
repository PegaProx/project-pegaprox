"""The source side of the views of an Incus guest and member (#542, phase 2).

Their keys are in English and German once, before the pinned end of translations.js; every class
they use is in the static Tailwind build; the bundle was rebuilt from them; the terminal of an
Incus guest sends no termproxy ticket, host or port; and the new code keeps the house rules.
LW Dec 2026
"""
import re

from test_ha_ui import _blocks, _classes, _read
from test_incus_cluster_views_ui import KEYS as PHASE1_KEYS

FILES = ('node_modals.js', 'vm_modals.js', 'vm_config.js', 'cr_node.js', 'dashboard.js', 'tables.js')
# the components and helpers of S8, by the file they are in
PARTS = {
    'node_modals.js': ('incusXterm', 'IncusTerminal', 'IncusConsoleModal', 'useIncusMemberRead', 'IncusMemberTable',
                       'useIncusMemberCreate', 'IncusMemberStorage', 'IncusMemberNetworks', 'incusMemberTabs'),
    'vm_modals.js': ('IncusCloneModal', 'incusSnapTime', 'IncusSnapshotsPanel'),
    'vm_config.js': ('incusCfgProblem', 'incusLiveNote', 'incusCfgSend', 'IncusConfigModal', 'IncusDevices',
                     'IncusDevFrame', 'useIncusPick', 'IncusResizeDialog', 'IncusDiskDialog', 'IncusNicDialog',
                     'IncusIsoDialog', 'IncusConfigKeys'),
    'cr_node.js': ('CrNodeIncusList', 'CrNodeIncusStorage', 'CrNodeIncusNetworks'),
}


def _src(name):
    return _read('web', 'src', name)


def _function(src, name):
    """A top-level function of a bundle file, up to its closing brace (not the comment of the next one)."""
    start = src.index(f'        function {name}(') if f'        function {name}(' in src else src.index(f'async function {name}(')
    return src[start:src.index('\n        }\n', start) + 10]


def _parts():
    return {f'{name}:{fn}': _function(_src(name), fn) for name, fns in PARTS.items() for fn in fns}


def _keys():
    """The incus* keys of the guest and member views, and of the tables of keys they pick from."""
    keys = set()
    for block in _parts().values():
        keys |= set(re.findall(r"'(incus[A-Z][A-Za-z0-9]*)'", block))
    cfg = _src('vm_config.js')
    table = cfg[cfg.index('const INCUS_CFG_KEYS = {'):cfg.index('function incusCfgProblem(')]
    keys |= set(re.findall(r"'(incus[A-Z][A-Za-z0-9]*)'", table))
    # and the Incus lines of the delete dialog of Proxmox VE
    keys |= set(re.findall(r"'(incus[A-Z][A-Za-z0-9]*)'", _function(_src('vm_modals.js'), 'DeleteVmModal')))
    # phase 1's, and the create buttons of the datacenter dialogs, which carry their own keys
    return keys - set(PHASE1_KEYS) - {'incusTypeVm', 'incusTypeContainer', 'incusProfiles', 'incusStoragePools',
                                      'incusPoolCreate', 'incusNetCreate'}


def test_every_key_is_in_english_and_german_once():
    keys = _keys()
    assert len(keys) > 100, sorted(keys)
    blocks = _blocks()
    for lang in ('en', 'de'):
        lines = blocks[lang].split('\n')
        for key in keys:
            found = [i for i, ln in enumerate(lines) if ln.startswith(f'                {key}: ')]
            assert len(found) == 1, (lang, key, found)
            assert found[0] < len(lines) - 100, (lang, key)
    # single-quoted as merged, the same placeholders in both, no long dash
    texts = {lang: dict(re.findall(r"^ {16}(\w+): '((?:[^'\\]|\\.)*)',", blocks[lang], re.M)) for lang in ('en', 'de')}
    for key in keys:
        en, de = texts['en'].get(key), texts['de'].get(key)
        assert en and de, key
        assert sorted(re.findall(r'\{\w+\}', en)) == sorted(re.findall(r'\{\w+\}', de)), key
        assert not re.search('[\u2013\u2014]', en + de), key


def test_every_class_is_in_the_static_tailwind_build():
    css = _read('static', 'css', 'tailwind.min.css') + _read('web', 'index.html.original')
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    names = set()
    for block in _parts().values():
        names |= _classes(block)
    # what sits in ${...} or is a word of the code rather than a class
    names -= {'field', 'btn', 'primary', 'label', 'text'}
    missing = sorted(n for n in names if n not in have)
    assert not missing, f'not in static/css/tailwind.min.css: {missing}'


def test_the_bundle_was_rebuilt():
    bundle = _read('web', 'index.html')
    for fns in PARTS.values():
        for fn in fns:
            assert f'function {fn}(' in bundle, fn
    for needle in ('data-incus-console-modes', 'data-incus-cfg-tab', 'data-incus-snap-take', 'data-incus-member-read',
                   'data-task-progress', 'incusGuest(configVm)', 'c.info.incus'):
        assert needle in bundle, needle


def test_the_incus_terminal_sends_no_termproxy_ticket():
    term = _function(_src('node_modals.js'), 'IncusTerminal')
    q = term[term.index('const q = new URLSearchParams('):]
    q = q[:q.index(');')]
    assert 'mode' in q and 'token' in q and 'cols' in q, q
    for gone in ('ticket', 'host', 'port', 'user', 'session'):
        assert gone not in q, (gone, q)
    assert '/termwebsocket?' in term and '/termproxy' not in term and 'fedConsoleUrl' not in term
    # the shell is offered on the answer of the guest's own permissions, nothing else
    modal = _function(_src('node_modals.js'), 'IncusConsoleModal')
    assert "body.permissions.includes('vm.exec')" in modal
    assert "{mayExec && modeBtn('exec'" in modal


def test_the_new_code_keeps_the_house_rules():
    for name, block in _parts().items():
        assert not re.search('[\u2013\u2014]', block), name
        assert not re.search(r'(?<![\w.])@[A-Za-z][\w-]+', block.replace('@daily', '')), name
        for line in block.split('\n'):
            if line.strip().startswith('//'):
                assert line.isascii(), (name, line)
