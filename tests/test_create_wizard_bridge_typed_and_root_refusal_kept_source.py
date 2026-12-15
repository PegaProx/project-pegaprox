"""Two things of the create wizard (web/src/cr_create.js), read from the source:

- A bridge list the node could not give left the NIC step with a select of no bridge, and Next
  refused the empty field: the guest could not be made at all. The field now takes a bridge
  typed in (vmbr0 to start with, the old form's default) and checks membership only against a
  list that was read.
- A preview refused because only root@pam may set an option (CPU affinity, container
  features) dropped the option from the body, the next preview of the smaller body passed and
  cleared the note, and Create came back as if nothing had been dropped. The refusal now stays
  on Confirm, and Create waits, until it is edited or taken with Continue without the root@pam options.

MK Dec 2026
"""
import re

from test_corp_redesigned_create_wizard_source import _blocks, _src, LANGS


def _fn(src, name):
    start = src.index(f'function {name}(')
    nxt = re.compile(r'^        (?:function |const CR_)', re.M).search(src, start + 1)
    return src[start:nxt.start() if nxt else len(src)]


def test_both_nic_steps_take_the_one_bridge_picker():
    src = _src()
    assert src.count('<CrCwBridgePick w={w} br={br} local={local} vnets={vnets} />') == 2
    for step in ('CrCwVmNetwork', 'CrCwCtNetwork'):
        assert '<CrCwBridgePick ' in _fn(src, step)
        assert "<select id={w.id('net_bridge')}" not in _fn(src, step)


def test_an_unread_list_gives_a_field_to_type_in():
    pick = _fn(_src(), 'CrCwBridgePick')
    typed, listed = pick.split('return (', 1)
    assert "br.state === 'error'" in typed and '<input ' in typed and 'data-cr-cw-bridge-typed' in typed
    assert 'placeholder="vmbr0"' in typed
    assert '<select ' in listed


def test_an_unread_list_starts_at_vmbr0_and_keeps_a_bridge_given():
    src = _src()
    assert "setF(p => (p.net_bridge ? p : { ...p, net_bridge: 'vmbr0' }));" in src
    # membership is checked against a list that was read only
    assert src.count("if (!f.net_bridge || (x.bridgesOk && !names.includes(f.net_bridge))) bad('net_bridge', 'crCwBridgeRequired');") == 2


def test_the_root_refusal_stays_until_it_is_taken():
    src = _src()
    assert 'setSrvErr(rootErr.current && !rootAck ? rootErr.current : null);' in src
    assert "disabled={busy || pv.state !== 'ok' || (!!rootRefused && !rootAck)} data-cr-cw-create=\"\"" in src
    assert "if (busy || pv.state !== 'ok' || (rootRefused && !rootAck)) return;" in src
    # taken, the refusal is gone for a preview already queued as well (it read the old answer);
    # not while a create or a preview is under way
    assert ("onRootAccept: onConfirm && rootRefused && !rootAck && !busy ? () => { rootErr.current = null; "
            "setRootAck(true); setSrvErr(null); } : null,") in src
    # both ways a refusal comes in (preview and create) keep it and take a former yes back
    assert src.count('rootErr.current = err;') == 2
    assert src.count('setRootAck(false);') == 2
    note = _fn(src, 'CrCwServerNote')
    assert "err.code === 'PVE_ROOT_REQUIRED' && w.onRootAccept" in note and 'data-cr-cw-root-accept=""' in note


def test_the_button_says_it_goes_on_and_creates_nothing_yet():
    blocks = _blocks()
    assert 'crCwRootAccept: "Continue without the root@pam options"' in blocks['en']
    assert 'crCwRootAccept: "Ohne die root@pam-Optionen weiter"' in blocks['de']


def test_the_texts_say_what_the_checks_take():
    blocks = _blocks()
    # a tag of ASCII letters only, a hostname label that starts and ends with a letter or digit,
    # and the driver drive leaves a bus or NIC set by hand alone
    for lang in LANGS:
        assert 'ASCII' in re.search(r'crCwTagBad: "(.*)",', blocks[lang]).group(1), lang
        host = re.search(r'crCwHostnameBad: "(.*)",', blocks[lang]).group(1)
        assert 'ASCII' in host and '63' in host and '255' in host, lang
    assert 'not set by hand' in re.search(r'crCwTipVirtioCd: "(.*)",', blocks['en']).group(1)


def test_a_field_points_at_its_error():
    src = _src()
    assert "'aria-describedby': errMap[field] ? `${crCwFieldId(field)}-err` : undefined" in src
    assert '<p id={`${w.id(field)}-err`} className="cr-vc-error" role="alert" data-cr-cw-error={field}>' in src
    # every error of a field has the id the field points at; the key file and the feature flags are no field
    ids = re.findall(r'<p (?:key=\{k\} )?id=\{`\$\{[^}]+\}-err`\} className="cr-vc-error"', src)
    assert len(ids) == 8, ids
    assert len(re.findall(r'<p (?:key=\{k\} )?className="cr-vc-error" role="alert" data-cr-cw-error=', src)) == 2


def test_every_language_has_the_new_words():
    blocks = _blocks()
    for lang in LANGS:
        for key in ('crCwRootAccept', 'crCwWhyRootDropped'):
            assert len(re.findall(rf'^\s+{key}: "', blocks[lang], re.M)) == 1, (lang, key)
