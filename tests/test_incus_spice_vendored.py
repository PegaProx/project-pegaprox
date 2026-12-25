"""The SPICE client is spice-html5 as upstream has it, byte for byte, so it can ship (and be
updated) on its own: static/js/spice/ holds src/ (thirdparty included), COPYING and
COPYING.LESSER of commit 85262d0a4f9c0d9996575e0afa57d680fcf5bd6f and a VERSION naming it,
nothing else. What PegaProx needs around it lives outside that tree (static/js/pegaprox-spice.js).

The pins are git's blob ids of the upstream files (git ls-tree -r 85262d0 src COPYING
COPYING.LESSER in a checkout of https://gitlab.freedesktop.org/spice/spice-html5.git): a
changed byte, a file more or one less fails here.

MK Dec 2026 (#542)
"""
import hashlib
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TREE = os.path.join(ROOT, 'static', 'js', 'spice')
COMMIT = '85262d0a4f9c0d9996575e0afa57d680fcf5bd6f'

UPSTREAM = {
    'COPYING': '94a9ed024d3859793618152ea559a168bbcbb5e2',
    'COPYING.LESSER': '65c5ca88a67c30becee01c5a8816d964b03862f9',
    'src/atKeynames.js': '767e78b3b86d2c62da54b071f55013d26df9d6c5',
    'src/bitmap.js': '29529e50f2947be612e9bab32766992c52c63c61',
    'src/code_to_scancode.js': 'cf3be262275df228bb78480b346844b6150d1f45',
    'src/cursor.js': 'f8f5f2a022d4a4eb6240841220c80ca774a240bb',
    'src/display.js': '081941d5f54fd4db2ea9052f189e9e839f34e452',
    'src/enums.js': '550329c962feee0f72487acadb8875801ad04807',
    'src/filexfer.js': 'c42e96b55b2bb2e5477c530610a71b06de5b10e7',
    'src/inputs.js': '568e9daf673412d18b5ea18df8b9aa6f46853a91',
    'src/lz.js': '645756e36f77c172e3d5ea7878f53e53a997dc32',
    'src/main.js': '19f9b47405f725f2fa44c8b1adf92b763a7ef92c',
    'src/playback.js': '18fffa5fae8becd86a8cd37486bceb4182c12155',
    'src/png.js': '1058703362bb3afb13443c58052439d83cbd596c',
    'src/port.js': '36c4c757c65d9f6c93944f3c3a277b414273a0c4',
    'src/quic.js': '2d84d442f7c7a2ea18e6dd33caa1e08f1de87c6f',
    'src/resize.js': 'f16e8ac61b3b128fbf28bafc94697bbd124019e8',
    'src/simulatecursor.js': '5dc73ebf087f3c949ca3e06f66a7e0bfce8e1912',
    'src/spicearraybuffer.js': '228bce6c771374c42e00a707eb80ad7fae8f8fcd',
    'src/spiceconn.js': '130ad21e392bac8d700899a1a3ed35a77d5c49dd',
    'src/spicemsg.js': '825e59c5928905382ac251fd4d2cfcbd4e44c87c',
    'src/spicetype.js': '8b2c398278df0c5fe69646bd0af9ea8254420e0d',
    'src/thirdparty/jsbn.js': 'c2ba2e3586ff76c5e2c71573d7efcdbb194fb9ba',
    'src/thirdparty/prng4.js': '1c621e4a85baf866dd97fd91f4ce5bb17551c56a',
    'src/thirdparty/rng.js': 'fbd05fec996ae2263fa4d6937bc593852f440913',
    'src/thirdparty/rsa.js': 'a51662ed6987b8b842ea549f1af08a87054f4a0a',
    'src/thirdparty/sha1.js': 'bb5801ce67f113d0b9384fd45680bb69ecd822d6',
    'src/ticket.js': '38cc4cca52cd9c651a442a1df47d064f840e136b',
    'src/utils.js': 'c6893d81fc9d5b141fe7bed5fbe8c90e4dd8b09a',
    'src/webm.js': '970ac1b0dbe88d684fab54f27c0eb0eaddc6ab2e',
    'src/wire.js': 'ce1011169478bf2fef6fe10e0d6ea39943f6ac52',
}


def _blob_id(path):
    with open(path, 'rb') as f:
        data = f.read()
    return hashlib.sha1(b'blob %d\0' % len(data) + data).hexdigest()


def _files():
    out = set()
    for base, _dirs, names in os.walk(TREE):
        for name in names:
            out.add(os.path.relpath(os.path.join(base, name), TREE).replace(os.sep, '/'))
    return out


def test_the_tree_holds_the_upstream_files_and_its_version_only():
    assert _files() == set(UPSTREAM) | {'VERSION'}


def test_every_file_is_the_upstream_one_byte_for_byte():
    changed = [p for p, blob in sorted(UPSTREAM.items()) if _blob_id(os.path.join(TREE, p)) != blob]
    assert changed == []


def test_the_version_names_the_commit_and_the_licenses():
    with open(os.path.join(TREE, 'VERSION'), encoding='utf-8') as f:
        text = f.read()
    assert COMMIT in text and 'LGPL-3.0-or-later' in text
    assert 'Tom Wu' in text and 'Paul Johnston' in text


def test_the_glue_of_pegaprox_is_outside_the_tree_and_imports_it_relative():
    with open(os.path.join(ROOT, 'static', 'js', 'pegaprox-spice.js'), encoding='utf-8') as f:
        glue = f.read()
    assert "from './spice/src/main.js'" in glue
