"""The source of the Corporate Redesigned create wizard (web/src/cr_create.js), without a browser:

- Modern, Cloud and classic Corporate keep CreateVmModal: create_modals.js is the file the create
  fixes before the wizard left, the dashboard mounts CrCreateGuest for a VM or a container of a
  Proxmox VE cluster in Corporate Redesigned only, and the Cloud shell still mounts the classic one.
- The file is built after the kit parts it draws on and shipped by the update.
- Every text is a key that each of the ten languages has once, ahead of the pinned HA banners.
- No em or en dash, no emoji, only the redesign's classes, the ESXi vendor's name in no label.
- The patterns the wizard checks a value with are the server's (pegaprox/core/manager.py).
MK Dec 2026
"""
import hashlib
import json
import os
import re

from pegaprox.core import manager

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DASHES = (chr(0x2014), chr(0x2013))
# the name of the ESXi vendor, which no label carries (say ESXi, or the model: vmxnet3, PVSCSI)
VENDOR = ''.join(map(chr, (86, 77, 119, 97, 114, 101)))
LANGS = ('de', 'en', 'zh', 'pl', 'fr', 'es', 'pt', 'ko', 'it', 'ru')
BANNER = '// LW Oct 2026 (#625) - the banners of a group that fails over automatically, for every user'
# create_modals.js as the create fixes before the wizard left it, and since 1.6 without the classic
# Corporate card of My Profile, which lives in the same file (the wizard is as it was), and with the
# storage list of a node left meanwhile dropped, and with the connection check naming the Windows
# preparation of an ESXi migration among its features, and with the ESXi tab of the add dialog handing
# over to the ESXi connection dialog of Corporate Redesigned (MK Dec 2026), and with the Incus tab of the
# add dialog, which refuses a trust token of nothing but blanks (LW Dec 2026), and with the wizard of an Incus
# cluster at its end, which CreateVmModal hands an Incus cluster to (LW Dec 2026, #542 phase 2), which tells
# the dashboard once it made its guest (onCreated), and that wizard again: the labels of its fields, the warnings of a
# create, the remote of a catalogue row, a pull Incus answers at once, a task read that hangs, a task read refused,
# and the project of an Incus create (LW Dec 2026, #542 phase 3b): the projects the caller may make guests in, the
# images the picked one takes, the pull and the create into it, a project the server refused leading back to Source,
# the automatic pick that drops a source the project has no pull for, and the ISO list of the picked project,
# and with the add dialog in four parts, which Corporate Redesigned draws in its own kit (CrAddClusterDialog), with
# the reverse proxy switch of a Proxmox VE cluster (LW Dec 2026), its state told to who may not switch it and the
# type bar of the redesign as toggle buttons, a Tab there that keeps the field in sight and the warning that the
# switch is not recommended, and with the refusal of an Incus add or re-configure that gives a code with a
# headline of its own its headline and names a certificate it may have left in Incus (LW Dec 2026, #542 phase 4b);
# the create wizard before it is byte for byte as it was
CLASSIC_SHA256 = 'f506a167685378f337e7bf3b79be5403b2d3ab9c3664695490c9c87b2a9025ad'


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _src():
    return _read('web', 'src', 'cr_create.js')


def _blocks():
    src = _read('web', 'src', 'translations.js')
    starts = [(m.start(), m.group(1)) for m in re.finditer(r'^            ([a-z]{2}): \{$', src, re.M)]
    ends = [s for s, _ in starts[1:]] + [len(src)]
    return {lang: src[a:b] for (a, lang), b in zip(starts, ends)}


def _keys():
    """Every key the wizard says: t('x'), crCwT(t, 'x', ...) and the tables of keys"""
    src = _src()
    keys = set(re.findall(r"\bt\('([A-Za-z][A-Za-z0-9_]*)'\)", src))
    keys |= set(re.findall(r"crCwT\(t, '([A-Za-z][A-Za-z0-9_]*)'", src))
    keys |= set(re.findall(r"'(crCw[A-Za-z0-9]+)'", src))
    keys |= set(re.findall(r"'(crVc[A-Za-z0-9_]+)'", src))
    # the messages of the checks: bad(field, 'key')
    keys |= set(re.findall(r"bad\([^,]+, '([A-Za-z][A-Za-z0-9]*)'", src))
    return keys


def test_the_classic_wizard_is_untouched_and_the_redesigned_one_mounted_for_proxmox_ve_only():
    classic = _read('web', 'src', 'create_modals.js')
    assert hashlib.sha256(classic.encode('utf-8')).hexdigest() == CLASSIC_SHA256
    assert 'CrCreateGuest' not in classic and 'isCorpRedesigned' not in classic
    dash = _read('web', 'src', 'dashboard.js')
    assert dash.count('<CrCreateGuest') == 1
    mount = dash[dash.index('<CrCreateGuest') - 400:dash.index('<CrCreateGuest')]
    # LW Dec 2026 - and for an Incus cluster, which CrCreateGuest hands to its own wizard by clusterType (#542 phase 2)
    assert ("{showCreateVm && selectedCluster && clusterCreatesGuests(selectedCluster) && (isCorpRedesigned && "
            "['proxmox', 'incus'].includes(clusterKind(selectedCluster)) ? (") in mount
    assert 'clusterType={clusterKind(selectedCluster)}' in dash[dash.index('<CrCreateGuest'):dash.index('<CreateVmModal', dash.index('<CrCreateGuest'))]
    # the Cloud shell keeps its own mount of the classic wizard
    # keyed by the cluster: a wizard open while the cluster changes starts anew there
    cloud = re.search(r'\{showCreateVm && selectedCluster && \(\s*<CreateVmModal key=\{`\$\{selectedCluster\.id\}\|\$\{showCreateVm\}`\} '
                      r'vmType=\{showCreateVm\}', dash)
    assert cloud, 'the Cloud mount of CreateVmModal'
    # a refusal tells the wizard which body field it is about
    handler = dash[dash.index('const handleCreateVm = async'):dash.index('const handleDeleteVm = async')]
    assert "field: typeof err.field === 'string' ? err.field : ''" in handler


def test_the_wizard_is_built_after_the_parts_it_draws_and_shipped():
    build = _read('web', 'Dev', 'build.sh')
    order = re.findall(r'^    ([a-z0-9_]+\.js)$', build, re.M)
    at = order.index('cr_create.js')
    for need in ('cr.js', 'cr_views.js', 'cr_tasks.js', 'cr_updates.js', 'cr_vmcfg.js', 'cr_nodecfg.js', 'vm_config.js'):
        assert order.index(need) < at, need
    assert at < order.index('dashboard.js')
    assert 'web/src/cr_create.js' in json.loads(_read('version.json'))['update_files']


def test_every_text_is_a_key_of_each_language_once_and_ahead_of_the_banners():
    keys = _keys()
    assert len(keys) > 150, len(keys)
    blocks = _blocks()
    assert sorted(blocks) == sorted(LANGS)
    for lang, block in blocks.items():
        banner = block.index(BANNER)
        for k in keys:
            hits = [m.start() for m in re.finditer(rf'^                {re.escape(k)}: ', block, re.M)]
            assert len(hits) == 1, (lang, k, len(hits))
            if k.startswith('crCw'):
                assert hits[0] < banner, (lang, k)
                line = block[hits[0]:block.index('\n', hits[0])]
                assert not any(d in line for d in DASHES), (lang, k)


def test_no_dash_no_emoji_and_only_the_redesigns_classes():
    src = _src()
    assert not any(d in src for d in DASHES)
    assert not re.search('[\U0001F300-\U0001FAFF☀-➿]', src)
    assert 'corp-vm-modal' not in src and VENDOR.lower() not in src.lower()
    for cls in re.findall(r'className="([^"]*)"', src) + re.findall(r'className=\{`([^`]*)`\}', src):
        for word in re.sub(r'\$\{[^}]*\}', ' ', cls).split():
            # the icons of the kit take their size as w-N h-N, as everywhere in the redesign
            assert word.startswith('cr-') or re.fullmatch(r'[wh]-\d(\.\d)?', word), (word, cls)
    css = _read('web', 'index.html.original')
    block = css[css.index('/* -- 45. the create wizard'):css.index('/* -- 44. the images of the library')]
    assert not any(d in block for d in DASHES)
    for line in block.splitlines()[1:]:
        if line.strip() and not line.strip().startswith('@media'):
            assert line.strip().startswith('body[data-layout="corporate"][data-corp-variant="redesigned"] .cr-'), line
    for name in ('test_corp_redesigned_create_wizard_chrome_ui.py', 'test_corp_redesigned_create_wizard_vm_ui.py',
                 'test_corp_redesigned_create_wizard_ct_ui.py', 'test_corp_redesigned_create_wizard_confirm_ui.py',
                 'test_corp_redesigned_create_wizard_source.py', 'test_corp_redesigned_create_wizard_look_ui.py', '_cr_create_rig.py'):
        assert not any(d in _read('tests', name) for d in DASHES), name


def test_every_icon_the_wizard_draws_is_there():
    src = _src()
    icons = _read('web', 'src', 'icons.js')
    used = set(re.findall(r'\bIcons\.([A-Z][A-Za-z0-9]*)', src)) | set(re.findall(r"icon: '([A-Z][A-Za-z0-9]*)'", src))
    assert used
    for name in used:
        assert re.search(rf'^\s{{12}}{name}:', icons, re.M), name


def _js_regex(name):
    m = re.search(rf'const {name} = /\^(.*)\$/([a-z]*);', _src())
    assert m, name
    return m.group(1).replace('\\/', '/'), 'i' in m.group(2)


def test_the_patterns_are_the_servers():
    pairs = {
        'CR_CW_POOL': manager._PVE_POOL_ID, 'CR_CW_TAG': manager._PVE_TAG, 'CR_CW_CPU_TYPE': manager._QEMU_CPU_TYPE,
        'CR_CW_CPUSET': manager._CPUSET, 'CR_CW_MAC': manager._PVE_UNICAST_MAC, 'CR_CW_IMPORT': manager._PVE_IMPORT_VOLUME,
        'CR_CW_MBPS': manager._MBPS, 'CR_CW_CPU_LIMIT': manager._CPU_LIMIT,
        'CR_CW_CT_NIC': manager._CT_NIC_NAME, 'CR_CW_NUMBER': manager._PLAIN_NUMBER,
    }
    for js, py in pairs.items():
        pattern, icase = _js_regex(js)
        assert pattern == py.pattern, (js, pattern, py.pattern)
        assert icase == bool(py.flags & re.I), js
    src = _src()
    slots = dict(re.findall(r'(\w+): (\d+)', re.search(r'const CR_CW_BUS_SLOTS = \{([^}]*)\}', src).group(1)))
    assert {k: int(v) for k, v in slots.items()} == manager.QEMU_BUS_SLOTS
    assert manager.GUEST_TAGS_MAX == int(re.search(r'const CR_CW_TAGS_MAX = (\d+);', src).group(1))


def test_the_data_hooks_of_the_tests_are_there():
    src = _src()
    for hook in ('data-cr-cw=', 'data-cr-cw-step=', 'data-cr-cw-field', 'data-cr-cw-error=', 'data-cr-cw-fold=',
                 'data-cr-cw-disk=', 'data-cr-cw-slot=', 'data-cr-cw-next=', 'data-cr-cw-back=', 'data-cr-cw-create=',
                 'data-cr-cw-kv=', 'data-cr-cw-server-error=', 'data-cr-cw-preview=', 'data-cr-cw-why='):
        assert hook in src, hook


def _js_list(name):
    m = re.search(rf"const {name} = \[([^\]]*)\];", _src())
    assert m, name
    return re.findall(r"'([^']*)'", m.group(1))


def test_the_container_checks_are_the_servers():
    # an idmap and an SSH key line: the same answer as the server's pattern for every sample
    idmap = re.compile(_js_regex('CR_CW_IDMAP')[0])
    for v in ('passthrough', 'u:0:100000:65536', 'u:0:100000:65536;g:0:100000:65536', 'u:0:100000', 'x:1:1:1',
              'u:1:1:0', 'passthrough;u:1:1:1', 'u:1:1:1;', ' passthrough'):
        assert bool(idmap.fullmatch(v)) == bool(manager._PVE_MP_IDMAP.fullmatch(v)), v
    key = re.compile(_js_regex('CR_CW_SSH_KEY')[0])
    for v in ('ssh-ed25519 AAAAC3Nza admin@lab', 'ssh-rsa AAAA+/=', 'ecdsa-sha2-nistp256 AAAA x y', 'sk-ssh-ed25519@openssh.com AAAA',
              'command="x" ssh-rsa AAAA', 'ssh-ed25519', 'ssh-ed25519 AAAA!', 'rsa AAAA', 'ssh-RSA AAAA'):
        assert bool(key.fullmatch(v)) == bool(manager._SSH_KEY_LINE.fullmatch(v)), v
    src = _src()
    assert int(re.search(r'const CR_CW_KEYS_MAX = (\d+);', src).group(1)) == manager.CT_SSH_KEYS_MAX
    assert tuple(_js_list('CR_CW_MOUNT_OPTS')) == manager.CT_MOUNT_OPTIONS
    assert tuple(_js_list('CR_CW_ROOTFS_OPTS')) == manager.CT_ROOTFS_MOUNT_OPTIONS
    since = dict(re.findall(r"(\w+): '([\d.]+)'", re.search(r'const CR_CW_CT_SINCE = \{([^}]*)\}', src).group(1)))
    server = {**manager.CT_MOUNT_OPTIONS_SINCE, 'host_managed': manager.CT_NET_OPTIONS_SINCE['host-managed']}
    assert since == {k: '.'.join(map(str, v)) for k, v in server.items()}


def test_every_field_a_container_refusal_names_leads_to_its_step():
    """A field the server names in a refusal of a container create opens the step that has it"""
    src = _src()
    table = dict(re.findall(r"(\w+): '(\w+)'", src[src.index('const CR_CW_FIELD_STEP = {'):src.index('function crCwFieldStep(')]))
    rules = re.findall(r"if \(/(.+?)/\.test\(field\)\) return '(\w+)';", src)

    def step(field):
        if field in table:
            return table[field]
        for pattern, sid in rules:
            if re.search(pattern.replace('\\/', '/'), field):
                return sid
        return ''
    steps = re.search(r"lxc: \[([^\]]*)\]", src).group(1)
    for field, sid in {'hostname': 'general', 'password': 'general', 'ssh_public_keys': 'general', 'mount': 'general',
                       'features': 'general', 'template': 'template', 'storage': 'disks', 'disk_size': 'disks',
                       'rootfs_quota': 'disks', 'rootfs_mountoptions': 'disks', 'additional_disks[2].idmap': 'disks',
                       'cores': 'cpu', 'cpulimit': 'cpu', 'cpuunits': 'cpu', 'memory': 'memory', 'swap': 'memory',
                       'net_name': 'network', 'net_host_managed': 'network', 'net_ip6': 'network', 'dns_domain': 'dns',
                       'dns_servers': 'dns', 'vmid': 'general', 'pool': 'general', 'tags': 'general'}.items():
        assert step(field) == sid, (field, step(field))
        assert f"'{sid}'" in steps, sid
