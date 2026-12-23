"""What a node boots next decides whether it may reboot: the one-time pin of
proxmox-boot-tool, then its pin, then GRUB's default, then the newest kernel in /boot. When
that cannot be told every installed kernel has to pass, and when not even the list of them
is whole, nothing passes.

A kernel passes with its initrd and all six OCFS2 modules, when it is on the list (or a
patch release of a listed series) and not known bad. The first node of a domain on a new
kernel is its canary; each further one waits until every node already on it is healthy
and passed the live O_DIRECT probe.

MK Dec 2026
"""
import pytest

from pegaprox.core import ocfs2_kernels as K

RUN = {'release': '7.0.14-26-pve', 'result': 'ok', 'checked': '2026-11-30', 'checks': ('mount', 'reboot', 'crash')}
ALL = list(K.MODULES)


def boot(running='7.0.14-26-pve', nextpin=None, pin=None, grubdefault='0', grubenv=None, kernels=None, more=False,
         odd=0, state='ok'):
    kernels = kernels if kernels is not None else {
        '7.0.6-2-pve': {'initrd': True, 'missing': []}, '7.0.14-26-pve': {'initrd': True, 'missing': []},
        '6.17.13-21-pve': {'initrd': True, 'missing': []}}
    return {'state': state, 'error': None if state == 'ok' else 'this part did not finish in time',
            'running': running, 'nextpin': nextpin, 'pin': pin, 'grubdefault': grubdefault,
            'grubenv': grubenv or {'saved_entry': None, 'next_entry': None}, 'kernels': kernels, 'more': more,
            'odd': odd}


GRUB_ID = 'gnulinux-advanced-5b2c1d0e-7a8b-4c9d-8e1f-2a3b4c5d6e7f>gnulinux-{k}-advanced-5b2c1d0e-7a8b-4c9d-8e1f-2a3b4c5d6e7f'


@pytest.fixture(autouse=True)
def shipped(monkeypatch):
    monkeypatch.setattr(K, 'SHIPPED', (RUN,))
    monkeypatch.setattr(K, 'BAD', ())


@pytest.mark.parametrize('kw,kernel,source', [
    ({}, '7.0.14-26-pve', 'newest'),
    ({'grubdefault': None}, '7.0.14-26-pve', 'newest'),
    ({'nextpin': '7.0.6-2-pve', 'pin': '6.17.13-21-pve'}, '7.0.6-2-pve', 'next-boot-pin'),
    ({'pin': '6.17.13-21-pve', 'grubdefault': GRUB_ID.format(k='7.0.6-2-pve')}, '6.17.13-21-pve', 'pin'),
    ({'grubdefault': GRUB_ID.format(k='7.0.6-2-pve')}, '7.0.6-2-pve', 'grub'),
    ({'grubdefault': 'Advanced?options?for?Proxmox?VE?GNU/Linux>Proxmox?VE?GNU/Linux,?with?Linux?6.17.13-21-pve'},
     '6.17.13-21-pve', 'grub'),
    ({'grubdefault': 'saved', 'grubenv': {'saved_entry': GRUB_ID.format(k='6.17.13-21-pve'), 'next_entry': None}},
     '6.17.13-21-pve', 'grub'),
    # a next_entry (grub-reboot) goes before the saved one, for the one boot it is set for
    ({'grubdefault': 'saved', 'grubenv': {'saved_entry': GRUB_ID.format(k='6.17.13-21-pve'),
                                         'next_entry': GRUB_ID.format(k='7.0.6-2-pve')}}, '7.0.6-2-pve', 'grub'),
    ({'grubdefault': 'saved'}, '7.0.14-26-pve', 'grub'),
    ({'grubdefault': 'gnulinux-simple-5b2c1d0e-7a8b-4c9d-8e1f-2a3b4c5d6e7f'}, '7.0.14-26-pve', 'grub'),
])
def test_the_next_boot_in_the_order_the_boot_tools_use(kw, kernel, source):
    nb = K.next_boot(boot(**kw))
    assert (nb['kernel'], nb['source'], nb['candidates']) == (kernel, source, [kernel])


@pytest.mark.parametrize('kw', [
    {'grubdefault': '2'},                                       # an entry by number: the menu is not read
    {'grubdefault': '1>3'},
    {'grubdefault': 'My own entry'},
    {'pin': '7.1.0-1-pve'},                                     # pinned to what is not installed
    {'nextpin': '7.0.14-26-pve; reboot'},
    {'grubdefault': GRUB_ID.format(k='7.2.0-1-pve')},
])
def test_a_next_boot_that_cannot_be_told_makes_every_installed_kernel_count(kw):
    nb = K.next_boot(boot(**kw))
    assert nb['kernel'] is None and nb['source'] == 'unknown'
    assert nb['candidates'] == ['7.0.14-26-pve', '7.0.6-2-pve', '6.17.13-21-pve']


@pytest.mark.parametrize('kw', [{'more': True}, {'odd': 1}, {'state': 'unknown'}, {'kernels': {}}])
def test_without_the_whole_list_of_kernels_nothing_can_pass(kw):
    nb = K.next_boot(boot(**kw))
    assert nb == {'kernel': None, 'source': 'unknown', 'candidates': []}
    v = K.kernel_verdict(boot(**kw), 'node1', {})
    assert v['ok'] is False and v['code'] == 'ocfs2_kernel_unknown'


def test_an_odd_vmlinuz_spoils_only_newest_not_a_pin():
    assert K.next_boot(boot(odd=1, pin='7.0.6-2-pve'))['kernel'] == '7.0.6-2-pve'
    assert K.next_boot(boot(odd=1, grubdefault=GRUB_ID.format(k='7.0.6-2-pve')))['kernel'] == '7.0.6-2-pve'
    assert K.next_boot(boot(odd=1, grubdefault='0'))['kernel'] is None


def test_readiness_wants_the_initrd_and_every_module():
    b = boot(kernels={'7.0.14-26-pve': {'initrd': True, 'missing': []},
                      '7.0.6-2-pve': {'initrd': False, 'missing': []},
                      '7.1.0-1-pve': {'initrd': True, 'missing': ['ocfs2_dlmfs']},
                      '7.0.2-6-pve': {'initrd': True, 'missing': None}})
    assert K.readiness(b, '7.0.14-26-pve') == {'vmlinuz': True, 'initrd': True, 'missing': [], 'ready': True}
    assert K.readiness(b, '7.0.6-2-pve')['ready'] is False
    assert K.readiness(b, '7.1.0-1-pve') == {'vmlinuz': True, 'initrd': True, 'missing': ['ocfs2_dlmfs'],
                                             'ready': False}
    # modinfo could not tell: not "nothing missing"
    assert K.readiness(b, '7.0.2-6-pve')['ready'] is False and K.readiness(b, '7.0.2-6-pve')['missing'] is None
    assert K.readiness(b, '6.1.0-1-pve') == {'vmlinuz': False, 'initrd': False, 'missing': None, 'ready': False}
    assert K.readiness(boot(state='unknown'), '7.0.14-26-pve')['ready'] is False


HEALTHY = {'node2': ('healthy', '7.0.14-26-pve', True), 'node3': ('healthy', '7.0.14-26-pve', True)}


def test_a_tested_kernel_every_node_runs_passes():
    v = K.kernel_verdict(boot(), 'node1', HEALTHY)
    assert v['ok'] is True and v['code'] is None and v['kernel'] == '7.0.14-26-pve' and v['state'] == 'tested'
    assert v['series_change'] is False


@pytest.mark.parametrize('kernels,code,word', [
    ({'7.0.14-26-pve': {'initrd': False, 'missing': []}}, 'ocfs2_kernel_not_ready', 'initrd'),
    ({'7.0.14-26-pve': {'initrd': True, 'missing': ['ocfs2', 'ocfs2_dlm']}}, 'ocfs2_kernel_not_ready', 'ocfs2_dlm'),
    ({'7.0.14-26-pve': {'initrd': True, 'missing': None}}, 'ocfs2_kernel_not_ready', 'modinfo'),
])
def test_a_kernel_without_what_ocfs2_needs_holds(kernels, code, word):
    v = K.kernel_verdict(boot(kernels=kernels), 'node1', HEALTHY)
    assert v['ok'] is False and v['code'] == code and v['state'] == 'not_ready' and word in v['message']


def test_an_untested_kernel_holds_and_says_how_to_go_on():
    b = boot(kernels={'7.1.0-1-pve': {'initrd': True, 'missing': []}, '7.0.14-26-pve': {'initrd': True, 'missing': []}})
    v = K.kernel_verdict(b, 'node1', HEALTHY)
    assert v['ok'] is False and v['code'] == 'ocfs2_kernel_untested' and v['kernel'] == '7.1.0-1-pve'
    assert 'mark 7.1.0-1-pve as tested' in v['message'] and 'proxmox-boot-tool kernel pin' in v['message']
    # an administrator's entry lets it through, as a canary on this first node
    v = K.kernel_verdict(b, 'node1', HEALTHY, admin=[{'kernel': '7.1.0-1-pve'}])
    assert v['ok'] is True and v['state'] == 'tested' and v['series_change'] is True


def test_a_known_bad_kernel_holds_whatever_lists_it(monkeypatch):
    monkeypatch.setattr(K, 'BAD', ({'release': '7.0.14-26-pve', 'why': 'loses writes after a fence'},))
    v = K.kernel_verdict(boot(), 'node1', HEALTHY, admin=['7.0.14-26-pve'])
    assert v['ok'] is False and v['code'] == 'ocfs2_kernel_bad' and 'loses writes' in v['message']


def test_a_patch_release_passes_as_the_first_node_on_it_and_then_only_behind_a_healthy_one():
    b = boot(kernels={'7.0.20-1-pve': {'initrd': True, 'missing': []}, '7.0.14-26-pve': {'initrd': True, 'missing': []}})
    v = K.kernel_verdict(b, 'node1', HEALTHY)
    assert v['ok'] is True and v['state'] == 'patch' and v['kernel'] == '7.0.20-1-pve'
    on_it = {'node2': ('healthy', '7.0.20-1-pve', True), 'node3': ('healthy', '7.0.14-26-pve', True)}
    assert K.kernel_verdict(b, 'node1', on_it)['ok'] is True
    for bad, why in ((('degraded', '7.0.20-1-pve', True), 'degraded'),
                     (('down', '7.0.20-1-pve', None), 'down'),
                     (('healthy', '7.0.20-1-pve', False), 'O_DIRECT'),
                     (('healthy', '7.0.20-1-pve', None), 'O_DIRECT'),
                     ((None, '7.0.20-1-pve', None), 'not readable')):
        v = K.kernel_verdict(b, 'node1', {'node2': bad, 'node3': ('healthy', '7.0.14-26-pve', True)})
        assert v['ok'] is False and v['code'] == 'ocfs2_kernel_canary_failed' and why in v['message'], bad
        assert 'node2' in v['message']


def test_the_canary_rule_holds_for_a_tested_kernel_too():
    v = K.kernel_verdict(boot(), 'node1', {'node2': ('degraded', '7.0.14-26-pve', True),
                                           'node3': ('healthy', '7.0.6-2-pve', True)})
    assert v['ok'] is False and v['code'] == 'ocfs2_kernel_canary_failed'
    # the node itself in the list changes nothing: it runs the old kernel until it reboots
    v = K.kernel_verdict(boot(), 'node1', {'node1': ('degraded', '7.0.14-26-pve', False), **HEALTHY})
    assert v['ok'] is True


def test_an_unknown_next_boot_passes_only_when_every_installed_kernel_would():
    b = boot(grubdefault='2')
    v = K.kernel_verdict(b, 'node1', HEALTHY, admin=['7.0', '6.17'])
    assert v['ok'] is True and v['kernel'] is None and v['source'] == 'unknown' and v['state'] == 'patch'
    v = K.kernel_verdict(b, 'node1', HEALTHY, admin=['7.0'])
    assert v['ok'] is False and v['code'] == 'ocfs2_kernel_untested' and v['kernel'] == '6.17.13-21-pve'
    assert 'every installed kernel counts' in v['message']


def test_a_probe_without_its_boot_part_holds():
    v = K.kernel_verdict(boot(state='unknown'), 'node1', HEALTHY)
    assert v['ok'] is False and v['code'] == 'ocfs2_kernel_unknown' and 'did not finish' in v['message']
    v = K.kernel_verdict(None, 'node1', HEALTHY)
    assert v['ok'] is False and v['code'] == 'ocfs2_kernel_unknown'


def test_the_verdict_keys_are_the_contract():
    for v in (K.kernel_verdict(boot(), 'node1', HEALTHY), K.kernel_verdict(None, 'node1', {})):
        assert set(v) == {'ok', 'code', 'message', 'kernel', 'source', 'state', 'candidates', 'series_change'}
