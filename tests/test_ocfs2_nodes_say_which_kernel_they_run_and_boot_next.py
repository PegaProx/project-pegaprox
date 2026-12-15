"""The kernel each node runs and boots next (core/ocfs2_watch.py) against the tested list
(core/ocfs2_kernels.py: what PegaProx ships, what an admin added, what is known bad).

  * running: known bad is critical, a series nobody tested a warning, another release of a
    tested series a note; while PegaProx ships no tested kernel at all, untested is a note
  * next boot: known bad a warning, untested a note; a next kernel without its initrd or the
    OCFS2 modules is a warning, and so is a next kernel that cannot be told
  * different series across the nodes is a warning
  * where the admin's list was not read, or for a domain PegaProx does not manage, nothing
    is rated untested
  * without the boot section the next kernel is unknown, and the old check of the newest
    kernel's modules speaks instead

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
from _ocfs2_fake_watch import MANAGED, codes, look, of, watch
from pegaprox.core import ocfs2_eval as E
from pegaprox.core import ocfs2_kernels as K

TESTED = ({'release': '7.0.14-26-pve', 'result': 'ok', 'checked': '2026-11-30', 'checks': ('mount', 'reboot', 'crash'),
           'note': ''},)


@pytest.fixture
def shipped(monkeypatch):
    monkeypatch.setattr(K, 'SHIPPED', TESTED)


def _rated(per_node=None, kernels=(), domain=MANAGED, probes=None):
    lk = look(probes, domain, kernels=list(kernels) if kernels is not None else None, per_node=per_node or {})
    return watch(lk)


def test_a_tested_release_says_nothing_and_another_of_its_series_is_a_note(shipped):
    its, unknown, view, _c = _rated()
    assert unknown == []
    # node1 runs the tested release; node2 and node3 run others of 7.0 and boot 7.0.14-26 next
    patch = of(its, 'kernel_patch_untested')
    assert [(i['node'], i['severity']) for i in patch] == [('node2', 'info'), ('node3', 'info')]
    assert not of(its, 'kernel_next_untested') and not of(its, 'kernel_untested')
    nodes = view['kernels']['nodes']
    assert nodes['node1'] == {'running': '7.0.14-26-pve', 'running_state': 'tested', 'note': '',
                              'next': '7.0.14-26-pve', 'next_state': 'tested', 'next_source': 'newest', 'ready': True}
    assert nodes['node2']['running_state'] == 'patch' and nodes['node2']['next_state'] == 'tested'
    assert view['kernels']['list_version'] == K.LIST_VERSION


def test_a_next_kernel_of_a_listed_series_says_it_boots_as_a_canary(monkeypatch):
    # 7.0.6-2 is the listed release, so 7.0.14-26 is a patch of a listed series: no "not on the list"
    monkeypatch.setattr(K, 'SHIPPED', (dict(TESTED[0], release='7.0.6-2-pve'),))
    its, _u, view, _c = _rated()
    nxt = of(its, 'kernel_next_untested')
    assert nxt and all('as a canary' in i['message'] and 'not on the list' not in i['message'] for i in nxt), nxt
    assert view['kernels']['nodes']['node2']['next_state'] == 'patch'


def test_a_series_nobody_tested_is_a_warning_and_mixed_series_one_more(shipped):
    its, _u, _v, _c = _rated({3: {'kernel': '6.17.13-21-pve'}})
    un = of(its, 'kernel_untested')
    assert [(i['node'], i['severity'], i['kernel']) for i in un] == [('node3', 'warning', '6.17.13-21-pve')]
    mixed = of(its, 'mixed_kernel_series')
    assert [i['severity'] for i in mixed] == ['warning'] and 'node3 6.17' in mixed[0]['message']


def test_while_pegaprox_ships_no_tested_kernel_untested_is_a_note():
    assert K.SHIPPED == ()
    its, _u, _v, _c = _rated()
    un = of(its, 'kernel_untested')
    assert [(i['node'], i['severity']) for i in un] == [('node1', 'info'), ('node2', 'info'), ('node3', 'info')]
    assert 'ships no tested kernel yet' in un[0]['message']
    # an admin who marked the series makes them all patch releases of it
    its, _u, _v, _c = _rated(kernels=[{'kernel': '7.0', 'note': '', 'added_by': 'root', 'added_at': None}])
    assert not of(its, 'kernel_untested') and len(of(its, 'kernel_patch_untested')) == 3


def test_without_the_admins_list_nothing_is_untested(shipped):
    for kw in ({'kernels': None}, {'domain': N.DOMAIN, 'kernels': None}):
        its, unknown, view, _c = _rated(per_node={3: {'kernel': '6.17.13-21-pve'}}, **kw)
        assert not {'kernel_untested', 'kernel_patch_untested', 'kernel_next_untested'} & codes(its)
        assert view['kernels']['nodes']['node2']['running_state'] == 'unknown'


def test_a_known_bad_kernel_running_is_critical_and_booting_next_a_warning(monkeypatch, shipped):
    monkeypatch.setattr(K, 'BAD', ({'series': '6.17', 'why': 'loses the journal on recovery'},))
    its, _u, _v, _c = _rated({2: {'kernel': '6.17.13-21-pve'}})
    bad = of(its, 'kernel_known_bad')
    assert [(i['node'], i['severity']) for i in bad] == [('node2', 'critical')]
    assert 'loses the journal on recovery' in bad[0]['message']
    its, _u, view, _c = _rated({1: {'boot': {'pin': '6.17.2-1-pve'}}})
    nxt = of(its, 'kernel_next_known_bad')
    assert [(i['node'], i['severity'], i['kernel']) for i in nxt] == [('node1', 'warning', '6.17.2-1-pve')]
    assert view['kernels']['nodes']['node1']['next_source'] == 'pin'


def test_a_next_kernel_that_cannot_bring_ocfs2_up_is_a_warning(shipped):
    kernels = {k: (1, '-') for k in N.VMLINUZ}
    kernels['7.0.14-26-pve'] = (0, 'ocfs2_stack_o2cb')
    its, _u, view, _c = _rated({2: {'boot': {'kernels': kernels}}})
    got = of(its, 'boot_kernel_not_ready')
    assert [(i['node'], i['severity']) for i in got] == [('node2', 'warning')]
    assert '7.0.14-26-pve without the initrd, ocfs2_stack_o2cb' in got[0]['message']
    assert view['kernels']['nodes']['node2']['ready'] is False


def test_a_next_kernel_that_cannot_be_told_has_every_installed_one_checked(shipped):
    kernels = {k: (1, '-') for k in N.VMLINUZ}
    kernels['6.17.2-1-pve'] = (1, '?')
    its, _u, view, _c = _rated({3: {'boot': {'grubdefault': '1>2', 'kernels': kernels}}})
    unk = of(its, 'boot_kernel_unknown')
    assert [(i['node'], i['severity']) for i in unk] == [('node3', 'warning')]
    assert 'Every installed kernel' in unk[0]['message']
    assert [i['node'] for i in of(its, 'boot_kernel_not_ready')] == ['node3']
    assert view['kernels']['nodes']['node3']['next'] is None


def test_without_the_boot_section_the_next_kernel_is_unknown_and_the_modules_speak(shipped):
    probes = N.domain(full=False, per_node={2: {'override': {'modules': [
        'running 7.0.6-2-pve', 'kmod 7.0.6-2-pve 1 1', 'kmod 7.1.0-1-pve 0 0']}}})
    probes['node2']['boot'] = dict(probes['node2']['boot'], state='unknown', error='the probe had no time left for this part')
    its, unknown, _v, _c = watch(look(probes, MANAGED, kernels=[]))
    assert {'node': 'node2', 'what': 'next boot kernel', 'why': 'the probe had no time left for this part'} in unknown
    lk = look(probes, MANAGED, kernels=[])
    assert [i['node'] for i in E.module_items(lk)] == ['node2']
    # with the boot section read, the next kernel's own check is the one that counts
    probes = N.domain(full=False, per_node={2: {'override': {'modules': [
        'running 7.0.6-2-pve', 'kmod 7.0.6-2-pve 1 1', 'kmod 7.1.0-1-pve 0 0']}}})
    assert E.module_items(look(probes, MANAGED, kernels=[])) == []
