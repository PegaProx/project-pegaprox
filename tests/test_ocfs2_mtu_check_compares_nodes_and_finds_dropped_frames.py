"""The path MTU towards the o2net peers and the iSCSI portals (core/ocfs2_watch.py).

  * nodes that send with different MTUs: a warning
  * a full frame that must not fragment and does not arrive, while a small one does: critical
    for o2net when both ends send full frames (TCP would stall until a node fences), a
    warning when the peer is smaller (MSS keeps TCP going)
  * iSCSI counts only the sessions that carry a path of a domain LUN; a dropping portal is a
    warning, every portal of one LUN on a node dropping is critical
  * no answer to either ping is a note, never unknown; a section not read is unknown

MK Dec 2026
"""
import _ocfs2_node as N
from _ocfs2_fake_watch import codes, look, of, watch

IP = {n: ip for n, (ip, _num) in N.NODES.items()}


def test_a_healthy_domain_has_nothing_to_say_about_its_mtu():
    its, unknown, view, _c = watch(look())
    assert not [i for i in its if i['code'].startswith('mtu_')] and unknown == []
    assert view['network']['o2net']['node1']['node2'] == {'mtu': 1500, 'small': 0, 'large': 0}
    assert set(view['network']['iscsi']) == set(N.PORTALS)


def test_nodes_that_send_with_different_mtus_are_a_warning():
    its, _u, _v, _c = watch(look(per_node={3: {'mtu': 9000}}))
    o2 = [i for i in of(its, 'mtu_differs') if i.get('portal') is None]
    assert [i['severity'] for i in o2] == ['warning'] and 'node1 1500, node2 1500, node3 9000' in o2[0]['message']
    assert {i['portal'] for i in of(its, 'mtu_differs') if i.get('portal')} == set(N.PORTALS)
    assert not of(its, 'mtu_path_blocked')


def test_dropped_full_frames_are_critical_only_where_both_ends_send_them():
    # node3 alone is large: its frames to node1 drop, TCP falls back to node1's size
    its, _u, _v, _c = watch(look(per_node={3: {'mtu': 9000, 'pings': {IP['node1']: (0, 1)}}}))
    got = of(its, 'mtu_path_blocked')
    assert [(i['severity'], i['node'], i['peer']) for i in got] == [('warning', 'node3', 'node1')]
    assert 'node1 sends with 1500' in got[0]['message']
    # node1 and node2 both large and the path between them is not: o2net would stall
    its, _u, _v, _c = watch(look(per_node={1: {'mtu': 9000, 'pings': {IP['node2']: (0, 1)}}, 2: {'mtu': 9000}}))
    got = of(its, 'mtu_path_blocked')
    assert [(i['severity'], i['node'], i['peer'], i['mtu']) for i in got] == [('critical', 'node1', 'node2', 9000)]
    assert 'idle timeout fences a node' in got[0]['message']


def test_an_iscsi_portal_that_drops_full_frames_and_every_portal_of_a_lun():
    its, _u, view, _c = watch(look(per_node={2: {'pings': {N.PORTALS[0]: (0, 1)}}}))
    got = of(its, 'mtu_path_blocked')
    assert [(i['severity'], i['node'], i['portals']) for i in got] == [('warning', 'node2', [N.PORTALS[0]])]
    assert view['network']['iscsi'][N.PORTALS[0]]['node2'] == {'mtu': 1500, 'dev': 'vmbr0', 'small': 0, 'large': 1}
    its, _u, _v, _c = watch(look(per_node={2: {'pings': {N.PORTALS[0]: (0, 1), N.PORTALS[1]: (0, 1)}}}))
    got = of(its, 'mtu_path_blocked')
    assert [(i['severity'], i['node']) for i in got] == [('critical', 'node2')]
    assert set(got[0]['wwids']) == {N.DATA} | set(N.HB)


def test_a_portal_reached_with_a_smaller_route_mtu_differs():
    its, _u, _v, _c = watch(look(per_node={2: {'mtu_route': {N.PORTALS[0]: 1400}}}))
    got = [i for i in of(its, 'mtu_differs') if i.get('portal') == N.PORTALS[0]]
    assert len(got) == 1 and 'node2 1400' in got[0]['message'] and 'node1 1500' in got[0]['message']


def test_a_session_of_another_lun_does_not_count():
    body = N.bodies(2)['mtu'] + ['conn session2 198.51.100.9',
                                 'dst 198.51.100.9 dev vmbr1 mtu 9000 route - lower 9000 src 192.0.2.12',
                                 'ping 198.51.100.9 0 1']
    its, unknown, view, _c = watch(look(per_node={2: {'override': {'mtu': body}}}))
    assert not of(its, 'mtu_path_blocked') and unknown == []
    assert '198.51.100.9' not in view['network']['iscsi']


def test_no_ping_answer_is_a_note_and_never_unknown():
    its, unknown, _v, _c = watch(look(per_node={1: {'pings': {IP['node3']: (1, 1)}}}))
    got = of(its, 'mtu_not_testable')
    assert [(i['severity'], i['node']) for i in got] == [('info', 'node1')] and IP['node3'] in got[0]['message']
    assert unknown == [] and 'mtu_path_blocked' not in codes(its)


def test_a_path_mtu_that_was_not_read_is_unknown():
    probes = N.domain(full=False)
    probes['node2']['mtu'] = dict(probes['node2']['mtu'], state='unknown', error='this part did not finish in time')
    _i, unknown, _v, _c = watch(look(probes))
    assert unknown == [{'node': 'node2', 'what': 'path MTU', 'why': 'this part did not finish in time'}]


def test_the_public_view_has_no_addresses():
    from pegaprox.core import ocfs2_watch as W
    _i, _u, view, _c = watch(look())
    assert 'network' not in W.public(view) and IP['node1'] not in str(W.public(view))
