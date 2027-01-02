"""An account confined to a guest by a VM ACL or a pool grant hears of the HA events about
the node its guest runs on (#1218). The live stream sent it those frames as the operator
gets them, message and all, and that message is the text of the log and the audit log: a
refused recovery names the other nodes that are down and that none of them has a verified
fence, the API host that did not report quorum, or the guest that went to another node.
/nodes and /ha/status keep all of that from the same account.

A confined stream now gets the event and the node of such a frame and nothing of its text.
The admin and an unconfined operator get the frame byte for byte as before, and a
node_status frame, whose text names its own node only, still goes out whole.
"""
import pegaprox.utils.realtime as rt
from test_sse_frames_confine_1218 import (CID, WHOLE, _frames, _prime, _register, _seed_callers,
                                          cluster, stream)  # noqa: F401

TEXTS = ('two-node cluster prod: no verified fence of n1, n3 - quorum is not forced and n1 is not '
         'recovered. Configure IPMI fencing for the nodes, or power the node off and recover by hand',
         'n1 is not recovered: 10.0.0.11 does not report the cluster quorate',
         'qemu/300 was moved to n3 and not started: the federation lease went')


def test_a_confined_stream_gets_the_event_and_its_node_only(seed, cluster, stream, monkeypatch):
    add, queues = stream
    _seed_callers(seed)
    _register(add)
    _prime(cluster, queues)
    made = []
    real = rt._serialize_sse_message
    monkeypatch.setattr(rt, '_serialize_sse_message', lambda *a, **k: made.append(a[0]) or real(*a, **k))

    for text in TEXTS:
        made.clear()
        sent = {'event': 'ha.recovery_refused', 'node': 'n1', 'message': text,
                'cluster_id': CID, 'severity': 'critical'}
        rt.broadcast_sse('ha_status', sent, CID)

        got = {k: _frames(q, 'ha_status') for k, q in queues.items()}
        assert sorted(k for k, f in got.items() if f) == ['dora', 'gx', 'ops', 'portal', 'root']
        for kind in WHOLE:
            assert got[kind][0]['data'] == sent, kind
        for kind in ('portal', 'dora', 'gx'):
            assert got[kind][0]['data'] == {'event': 'ha.recovery_refused', 'node': 'n1', 'cluster_id': CID,
                                            'severity': 'critical', 'message': 'n1: ha.recovery_refused'}, kind
            assert 'n3' not in str(got[kind]) and '10.0.0.11' not in str(got[kind])
        # the whole frame once, the cut one once, however many confined streams there are
        assert made == ['ha_status', 'ha_status'], made


def test_a_key_added_to_an_ha_event_stays_off_a_confined_stream(seed, cluster, stream):
    add, queues = stream
    _seed_callers(seed)
    _register(add)
    _prime(cluster, queues)

    rt.broadcast_sse('ha_status', {'event': 'ha.recovery_refused', 'node': 'n1', 'message': TEXTS[0],
                                   'cluster_id': CID, 'severity': 'critical', 'fencing': {'n3': None},
                                   'api_host': '10.0.0.11'}, CID)

    assert set(_frames(queues['portal'], 'ha_status')[0]['data']) == {
        'event', 'node', 'cluster_id', 'severity', 'message'}
    assert _frames(queues['ops'], 'ha_status')[0]['data']['api_host'] == '10.0.0.11'


def test_a_node_event_still_goes_out_whole(seed, cluster, stream):
    add, queues = stream
    _seed_callers(seed)
    _register(add)
    _prime(cluster, queues)

    rt.broadcast_sse('node_status', {'node': 'n1', 'status': 'offline', 'event': 'node_offline',
                                     'message': 'Node n1 is offline!', 'cluster_id': CID}, CID)

    assert _frames(queues['portal'], 'node_status')[0]['data']['message'] == 'Node n1 is offline!'
