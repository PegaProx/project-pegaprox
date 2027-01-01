# -*- coding: utf-8 -*-
"""What docs/openapi.json says about the drift routes beyond the route table - MK Dec 2026

The generator (cli/gen_openapi.py) derives paths, permissions, summary and description from
the app and gives every operation a 200. The answers an acknowledgement and a baseline reset
give besides live here, and the generator puts them on the operations it derives. See
pegaprox/api/ocfs2_openapi.py for what a part may hold, and run

  python -m pegaprox.cli.gen_openapi -o docs/openapi.json

after a change here.
"""

ACKNOWLEDGE = '/api/drift/events/{eid}/acknowledge'
RESET = '/api/clusters/{cluster_id}/drift/baseline'


def parts():
    """{(openapi path, method): part} of every route described here."""
    return {
        (ACKNOWLEDGE, 'post'): {'responses': {
            '200': 'Acknowledged: {ok, rebased}, rebased when a Promote made the current state the baseline',
            '400': 'A Promote of a policy violation, which has no baseline',
            '404': 'No such event, or one on a cluster the caller does not reach',
            '409': 'DRIFT_EVENT_NOT_OPEN: a Promote of an event a reset or a Promote of another event of its '
                   'scope superseded, or that was acknowledged; the baseline stays as it is. Also an '
                   'acknowledgement of an event that is not open: who acknowledged it and when stay',
            '500': 'The new baseline of a Promote could not be written; the event was not acknowledged',
            '502': 'A Promote whose object could not be read, or whose cluster is not loaded here; the '
                   'event was not acknowledged',
        }},
        (RESET, 'post'): {'responses': {
            '200': 'Reset: {ok, baselines, kept_unread, unread}, the kinds of what this read could not see '
                   'keep their baselines',
            '400': 'The cluster cannot be scanned now (the reason is the error)',
            '404': 'No such cluster',
            '500': 'The reset failed half way, its read of the baselines too; the baselines and the events '
                   'are as they were',
        }},
    }
