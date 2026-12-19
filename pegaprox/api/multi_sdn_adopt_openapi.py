# -*- coding: utf-8 -*-
"""What docs/openapi.json says about the routes of a cross-cluster EVPN fabric beyond the
route table: the vnet a discovery is asked for, the body of the adoption and its answers
- MK Dec 2026 (#1194)

The generator (cli/gen_openapi.py) derives paths, permissions, summary and description from
the app. What the adoption takes in its body, and which answers it gives, is not in the route
table. It lives here and the generator puts it on the operation it derives, so that the
committed file and the description an instance serves are one document through every
regeneration. See pegaprox/api/ocfs2_openapi.py for what a part may hold, and run

  python -m pegaprox.cli.gen_openapi -o docs/openapi.json

after a change here.
"""

DISCOVER = '/api/multi-sdn/discover'
ADOPT = '/api/multi-sdn/adopt'

_INVALID_400 = 'INVALID_FIELD: vnet, cluster_ids or dry_run is not what the route takes; the field is named'
_REFUSED_403 = 'Insufficient permissions, or the caller may not change a member of the span'
_REFUSED_409 = ('NO_SPAN, NOT_MEMBERS, SPAN_MISMATCH, SPAN_CONFLICT or DUPLICATE: the code says '
                'which, with the mismatches, the members that are missing or where else the vnet id is')


def _json(props, required=()):
    schema = {'type': 'object'}
    if required:
        schema['required'] = list(required)
    schema['properties'] = props
    return {'required': True, 'content': {'application/json': {'schema': schema}}}


def _q(name, text):
    return {'name': name, 'required': False, 'schema': {'type': 'string'}, 'description': text}


def parts():
    """{(openapi path, method): part} of every route described here."""
    return {
        (DISCOVER, 'get'): {'query': [
            _q('vnet', 'the vnet to look at alone, a letter and then up to seven letters and digits: the answer '
                      'is about it, with its subnets read on every cluster that holds it. Without it a look '
                      'reads the subnets of 200 vnets of a cluster at most and says the rest as not read'),
        ]},
        (ADOPT, 'post'): {
            'requestBody': _json({
                'vnet': {'type': 'string', 'pattern': '^[A-Za-z][A-Za-z0-9]{0,7}$',
                         'description': 'the vnet id: a letter and then up to seven letters and digits'},
                'cluster_ids': {'type': 'array', 'items': {'type': 'string'}, 'minItems': 2,
                                'description': 'the members to adopt, a part of the span; left out: all of it'},
                'dry_run': {'type': 'boolean', 'description': 'what would be written, and nothing is'},
            }, required=('vnet',)),
            'responses': {
                '201': 'Adopted: the record of the vnet as it is stored, applied and in sync on every member. '
                       'not_read says, per cluster, why a cluster the caller may read could not be read: '
                       'it is no member, and the span may have more. left_out names the clusters past the '
                       'cap, which were not read at all',
                '400': _INVALID_400,
                '403': _REFUSED_403,
                '409': _REFUSED_409,
            },
        },
    }
