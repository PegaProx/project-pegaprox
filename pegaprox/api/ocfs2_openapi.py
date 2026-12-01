# -*- coding: utf-8 -*-
"""What docs/openapi.json says about the OCFS2 routes beyond the route table: query
strings, bodies and every answer a route gives - MK Dec 2026

The generator (cli/gen_openapi.py) reads paths, path parameters and permissions from the
app. What a route takes from the query string or the body, and which answers it can give,
is not in the route table. That used to be typed into docs/openapi.json, where the next
regeneration wiped it, and the description an instance serves (built live) never had it.
Kept here, next to the routes, both get it.

parts() returns {(openapi path, method): part}, and a part holds only these keys:

  query        [{name, required, schema, description}]; the generator adds in: query and
               puts them after the path parameters
  requestBody  the whole request body object, in place of the generic one
  responses    {status: text}, added to the generated answers; a text here wins
  description  in place of the one taken from the handler docstring

Permissions, roles and the auth kind belong to the route table, and the generator refuses
a part that tries to set them. The routes outside /ocfs2 that an OCFS2 domain changes
(storage delete, firewall options) are described here too.

parts() is a function, not a dict: the op enum of the plan is what ocfs2_flows offers at
the time of the call. After a change here, run

  python -m pegaprox.cli.gen_openapi -o docs/openapi.json

tests/test_openapi_regeneration_keeps_the_hand_written_parts.py compares every path with
a part against the committed file, whole.
"""

BASE = '/api/clusters/{cluster_id}/ocfs2'
STORAGE = '/api/clusters/{cluster_id}/datacenter/storage/{storage_id}'
FIREWALL_OPTIONS = '/api/clusters/{cluster_id}/datacenter/firewall/options'

# answers several routes share, word for word
_DENIED_403 = 'Insufficient permissions, or the caller does not reach the whole cluster'
_SWITCH_403 = ('Insufficient permissions, the caller does not reach the whole cluster, or code '
               'switched_off while OCFS2 changes are off')
_PASSWORD_401 = 'Not authenticated, or the password does not confirm it'
_TOO_MANY_429 = 'Too many password attempts from this account or address; try again in 5 minutes'
_NOT_FOUND_404 = 'Cluster not found'
_BUSY_409 = 'Another OCFS2 read of this cluster runs (code OCFS2_READ_BUSY)'
_PLAN_409 = ('A job holds the claim (claim_held), the plan changed (plan_changed) or has '
             'refusals (plan_refused)')
_STANDBY_503 = 'This is a standby instance, or the cluster is not connected'
_WRITE_503 = 'This is a standby instance, the cluster is not connected, or the job could not be started'
_START_500 = 'The job could not be started, or the OCFS2 domains could not be read'
_STARTED_202 = 'The job started: {success, job_id, job}'
_WRITE_400 = ('Bad request: a value the route does not take, or no digest of a plan '
              '(code consent_required)')
_NODES_400 = 'Bad request: a node in nodes= the cluster does not list, or not a Proxmox VE cluster'

# a read that logs in to the nodes; each adds its 500 and, where it says more, its 502
_LIVE_READ = {
    '400': _NODES_400,
    '403': _DENIED_403,
    '404': _NOT_FOUND_404,
    '409': _BUSY_409,
    '502': 'Proxmox VE did not list the nodes of this cluster, or none of them as online',
    '503': _STANDBY_503,
}

# a change with a plan digest; the password routes add 401 and 429
_PLANNED_WRITE = {
    '202': _STARTED_202,
    '400': _WRITE_400,
    '403': _SWITCH_403,
    '404': _NOT_FOUND_404,
    '409': _PLAN_409,
    '500': _START_500,
    '503': _WRITE_503,
}
_PASSWORD_WRITE = {**_PLANNED_WRITE, '401': _PASSWORD_401, '429': _TOO_MANY_429}

_JOB_READ = {'403': _DENIED_403, '503': 'This is a standby instance'}

_DIGEST = {'type': 'string', 'pattern': '^[0-9a-f]{64}$', 'description': 'digest of the plan agreed to'}
_PASSWORD = {'type': 'string', 'description': "the caller's own password"}
_FLAG = {'type': 'string', 'enum': ['0', '1']}


def _q(name, text, schema=None, required=False):
    return {'name': name, 'required': required, 'schema': schema or {'type': 'string'},
            'description': text}


def _json(props, required=()):
    schema = {'type': 'object'}
    if required:
        schema['required'] = list(required)
    schema['properties'] = props
    return {'required': True, 'content': {'application/json': {'schema': schema}}}


def _rx(rx):
    # the routes match with fullmatch, the document says so with anchors
    return {'type': 'string', 'pattern': f'^{rx.pattern}$'}


def _typed():
    from pegaprox.core import ocfs2_flows
    return {'type': 'array', 'items': {'type': 'string'},
            'description': f'the last {ocfs2_flows.TYPE_LAST} characters of the WWID of every LUN '
                           f'that gets formatted, in the order of the plan'}


def _ops():
    from pegaprox.core import ocfs2_flows
    return list(ocfs2_flows.ops())


def _store_options():
    from pegaprox.core import ocfs2_state
    return {
        'preallocation': {'type': 'string', 'enum': list(ocfs2_state.PREALLOC_MODES),
                          'description': 'how new disks take their space (default off: thin)'},
        'guest_trim': {'type': 'boolean', 'description': 'discard=on on the disks PegaProx puts there'},
        'space_reclaim': {'type': 'string', 'enum': list(ocfs2_state.RECLAIM_MODES),
                          'description': 'the daily trim that hands freed space back to the array (default daily)'},
    }


def parts():
    """{(openapi path, method): part} of every route described here."""
    out = {}
    for group in (_reads, _plan, _writes, _options, _jobs, _generic):
        for key, part in group().items():
            if key in out:
                raise ValueError(f'{key[1].upper()} {key[0]} is described twice')
            out[key] = part
    return out


def _reads():
    nodes = _q('nodes', 'The node names, comma separated; the online nodes of the cluster when left out')
    return {
        (f'{BASE}/status', 'get'): {'responses': {
            '403': _DENIED_403,
            '404': _NOT_FOUND_404,
            '500': 'The OCFS2 domains could not be read',
            '503': 'This is a standby instance: the OCFS2 status is kept on the active one',
        }},
        (f'{BASE}/discover', 'get'): {'responses': {
            **_LIVE_READ,
            '400': 'Bad request: not a Proxmox VE cluster, or more nodes than one discovery reads',
            '500': 'The discovery could not be completed',
        }},
        (f'{BASE}/luns', 'get'): {'query': [nodes], 'responses': {
            **_LIVE_READ,
            '500': 'The LUNs could not be listed',
            '502': 'Proxmox VE did not list the nodes or the storages of this cluster, or no node as online',
        }},
        (f'{BASE}/luns/{{wwid}}/check', 'get'): {'query': [nodes], 'responses': {
            **_LIVE_READ,
            '400': 'Bad request: not a WWID, a node in nodes= the cluster does not list, or not a '
                   'Proxmox VE cluster',
        }},
        (f'{BASE}/preflight', 'get'): {
            'query': [
                _q('nodes', 'The node names that would form the domain, comma separated', required=True),
                _q('wwids', 'The WWIDs of the LUNs chosen so far, comma separated'),
            ],
            'responses': {
                **_LIVE_READ,
                '400': 'Bad request: nodes= missing or naming a node the cluster does not list, a '
                       'wwids= entry that is no WWID, or not a Proxmox VE cluster',
                '500': 'The preflight could not be completed',
                '502': 'Proxmox VE did not list the nodes or the corosync nodes of this cluster',
            },
        },
    }


def _plan():
    from pegaprox.core import ocfs2_state
    creates, stores = 'domain-create', 'datastore-create, datastore-import'
    return {
        (f'{BASE}/plan', 'get'): {
            'query': [
                _q('op', 'The change to plan', {'type': 'string', 'enum': _ops()}, required=True),
                _q('nodes', f'{creates}: the node names of the domain, comma separated'),
                _q('hb', f'{creates}: the WWIDs of the heartbeat LUNs, comma separated'),
                _q('arrays', f'{creates}: one array or controller label per heartbeat LUN, comma '
                             f'separated, in the order of hb'),
                _q('name', f'{creates}: the display name of the domain, up to 64 characters'),
                _q('packages', f'{creates}: 1 lets the job install missing packages (default 0)', _FLAG),
                _q('aio_autofix', f'{creates}: the aio auto-fix of the domain (default 1)', _FLAG),
                _q('ha_maintenance', f'{creates}: HA maintenance on a missing mount (default 1)', _FLAG),
                _q('wwid', f'{stores}: the WWID of the LUN'),
                _q('storeid', f'{stores}, datastore-delete, datastore-mount: the storage id'),
                _q('slots', 'datastore-create: node slots, 0 for twice the nodes of the domain (default 0)',
                   {'type': 'integer', 'minimum': 0, 'maximum': ocfs2_state.SLOTS_MAX}),
                _q('snapshot_mode', f'{stores}: default internal',
                   {'type': 'string', 'enum': list(ocfs2_state.SNAPSHOT_MODES)}),
                _q('preallocation', f'{stores}: how new disks take their space; datastore-create default off, '
                                    f'datastore-import keeps the one of a storage it takes over',
                   {'type': 'string', 'enum': list(ocfs2_state.PREALLOC_MODES)}),
                _q('guest_trim', f'{stores}: 1 puts discard=on on the disks PegaProx makes there (default 0)', _FLAG),
                _q('space_reclaim', f'{stores}: the daily trim (default daily)',
                   {'type': 'string', 'enum': list(ocfs2_state.RECLAIM_MODES)}),
                _q('release', 'datastore-mount: 1 brings back a datastore whose fsck did not end clean (default 0)',
                   _FLAG),
            ],
            'responses': {
                '400': 'Bad request: op is no OCFS2 operation, a value the plan does not take, or not '
                       'a Proxmox VE cluster',
                '403': _DENIED_403,
                '404': _NOT_FOUND_404,
                '409': _BUSY_409,
                '500': 'The plan could not be made, or the OCFS2 domains could not be read',
                '503': _STANDBY_503,
            },
        },
    }


def _writes():
    from pegaprox.core import ocfs2_state
    wwid, storeid = _rx(ocfs2_state.WWID_RE), _rx(ocfs2_state.STOREID_RE)
    modes = {'type': 'string', 'enum': list(ocfs2_state.SNAPSHOT_MODES)}
    agreed = _json({'digest': _DIGEST}, required=('digest',))
    confirmed = _json({'digest': _DIGEST, 'password': _PASSWORD}, required=('digest', 'password'))
    return {
        (f'{BASE}/domain', 'post'): {
            'requestBody': _json({
                'nodes': {'type': 'array', 'items': {'type': 'string'}},
                'hb': {'type': 'array', 'items': {'type': 'object', 'required': ['wwid', 'array'],
                                                  'properties': {'wwid': wwid, 'array': {'type': 'string'}}}},
                'name': {'type': 'string'},
                'packages': {'type': 'boolean'},
                'aio_autofix': {'type': 'boolean'},
                'ha_maintenance': {'type': 'boolean'},
                'digest': _DIGEST,
                'password': _PASSWORD,
                'typed': _typed(),
            }, required=('nodes', 'hb', 'digest', 'password', 'typed')),
            'responses': dict(_PASSWORD_WRITE),
        },
        (f'{BASE}/domain', 'delete'): {'requestBody': confirmed, 'responses': dict(_PASSWORD_WRITE)},
        (f'{BASE}/datastores', 'post'): {
            'requestBody': _json({
                'wwid': wwid,
                'storeid': storeid,
                'slots': {'type': 'integer', 'minimum': 0, 'maximum': ocfs2_state.SLOTS_MAX},
                'snapshot_mode': modes,
                **_store_options(),
                'digest': _DIGEST,
                'password': _PASSWORD,
                'typed': _typed(),
            }, required=('wwid', 'storeid', 'digest', 'password', 'typed')),
            'responses': dict(_PASSWORD_WRITE),
        },
        (f'{BASE}/datastores/import', 'post'): {
            'requestBody': _json({
                'wwid': wwid,
                'storeid': storeid,
                'snapshot_mode': modes,
                **_store_options(),
                'digest': _DIGEST,
                'password': _PASSWORD,
            }, required=('wwid', 'storeid', 'digest', 'password')),
            'responses': dict(_PASSWORD_WRITE),
        },
        (f'{BASE}/datastores/{{storeid}}', 'delete'): {'requestBody': confirmed,
                                                      'responses': dict(_PASSWORD_WRITE)},
        (f'{BASE}/datastores/{{storeid}}/mount', 'post'): {
            'requestBody': _json({
                'digest': _DIGEST,
                'release': {'type': 'boolean', 'description': 'bring back a datastore whose fsck did not end '
                                                              'clean; needs the password and storage.config'},
                'password': _PASSWORD,
            }, required=('digest',)),
            'responses': {
                **_PLANNED_WRITE,
                '401': 'Not authenticated, or with release the password does not confirm it',
                '403': _SWITCH_403 + ', or code storage_config_required for a release without storage.config',
                '429': _TOO_MANY_429,
            },
        },
        (f'{BASE}/scripts', 'post'): {'requestBody': agreed, 'responses': dict(_PLANNED_WRITE)},
    }


def _options():
    return {
        (f'{BASE}/domain/options', 'put'): {
            'requestBody': _json({'aio_autofix': {'type': 'boolean'}, 'ha_maintenance': {'type': 'boolean'},
                                  'ha_expected': {'type': 'boolean'}, 'pause_on_error': {'type': 'boolean'}}),
            'responses': {
                '200': 'Saved: {success, domain}',
                '202': 'HA maintenance changes through a job: {success, job_id, job, domain}',
                '400': 'Bad request: aio_autofix, ha_maintenance, ha_expected and pause_on_error, true or false, '
                       'at least one of them',
                '403': _SWITCH_403,
                '404': 'Cluster not found, or PegaProx manages no OCFS2 domain in this cluster',
                # no plan here: the job reads the domain row again, a vanished one is refused
                '409': 'A job holds the claim of the domain (claim_held), a node or region change is not '
                       'finished (domain_change_pending), the database holds more than one OCFS2 domain for '
                       'this cluster, or the domain left the database meanwhile',
                '500': 'The OCFS2 domain could not be read',
                '503': _WRITE_503,
            },
        },
        (f'{BASE}/aio-fix', 'post'): {
            'requestBody': _json({'guests': {
                'type': 'array',
                'items': {'type': 'object', 'required': ['vmid'],
                          'properties': {'vmid': {'type': 'integer'},
                                         'drives': {'type': 'array', 'items': {'type': 'string'}}}},
                'description': 'The guests and drives to change; left out or empty: every guest the status lists',
            }}),
            'responses': {
                '202': _STARTED_202,
                '400': 'Bad request: guests is no list of {vmid, drives}, or names a VM or drive the '
                       'status does not list',
                '403': _SWITCH_403,
                '404': 'Cluster not found, or PegaProx manages no OCFS2 datastore in this cluster',
                '409': 'No VM is listed with a drive on io_uring, or a fix of the aio settings runs '
                       'in this cluster already',
                '503': _WRITE_503,
            },
        },
    }


def _jobs():
    return {
        (f'{BASE}/jobs', 'get'): {'responses': {**_JOB_READ, '404': _NOT_FOUND_404,
                                                '500': 'The OCFS2 jobs could not be read'}},
        (f'{BASE}/jobs/{{job_id}}', 'get'): {'responses': {**_JOB_READ, '404': 'Job or cluster not found'}},
    }


def _generic():
    return {
        (STORAGE, 'delete'): {'responses': {
            '409': 'The storage is an OCFS2 datastore PegaProx manages (code OCFS2_DATASTORE): remove '
                   'it in the OCFS2 datastores panel, which unmounts it on every node first',
            '503': 'Whether the storage is an OCFS2 datastore could not be read; nothing was deleted',
        }},
        (FIREWALL_OPTIONS, 'put'): {'responses': {
            '400': 'Bad request: the body is no JSON object, or enable is a list or an object',
            '409': 'Switching the firewall on while an OCFS2 domain of the cluster lacks its IPSet or '
                   'its o2net rule (code OCFS2_FIREWALL_RULE_MISSING)',
        }},
    }
