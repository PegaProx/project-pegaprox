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
_PLAN_409 = 'A job holds the claim (claim_held)'
_STANDBY_503 = 'This is a standby instance, or the cluster is not connected'
_WRITE_503 = 'This is a standby instance, the cluster is not connected, or the job could not be started'
_START_500 = 'The job could not be started, or the OCFS2 domains could not be read'
_STARTED_202 = 'The job started: {success, job_id, job}'
# a change with a plan digest answers once its job holds the claim; the job checks the rest
_PLANNED_202 = ('The job holds the claim and started: {success, job_id, job}. Before its first step it reads the '
                'plan again under the claim; where that plan changed since the digest, has refusals, asks for '
                'another typed text, or reaches a guest the caller lacks a permission on, the job ends failed with '
                'that reason (its plan step) and runs nothing')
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
    '202': _PLANNED_202,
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
                          'description': 'how new disks take their space (default metadata: thin on the array, '
                                         'each image with its full length); off makes them grow, which the '
                                         'current kernels can lose writes of, and needs thin_ack'},
        'thin_ack': {'type': 'boolean', 'description': 'acknowledge that thin disks (preallocation off) can lose '
                                                       'writes and show old data on the current kernels; without '
                                                       'it off is refused (preallocation_off_needs_ack)'},
        'guest_trim': {'type': 'boolean', 'description': 'discard=on on the disks PegaProx puts there'},
        'space_reclaim': {'type': 'string', 'enum': list(ocfs2_state.RECLAIM_MODES),
                          'description': 'the daily trim that hands freed space back to the array (default daily)'},
    }


def _plan_nodes():
    from pegaprox.core import ocfs2_flows, ocfs2_state
    return {'type': 'integer', 'minimum': 1, 'maximum': ocfs2_state.PLAN_NODES_MAX,
            'description': f'the most nodes the domain is planned to grow to; mkfs gives it that many slots and '
                           f'{ocfs2_flows.SLOTS_SPARE} more, twice the nodes at least (default: what the domain '
                           f'says, else its node count)'}


def _dead_time_mode():
    from pegaprox.core import ocfs2_eval
    return {'type': 'string', 'enum': list(ocfs2_eval.DEAD_TIME_MODES),
            'description': 'standard: never below threshold 31 (60 s); fast: down to what the paths need, never '
                           'below 11 (20 s), only where no single array can fence a node or with the typed '
                           'acknowledgement of the measured path timeouts (default standard)'}


def _store_regions():
    from pegaprox.core import ocfs2_state
    return {
        'array': {'type': 'string', 'description': 'array or controller of the LUN; left out, the probe tells it'},
        'region_pref': {'type': 'string', 'enum': list(ocfs2_state.REGION_PREFS),
                        'description': 'whether the LUN should carry a heartbeat region (default auto)'},
        'placement_ack': {'type': 'boolean', 'description': 'accept that one array carries half or more of the '
                                                            'heartbeat regions, or each of two carries half'},
    }


def parts():
    """{(openapi path, method): part} of every route described here."""
    out = {}
    for group in (_reads, _plan, _writes, _options, _jobs, _generic, _regions, _members, _operations,
                  _datapath, _lock_waits, _offline_work, _dead_time, _guest_timeouts, _kernel_checks):
        for key, part in group().items():
            if key in out:
                raise ValueError(f'{key[1].upper()} {key[0]} is described twice')
            out[key] = part
    return out


def _reads():
    from pegaprox.core import ocfs2_provision as P
    nodes = _q('nodes', 'The node names, comma separated; the online nodes of the cluster when left out')
    return {
        (f'{BASE}/status', 'get'): {'responses': {
            '200': '{cluster_id, full, switches, defaults, interval_s, domains, job_id}: the OCFS2 domains as the '
                   'last look found them. With cluster.admin (full) each managed domain also carries pending, its '
                   'unfinished node or region change, and known_regions [{uuid, wwid, n}]: every heartbeat region '
                   'it has and had with its LUN and the N of its <name>-hbN label (null where not known), which a '
                   'new heartbeat LUN does not get. Read only: the region jobs and the looks keep it',
            '403': _DENIED_403,
            '404': _NOT_FOUND_404,
            '500': 'The OCFS2 domains could not be read',
            '503': 'This is a standby instance: the OCFS2 status is kept on the active one',
        }},
        (f'{BASE}/datastores/{{storeid}}/volumes', 'get'): {'responses': {
            '200': f'{{storeid, domain, provisioned_bytes, allocated_bytes, volume_count, provisioned_pct, '
                   f'provisioned_at, provisioned_stale, provisioned_why, limit, hidden, volumes [{{vmid, volid, format, '
                   f'size_bytes, allocated_bytes}}]}}: the volumes the status look read last (every '
                   f'{P.EVERY_S // 60} min), the ones that take the most space first, at most limit ({P.ROWS_MAX}); '
                   f'volume_count tells how many there are. A figure is null while it is not known: not read yet, '
                   f'its read more than {P.KEEP_S // 60} min old, or a volume listed without it. provisioned_stale: '
                   f'the last read failed and the figures are those of the one before. Without cluster.admin only '
                   f'the volumes of the guests the caller may see; hidden counts the others',
            '400': 'Bad request: not a storage id',
            '403': _DENIED_403,
            '404': 'Cluster not found, or no OCFS2 domain of this cluster has a datastore under this id',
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
            '200': '{luns [{wwid, ..., refusals, eligible, former_region}], nodes, unread_clusters, '
                   'unread_other_clusters}; former_region {uuid, label, domain} names a heartbeat LUN that domain had '
                   'before, which Add heartbeat LUN takes back without mkfs although it is not eligible, else null',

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
    from pegaprox.core import ocfs2_eval, ocfs2_files, ocfs2_flows, ocfs2_kq, ocfs2_state, ocfs2_steps
    creates, stores = 'domain-create', 'datastore-create, datastore-import'
    offline = 'datastore-fsck, datastore-slots'
    return {
        (f'{BASE}/plan', 'get'): {
            'query': [
                _q('op', 'The change to plan', {'type': 'string', 'enum': _ops()}, required=True),
                _q('nodes', f'{creates}: the node names of the domain, comma separated'),
                _q('hb', f'{creates}: the WWIDs of up to 5 heartbeat LUNs besides the datastore LUN, comma separated'),
                _q('arrays', f'{creates}: one array or controller name per heartbeat LUN, comma separated, in the '
                             f'order of hb; an empty one leaves it to what the probe finds'),
                _q('name', f'{creates}: the display name of the domain, up to 64 characters'),
                _q('packages', f'{creates}: 1 lets the job install missing packages (default 0)', _FLAG),
                _q('aio_autofix', f'{creates}: the aio auto-fix of the domain (default 1)', _FLAG),
                _q('ha_maintenance', f'{creates}: HA maintenance on a missing mount (default 1)', _FLAG),
                _q('wwid', f'{creates}, {stores}: the WWID of the datastore LUN; heartbeat-add: of the LUN to format'),
                _q('storeid', f'{creates}, {stores}, datastore-delete, datastore-mount, datastore-rescan, '
                              f'datastore-grow, datastore-evacuate, {offline}: the storage id'),
                _q('slots', f'{creates}, datastore-create: node slots at least, 0 for the planned nodes and '
                            f'{ocfs2_flows.SLOTS_SPARE} more, twice the nodes at least (default 0); datastore-slots: '
                            f'the node slots it gets, more than it has',
                   {'type': 'integer', 'minimum': 0, 'maximum': ocfs2_state.SLOTS_MAX}),
                _q('plan_nodes', f'{creates}, {stores}: the most nodes the domain is planned to grow to (default: '
                                 f'what the domain says, else its node count)',
                   {'type': 'integer', 'minimum': 1, 'maximum': ocfs2_state.PLAN_NODES_MAX}),
                _q('dead_time', f'{creates}, dead-time: standard (default) or fast',
                   {'type': 'string', 'enum': list(ocfs2_eval.DEAD_TIME_MODES)}),
                _q('snapshot_mode', f'{creates}, {stores}: default internal',
                   {'type': 'string', 'enum': list(ocfs2_state.SNAPSHOT_MODES)}),
                _q('preallocation', f'{creates}, {stores}: how new disks take their space; default metadata, '
                                    f'datastore-import keeps the one of a storage it takes over',
                   {'type': 'string', 'enum': list(ocfs2_state.PREALLOC_MODES)}),
                _q('thin_ack', f'{creates}, {stores}: 1 acknowledges that thin disks can lose writes on the current '
                               f'kernels; a plan that sets preallocation off is refused without it (default 0)',
                   _FLAG),
                _q('guest_trim', f'{creates}, {stores}: 1 puts discard=on on the disks PegaProx makes there '
                                 f'(default 0)', _FLAG),
                _q('space_reclaim', f'{creates}, {stores}: the daily trim (default daily)',
                   {'type': 'string', 'enum': list(ocfs2_state.RECLAIM_MODES)}),
                _q('release', 'datastore-mount: 1 brings back a datastore whose fsck did not end clean (default 0)',
                   _FLAG),
                _q('array', f'{creates}, {stores}, heartbeat-add: the array or controller of the LUN; left out, the '
                            f'probe tells it'),
                _q('region_pref', f'{stores}: whether the LUN should carry a heartbeat region (default auto)',
                   {'type': 'string', 'enum': list(ocfs2_state.REGION_PREFS)}),
                _q('region_target', f'{creates}, regions-apply: heartbeat regions the domain aims for (default 4)',
                   {'type': 'integer', 'enum': list(ocfs2_state.REGION_TARGETS)}),
                _q('primary_array', f'{creates}, regions-apply: the array whose outage the domain does not survive'),
                _q('placement_ack', 'every op that may move regions: 1 accepts that one array carries half or more '
                                    'of them, or each of two half (default 0)', _FLAG),
                _q('single_region_ack', f'{creates}: 1 starts the domain with one region when fewer than 3 LUNs can '
                                        f'carry one (default 0)', _FLAG),
                _q('keep_as_heartbeat', 'datastore-delete: 1 keeps the LUN as a heartbeat LUN when its region cannot '
                                        'go (default 0)', _FLAG),
                _q('wwids', 'heartbeat-release: 1 to 5 heartbeat LUNs, comma separated'),
                _q('adopt', "regions-apply: 1 takes the nodes' state into the database, nothing changes on a node "
                            "(default 0)", _FLAG),
                _q('absent_ok', 'regions-apply: 1 goes ahead without the nodes that are off (default 0)', _FLAG),
                _q('offline', 'regions-apply: 1 takes the domain down on every node for the change and brings it back '
                              'at its end, every guest on its datastores stopped first (default 0)', _FLAG),
                _q('node', 'node-add, node-remove, node-dead: the node; node-add also takes packages= (1 lets the '
                           'job install what the node lacks); maint-leave, maint-rejoin, maint-packages, '
                           'kernel-qualify, kernel-guard: the node of the domain; datastore-fsck: the node that runs '
                           'fsck, left out PegaProx picks one',
                   {'type': 'string', 'pattern': f'^{ocfs2_state.NODE_RE.pattern}$'}),
                _q('kernel', 'kernel-qualify: the kernel to check, as uname -r prints it (default: what the node boots '
                             'next; the running kernel checks a plain reboot into it); kernel-guard: the kernel the '
                             'guard pins or lets go of',
                   {'type': 'string', 'pattern': f'^{ocfs2_steps.KVER_RE.pattern}$'}),
                _q('soak_minutes', f'kernel-qualify: how long the node stays under watch after the checks (default '
                                   f'{ocfs2_kq.SOAK_DEFAULT})',
                   {'type': 'integer', 'minimum': ocfs2_kq.SOAK_MIN, 'maximum': ocfs2_kq.SOAK_MAX}),
                _q('return_guests', 'kernel-qualify: 1 moves the guests back once the check passed (default 1)',
                   _FLAG),
                _q('action', 'kernel-guard: pin or lift', {'type': 'string', 'enum': ['pin', 'lift']}),
                _q('kernel_check', f'{creates}: after checks the running kernel of the node the plan names once '
                                   f'the domain is up, later (default) leaves it to the panel',
                   {'type': 'string', 'enum': list(ocfs2_state.KQ_CHOICES)}),
                _q('kernel_pin_guard', f'{creates}: the kernel pin guard of the domain (default 1)', _FLAG),
                _q('mode', 'datastore-fsck: check (the default, changes nothing) or repair',
                   {'type': 'string', 'enum': list(ocfs2_files.FSCK_MODES)}),
                _q('remount', 'datastore-fsck: 0 leaves the datastore offline after a clean run (default 1)', _FLAG),
                _q('stop_guests', 'datastore-slots: 1 shuts the guests with a disk on it down first and starts them '
                                  'again at the end (default 0)', _FLAG),
                _q('guests', 'guests-recover: the VM ids to stop, move and start again, 1 to 20, comma separated'),
                _q('target', 'guests-recover: the healthy node they start on',
                   {'type': 'string', 'pattern': f'^{ocfs2_state.NODE_RE.pattern}$'}),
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
    from pegaprox.core import ocfs2_kq, ocfs2_state
    wwid, storeid = _rx(ocfs2_state.WWID_RE), _rx(ocfs2_state.STOREID_RE)
    modes = {'type': 'string', 'enum': list(ocfs2_state.SNAPSHOT_MODES)}
    agreed = _json({'digest': _DIGEST}, required=('digest',))
    confirmed = _json({'digest': _DIGEST, 'password': _PASSWORD}, required=('digest', 'password'))
    return {
        (f'{BASE}/domain', 'post'): {
            'requestBody': _json({
                'nodes': {'type': 'array', 'items': {'type': 'string'}},
                'wwid': wwid,
                'storeid': storeid,
                'slots': {'type': 'integer', 'minimum': 0, 'maximum': ocfs2_state.SLOTS_MAX},
                'snapshot_mode': modes,
                **_store_options(),
                'array': {'type': 'string', 'description': 'array or controller of the datastore LUN'},
                'hb': {'type': 'array', 'maxItems': 5,
                       'items': {'type': 'object', 'required': ['wwid'],
                                 'properties': {'wwid': wwid, 'array': {'type': 'string'}}}},
                'region_target': {'type': 'integer', 'enum': list(ocfs2_state.REGION_TARGETS)},
                'primary_array': {'type': 'string'},
                'placement_ack': {'type': 'boolean'},
                'single_region_ack': {'type': 'boolean', 'description': 'start with one heartbeat region when '
                                                                        'fewer than 3 LUNs can carry one'},
                'name': {'type': 'string'},
                'packages': {'type': 'boolean'},
                'aio_autofix': {'type': 'boolean'},
                'ha_maintenance': {'type': 'boolean'},
                'plan_nodes': _plan_nodes(),
                'dead_time': _dead_time_mode(),
                'kernel_check': {'type': 'string', 'enum': list(ocfs2_state.KQ_CHOICES),
                                 'description': f'after: PegaProx checks the running kernel of the node the plan '
                                                f'names once the domain is up, within '
                                                f'{ocfs2_kq.AFTER_WINDOW // 3600} hours of the setup; later '
                                                f'(default): the status keeps saying it is untested'},
                'kernel_pin_guard': {'type': 'boolean', 'description': 'the kernel pin guard (default true)'},
                'digest': _DIGEST,
                'password': _PASSWORD,
                'typed': dict(_typed(), description=_typed()['description'] + '; with dead_time fast, the '
                                                                              'acknowledgement last where the '
                                                                              'plan asks it'),
            }, required=('nodes', 'wwid', 'storeid', 'digest', 'password', 'typed')),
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
                **_store_regions(),
                'plan_nodes': _plan_nodes(),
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
                **_store_regions(),
                'plan_nodes': _plan_nodes(),
                'digest': _DIGEST,
                'password': _PASSWORD,
            }, required=('wwid', 'storeid', 'digest', 'password')),
            'responses': dict(_PASSWORD_WRITE),
        },
        (f'{BASE}/datastores/{{storeid}}', 'delete'): {
            'requestBody': _json({
                'digest': _DIGEST,
                'password': _PASSWORD,
                'keep_as_heartbeat': {'type': 'boolean', 'description': 'keep the LUN as a heartbeat LUN of the '
                                                                        'domain when its region cannot go'},
                'placement_ack': {'type': 'boolean'},
            }, required=('digest', 'password')),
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
                '404': 'Cluster not found, or PegaProx manages no OCFS2 domain in this cluster, or the domain was '
                       'gone when the change was to be kept (nothing changed; a job started before it is named)',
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
                '403': _SWITCH_403 + ', or vm.config is missing on one of the VMs the fix would change (those it '
                                     'takes from the status as well)',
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
                   'it in the OCFS2 datastores panel, which unmounts it on every node first; or a cetrafs '
                   'datastore PegaProx added (code CETRAFS_DATASTORE): remove it with DELETE '
                   '.../storage/cetrafs/datastores/{storage_id}; code cetrafs_datastore_busy while a '
                   'cetrafs add or remove of the cluster runs, or a node step of one is not back',
            '503': 'Whether the storage is an OCFS2 or a cetrafs datastore could not be read; nothing was deleted',
        }},

        (FIREWALL_OPTIONS, 'put'): {'responses': {
            '400': 'Bad request: the body is no JSON object, or enable is a list or an object',
            '409': 'Switching the firewall on while an OCFS2 domain of the cluster lacks its IPSet or '
                   'its o2net rule (code OCFS2_FIREWALL_RULE_MISSING)',
        }},
    }


def _regions():
    from pegaprox.core import ocfs2_state
    wwid = _rx(ocfs2_state.WWID_RE)
    ack = {'type': 'boolean', 'description': 'accept that one array carries half or more of the heartbeat regions'}
    return {
        (f'{BASE}/heartbeat-luns', 'post'): {
            'requestBody': _json({'wwid': dict(wwid, description='an empty LUN, formatted as <cluster>-hbN; or one '
                                                                 'that carried a region of this domain before (an '
                                                                 'OCFS2 of the domain labelled <cluster>-hbN that no '
                                                                 'node runs), which becomes a region again without '
                                                                 'mkfs'),
                                  'array': {'type': 'string'}, 'placement_ack': ack,
                                  'digest': _DIGEST, 'password': _PASSWORD, 'typed': _typed()},
                                 required=('wwid', 'digest', 'password', 'typed')),
            'responses': dict(_PASSWORD_WRITE),
        },
        (f'{BASE}/heartbeat-luns/release', 'post'): {
            'requestBody': _json({'wwids': {'type': 'array', 'items': wwid, 'minItems': 1, 'maxItems': 5},
                                  'placement_ack': ack, 'digest': _DIGEST, 'password': _PASSWORD},
                                 required=('wwids', 'digest', 'password')),
            'responses': dict(_PASSWORD_WRITE),
        },
        (f'{BASE}/regions', 'post'): {
            'description': "Rebalance or repair the heartbeat regions of the domain, take the nodes' state into the "
                           'database, or rewrite stopped nodes. A region whose LUN is gone or that failed leaves '
                           'first, then the additions: a new region '
                           'takes the lowest free o2hb number, so it clears the failed bit a removed failed region '
                           'leaves on a node. The plan names that bit (failed_bit_cleared, failed_bit_stays) and '
                           'counts it in tolerance_before and tolerance_after. A node that only a failed region keeps '
                           'live (heartbeat_node_held) does not refuse it where the change removes that region '
                           '(region_frees_held_node). cluster.conf takes the order of the o2hb numbers the running '
                           'nodes give the regions where they run them as 0 to n-1 (region_order_numbers), so a node '
                           'that starts o2cb gets the same numbers; regions that keep different numbers are named '
                           '(region_numbers_differ).',
            'requestBody': _json({
                'region_target': {'type': 'integer', 'enum': list(ocfs2_state.REGION_TARGETS)},
                'primary_array': {'type': 'string'},
                'placement_ack': ack,
                'adopt': {'type': 'boolean', 'description': "take the nodes' state into the database; nothing "
                                                            "changes on a node"},
                'absent_ok': {'type': 'boolean', 'description': 'go ahead without the nodes that are off; they get '
                                                                'the new list before they mount again'},
                'offline': {'type': 'boolean', 'description': 'take the domain down on every node for the change '
                                                              '(the way out of a dead region at 3 regions) and bring it '
                                                              'back at its end; every guest on its datastores stopped '
                                                              'first. A region whose LUN is gone leaves, every other '
                                                              'one stays, and free LUNs fill up to the region target: '
                                                              'a former heartbeat LUN of the domain is taken back as it '
                                                              'is (facts.regions.take_back), an empty one of up to 16 '
                                                              'GiB is formatted (facts.regions.formats, its WWID typed)'},
                'typed': dict(_typed(), description=_typed()['description'] + ': the LUNs a repair with the domain '
                                                                              'down formats (confirm.type_text)'),
                'digest': _DIGEST, 'password': _PASSWORD,
            }, required=('digest', 'password')),
            'responses': dict(_PASSWORD_WRITE),
        },
        (f'{BASE}/luns/{{wwid}}', 'put'): {
            'requestBody': _json({'array': {'type': ['string', 'null'],
                                            'description': 'the array or controller, null for the detected one'},
                                  'region_pref': {'type': 'string', 'enum': list(ocfs2_state.REGION_PREFS)}}),
            'responses': {
                '200': 'Saved: {success, lun}',
                '400': 'Bad request: not a WWID, neither array nor region_pref, or a value they do not take',
                '403': _SWITCH_403,
                '404': 'Cluster not found, or no OCFS2 domain of this cluster owns the LUN',
                '500': 'The LUN could not be saved',
                '503': _WRITE_503,
            },
        },
    }


DELNODE = '/api/clusters/{cluster_id}/nodes/{node_name}/cluster-membership'


def _members():
    from pegaprox.core import ocfs2_state
    node = _rx(ocfs2_state.NODE_RE)
    confirmed = {'digest': _DIGEST, 'password': _PASSWORD}
    return {
        (f'{BASE}/domain/nodes', 'post'): {
            'requestBody': _json({
                'node': node,
                'packages': {'type': 'boolean', 'description': 'let the job install the packages the node lacks '
                                                              '(default false)'},
                **confirmed,
            }, required=('node', 'digest', 'password')),
            'responses': dict(_PASSWORD_WRITE),
        },
        (f'{BASE}/domain/nodes/{{node}}', 'delete'): {
            'requestBody': _json(dict(confirmed), required=('digest', 'password')),
            'responses': dict(_PASSWORD_WRITE),
        },
        (f'{BASE}/domain/nodes/{{node}}/dead', 'post'): {
            'requestBody': _json({
                **confirmed,
                'typed': {'type': 'array', 'items': {'type': 'string'}, 'minItems': 1, 'maxItems': 1,
                          'description': 'the node name, as the plan asks (confirm.type_text)'},
            }, required=('digest', 'password', 'typed')),
            'responses': dict(_PASSWORD_WRITE, **{'400': _WRITE_400 + ', or typed is not the node name'}),
        },
        (DELNODE, 'delete'): {'responses': {
            '409': 'The node is a node of an OCFS2 domain of the cluster (code OCFS2_DOMAIN_MEMBER): take it out of '
                   'the domain first; or the removal needs SSH, which this cluster does not allow',
            '503': 'Whether the node is a node of an OCFS2 domain could not be read (code OCFS2_DOMAIN_MEMBER); '
                   'nothing was changed',
        }},
    }


def _operations():
    """Rescan, grow, evacuate, rejoin, the tested kernels, and what a domain adds to the
    maintenance, node action, rolling update, move, snapshot and restore routes."""
    agreed = _json({'digest': _DIGEST}, required=('digest',))
    with_password = _json({'digest': _DIGEST, 'password': _PASSWORD}, required=('digest', 'password'))
    grow_403 = ('Insufficient permissions (cluster.admin and storage.config on the whole cluster), code '
                'switched_off while OCFS2 changes are off, or code grow_switched_off while online grow is off')
    nodes = '/api/clusters/{cluster_id}/nodes/{node_name}'
    kernel_403 = 'Not an administrator, or one limited to a tenant or to specific clusters (code OCFS2_ADMIN_ONLY)'
    kernel_list = ('The list: {kernels [{kernel, kind, source (shipped, admin or cluster), result, note, checked, '
                   'checks, added_by, added_at, cluster_id, node, soak_minutes}], shipped [release], issues [{id, '
                   'title, why, seen [release], fixed {series: the first release that carries the fix}}], '
                   'list_version}; '
                   'a cluster entry rates its kernel for that cluster only and never names crash, path_loss or '
                   'fence')
    fill_409 = ('An OCFS2 datastore of the target is at its fill limit, a copy would take it past the limit, or its '
                'fill level cannot be read (code OCFS2_FILL_LOCKED)')
    new_disk_409 = ('A new disk lands on an OCFS2 datastore at its fill limit, a preallocated one would take it past '
                    'the limit, or its fill level cannot be read (code OCFS2_FILL_LOCKED)')
    guest = '/api/clusters/{cluster_id}/vms/{node}/{vm_type}/{vmid}'
    # text, or a list of one text like the other typed confirmations
    typed_node = {'oneOf': [{'type': 'string'},
                            {'type': 'array', 'items': {'type': 'string'}, 'minItems': 1, 'maxItems': 1}]}
    return {
        (f'{BASE}/datastores/{{storeid}}/rescan', 'post'): {
            'requestBody': agreed, 'responses': dict(_PLANNED_WRITE, **{'403': grow_403})},
        (f'{BASE}/datastores/{{storeid}}/grow', 'post'): {
            'requestBody': with_password, 'responses': dict(_PASSWORD_WRITE, **{'403': grow_403})},
        (f'{BASE}/datastores/{{storeid}}/evacuate', 'post'): {
            'requestBody': agreed, 'responses': dict(_PLANNED_WRITE, **{
                '202': _PLANNED_202 + '; vm.config on every guest with a disk to move'})},
        (f'{BASE}/domain/nodes/{{node}}/rejoin', 'post'): {
            'requestBody': agreed, 'responses': dict(_PLANNED_WRITE)},
        ('/api/ocfs2/kernels', 'get'): {'responses': {
            '200': kernel_list,
            '403': kernel_403,
            '500': 'The tested kernels could not be read',
            '503': 'This is a standby instance: the active one keeps the tested kernels',
        }},
        ('/api/ocfs2/kernels', 'post'): {
            'requestBody': _json({'kernel': {'type': 'string', 'description': 'a release as uname -r prints it, or '
                                                                             'a series X.Y'},
                                  'note': {'type': 'string', 'maxLength': 200},
                                  'password': _PASSWORD}, required=('kernel', 'password')),
            'responses': {
                '200': 'Added: the list with success true',
                '400': 'Bad request: no kernel release or series, or a note that is too long',
                '401': _PASSWORD_401,
                '403': kernel_403,
                '409': 'The kernel is on the shipped list (kernel_shipped) or listed already (kernel_listed)',
                '429': _TOO_MANY_429,
                '503': 'This is a standby instance',
            }},
        ('/api/ocfs2/kernels/{kernel}', 'delete'): {
            'query': [_q('cluster', 'the cluster whose kernel check entry goes, tested or bad; without it the '
                                    'entry an administrator added')],
            'requestBody': _json({'password': _PASSWORD}, required=('password',)),
            'responses': {
                '200': 'Removed: the list with success true',
                '400': 'Bad request: no kernel release or series, a cluster= that is no cluster id, or no JSON object',
                '401': _PASSWORD_401,
                '403': kernel_403,
                '404': 'The kernel is not on the list, or no check entry of it is kept for that cluster',
                '409': 'The kernel is on the shipped list and stays (kernel_shipped)',
                '429': _TOO_MANY_429,
                '503': 'This is a standby instance',
            }},
        (f'{nodes}/maintenance', 'put'): {
            # MK Dec 2026 (#1216) - how many guests of the node move at once while it is evacuated
            'requestBody': dict(_json({
                'enable': {'type': 'boolean'},
                'evacuation_parallel': {'type': ['integer', 'null'], 'minimum': 1, 'maximum': 5,
                                        'description': 'how many guests of the node move at once while it is '
                                                       'evacuated, a whole number from 1 to 5 (default: 1, one '
                                                       'after another, also for null; Proxmox only)'},
                'accept_small_domain': dict(typed_node, description='the node name: a node of an OCFS2 domain '
                                                                     'below three nodes goes into maintenance '
                                                                     'all the same')}), required=False),
            'responses': {
                '400': 'Bad request: evacuation_parallel is not a whole number from 1 to 5',
                '202': 'Leaving maintenance: the node mounts its OCFS2 datastores again first {message, job_id, code '
                       'OCFS2_REJOIN_STARTED}; the job takes it out of maintenance once it is through',
                '409': 'The OCFS2 domain of the node cannot spare it now (code OCFS2_MAINTENANCE_REFUSED, reason: the '
                       'gate code; a domain below three nodes takes accept_small_domain with the node name), or its '
                       'rejoin could not start (code OCFS2_REJOIN_FAILED)',
            }},
        (f'{nodes}/maintenance', 'delete'): {'responses': {
            '202': 'The node mounts its OCFS2 datastores again first {message, job_id, code OCFS2_REJOIN_STARTED}; '
                   'the job takes it out of maintenance once it is through',
            '409': 'The OCFS2 rejoin of the node could not start, or OCFS2 changes are off and a datastore is not '
                   'mounted there (code OCFS2_REJOIN_FAILED)',
        }},
        (f'{nodes}/action/{{action}}', 'post'): {'responses': {
            '409': 'The OCFS2 domain of the node holds the reboot or shutdown (code OCFS2_REBOOT_HELD, reason: '
                   'the gate code - another node out, the domain degraded, a kernel without OCFS2 or off the '
                   'tested list, a region LUN missing, a busy mount)',
        }},
        ('/api/clusters/{cluster_id}/updates/rolling/resume', 'post'): {
            # an empty body continues; each key accepts one kind of risk
            'requestBody': dict(_json({
                'accept_quorum_risk': {'type': 'boolean', 'description': 'a run paused for its quorum goes on'},
                'accept_ocfs2_risk': {'type': 'boolean', 'description': 'a run its OCFS2 domain paused goes on past '
                                                                         'ocfs2_busy or ocfs2_domain_small'},
                'hold': {'type': 'object', 'description': 'with accept_ocfs2_risk: the hold that was accepted, as '
                                                          'paused_details shows it',
                         'properties': {'node': {'type': 'string'}, 'code': {'type': 'string'}}},
                'typed': dict(typed_node, description='the node name, for ocfs2_domain_small')}), required=False),
            'responses': {'400': 'Bad request: not paused, nothing to accept for this pause, or the node name not typed '
                                 'for ocfs2_domain_small (code typed)',
                          '409': 'With accept_ocfs2_risk: the run is held for another node or code than hold names '
                                 '(code OCFS2_HOLD_CHANGED, with the hold of now); or it is being continued or '
                                 'cancelled right now'},
        },
        ('/api/clusters/{cluster_id}/storage-balancing/migrate', 'post'): {'responses': {'409': fill_409}},
        (f'{guest}/disks', 'post'): {'responses': {'409': new_disk_409, '500': 'The disk could not be added'}},
        (f'{guest}/config', 'put'): {'responses': {'409': new_disk_409, '500': 'The config could not be changed'}},
        (f'{guest}/disks/{{disk_id}}/move', 'post'): {
            'responses': {'409': fill_409, '500': 'The move could not be started'}},
        (f'{guest}/snapshots', 'post'): {'responses': {
            '200': 'The snapshot task started: {message, task}, and warning (an English text) when the VM has a '
                   'qcow2 disk on an OCFS2 storage that keeps snapshots inside the qcow2: while the snapshot exists '
                   'those images grow at their end again. With it warning_code ocfs2_snapshot_in_qcow2 and '
                   'warning_params {vmid, storages}, to say it in another language',
            '409': 'An OCFS2 datastore with a volume of the guest (or its RAM state) is at its fill limit, or its fill '
                   'level cannot be read (code OCFS2_FILL_LOCKED)',
            '500': 'The snapshot could not be taken'}},
        ('/api/clusters/{cluster_id}/templates/deploy', 'post'): {'responses': {'409': fill_409}},
        ('/api/cross-cluster-migrate', 'post'): {
            'responses': {'409': 'The migration preflight blocks it, the login of the target cluster may make no '
                                 'migration token, or ' + fill_409[0].lower() + fill_409[1:]}},
        ('/api/clusters/{cluster_id}/vms/{node}/{vm_type}/{vmid}/backups/restore', 'post'): {
            'responses': {'409': 'Proxmox VE refused the restore over a guest the backup is not of (code '
                                 'IDENTITY_MISMATCH), or ' + fill_409[0].lower() + fill_409[1:]
                                 + ', or no target storage was named while one of them is'}},
    }


def _datapath():
    from pegaprox.core import ocfs2_clone, ocfs2_datapath, ocfs2_state
    clone = '/api/clusters/{cluster_id}/vms/{node}/{vm_type}/{vmid}/clone'
    guests = {'type': 'array', 'items': {'type': 'object', 'required': ['vmid'],
                                         'properties': {'vmid': {'type': 'integer'},
                                                        'drives': {'type': 'array', 'items': {'type': 'string'}}}},
              'description': 'The guests and drives to change; left out or empty: every guest the status lists'}
    return {
        (f'{BASE}/datastores/{{storeid}}/options', 'put'): {
            'requestBody': _json({
                'fill_limit': {'type': 'integer', 'minimum': ocfs2_state.FILL_LIMIT_MIN,
                               'maximum': ocfs2_state.FILL_LIMIT_MAX,
                               'description': 'from this fill level PegaProx makes no new disks, clones or '
                                              'snapshots there; taken while OCFS2 changes are off too'},
                **_store_options(),
                'subclusters': {'type': 'boolean',
                                'description': 'PegaProx makes the new qcow2 disks it creates there itself, with '
                                               '128 KiB clusters and subclusters (default false); a disk that cannot '
                                               'be made that way is allocated by Proxmox VE as before'},
                'overcommit_warn': {'type': ['integer', 'null'], 'minimum': ocfs2_state.OVERCOMMIT_WARN_MIN,
                                    'maximum': ocfs2_state.OVERCOMMIT_WARN_MAX,
                                    'description': 'from this share of the datastore size (in %) the virtual sizes '
                                                   'of its volumes make the status warn (overcommit_high); null, the '
                                                   'default, never warns; taken while OCFS2 changes are off too'},
                'write_barrier': {'type': 'boolean',
                                  'description': 'barrier=1 on the fstab line of the datastore, switched on every '
                                                 'node that has it mounted by a remount that leaves it mounted (a '
                                                 'job). The same value again where the last look saw a node mounted '
                                                 'otherwise (true: the status names it in write_barrier_off) '
                                                 'remounts that node. A new datastore has them; false needs '
                                                 'barrier_ack'},
                'barrier_ack': {'type': 'boolean',
                                'description': 'with write_barrier false: acknowledge that writes the guests flushed '
                                               'can be lost with a power loss of an array that caches writes. Without '
                                               'it turning them off is refused (write_barrier_off_needs_ack); for a '
                                               'datastore without them it turns the warning write_barrier_off into '
                                               'the note write_barrier_off_acknowledged, and changes nothing on the '
                                               'nodes'},
            }),
            'responses': {
                '200': 'Saved: {success, datastore {storeid, fill_limit, preallocation, guest_trim, space_reclaim, '
                       'subclusters, overcommit_warn, write_barrier, barrier_ack}, affects ("new disks only" after a '
                       'preallocation or subclusters change)}',
                '202': 'The daily trim or the write barriers change through a job: {success, datastore, job_id, '
                       'job, pending}. The daily trim: the job writes the reclaim file on every node. The write '
                       'barriers: the job writes the fstab line on every node, then remounts each node that has the '
                       'datastore mounted, one after the other, and ends partial when a node did not remount; the '
                       'same value sent once more starts it again where the last look saw a node mounted otherwise. '
                       'datastore is the row as read right after the job started, which may or may not hold what '
                       'the job sets yet; pending is what the job sets (write_barrier, barrier_ack, space_reclaim)',
                '400': 'Bad request: not a storage id, or fill_limit, preallocation, guest_trim, space_reclaim, '
                       'subclusters, overcommit_warn and write_barrier of the values listed, at least one of them, '
                       'thin_ack true or false, barrier_ack true or false and only with write_barrier false',
                '403': 'Insufficient permissions (cluster.admin and storage.config), the caller does not reach the '
                       'whole cluster, or code switched_off for anything but fill_limit and overcommit_warn while '
                       'OCFS2 changes are off',
                '404': 'Cluster not found, or no OCFS2 datastore PegaProx manages under this id',
                '409': 'Refused with a code: falloc_with_chain, falloc_needs_unwritten, preallocation_bad, '
                       'preallocation_off_needs_ack (off without thin_ack), write_barrier_off_needs_ack (write '
                       'barriers off without barrier_ack); the datastore is held offline or under fsck '
                       '(datastore_offline, fsck_running, offline_state_unknown), or the last look shows it hanging '
                       'or read-only on a node, which a remount waits for (datastore_hanging, datastore_read_only); '
                       'another job works on the domain (domain_job_running, claim_held, jobs_unreadable), also for '
                       'a write_barrier with nothing to do; the datastore left the database meanwhile '
                       '(datastore_gone), was made again under the same id or changed while the request was saved '
                       '(datastore_changed)',
                '500': 'The datastores could not be read, or the database did not keep the change (the storage '
                       'is put back, or both values are named)',
                '502': 'Proxmox VE did not read or did not take the preallocation of the storage',
                '503': _WRITE_503,
            },
        },
        (f'{BASE}/drive-fix', 'post'): {
            'requestBody': _json({'guests': guests,
                                  'what': {'type': 'array', 'items': {'type': 'string', 'enum': ['discard',
                                                                                                 'error_policy']},
                                           'description': 'discard=on, werror/rerror=stop; both when left out'}}),
            'responses': {
                '202': _STARTED_202,
                '400': 'Bad request: guests is no list of {vmid, drives}, what names another change, or a VM or '
                       'drive the status does not list for this fix',
                '403': _SWITCH_403 + ', or vm.config is missing on one of the VMs the fix would change (those it '
                                     'takes from the status as well)',
                '404': 'Cluster not found, or PegaProx manages no OCFS2 datastore in this cluster',
                '409': 'No VM is listed with a drive this fix changes, or a drive fix runs in this cluster already',
                '503': _WRITE_503,
            },
        },
        (f'{BASE}/guests-recover', 'post'): {
            'requestBody': _json({
                'guests': {'type': 'array', 'items': {'type': 'integer'}, 'minItems': 1,
                           'maxItems': ocfs2_datapath.RECOVER_MAX},
                'target': {'type': 'string', 'description': 'the domain node the guests start on'},
                'digest': _DIGEST,
                'password': _PASSWORD,
            }, required=('guests', 'target', 'digest', 'password')),
            'responses': {
                **_PASSWORD_WRITE,
                '403': _SWITCH_403 + ', or vm.migrate, vm.stop or vm.start is missing on one of the guests',
            },
        },
        (f'{BASE}/vm-guard', 'post'): {
            'requestBody': _json({'digest': _DIGEST, 'password': _PASSWORD}, required=('digest', 'password')),
            'responses': {
                **_PASSWORD_WRITE,
                # the VMs are known only to the plan the job reads under its claim
                '202': _PLANNED_202 + '. A VM it would guard on which the caller lacks vm.config is such a '
                                      'reason: the job ends failed and names it',
                '403': _SWITCH_403,
            },
        },
        (f'{BASE}/fast-clone', 'get'): {
            'query': [
                _q('node', 'The node of the VM', required=True),
                _q('vmid', 'The VM', {'type': 'integer', 'minimum': 1}, required=True),
                _q('target_storage', 'The storage the clone is asked for; a fast clone stays on the source one'),
                _q('target_node', 'The node the clone is made on; the source node when left out'),
            ],
            'responses': {
                '200': '{eligible, datastore, storage, refusals [{code, severity, message}], disks [{key, '
                       'volume, size_bytes}], features_known}; refusals carry fast_clone_off while the switch is off',
                '400': 'Bad request: node, vmid, target_storage or target_node is not one',
                '403': 'Insufficient permissions (vm.clone on the VM), or the caller does not reach the whole '
                       'cluster',
                '404': _NOT_FOUND_404,
                '500': 'Whether a fast clone is possible could not be told',
                '503': _STANDBY_503,
            },
        },
        (f'{BASE}/fast-clone/{{job_id}}', 'get'): {
            'responses': {
                '200': '{id, state, error, created_at, finished_at, newid, steps}',
                '403': 'Insufficient permissions (vm.clone), or the caller does not reach the whole cluster',
                '404': 'No fast clone job of this id that the caller started (a cluster.admin sees every one)',
                '500': 'The job could not be read',
                '503': 'This is a standby instance',
            },
        },
        (clone, 'post'): {
            'requestBody': {'required': False, 'content': {'application/json': {'schema': {'type': 'object',
                'properties': {
                    'newid': {'type': 'integer', 'description': 'the next free id when left out'},
                    'name': {'type': 'string'},
                    'description': {'type': 'string'},
                    'full': {'type': 'boolean', 'description': 'a full clone (default) or a linked one'},
                    'target_node': {'type': 'string'},
                    'target_storage': {'type': 'string'},
                    'method': {'type': 'string', 'enum': ['copy', 'reflink'],
                               'description': 'reflink: a fast clone on the OCFS2 datastore of the VM, behind '
                                              'ocfs2_fast_clone; never falls back to a copy'},
                    **{k: {'type': 'string'} for k in ocfs2_clone.CI_KEYS},
                }}}}},
            'responses': {
                '202': 'method reflink: the fast clone job started: {success, method, newid, job_id}; follow it '
                       'with GET .../ocfs2/fast-clone/{job_id}',
                '400': 'Bad request: method is neither copy nor reflink, an invalid target node or new id',
                '403': 'Insufficient permissions, a VM id outside the tenant range, the tenant quota, or for '
                       'reflink a caller confined to part of the cluster or a request relayed from another site '
                       '(code relayed), or OCFS2 changes switched off (code switched_off)',
                '404': 'Cluster not found',
                '409': 'method reflink refused with the code of the first reason (fast_clone_off, vm_not_stopped, '
                       'vm_has_snapshots, disk_elsewhere, linked_clone_source, datastore_full, domain_busy, '
                       'newid_taken, claim_held and the others of GET .../ocfs2/fast-clone): clone normally; or a '
                       'copy onto an OCFS2 datastore at its fill limit, one it would take past the limit, or one whose '
                       'fill level cannot be read (code OCFS2_FILL_LOCKED)',
                '500': 'The clone could not be started',
                '503': 'For reflink: this is a standby instance',
            },
        },
    }


def _lock_waits():
    return {
        (f'{BASE}/datastores/{{storeid}}/locks', 'get'): {
            'query': [_q('node', 'The node of the domain whose lock waiters to read', required=True)],
            'responses': {
                **_LIVE_READ,
                '200': 'The oldest waiters on that node: {storeid, node, stats (false: the kernel keeps no lock '
                       'times, null: unknown), lockres, waiting, waiters [{lock, type, inode, path, vmid, wait_ms, '
                       'level, wants, master, master_number, holders [{node, level}] | null, waiting_on_master '
                       '[{node, level, queue}] | null}], unread [the masters that gave no answer]}',
                '400': 'Bad request: no datastore id, no node or one outside the domain, or not a Proxmox VE '
                       'cluster',
                '404': 'Cluster not found, or the datastore is none of an OCFS2 domain PegaProx manages here',
                '500': 'The lock waits could not be read',
                '502': 'The node gave no whole answer: no login, debugfs.ocfs2 missing, or the datastore is not '
                       'mounted there',
            },
        },
    }


def _offline_work():
    """The checks and slot changes of a datastore, and the support bundle of a domain."""
    from pegaprox.core import ocfs2_bundle, ocfs2_files, ocfs2_state
    bid = 'a support bundle of this cluster that this instance holds'
    typed_sid = {'type': 'array', 'items': {'type': 'string'},
                 'description': 'the storeid, whole: asked for a repair and for a slot change (confirm.type_text '
                                'of the plan)'}
    offline = {
        **_PASSWORD_WRITE,
        '400': _WRITE_400 + ', or typed is not the storeid where the plan asks it (code typed)',
        '403': _SWITCH_403 + '; it needs cluster.admin and storage.config',
    }
    gone = 'Cluster not found, or the bundle is gone (code bundle_gone): it expired, or PegaProx restarted or failed over'
    bundle_read = {
        '400': 'Bad request: not the id of a support bundle',
        '403': _DENIED_403,
        '404': gone,
        '503': 'This is a standby instance: support bundles are kept on the active one',
    }
    return {
        (f'{BASE}/datastores/{{storeid}}/fsck', 'post'): {
            'requestBody': _json({
                'mode': {'type': 'string', 'enum': list(ocfs2_files.FSCK_MODES),
                         'description': 'check (fsck.ocfs2 -fn, changes nothing, the default) or repair (-fy)'},
                'node': {'type': 'string', 'pattern': f'^{ocfs2_state.NODE_RE.pattern}$',
                         'description': 'the node that runs fsck; left out, the fit node with the lowest o2cb number'},
                'remount': {'type': 'boolean', 'description': 'mount it again once fsck ends clean (default true)'},
                'digest': _DIGEST,
                'password': _PASSWORD,
                'typed': typed_sid,
            }, required=('digest', 'password')),
            'responses': dict(offline),
        },
        (f'{BASE}/datastores/{{storeid}}/slots', 'post'): {
            'requestBody': _json({
                'slots': {'type': 'integer', 'minimum': 2, 'maximum': ocfs2_state.SLOTS_MAX,
                          'description': 'the node slots it gets, more than it has'},
                'stop_guests': {'type': 'boolean', 'description': 'shut the guests with a disk on it down through '
                                                                  'Proxmox VE first and start them again at the end '
                                                                  '(default false: running guests refuse)'},
                'digest': _DIGEST,
                'password': _PASSWORD,
                'typed': typed_sid,
            }, required=('slots', 'digest', 'password', 'typed')),
            'responses': dict(offline, **{'202': _PLANNED_202 + '; with stop_guests vm.stop and vm.start on every '
                                                                'guest it shuts down'}),
        },
        (f'{BASE}/support-bundles', 'post'): {
            'requestBody': _json({'domain': {'type': 'string', 'pattern': f'^{ocfs2_bundle.NAME_RE.pattern}$',
                                             'description': 'the OCFS2 domain, managed or discovered'}},
                                 required=('domain',)),
            'responses': {
                '202': 'Collecting: {success, bundle_id, bundle}',
                '400': 'Bad request: domain is not the name of a domain, or not a Proxmox VE cluster',
                '403': _DENIED_403,
                '404': 'Cluster not found, or PegaProx knows no OCFS2 domain of that name in this cluster',
                '409': 'A bundle of this cluster is being collected (code bundle_running, with its bundle_id), or '
                       'others are (code bundle_busy)',
                '429': f'{ocfs2_bundle.PER_HOUR} bundles of this cluster in the last hour (code bundle_rate)',
                '500': 'The support bundle could not be started',
                '503': _STANDBY_503,
            },
        },
        (f'{BASE}/support-bundles/{{bundle_id}}', 'get'): {
            'description': f'The state of {bid}: {{id, domain, state (running, done, failed), nodes {{node: {{state, '
                           f'bytes, cut, error}}}}, size_bytes, sha256, created_at, expires_at, error, filename}}',
            'responses': dict(bundle_read),
        },
        (f'{BASE}/support-bundles/{{bundle_id}}/download', 'get'): {
            'description': f'The file of {bid}, application/gzip, once it is done; X-Content-SHA256 carries its '
                           f'sha256',
            'responses': {
                **bundle_read,
                '200': 'The bundle, application/gzip, as an attachment',
                '409': 'The bundle is still being collected (code bundle_running) or failed (code bundle_failed)',
            },
        },
    }


def _dead_time():
    return {
        (f'{BASE}/domain/dead-time', 'post'): {
            'requestBody': _json({
                'dead_time': _dead_time_mode(),
                'digest': _DIGEST,
                'password': _PASSWORD,
                'typed': {'type': 'array', 'items': {'type': 'string'},
                          'description': 'what the plan asks to type (confirm.type_text): the acknowledgement of '
                                         'the fast dead time where only the measured path timeouts allow it'},
            }, required=('dead_time', 'digest', 'password')),
            'responses': {
                **_PASSWORD_WRITE,
                '400': 'Bad request: dead_time is neither standard nor fast, or no digest of a plan (code '
                       'consent_required)',
                '403': 'The caller has not the Admin role or does not reach the whole cluster, or code '
                       'switched_off while OCFS2 changes are off',
                '202': _PLANNED_202 + '. The job takes the domain down on every node and back up, so the plan '
                                      'refuses while a guest on its datastores runs or HA wants one started '
                                      '(window_guests_running, window_ha_started) or a node is out for maintenance',
            },
        },
    }


def _kernel_checks():
    """A kernel checked on one node of the domain, and the kernel pin guard."""
    from pegaprox.core import ocfs2_kq, ocfs2_state, ocfs2_steps
    return {
        (f'{BASE}/kernel-qualify', 'post'): {
            'requestBody': _json({
                'node': {'type': 'string', 'pattern': f'^{ocfs2_state.NODE_RE.pattern}$'},
                'kernel': {'type': 'string', 'pattern': f'^{ocfs2_steps.KVER_RE.pattern}$',
                           'description': 'the kernel to check; left out, what the node boots next'},
                'soak_minutes': {'type': 'integer', 'minimum': ocfs2_kq.SOAK_MIN, 'maximum': ocfs2_kq.SOAK_MAX,
                                 'description': f'default {ocfs2_kq.SOAK_DEFAULT}'},
                'return_guests': {'type': 'boolean', 'description': 'default true'},
                'digest': _DIGEST,
                'password': _PASSWORD,
            }, required=('node', 'digest', 'password')),
            'responses': {
                **_PASSWORD_WRITE,
                '202': _PLANNED_202 + '; the job view (jobs routes) carries kq {node, kernel, variant, step, '
                                      'soak_until, checks [{name, ok, detail}], result, pinned}',
                '400': 'Bad request: no node name, a kernel that is no release, soak_minutes out of range, or no '
                       'digest of a plan (code consent_required)',
                '403': 'The caller has not the Admin role or does not reach the whole cluster, or code '
                       'switched_off while OCFS2 changes are off',
            },
        },
        (f'{BASE}/domain/kernel-pin-guard', 'post'): {
            'requestBody': _json({'enabled': {'type': 'boolean'}, 'password': _PASSWORD},
                                 required=('enabled', 'password')),
            'responses': {
                '200': 'Kept: {success, kernel_pin_guard}',
                '400': 'Bad request: enabled is not true or false',
                '401': _PASSWORD_401,
                '403': 'The caller has not the Admin role or does not reach the whole cluster',
                '404': 'Cluster not found, or PegaProx manages no OCFS2 domain in it, or the domain was gone when '
                       'the switch was to be kept',
                '409': 'The cluster has more than one OCFS2 domain in the database',
                '429': _TOO_MANY_429,
                '500': 'The OCFS2 domains could not be read',
                '503': 'This is a standby instance',
            },
        },
    }


def _guest_timeouts():
    """How long the guests on the datastores of a domain wait for a disk, read and set."""
    from pegaprox.core import ocfs2_guest_timeouts as G, ocfs2_state
    most = G.GUESTS_MAX
    domain = {'type': 'string', 'pattern': f'^{ocfs2_state.NAME_RE.pattern}$',
              'description': 'the name of the OCFS2 domain'}
    return {
        (f'{BASE}/guest-timeouts', 'get'): {
            'query': [
                _q('domain', 'The OCFS2 domain', domain, required=True),
                _q('guests', f'Up to {most} VM ids, separated by commas; left out: the running VMs on the '
                             f'datastores of the domain, those not read before first, {most} at most'),
            ],
            'responses': {
                '200': '{domain, recommended_s (max(180, dead time + path budget + 60)), basis {dead_time_s, '
                       'budget_s, budget_measured, stall_s}, checked [{vmid, node, name, os (linux|windows), disks '
                       '[{dev, seconds (null: virtio-blk, no command timeout), kind (scsi|virtio|other|registry)}], '
                       'ok, reason, min_s}], unchecked [{vmid, code, reason}], unchecked_more}; unchecked codes: '
                       'not_on_datastore, not_running, over_limit, no_time, unreadable, agent_off, agent_silent, '
                       'exec_blocked, agent_error, os_unknown, no_disks. A VM the caller may not configure is '
                       'left out',
                '400': 'Bad request: domain or guests is not one, or not a Proxmox VE cluster',
                '403': 'Insufficient permissions (cluster.admin and vm.config, on every VM named), or the caller '
                       'does not reach the whole cluster',
                '404': 'Cluster not found, or no OCFS2 domain PegaProx manages under this name',
                '409': 'The guest disk timeouts of this cluster are read or set right now (code '
                       'OCFS2_READ_BUSY)',
                '500': 'The domain or the timeouts could not be read',
                '502': 'Proxmox VE did not list its storages, the content of a datastore or the guests',
                '503': _STANDBY_503,
            },
        },
        (f'{BASE}/guest-timeouts', 'post'): {
            'requestBody': _json({
                'domain': domain,
                'guests': {'type': 'array', 'items': {'type': 'integer', 'minimum': 1}, 'minItems': 1,
                           'maxItems': most, 'description': 'the running VMs to set; each needs a disk on a '
                                                            'datastore of the domain'},
                'password': _PASSWORD,
            }, required=('domain', 'guests', 'password')),
            'responses': {
                '200': '{domain, recommended_s, done [vmid], failed [{vmid, code, reason}], restart_needed [vmid], '
                       'unchanged [vmid]}: Linux gets the udev rule ' + G.RULE_FILE + ' and its disks the timeout '
                       'now; Windows gets TimeOutValue, which it reads when it starts next. A guest that waits at '
                       'least as long already is done and unchanged, and a longer timeout is never lowered; only a '
                       'value that reads back counts as done. failed codes are those of GET plus write_failed, '
                       'not_taken and unconfirmed (the change was sent and did not report back as set: no answer '
                       'before the call ended, or an agent error or an answer that cannot be read once Proxmox VE '
                       'took it). No new command goes to a guest after the answer, but one the guest agent '
                       'took already can still finish there: an unconfirmed guest may change after the answer, '
                       'so read it again before you set it once more',
                '400': 'Bad request: domain or guests is not one',
                '401': _PASSWORD_401,
                '403': _SWITCH_403 + ', or vm.config or vm.console is missing on one of the guests',
                '404': 'Cluster not found, or no OCFS2 domain PegaProx manages under this name',
                '409': 'The guest disk timeouts of this cluster are read or set right now (code OCFS2_READ_BUSY)',
                '429': _TOO_MANY_429,
                '500': 'The domain could not be read, or the change broke off',
                '502': 'Proxmox VE did not list its storages, the content of a datastore or the guests',
                '503': _WRITE_503,
            },
        },
    }
