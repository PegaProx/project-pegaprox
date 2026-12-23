# -*- coding: utf-8 -*-
"""What docs/openapi.json says about the cetrafs routes beyond the route table: the bodies and
the answers - MK Dec 2026

See pegaprox/api/ocfs2_openapi.py for what a part may hold. The storage create of the
datacenter refuses the upstream plugin type cetrafs and points to the datastore route, so
that route gets its answer here as well. After a change, run

  python -m pegaprox.cli.gen_openapi -o docs/openapi.json
"""

from pegaprox.core import cetrafs

BASE = '/api/clusters/{cluster_id}/storage/cetrafs'
STORAGE_CREATE = '/api/clusters/{cluster_id}/datacenter/storage'

_ACK_409 = ('experimental_ack is not true (error_code cetrafs_experimental_needs_ack): cetrafs is highly '
            'experimental in PegaProx, nothing was done')
_DENIED_403 = 'Insufficient permissions, or the caller does not reach the whole cluster'
_GONE_404 = 'Cluster not found'
_OFFLINE_503 = 'The cluster is not connected'
_NODES_502 = 'Proxmox VE did not list the nodes of the cluster'
_ACK = {'type': 'boolean', 'const': True,
        'description': 'true, and only true: the caller knows cetrafs is highly experimental in PegaProx and not '
                       'recommended for production use'}
_NODES = {'type': 'array', 'items': {'type': 'string'}, 'minItems': 1,
          'description': 'the nodes to run on; left out: every online node'}
_DEVICE = {'type': 'string',
           'pattern': '^/dev/(?:disk/by-id/(?:wwn-|scsi-|dm-uuid-mpath-|dm-name-)|mapper/)[A-Za-z0-9][A-Za-z0-9_.:-]*$',
           'description': 'a stable path of the LUN; never /dev/sdX or /dev/dm-N'}


def _json(props, required=()):
    schema = {'type': 'object'}
    if required:
        schema['required'] = list(required)
    schema['properties'] = props
    return {'required': True, 'content': {'application/json': {'schema': schema}}}


def parts():
    """{(openapi path, method): part} of every route described here."""
    return {
        (f'{BASE}/status', 'get'): {'responses': {
            '200': 'state (ok, unused, unknown, warning or critical), in_use, items, unknown, datastores, '
                   'plugin_storages, orphans, bundle (the node scripts this PegaProx ships) and nodes; per node '
                   'default_headers (present, missing, or null when not read), read_at (the node\'s clock, seconds '
                   'since the epoch, the reference of last_seen) and per mount cluster, the nodes the '
                   'module sees on the volume ([{id, label, state, stale, departure, last_seen, this}], null when not '
                   'read, hung or out of shape). details false and no kernels, versions, devices, paths or errors '
                   'without cluster.admin: the mounts are a count then, and the cluster rows come per node as '
                   'cluster {storage: rows}. Item codes: '
                   + ', '.join(f'{c} ({s})' for c, s in cetrafs.ITEMS.items()),
            '400': 'Not a Proxmox VE cluster',
            '403': _DENIED_403,
            '404': _GONE_404,
            '409': 'Another cetrafs read of this cluster runs (error_code cetrafs_read_busy)',
            '502': _NODES_502,
            '503': _OFFLINE_503,
        }},
        (f'{BASE}/install', 'post'): {
            'requestBody': _json({
                'experimental_ack': _ACK,
                'nodes': _NODES,
                'force': {'type': 'boolean', 'description': 'run the install on a node that has it all already'},
                'repo_url': {'type': 'string', 'description': 'global admin only: another repository '
                                                              '(http or https), the suite stays trixie'},
                'key_url': {'type': 'string', 'description': 'global admin only: another signing key, '
                                                             'https only, with key_fingerprint'},
                'key_fingerprint': {'type': 'string', 'pattern': '^[0-9A-Fa-f ]{40,49}$',
                                    'description': 'global admin only: the fingerprint the key must have, '
                                                   '40 hex digits'},
            }, required=('experimental_ack',)),
            'responses': {
                '200': '{success, installed, total, results, bundle}: per node success, already_installed, version, '
                       'kernel and bundle (the node scripts: ok, changed, version, error_code, error), what came of '
                       'proxmox-default-headers (default_headers: present, installed, missing, held when apt would '
                       'bring a newer kernel along, late when too little of the install time was left for them, '
                       'unavailable, failed or null; built_also and not_built: the newest '
                       'kernel of the node, built after them or not), or '
                       'error_code and error (kernel-unsupported, key-fingerprint-mismatch, headers-missing, '
                       'dkms-build-failed, bundle-failed, ...)',
                '400': 'A value the route does not take, a key without its fingerprint, a node the cluster does '
                       'not list, a URL the guard refuses, or not a Proxmox VE cluster',
                '403': 'Insufficient permissions, the caller does not reach the whole cluster, or another '
                       'repository or key from somebody who is no global admin',
                '404': 'Cluster not found, or no online node to install on',
                '409': _ACK_409 + '; or an install of this cluster runs already (error_code cetrafs_install_busy)',
                '500': 'The node scripts of this PegaProx could not be read (error_code cetrafs_bundle_unreadable)',
                '502': _NODES_502,
                '503': _OFFLINE_503,
            },
        },
        (f'{BASE}/scripts', 'post'): {
            'requestBody': _json({'experimental_ack': _ACK, 'nodes': _NODES}, required=('experimental_ack',)),
            'responses': {
                '200': '{success, updated, total, results, bundle}: per node ok, changed (files written), version, '
                       'or error_code and error (offline, no_login, timeout, checksum, link-refused, write-failed, '
                       'daemon-reload-failed, ...)',
                '400': 'A node the cluster does not list, or not a Proxmox VE cluster',
                '403': _DENIED_403,
                '404': 'Cluster not found, or no online node',
                '409': _ACK_409 + '; or the scripts are being sent already (error_code cetrafs_scripts_busy)',
                '500': 'The node scripts of this PegaProx could not be read (error_code cetrafs_bundle_unreadable)',
                '502': _NODES_502,
                '503': _OFFLINE_503,
            },
        },
        (f'{BASE}/caw-probe', 'post'): {
            'requestBody': _json({
                'experimental_ack': _ACK,
                'node': {'type': 'string', 'description': 'the node that runs the check'},
                'device': _DEVICE,
            }, required=('experimental_ack', 'node', 'device')),
            'responses': {
                '200': '{node, device, caw (yes, no or unknown), probe_rc, lines, error_code, error}',
                '400': 'A device without a stable path, a node the cluster does not list, or not a Proxmox VE '
                       'cluster',
                '403': _DENIED_403,
                '404': _GONE_404,
                '409': _ACK_409 + '; or the node is offline, or a CAW check of this cluster runs (error_code '
                                  'cetrafs_caw_busy)',
                '502': 'Proxmox VE did not list the nodes, or PegaProx could not log in to the node',
                '503': _OFFLINE_503,
            },
        },
        (f'{BASE}/datastores', 'post'): {
            'requestBody': _json({
                'experimental_ack': _ACK,
                # the same as cetrafs.STOREID_RE: lowercase only, as the unit name takes it
                'storage': {'type': 'string', 'pattern': '^[a-z][a-z0-9_.-]{0,62}[a-z0-9]$',
                            'description': 'the id of the new directory storage, not bundle and not one Proxmox VE '
                                           'has'},
                'device': dict(_DEVICE, description='a stable path of a LUN that holds a cetrafs volume already: '
                                                    'the path the LUN list names (POST .../luns/{wwid}/format makes '
                                                    'a volume on an empty LUN)'),
                'nodes': {'type': 'array', 'items': {'type': 'string'}, 'minItems': 1,
                          'description': 'the nodes of the datastore, all online; left out: every online node that '
                                         'has the cetrafs module for its running kernel'},
                'snapshot_mode': {'type': 'string', 'enum': list(cetrafs.SNAPSHOT_MODES),
                                  'default': cetrafs.SNAPSHOT_DEFAULT,
                                  'description': 'qcow2: snapshots inside the qcow2; volume-chain: '
                                                 'snapshot-as-volume-chain 1'},
                'preallocation': {'type': 'string', 'enum': list(cetrafs.PREALLOC_MODES),
                                  'default': cetrafs.PREALLOC_DEFAULT,
                                  'description': 'falloc and full do not go with volume-chain'},
                'uuid': {'type': 'string', 'format': 'uuid',
                         'description': 'the volume meant, as the LUN list or the format named it: another volume '
                                        'at the path is refused (uuid_changed)'},
            }, required=('experimental_ack', 'storage', 'device')),
            'responses': {
                '200': '{success, storage, device, uuid, path, nodes, skipped, snapshot_mode, preallocation, results}',
                '400': 'A value the route does not take (error_code cetrafs_bad_request), a node the cluster does '
                       'not list, or not a Proxmox VE cluster',
                '403': _DENIED_403,
                '404': _GONE_404,
                '409': _ACK_409 + '; cetrafs_storage_exists, cetrafs_node_offline, cetrafs_no_node, '
                                  'cetrafs_precheck_failed (refusals [{node, code, text}], nothing done) or '
                                  'cetrafs_datastore_busy (another change runs, or steps of an earlier one are '
                                  'not back on the nodes it names)',
                '500': 'The node scripts of this PegaProx could not be read (cetrafs_bundle_unreadable), or the '
                       'add broke off (cetrafs_add_failed)',
                '502': 'Proxmox VE did not list the nodes or the storages (cetrafs_pve_unreadable), or a step '
                       'failed and was taken back (unconfirmed true when neither the storage write nor the '
                       'read-back after it answered): error_code cetrafs_add_failed, step mount, storage or verify, '
                       'results and rollback per node',
                '503': _OFFLINE_503,
            },
        },
        (f'{BASE}/datastores/{{storage_id}}', 'delete'): {'responses': {
            '200': '{success, storage, nodes, unchecked, content_checked (false: mounted on no node, so Proxmox VE '
                   'lists no content and only guests, backup jobs and HA resources were checked), results}',
            '400': 'A storage id the route does not take (cetrafs_bad_request), or not a Proxmox VE cluster',
            '403': _DENIED_403,
            '404': 'Cluster not found, or no cetrafs datastore of PegaProx of that id (cetrafs_not_a_datastore)',
            '409': 'cetrafs_in_use (refusals [{code, text}]: volumes, guest configs, backup jobs, HA resources), '
                   'cetrafs_node_unreachable, cetrafs_plugin_storage (a storage of the upstream plugin type, never '
                   'changed), cetrafs_busy (a mount stays busy, everything started and enabled again) or '
                   'cetrafs_datastore_busy (another change runs, or steps of an earlier one are not back on '
                   'the nodes it names)',
            '500': 'The remove broke off (cetrafs_remove_failed)',
            '502': 'Proxmox VE did not list the nodes or the storages, or a step failed: cetrafs_remove_failed with '
                   'step disable, stop, storage or drop',
            '503': _OFFLINE_503,
        }},
        # MK Dec 2026 - the reads of the cetrafs menu and the restart of one mount
        (f'{BASE}/datastores', 'get'): {'responses': {
            '200': '{datastores: [{storage, listed (Proxmox VE has a directory storage of that id on /mnt/pve/<id>), '
                   'disabled}], plugin_storages: [ids of the upstream plugin type cetrafs], experimental}',
            '400': 'Not a Proxmox VE cluster',
            '403': _DENIED_403,
            '404': _GONE_404,
            '502': 'Proxmox VE did not list the storages (error_code cetrafs_pve_unreadable)',
            '503': _OFFLINE_503 + ', or the datastores PegaProx keeps could not be read (error_code '
                                  'cetrafs_rows_unreadable)',
        }},
        (f'{BASE}/guests', 'get'): {'responses': {
            '200': '{datastores: [{storage, read (false: a content list or a config could not be read), guests: '
                   '[{vmid, name, node, type (qemu or lxc), status, disks: [{key, aio (io_uring, native, threads, or '
                   'null when not set)}], threads}]}], truncated (more than 400 guests), experimental}: only the '
                   'guests the caller may see; a container has no aio and disks []',
            '400': 'Not a Proxmox VE cluster',
            '403': _DENIED_403,
            '404': _GONE_404,
            '409': 'Another guest read of this cluster runs (error_code cetrafs_read_busy)',
            '502': 'Proxmox VE did not list the storages, the nodes or the guests (error_code cetrafs_pve_unreadable)',
            '503': _OFFLINE_503 + ', or the datastores PegaProx keeps could not be read (error_code '
                                  'cetrafs_rows_unreadable)',
        }},
        (f'{BASE}/datastores/{{storage_id}}/restart', 'post'): {
            'requestBody': _json({
                'experimental_ack': _ACK,
                'node': {'type': 'string', 'description': 'the node whose mount of the datastore cetrafs stopped, '
                                                          'or whose unit failed'},
            }, required=('experimental_ack', 'node')),
            'responses': {
                '200': '{success, storage, node, result: mounted}',
                '400': 'A storage id or node name the route does not take, a node the cluster does not list '
                       '(error_code cetrafs_bad_request), or not a Proxmox VE cluster',
                '403': _DENIED_403,
                '404': 'Cluster not found, or PegaProx keeps no datastore of that id, or the node has no conf of it '
                       '(error_code cetrafs_not_a_datastore)',
                '409': _ACK_409 + '; cetrafs_node_offline, cetrafs_node_unreachable (the node could not be read), '
                                  'cetrafs_not_stopped (the mount runs, its unit is starting, or its info hangs), '
                                  'cetrafs_in_use_on_node (guests [{vmid, name}] with a disk on it run on that '
                                  'node), cetrafs_guests_unread (whether one does could not be read) or '
                                  'cetrafs_datastore_busy (another change runs, or steps of an earlier one are not '
                                  'back on the nodes it names)',
                '500': 'The restart broke off (error_code cetrafs_restart_failed)',
                '502': 'Proxmox VE did not list the nodes, or a step failed: {success false, error_code '
                       'cetrafs_restart_failed, step (stop or start), error, holders (what keeps a mount busy)}',
                '503': _OFFLINE_503 + ', or the datastores PegaProx keeps could not be read (error_code '
                                      'cetrafs_rows_unreadable)',
            },
        },
        # MK Dec 2026 - the guided add: the LUNs the nodes see, and the format of an empty one
        (f'{BASE}/luns', 'get'): {
            'query': [{'name': 'nodes', 'required': False, 'schema': {'type': 'string'},
                       'description': 'the nodes to read, separated by commas; left out: every online node'}],
            'responses': {
                '200': '{nodes: {node: {readable, error}}, luns: [{wwid, size (bytes), vendor, model, path (the stable '
                       'path PegaProx picks: /dev/disk/by-id/dm-uuid-mpath-<wwid> for a multipath map, else the wwn or '
                       'scsi link, the same on every node), multipath, seen_on, state (cetrafs: a volume no datastore '
                       'of PegaProx uses, ready to add; empty: no signature on any node, it can be formatted; blocked), '
                       'uuid, label, max_writers (one 1 GiB block group per writing node, 64 at most), reasons and '
                       'warnings: [{code, node, text}]}], truncated (a node\'s list or the answer was cut), '
                       'experimental}; sorted cetrafs, empty, blocked, the largest first. Reasons: '
                       + ', '.join(cetrafs.LUN_REASONS) + '. Warnings: ' + ', '.join(cetrafs.LUN_WARNINGS),
                '400': 'A node list the route does not take or a node the cluster does not list (error_code '
                       'cetrafs_bad_request), or not a Proxmox VE cluster',
                '403': _DENIED_403,
                '404': _GONE_404,
                '409': 'Proxmox VE lists no node as online (error_code cetrafs_no_node), or another LUN read of this '
                       'cluster runs (cetrafs_read_busy)',
                '502': _NODES_502 + ', or the storages (error_code cetrafs_pve_unreadable)',
                '503': _OFFLINE_503 + ', or the datastores PegaProx keeps or the OCFS2 domains could not be read '
                                      '(error_code cetrafs_rows_unreadable)',
            },
        },
        (f'{BASE}/luns/{{wwid}}/format', 'post'): {
            'requestBody': _json({
                'experimental_ack': _ACK,
                'nodes': {'type': 'array', 'items': {'type': 'string'}, 'minItems': 1,
                          'description': 'the nodes the LUN was picked for, all online; each is read again, and the '
                                         'LUN has to read empty on every one'},
                'label': {'type': 'string', 'pattern': '^[A-Za-z0-9_.-]{1,32}$',
                          'description': 'the label of the new volume (mkfs.cetra -L); left out: none'},
                'confirm': {'type': 'string', 'description': 'the WWID of the LUN, typed exactly as the list shows it'},
            }, required=('experimental_ack', 'nodes', 'confirm')),
            'responses': {
                '200': '{success, wwid, path, uuid (the new volume), node (where mkfs.cetra ran), max_writers (how '
                       'many nodes can write to it: the -M it was made with, or fewer when the dry run counts fewer '
                       'Block Groups or, without a count, the size of the LUN holds fewer; 64 at most), '
                       'zone_groups, block_groups (as the dry run counts them), log, warnings (a node whose udev names '
                       'the volume on another device)}',
                '400': 'A WWID, node list, label or confirm the route does not take, or a node the cluster does not '
                       'list (error_code cetrafs_bad_request), or not a Proxmox VE cluster',
                '403': _DENIED_403,
                '404': _GONE_404,
                '409': _ACK_409 + '; cetrafs_node_offline; cetrafs_lun_unseen, cetrafs_lun_in_use, '
                                  'cetrafs_lun_not_empty, cetrafs_lun_unread, cetrafs_lun_unfit or '
                                  'cetrafs_lun_changed (with reasons [{code, node, text}]: '
                                  'the LUN does not read empty on every picked node now, nothing formatted); or '
                                  'cetrafs_datastore_busy (another change runs, or steps of an earlier one are not '
                                  'back on the nodes it names)',
                '500': 'The format broke off, or its script could not be built (error_code cetrafs_format_failed)',
                '502': 'Proxmox VE did not list the nodes or the storages (cetrafs_pve_unreadable), or a step failed: '
                       '{success false, error_code cetrafs_format_failed, step (check, dry, mkfs or read), formatted '
                       '(true, false, or null when mkfs.cetra may have written), error, log (30 lines at most)}',
                '503': _OFFLINE_503 + ', or the datastores PegaProx keeps could not be read (error_code '
                                      'cetrafs_rows_unreadable)',
            },
        },
        (STORAGE_CREATE, 'post'): {'responses': {
            '400': 'Bad request: no type, a storage ID Proxmox VE does not take, a field the storage type needs '
                   'is missing; for type cetrafs always (error_code cetrafs_use_datastores): PegaProx adds cetrafs '
                   'as a directory storage through POST /api/clusters/{cluster_id}/storage/cetrafs/datastores',
            '409': 'A cetrafs add of that id runs (code cetrafs_datastore_busy)',
        }},
        (STORAGE_CREATE + '/{storage_id}', 'put'): {'responses': {
            '409': 'The storage is a cetrafs datastore PegaProx added and the change touches what its mounts '
                   'depend on: nodes, path, is_mountpoint, shared or the directory options (code '
                   'CETRAFS_DATASTORE, with fields); disable, content and other options may change. Code '
                   'cetrafs_datastore_busy while a cetrafs add or remove of the cluster runs, or a node step of '
                   'one is not back',
            '503': 'Whether the storage is a cetrafs datastore could not be read; nothing was changed',
        }},
    }
