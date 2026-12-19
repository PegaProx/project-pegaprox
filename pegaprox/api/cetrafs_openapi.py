# -*- coding: utf-8 -*-
"""What docs/openapi.json says about the cetrafs routes beyond the route table: the bodies and
the answers - MK Dec 2026

See pegaprox/api/ocfs2_openapi.py for what a part may hold. The storage create of the
datacenter answers 409 for a cetrafs storage without the acknowledgement, so that route gets
its answers here as well. After a change, run

  python -m pegaprox.cli.gen_openapi -o docs/openapi.json
"""

BASE = '/api/clusters/{cluster_id}/storage/cetrafs'
STORAGE_CREATE = '/api/clusters/{cluster_id}/datacenter/storage'

_ACK_409 = ('experimental_ack is not true (error_code cetrafs_experimental_needs_ack): cetrafs is highly '
            'experimental in PegaProx, nothing was done')
_DENIED_403 = 'Insufficient permissions, or the caller does not reach the whole cluster'
_GONE_404 = 'Cluster not found'
_OFFLINE_503 = 'The cluster is not connected'
_ACK = {'type': 'boolean', 'const': True,
        'description': 'true, and only true: the caller knows cetrafs is highly experimental in PegaProx and not '
                       'recommended for production use'}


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
            '200': 'state (ok, unused, unknown, warning or critical), in_use, items, unknown, storages and nodes; '
                   'details false and no kernels, versions, devices or errors without cluster.admin',
            '400': 'Not a Proxmox VE cluster',
            '403': _DENIED_403,
            '404': _GONE_404,
            '409': 'Another cetrafs read of this cluster runs (error_code cetrafs_read_busy)',
            '502': 'Proxmox VE did not list the nodes of the cluster',
            '503': _OFFLINE_503,
        }},
        (f'{BASE}/install', 'post'): {
            'requestBody': _json({
                'experimental_ack': _ACK,
                'nodes': {'type': 'array', 'items': {'type': 'string'}, 'minItems': 1,
                          'description': 'the nodes to install on; left out: every online node'},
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
                '200': '{success, installed, total, results}: per node success, already_installed, version, '
                       'kernel, or error_code and error (kernel-unsupported, key-fingerprint-mismatch, '
                       'headers-missing, dkms-build-failed, ...)',
                '400': 'A value the route does not take, a key without its fingerprint, a node the cluster does '
                       'not list, a URL the guard refuses, or not a Proxmox VE cluster',
                '403': 'Insufficient permissions, the caller does not reach the whole cluster, or another '
                       'repository or key from somebody who is no global admin',
                '404': 'Cluster not found, or no online node to install on',
                '409': _ACK_409 + '; or an install of this cluster runs already (error_code cetrafs_install_busy)',
                '502': 'Proxmox VE did not list the nodes of the cluster',
                '503': _OFFLINE_503,
            },
        },
        (f'{BASE}/caw-probe', 'post'): {
            'requestBody': _json({
                'experimental_ack': _ACK,
                'node': {'type': 'string', 'description': 'the node that runs the check'},
                'device': {'type': 'string',
                           'pattern': '^/dev/(?:disk/by-id/(?:wwn-|scsi-|dm-uuid-mpath-|dm-name-)|mapper/)'
                                      '[A-Za-z0-9][A-Za-z0-9_.:-]*$',
                           'description': 'a stable path of the LUN; never /dev/sdX or /dev/dm-N'},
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
        (STORAGE_CREATE, 'post'): {'responses': {
            '400': 'Bad request: no type, a storage ID Proxmox VE does not take, a field the storage type needs '
                   'is missing; for type cetrafs not exactly one of '
                   'cetrafs-device and base, or a device without a stable path (error_code cetrafs_source)',
            '409': 'type cetrafs without experimental_ack: true (error_code cetrafs_experimental_needs_ack); '
                   'experimental_ack itself never reaches Proxmox VE',
        }},
    }
