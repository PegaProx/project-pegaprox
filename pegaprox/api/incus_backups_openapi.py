# -*- coding: utf-8 -*-
"""What docs/openapi.json says about the export and the import of Incus backups beyond the
route table - MK Dec 2026 (#542, phase 3a)

The generator (cli/gen_openapi.py) derives paths, permissions, summary and description from
the app, and a body it does not know it takes for JSON. The import takes the tarball as the
raw body and the export answers one; the query of the import and the answers of both live
here, and the generator puts them on the operations it derives. See
pegaprox/api/ocfs2_openapi.py for what a part may hold, and run

  python -m pegaprox.cli.gen_openapi -o docs/openapi.json

after a change here.
"""

EXPORT = '/api/clusters/{cluster_id}/incus/vms/{vmid}/backups/{name}/export'
IMPORT = '/api/clusters/{cluster_id}/incus/backups/upload'

_NOT_INCUS = 'ONLY_ON_INCUS: the cluster is no Incus cluster'
_ADMIN = 'Not an admin: the tarball is the whole guest'


def _q(name, text, required=False):
    return {'name': name, 'required': required, 'schema': {'type': 'string'}, 'description': text}


def parts():
    """{(openapi path, method): part} of every route described here."""
    return {
        (EXPORT, 'get'): {'responses': {
            '200': 'The tarball as application/octet-stream with its Content-Length and '
                   'Content-Disposition attachment; a download that stops coming from Incus ends short of it',
            '400': _NOT_INCUS,
            '403': _ADMIN,
            '404': 'No such guest or backup',
            '409': 'INCUS_EXPORT_RUNNING: an export of this user runs already; HA_STANDBY: a standby '
                   'that serves no users',
            '429': 'INCUS_EXPORTS_BUSY: PEGAPROX_INCUS_EXPORTS_MAX exports run already',
        }},
        (IMPORT, 'post'): {
            'query': [
                _q('name', 'the name of the new guest', required=True),
                _q('node', 'the member the guest is made on: Incus makes an import on the member that '
                           'gets the tarball, and PegaProx sends it to that member'),
                _q('project', 'the project, default when not given'),
                _q('storage', "the pool; the one of the root disk of the project's default profile when not "
                              'given'),
            ],
            'requestBody': {'required': True, 'content': {'application/octet-stream': {
                'schema': {'type': 'string', 'format': 'binary',
                           'description': 'the tarball as it is, with its Content-Length'}}}},
            'responses': {
                '200': 'Started: {success, task, name, project, node, pool, message, warnings}',
                '400': 'A name, project, member or pool that is no such thing; ' + _NOT_INCUS,
                '403': _ADMIN,
                '409': 'INCUS_IMPORT_RUNNING (one import per cluster), INCUS_NAME_TAKEN or '
                       'INCUS_MEMBER_EVACUATED, before the body is read',
                '411': 'No Content-Length (a chunked body too)',
                '413': 'INCUS_IMPORT_TOO_LARGE: past PEGAPROX_INCUS_BACKUP_MAX_GB',
                '415': 'Not application/octet-stream',
                '503': 'INCUS_UNREAD: the members or projects were not read',
                '504': 'INCUS_IMPORT_UNKNOWN: the answer was lost and nothing tells whether the guest was made',
                '507': 'INCUS_NO_SPACE: less than twice the size free on the pool',
            },
        },
    }
