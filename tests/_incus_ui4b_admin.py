"""The fake server of the phase 4b administration views of an Incus cluster (#542): the profiles of a project,
the projects and their limits, the rotation of PegaProx's client certificate, and the parity views of dashboard.js
and cloud.js on the routes of the 4b gate; on top of the phase 3b fake of tests/_incus_ui3b.py (which refuses every
other route of the Incus cluster i1 as the gate does, and keeps the writes in .writes).

Shapes and codes as the routes of phase 4b answer them (api/incus_profiles_api.py, api/incus_projects_api.py,
api/incus_cluster_api.py):
- GET .../incus/profiles?project=P {project, profiles_project, shared, may_edit, profiles: [{name, description,
  config, devices, used_by, used_by_names, vmids}]}; a project whose features.profiles is not true uses the profiles
  of default. GET .../incus/profiles/<n>?project=P the row with project, profiles_project, shared and etag.
- A profile write needs confirm_used while the profile has users or the write lands in another project (409
  INCUS_PROFILE_CONFIRM {confirm: {used_by, lands_in}}, nothing done); a change needs the etag of a read (428
  INCUS_ETAG_REQUIRED, 409 INCUS_CHANGED when it is old) and is a diff {config, delete, devices, delete_devices};
  answers {success, name, project, action, etag, used_by, applied_to_all, warnings, message}.
- GET .../incus/projects/<p> {name, description, config, features, limits, restricted, used_by, empty, grants,
  etag}; create {name, description} with the preset; rename and delete only while empty and no grant names it;
  PUT .../limits {etag, limits, confirm_restricted}: a restricted key without the confirm is 409
  INCUS_LIMIT_CONFIRM, a key `missing` names is 409 INCUS_PROJECT_LIMIT with the guests that lack it.
- POST .../incus/identity/rotate {confirm: the cluster's name}.

PEGAPROX_B7A_BUNDLE names a bundle built from another tree (a counterproof) to serve instead of web/index.html.

lose: [(method, regex on the path below the cluster)]: the write is done and its answer never comes (the request
is aborted after the change), as a reply lost on the way. answers (of tests/_incus_ui2.py) answers a route of
these views as given, before anything is done.

The UI flags of phase 4b are in web/src/constants.js INCUS_FEATURES; one a build does not have yet is added by
the page this server serves has them added in front of incusCan; drop= takes flags out of it, so a test sees the
page of a gate without them. The words of the new keys come from web/src/translations.js once they are merged
there; until then the page shows the key itself, and say3a() gives what the page shows either way. LW Dec 2026
"""
import copy
import hashlib
import json
import os
import re

import pytest

from _incus_ui3b import Phase3bServer
from test_ha_ui import BASE, _App, _read

_SEG = r'[^/]+'
CID = 'i1'
MASK = '***'

# the flags of the 4b views of dashboard.js, cloud.js and incus_admin.js, with their endpoints (sheet, section 6)
FLAGS = {
    'profiles': ['incus_profiles.list_profiles', 'incus_profiles.get_profile', 'incus_profiles.create_profile',
                 'incus_profiles.update_profile', 'incus_profiles.rename_profile', 'incus_profiles.delete_profile'],
    'projectAdmin': ['incus_projects.get_project', 'incus_projects.create_project', 'incus_projects.update_project',
                     'incus_projects.rename_project', 'incus_projects.delete_project', 'incus_projects.set_project_limits'],
    'identity': ['incus_cluster.rotate_identity'],
    'repin': ['clusters.repin_cluster_host_keys'],
    'costs': ['costs.cluster_summary', 'costs.per_vm'],
    'topology': ['topology.topology'],
    'reportSummary': ['reports.get_cluster_report_summary'],
    'cveScan': ['reports.scan_all_nodes_cves', 'reports.scan_single_node_cves'],
    'drift': ['drift.drift_status', 'drift.list_events', 'drift.manual_scan', 'drift.reset_baseline', 'drift.get_policy',
              'drift.set_policy'],
    'compliance': ['reports.check_hardening'],
}
PARITY = ('repin', 'costs', 'topology', 'reportSummary', 'cveScan', 'drift', 'compliance')
_PAGES = {}


def page_with_flags(drop=()):
    """web/index.html with the flags of phase 4b in INCUS_FEATURES, less those of drop"""
    key = tuple(sorted(drop))
    if key not in _PAGES:
        # PEGAPROX_B7A_BUNDLE: a bundle built from another tree (a counterproof) instead of web/index.html
        path = os.environ.get('PEGAPROX_B7A_BUNDLE')
        if path:
            with open(path, encoding='utf-8') as fh:
                html = fh.read()
        else:
            html = _read('web', 'index.html')
        m = re.search(r'const incusCan\s*=', html)
        assert m, 'the bundle has no incusCan'
        add = {k: v for k, v in FLAGS.items() if k not in drop}
        patch = (f'Object.assign(INCUS_FEATURES,{json.dumps(add)});'
                 f'{json.dumps(list(key))}.forEach(k=>{{delete INCUS_FEATURES[k];}});')
        _PAGES[key] = html[:m.start()] + patch + html[m.start():]
    return _PAGES[key]


def etag(p):
    """The ETag Incus gives a profile: of [config, description, devices]"""
    return hashlib.sha256(json.dumps([p['config'], p['description'], p['devices']], sort_keys=True).encode()).hexdigest()


def pj_etag(p):
    return hashlib.sha256(json.dumps([p['description'], p['config']], sort_keys=True).encode()).hexdigest()


# the profiles by the project they live in: tenant-a has no profiles of its own and uses those of default
PROFILES = {
    'default': {
        'default': {'description': 'Default Incus profile', 'config': {'limits.memory': '2GiB', 'user.secret': MASK},
                    'devices': {'root': {'type': 'disk', 'pool': 'local', 'path': '/'},
                                'eth0': {'type': 'nic', 'network': 'incusbr0', 'name': 'eth0'}},
                    'used_by': ['default/web1', 'default/vm1', 'default/alp1', 'default/cold1', 'tenant-a/web1']},
        'web': {'description': 'web tier', 'config': {'limits.cpu': '2', 'boot.autostart': 'true'},
                'devices': {'data': {'type': 'disk', 'pool': 'local', 'source': MASK, 'path': '/srv'}},
                'used_by': ['default/web1', 'tenant-a/web1']},
        'spare': {'description': '', 'config': {'limits.cpu': '1'}, 'devices': {}, 'used_by': []},
    },
    'lab': {
        'default': {'description': 'Default Incus profile', 'config': {}, 'devices': {}, 'used_by': []},
        'quiet': {'description': '', 'config': {'limits.cpu': '1'}, 'devices': {}, 'used_by': []},
    },
}
VMIDS = {'default/web1': 100, 'tenant-a/web1': 101, 'default/vm1': 102, 'default/alp1': 103, 'default/cold1': 104}
PRESET = {'features.images': 'false', 'features.profiles': 'false', 'features.storage.volumes': 'true',
          'features.storage.buckets': 'true', 'features.networks': 'false'}
PROJECTS = {
    'default': {'description': 'Default Incus project',
                'config': {'features.images': 'true', 'features.profiles': 'true', 'features.storage.volumes': 'true',
                           'features.storage.buckets': 'true', 'features.networks': 'true'},
                'used_by': 9, 'grants': 0},
    'lab': {'description': 'Lab', 'config': dict(PRESET, **{'features.profiles': 'true', 'limits.cpu': '8'}),
            'used_by': 0, 'grants': 0},
    'tenant-a': {'description': 'Tenant A', 'config': dict(PRESET, **{'limits.instances': '2', 'limits.memory': '4GiB',
                                                                      'user.contact': 'ops@example.org'}),
                 'used_by': 2, 'grants': 1},
}
ROTATED = {'success': True, 'fingerprint': 'ab' * 32, 'old_fingerprint': 'cd' * 32, 'method': 'add', 'old_removed': True,
           'not_after': '2036-12-24T00:00:00Z', 'connected': True, 'message': 'PegaProx signs in with a new certificate',
           'warnings': []}
CHECK = {'cluster_id': CID, 'cluster_type': 'incus', 'connected': True, 'checked_at': '2026-12-26T10:00:00+00:00',
         'duration_ms': 900, 'summary': {'ok': 1, 'warn': 0, 'fail': 0, 'skip': 0},
         'items': [{'id': 'identity', 'kind': 'identity', 'status': 'ok', 'hint': None, 'name': 'pegaprox-lab',
                    'fingerprint': 'cd' * 8, 'restricted': False, 'projects': [], 'expires': '2027-06-10T00:00:00+00:00'}]}

# the parity views: what their routes answer on the Incus cluster (the PVE shapes)
RATES = {'cluster_id': CID, 'cpu_per_core_h': 0.01, 'mem_per_gb_h': 0.003, 'storage_per_gb_month': 0.1, 'currency': 'EUR',
         'notes': ''}
COST_SUMMARY = {'enough_data': True, 'cluster_id': CID, 'days': 30, 'snapshots_count': 720, 'rates': RATES,
                'total_window': 3.5, 'monthly_total': 3.5, 'monthly_breakdown': {'cpu': 1.0, 'memory': 1.5, 'storage': 1.0},
                'by_node': {'incus-1': 2.0, 'incus-2': 1.5}, 'top_spenders': [], 'vm_count': 2,
                'computed_at': '2026-12-26T10:00:00+00:00', 'refreshing': False}
COST_ROWS = {'enough_data': True, 'cluster_id': CID, 'days': 30, 'rates': RATES, 'rows': [],
             'computed_at': '2026-12-26T10:00:00+00:00', 'refreshing': False}
TOPOLOGY = {'cluster': {'id': CID, 'name': 'Lab'},
            'nodes': [{'id': 'cluster:i1', 'kind': 'cluster', 'label': 'Lab'},
                      {'id': 'node:incus-1', 'kind': 'node', 'label': 'incus-1', 'parent_id': 'cluster:i1',
                       'meta': {'cpu_pct': 5.0, 'maxcpu': 4, 'mem_pct': 30.0, 'status': 'online'}},
                      {'id': 'br:incus-1:incusbr0', 'kind': 'bridge', 'label': 'incusbr0', 'parent_id': 'node:incus-1',
                       'meta': {'address': '10.61.0.1/24', 'type': 'bridge', 'managed': True, 'nat': True}},
                      {'id': 'ct:100', 'kind': 'ct', 'label': 'web1', 'parent_id': 'node:incus-1',
                       'meta': {'vmid': 100, 'status': 'running', 'tags': ''}}],
            'links': [{'source': 'cluster:i1', 'target': 'node:incus-1', 'kind': 'tree'},
                      {'source': 'node:incus-1', 'target': 'br:incus-1:incusbr0', 'kind': 'has-iface'},
                      {'source': 'ct:100', 'target': 'br:incus-1:incusbr0', 'kind': 'attached'}],
            'counts': {'nodes': 1, 'bridges': 1, 'vms': 0, 'cts': 1, 'networks': 1}}
DRIFT_KINDS = ['incus_instance', 'incus_profile', 'incus_project', 'incus_network', 'incus_storage_pool']
DRIFT_STATUS = {'cluster_id': CID, 'open_total': 0, 'baselines': 12, 'last_event_at': None, 'by_kind': {},
                'by_severity': {'critical': 0, 'warning': 0, 'info': 0},
                'by_category': {'deviation': 0, 'policy_violation': 0, 'incident': 0}, 'planned': 0,
                'kinds': {k: 'checked' for k in DRIFT_KINDS}, 'coverage': {}, 'last_scan_at': '2026-12-26T09:00:00'}
REPORT_SUMMARY = {'cluster_id': CID, 'period': 'day', 'timestamps': [], 'nodes': {}, 'summary': {}}
# the CVE scan of the members: incus-1 with debsecan and a CVE, incus-2 without debsecan, incus-3 offline
CVE = {'cluster_id': CID, 'cluster_name': 'Lab', 'scanned_at': '2026-12-26T10:00:00+00:00',
       'nodes': [{'node': 'incus-1', 'timestamp': '2026-12-26T09:59:00+00:00', 'os': 'Debian GNU/Linux 13 (trixie)',
                  'kernel': '6.12.57', 'pve_version': '', 'incus_version': '7.0.2', 'reboot_required': False,
                  'debsecan_available': True, 'suite': 'trixie', 'cve_mode': 'fixed', 'cve_total': 1, 'cve_truncated': False,
                  'cves': [{'cve': 'CVE-2026-2001', 'package': 'openssl', 'urgency': 'high', 'status': 'fixed', 'fixed': True,
                            'remote': True, 'obsolete': False, 'first_seen': '2026-12-20T08:00:00', 'fix_type': 'apt'}],
                  'packages': [], 'cve_count': 1, 'security_count': 0, 'total_count': 0},
                 {'node': 'incus-2', 'timestamp': '2026-12-26T09:59:00+00:00', 'os': 'Debian GNU/Linux 13 (trixie)',
                  'kernel': '6.12.57', 'pve_version': '', 'incus_version': '7.0.2', 'reboot_required': False,
                  'debsecan_available': False, 'suite': '', 'cve_mode': '', 'cve_total': 0, 'cve_truncated': False,
                  'cves': [], 'packages': [], 'cve_count': 0, 'security_count': 0, 'total_count': 0},
                 {'node': 'incus-3', 'error': 'Node offline'}],
       'summary': {'nodes_scanned': 3, 'nodes_ok': 1, 'total_cves': 1, 'total_security': 0, 'total_updates': 0,
                   'debsecan_available': True}}
# the routes of the parity views this fake answers, by the flag they stand for
PARITY_ROUTES = {('GET', '/costs/summary'): ('costs', COST_SUMMARY), ('GET', '/costs/per-vm'): ('costs', COST_ROWS),
                 ('GET', '/topology'): ('topology', TOPOLOGY), ('GET', '/reports/summary'): ('reportSummary', REPORT_SUMMARY),
                 ('POST', '/reports/cve-scan'): ('cveScan', CVE), ('GET', '/drift/status'): ('drift', DRIFT_STATUS),
                 ('GET', '/drift/events'): ('drift', {'events': [], 'total': 0}),
                 ('GET', '/drift/policy'): ('drift', {'checks': [], 'last_scan_at': None, 'kinds': DRIFT_KINDS})}


def _pool_rows(projects):
    return [{'poolid': n, 'comment': p['description'], 'members': [], 'member_count': p['used_by'], 'vms': p['used_by'],
             'storage': 0} for n, p in sorted(projects.items())]


class AdminServer(Phase3bServer):
    """Phase3bServer with the routes of the 4b administration views.

    profiles / projects: the state above (deep copies). drop: flags the page goes without; a route of a dropped flag is
    refused as the gate refuses it. lose: writes whose answer is lost. partly: the Incus text of a profile change some
    guest did not take (applied_to_all false). missing: {limit key: [{name, key}]} the guests a limit write is refused
    for, missing_cut how many more it left out. rotate: (status, body) of the rotation."""

    def __init__(self, profiles=None, projects=None, drop=(), lose=(), partly='', missing=None, missing_cut=0, rotate=None,
                 **kw):
        super().__init__(**kw)
        self.profiles = copy.deepcopy(PROFILES if profiles is None else profiles)
        self.projects = copy.deepcopy(PROJECTS if projects is None else projects)
        self.pools = _pool_rows(self.projects)
        self.drop = tuple(drop)
        self.lose = list(lose)
        self.partly = partly
        self.missing = dict(missing or {})
        self.missing_cut = missing_cut
        self.rotate = rotate
        self.extra.setdefault(('GET', '/api/cost/rates/i1'), (200, RATES))

    # -- profiles --------------------------------------------------------------------------

    def _eff(self, project):
        cfg = (self.projects.get(project) or {}).get('config', {})
        return project if project == 'default' or cfg.get('features.profiles') == 'true' else 'default'

    def _prf_row(self, name, p):
        return {'name': name, 'description': p['description'], 'config': dict(p['config']),
                'devices': copy.deepcopy(p['devices']), 'used_by': len(p['used_by']), 'used_by_names': list(p['used_by']),
                'vmids': [VMIDS[u] for u in p['used_by'] if u in VMIDS]}

    def _prf_ask(self, p, asked, eff, confirmed):
        used = len(p['used_by']) if p else 0
        if (used or eff != asked) and not confirmed:
            return 409, {'error': 'This write needs the confirm of what it changes', 'code': 'INCUS_PROFILE_CONFIRM',
                         'confirm': {'used_by': used, 'lands_in': eff}}
        return None

    def _done(self, name, eff, action, p, msg):
        out = {'success': True, 'name': name, 'project': eff, 'action': action, 'etag': etag(p) if p else None,
               'used_by': len(p['used_by']) if p else 0, 'applied_to_all': True, 'warnings': [], 'message': msg}
        if self.partly and action == 'updated':
            out.update(applied_to_all=False, warnings=[self.partly])
        return out

    def _profiles(self, method, sub, query, body):
        if method == 'GET' and sub == '/incus/profiles':
            asked = query.get('project', 'default')
            if asked not in self.projects:
                return 404, {'error': f'This cluster has no project {asked}', 'code': 'INCUS_NO_PROJECT'}
            eff = self._eff(asked)
            rows = [self._prf_row(n, p) for n, p in sorted(self.profiles.get(eff, {}).items())]
            return 200, {'project': asked, 'profiles_project': eff, 'shared': eff != asked, 'may_edit': bool(self.admin),
                         'profiles': rows}
        if method == 'POST' and sub == '/incus/profiles':
            asked = body.get('project') or 'default'
            eff = self._eff(asked)
            name = body.get('name') or ''
            if name in self.profiles.setdefault(eff, {}):
                return 409, {'error': f'Profile {name} exists already', 'code': 'INCUS_PROFILE_EXISTS'}
            ask = self._prf_ask(None, asked, eff, body.get('confirm_used'))
            if ask:
                return ask
            p = {'description': body.get('description') or '', 'config': dict(body.get('config') or {}),
                 'devices': copy.deepcopy(body.get('devices') or {}), 'used_by': []}
            self.profiles[eff][name] = p
            return 201, self._done(name, eff, 'created', p, f'Profile {name} created in project {eff}')
        m = re.fullmatch(rf'/incus/profiles/({_SEG})(/rename)?', sub)
        if not m:
            return None
        name = m.group(1)
        asked = (body.get('project') if method in ('PUT', 'POST') else query.get('project')) or 'default'
        eff = self._eff(asked)
        p = self.profiles.get(eff, {}).get(name)
        if method == 'GET' and not m.group(2):
            if p is None:
                return 404, {'error': f'Profile {name} not found', 'code': 'INCUS_NO_PROFILE'}
            return 200, dict(self._prf_row(name, p), project=asked, profiles_project=eff, shared=eff != asked, etag=etag(p))
        if method in ('POST', 'DELETE') and name == 'default':
            return 403, {'error': 'The default profile is never renamed or deleted', 'code': 'INCUS_PROFILE_DEFAULT'}
        if p is None:
            return 404, {'error': f'Profile {name} not found', 'code': 'INCUS_NO_PROFILE'}
        if method == 'PUT' and not m.group(2):
            if not body.get('etag'):
                return 428, {'error': 'A change needs the ETag of the profile it was read from', 'code': 'INCUS_ETAG_REQUIRED'}
            if body['etag'] != etag(p):
                return 409, {'error': 'The profile changed since it was read', 'code': 'INCUS_CHANGED'}
            ask = self._prf_ask(p, asked, eff, body.get('confirm_used'))
            if ask:
                return ask
            if MASK in (body.get('config') or {}).values():
                return 400, {'error': 'A masked value cannot be written back', 'code': 'INCUS_BAD_REQUEST'}
            if 'description' in body:
                p['description'] = body['description']
            for k in body.get('delete') or ():
                p['config'].pop(k, None)
            p['config'].update(body.get('config') or {})
            for n in body.get('delete_devices') or ():
                p['devices'].pop(n, None)
            p['devices'].update(copy.deepcopy(body.get('devices') or {}))
            return 200, self._done(name, eff, 'updated', p, f'Profile {name} updated')
        if method == 'POST' and m.group(2):
            to = body.get('new_name') or ''
            if to in self.profiles[eff]:
                return 409, {'error': f'Profile {to} exists already', 'code': 'INCUS_PROFILE_EXISTS'}
            ask = self._prf_ask(p, asked, eff, body.get('confirm_used'))
            if ask:
                return ask
            self.profiles[eff][to] = self.profiles[eff].pop(name)
            return 200, self._done(to, eff, 'renamed', p, f'Profile {name} renamed to {to}')
        if method == 'DELETE' and not m.group(2):
            if p['used_by']:
                return 409, {'error': 'Profile is currently in use', 'code': 'INCUS_PROFILE_IN_USE'}
            ask = self._prf_ask(None, asked, eff, query.get('confirm_used') == '1')
            if ask:
                return ask
            del self.profiles[eff][name]
            return 200, self._done(name, eff, 'deleted', None, f'Profile {name} deleted')
        return None

    # -- projects --------------------------------------------------------------------------

    def _pj_row(self, name):
        p = self.projects[name]
        cfg = {k: (MASK if k.startswith('user.') else v) for k, v in p['config'].items()}
        return {'name': name, 'description': p['description'], 'config': cfg,
                'features': {k: v == 'true' for k, v in p['config'].items() if k.startswith('features.')},
                'limits': {k: v for k, v in p['config'].items() if k.startswith('limits.')},
                'restricted': {k: v for k, v in p['config'].items() if k == 'restricted' or k.startswith('restricted.')},
                'used_by': p['used_by'], 'empty': p['used_by'] == 0, 'grants': p['grants'], 'etag': pj_etag(p)}

    def _projects(self, method, sub, query, body):
        if method == 'POST' and sub == '/incus/projects':
            name = body.get('name') or ''
            if name in self.projects:
                return 409, {'error': f'A project named "{name}" already exists', 'code': 'INCUS_PROJECT_EXISTS'}
            self.projects[name] = {'description': body.get('description') or '', 'config': dict(PRESET), 'used_by': 0,
                                   'grants': 0}
            self.pools = _pool_rows(self.projects)
            return 201, dict(self._pj_row(name), success=True, project=name, action='created', message=f'Project {name} created')
        m = re.fullmatch(rf'/incus/projects/({_SEG})(/rename|/limits)?', sub)
        if not m or (method == 'GET' and m.group(2)):
            return None
        name, what = m.group(1), m.group(2) or ''
        if name not in self.projects:
            return 404, {'error': f'This cluster has no project {name}', 'code': 'INCUS_NO_PROJECT'}
        p = self.projects[name]
        if method == 'GET':
            return 200, self._pj_row(name)
        if method == 'PUT' and what in ('', '/limits'):
            if not body.get('etag'):
                return 428, {'error': 'A change needs the ETag', 'code': 'INCUS_ETAG_REQUIRED'}
            if body['etag'] != pj_etag(p):
                return 409, {'error': 'The project changed since it was read', 'code': 'INCUS_CHANGED'}
        if method == 'PUT' and not what:
            if body.get('features') and name == 'default':
                return 403, {'error': "You can't change the features of the default project", 'code': 'INCUS_PROJECT_DEFAULT'}
            if 'description' in body:
                p['description'] = body['description']
            for k, v in (body.get('features') or {}).items():
                p['config'][k] = 'true' if v else 'false'
            self.pools = _pool_rows(self.projects)
            return 200, {'success': True, 'project': name, 'action': 'updated', 'etag': pj_etag(p),
                         'message': f'Project {name} updated'}
        if method == 'PUT' and what == '/limits':
            lim = body.get('limits') or {}
            if any(k == 'restricted' or k.startswith('restricted.') for k in lim) and not body.get('confirm_restricted'):
                return 409, {'error': 'A restricted key needs its confirm', 'code': 'INCUS_LIMIT_CONFIRM'}
            for k in lim:
                if k in self.missing:
                    return 409, {'success': False, 'code': 'INCUS_PROJECT_LIMIT', 'missing': self.missing[k],
                                 'missing_cut': self.missing_cut, 'error': f'Guests of project {name} have no {k}'}
            changed = {}
            for k, v in lim.items():
                changed[k] = [p['config'].get(k), v]
                if v is None:
                    p['config'].pop(k, None)
                else:
                    p['config'][k] = v
            return 200, {'success': True, 'project': name, 'changed': changed, 'etag': pj_etag(p),
                         'message': f'The limits of project {name} changed'}
        if (method, what) in (('POST', '/rename'), ('DELETE', '')):
            if name == 'default':
                return 403, {'error': "The 'default' project cannot be renamed or deleted", 'code': 'INCUS_PROJECT_DEFAULT'}
            if p['used_by']:
                return 409, {'error': 'Only empty projects can be removed.', 'code': 'INCUS_PROJECT_NOT_EMPTY'}
            if p['grants']:
                return 409, {'error': f'{p["grants"]} grants name this project', 'code': 'INCUS_PROJECT_GRANTED',
                             'grants': p['grants']}
            if method == 'DELETE':
                del self.projects[name]
                self.pools = _pool_rows(self.projects)
                return 200, {'success': True, 'project': name, 'deleted': True, 'message': f'Project {name} deleted'}
            to = body.get('new_name') or ''
            if to in self.projects:
                return 409, {'error': f'A project named "{to}" already exists', 'code': 'INCUS_PROJECT_EXISTS'}
            self.projects[to] = self.projects.pop(name)
            self.pools = _pool_rows(self.projects)
            return 200, {'success': True, 'project': to, 'action': 'renamed', 'etag': pj_etag(self.projects[to]),
                         'message': f'Project {name} renamed to {to}'}
        return None

    # -- the rest ----------------------------------------------------------------------------

    def _rotate(self, method, sub, query, body):
        if method == 'POST' and sub == '/incus/identity/rotate':
            if body.get('confirm') != 'Lab':
                return 400, {'error': 'Type the name of the cluster to confirm', 'code': 'INCUS_CONFIRM_MISMATCH'}
            return self.rotate or (200, dict(ROTATED))
        if method == 'GET' and sub == '/incus/check':
            return 200, CHECK
        if method == 'POST' and sub == '/ssh/repin-host-keys' and 'repin' not in self.drop:
            return 200, {'success': True, 'removed': 3, 'hosts': ['10.0.0.61', '10.0.0.62', '10.0.0.63'], 'skipped': []}
        got = PARITY_ROUTES.get((method, sub))
        if got and got[0] not in self.drop:
            return 200, copy.deepcopy(got[1])
        return None

    def _incus(self, method, sub, body):
        query = self._q()
        m = re.fullmatch(rf'/incus/projects(/{_SEG}(/rename|/limits)?)?', sub)
        if re.fullmatch(rf'/incus/profiles(/{_SEG}(/rename)?)?', sub):
            fn = self._profiles
        elif m and not (method == 'GET' and (not m.group(1) or m.group(2))):
            # the GETs of the list and of the limits are those of phase 3b
            fn = self._projects
        elif self._rotate(method, sub, query, body) is not None:
            fn = self._rotate
        else:
            return super()._incus(method, sub, body)
        self.seen.append((method, sub, query, body))
        if method != 'GET':
            self.writes.append((method, sub, query, body))
        return self._answer(method, sub, None) or fn(method, sub, query, body)

    def handle(self, route):
        req = route.request
        path = re.sub(r'^https?://[^/]+', '', req.url).split('?')[0]
        if req.url.startswith(BASE) and path in ('/', '/index.html'):
            return route.fulfill(status=200, body=page_with_flags(self.drop), headers={'Content-Type': 'text/html; charset=utf-8'})
        m = re.fullmatch(rf'/api/clusters/{CID}(/.*)', path)
        if m and any(meth == req.method and re.search(rx, m.group(1)) for meth, rx in self.lose):
            # the write is done, and its answer is lost on the way
            self.calls.append((req.method, path))
            self.urls.append(req.url)
            body = json.loads(req.post_data) if req.post_data else {}
            self._incus(req.method, m.group(1), body)
            return route.abort('connectionreset')
        return super().handle(route)


@pytest.fixture
def open_app(browser):
    apps = []

    def _open(**kw):
        app = _App(browser, AdminServer(**kw))
        app.page.on('dialog', lambda d: d.accept())
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def writes(app, method, tail):
    """The writes of a method whose path ends with tail: [(path, query, body)]"""
    return [(p, q, b) for m, p, q, b in app.server.writes if m == method and p.endswith(tail)]


def asked(app, method, part):
    """The requests below the Incus cluster with part in their path"""
    return [c for c in app.server.calls if c[0] == method and c[1].startswith(f'/api/clusters/{CID}/') and part in c[1]]


def dialog(page, id_):
    """An IncusDialog by its id, footer included: the frame of Modern and Cloud, the kit's dialog of Corporate
    Redesigned (whose footer is outside the data-incus-dialog part)"""
    return page.locator(f'[data-cr-upd-dialog="incus-{id_}"], [role="dialog"][data-incus-dialog="{id_}"]').first
