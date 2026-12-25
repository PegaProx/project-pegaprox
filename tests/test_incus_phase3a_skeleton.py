"""The frame of Incus phase 3a, before its parts are built: the mixins of the moves,
maintenance, the SSH side of a member and backups are bases of IncusManager, in front of
IncusCore; the blueprint of the backup export and import is registered; and each route it
gets lives under /api/clusters/<cluster_id>, where the route gate walks it. That no two
bases define the same name is pinned for all of them by tests/test_incus_phase2_skeleton.py.

MK Dec 2026 (#542)
"""
import importlib

from pegaprox.core.incus import IncusCore, IncusManager

PHASE3A_MIXINS = (
    ('pegaprox.core.incus_migrate', 'IncusMigrateMixin'),
    ('pegaprox.core.incus_maintenance', 'IncusMaintenanceMixin'),
    ('pegaprox.core.incus_ssh', 'IncusSshMixin'),
    ('pegaprox.core.incus_backups', 'IncusBackupsMixin'),
)

GATED = '/api/clusters/<cluster_id>/'


def test_every_phase3a_mixin_is_a_base_of_the_manager_in_front_of_the_core():
    bases = IncusManager.__bases__
    core = bases.index(IncusCore)
    for module, name in PHASE3A_MIXINS:
        cls = getattr(importlib.import_module(module), name)
        assert cls in bases, name
        assert bases.index(cls) < core, f'{name} behind IncusCore: the core would hide what it defines'


def _outside_the_gate(rules, blueprint):
    """The paths of `blueprint` the route gate never sees: it walks the cluster routes only."""
    return sorted(r.rule for r in rules
                  if r.endpoint.startswith(blueprint + '.') and not r.rule.startswith(GATED))


class _Rule:
    def __init__(self, rule, endpoint):
        self.rule, self.endpoint = rule, endpoint


def test_the_backups_blueprint_is_registered_and_none_of_its_routes_escapes_the_gate(api):
    from pegaprox.api import incus_backups_api
    assert api.app.blueprints.get('incus_backups') is incus_backups_api.bp
    # an export or import outside /api/clusters/<cluster_id> would answer on an Incus
    # cluster without being listed in core/incus_routes.py, and on any other cluster too
    assert _outside_the_gate(api.app.url_map.iter_rules(), 'incus_backups') == []

    # counterproof: a route planted outside is seen, one of another blueprint is not; and on
    # the real map the two settings routes of the catalogue, which are outside on purpose
    planted = [_Rule('/api/incus/backups/upload', 'incus_backups.import_backup'),
               _Rule(GATED + 'incus/backups/upload', 'incus_backups.import_backup'),
               _Rule('/api/incus/image-remotes', 'incus_catalog.get_image_remotes')]
    assert _outside_the_gate(planted, 'incus_backups') == ['/api/incus/backups/upload']
    assert _outside_the_gate(api.app.url_map.iter_rules(), 'incus_catalog') == ['/api/incus/image-remotes'] * 2
