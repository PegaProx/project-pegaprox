"""The frame of Incus phase 4a, before its parts are built: the mixins of the transfer (a
guest out of and into Incus for a move across hypervisors) and of the move to another Incus
cluster are bases of IncusManager, in front of IncusCore; the modules of the tarball and of
the three move directions hold functions, none of them a base; and the volume move goes on
the blueprint of the storage pools, whose routes all live under /api/clusters/<cluster_id>,
where the route gate walks them. That no two bases define the same name is pinned for all
of them by tests/test_incus_phase2_skeleton.py.

MK Dec 2026 (#542)
"""
import importlib
import inspect

from pegaprox.core.incus import IncusCore, IncusManager

PHASE4A_MIXINS = (
    ('pegaprox.core.incus_transfer', 'IncusTransferMixin'),
    ('pegaprox.core.incus_remote', 'IncusRemoteMixin'),
)
# functions only: what core/xhm.py and api/xhm.py call for the directions with an Incus side
PHASE4A_MODULES = (
    'pegaprox.core.incus_tarball',
    'pegaprox.core.xhm_incus_vm',
    'pegaprox.core.xhm_incus_ct',
    'pegaprox.core.xhm_incus_remote',
)

GATED = '/api/clusters/<cluster_id>/'


def test_every_phase4a_mixin_is_a_base_of_the_manager_in_front_of_the_core():
    bases = IncusManager.__bases__
    core = bases.index(IncusCore)
    for module, name in PHASE4A_MIXINS:
        cls = getattr(importlib.import_module(module), name)
        assert cls in bases, name
        assert bases.index(cls) < core, f'{name} behind IncusCore: the core would hide what it defines'


def _bases_in(module):
    """The classes of `module` that are bases of IncusManager."""
    return [name for name, obj in vars(module).items()
            if inspect.isclass(obj) and obj.__module__ == module.__name__ and obj in IncusManager.__bases__]


def test_the_function_modules_of_phase4a_are_there_and_none_is_mixed_into_the_manager():
    for name in PHASE4A_MODULES:
        module = importlib.import_module(name)
        assert (module.__doc__ or '').strip(), name
        assert _bases_in(module) == [], name

    # counterproof: the module of a mixin is seen as one
    assert _bases_in(importlib.import_module('pegaprox.core.incus_transfer')) == ['IncusTransferMixin']


class _Rule:
    def __init__(self, rule, endpoint):
        self.rule, self.endpoint = rule, endpoint


def _outside_the_gate(rules, blueprint):
    """The paths of `blueprint` the route gate never sees: it walks the cluster routes only."""
    return sorted(r.rule for r in rules
                  if r.endpoint.startswith(blueprint + '.') and not r.rule.startswith(GATED))


def test_no_route_of_the_storage_pool_blueprint_escapes_the_gate(api):
    from pegaprox.api import incus_infra_api
    assert api.app.blueprints.get('incus_infra') is incus_infra_api.bp
    # the volume move goes here: outside /api/clusters/<cluster_id> it would answer on an
    # Incus cluster without being listed in core/incus_routes.py, and on any other too
    assert _outside_the_gate(api.app.url_map.iter_rules(), 'incus_infra') == []

    # counterproof: a route planted outside is seen, the same under the gate and one of
    # another blueprint are not
    planted = [_Rule('/api/incus/storage-pools/<pool>/volumes/<name>/move', 'incus_infra.move_volume'),
               _Rule(GATED + 'incus/storage-pools/<pool>/volumes/<name>/move', 'incus_infra.move_volume'),
               _Rule('/api/xhm/plan', 'xhm.xhm_plan')]
    assert _outside_the_gate(planted, 'incus_infra') == ['/api/incus/storage-pools/<pool>/volumes/<name>/move']
