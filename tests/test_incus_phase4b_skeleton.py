"""The frame of Incus phase 4b, before its parts are built: the mixins of the profiles, the
warnings of Incus and the hardening checks of a member are bases of IncusManager, in front of
IncusCore; the drift module holds functions, no base; the blueprint of the profiles is
registered and no route it gets lives outside /api/clusters/<cluster_id>, where the route
gate walks it; the refresh step of the warnings runs at the pace of the members and is
skipped while no mixin has it; and the page of the administration is built and shipped. That
no two bases define the same name is pinned for all of them by
tests/test_incus_phase2_skeleton.py.

MK Dec 2026 (#542)
"""
import importlib
import inspect
import json
import os
import re

import pytest

from _incus_fake import IncusFake
from _incus_env import trusted_identity
from pegaprox.core import incus as incus_mod
from pegaprox.core.incus import IncusCore, IncusManager
from pegaprox.models.tasks import PegaProxConfig

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CID = 'inc0p4bsk'

PHASE4B_MIXINS = (
    ('pegaprox.core.incus_profiles', 'IncusProfilesMixin'),
    ('pegaprox.core.incus_warnings', 'IncusWarningsMixin'),
    ('pegaprox.core.incus_hardening', 'IncusHardeningMixin'),
)
# functions only: what api/drift.py calls for an Incus cluster
PHASE4B_MODULES = ('pegaprox.core.incus_drift',)
PHASE4B_SHIPPED = ('pegaprox/core/incus_profiles.py', 'pegaprox/core/incus_warnings.py',
                   'pegaprox/core/incus_hardening.py', 'pegaprox/core/incus_drift.py',
                   'pegaprox/api/incus_profiles_api.py', 'web/src/incus_admin.js')

GATED = '/api/clusters/<cluster_id>/'


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


@pytest.fixture
def fake():
    f = IncusFake().start()
    yield f
    f.stop()


def _mgr(fake, cls=IncusManager):
    config = PegaProxConfig({'name': 'lab', 'host': fake.host, 'api_port': fake.port,
                             'user': 'pegaprox', 'cluster_type': 'incus'})
    return cls(CID, config, identity=trusted_identity(fake))


# -- the bases ---------------------------------------------------------------------------

def _behind_the_core(bases, mixins):
    """The names of `mixins` (module, class) that are no base, or one behind IncusCore."""
    core = bases.index(IncusCore)
    out = []
    for module, name in mixins:
        cls = getattr(importlib.import_module(module), name)
        if cls not in bases or bases.index(cls) > core:
            out.append(name)
    return out


def test_every_phase4b_mixin_is_a_base_of_the_manager_in_front_of_the_core():
    assert _behind_the_core(IncusManager.__bases__, PHASE4B_MIXINS) == []

    # counterproof: one left out, and one put behind the core, are both seen
    from pegaprox.core.incus_warnings import IncusWarningsMixin
    from pegaprox.core.incus_hardening import IncusHardeningMixin
    left_out = tuple(b for b in IncusManager.__bases__ if b is not IncusWarningsMixin)
    behind = tuple(b for b in IncusManager.__bases__ if b is not IncusHardeningMixin) + (IncusHardeningMixin,)
    assert _behind_the_core(left_out, PHASE4B_MIXINS) == ['IncusWarningsMixin']
    assert _behind_the_core(behind, PHASE4B_MIXINS) == ['IncusHardeningMixin']


def _bases_in(module):
    """The classes of `module` that are bases of IncusManager."""
    return [name for name, obj in vars(module).items()
            if inspect.isclass(obj) and obj.__module__ == module.__name__ and obj in IncusManager.__bases__]


def test_the_drift_module_is_there_and_is_no_base_of_the_manager():
    for name in PHASE4B_MODULES:
        module = importlib.import_module(name)
        assert (module.__doc__ or '').strip(), name
        assert _bases_in(module) == [], name

    # counterproof: the module of a mixin is seen as one
    assert _bases_in(importlib.import_module('pegaprox.core.incus_profiles')) == ['IncusProfilesMixin']


# -- the blueprint -----------------------------------------------------------------------

class _Rule:
    def __init__(self, rule, endpoint):
        self.rule, self.endpoint = rule, endpoint


def _outside_the_gate(rules, prefix):
    """The paths of the endpoints starting with `prefix` the route gate never sees: it walks
    the cluster routes only."""
    return sorted(r.rule for r in rules if r.endpoint.startswith(prefix) and not r.rule.startswith(GATED))


def test_the_profiles_blueprint_is_registered_and_none_of_its_routes_escapes_the_gate(api):
    from pegaprox.api import incus_profiles_api
    assert api.app.blueprints.get('incus_profiles') is incus_profiles_api.bp
    # a route outside /api/clusters/<cluster_id> would answer on an Incus cluster without being
    # listed in core/incus_routes.py, and on any other cluster too
    assert _outside_the_gate(api.app.url_map.iter_rules(), 'incus_profiles.') == []

    # counterproof: a route planted outside is seen, the same under the gate and one of another
    # blueprint are not
    planted = [_Rule('/api/incus/profiles/<name>', 'incus_profiles.update_profile'),
               _Rule(GATED + 'incus/profiles/<name>', 'incus_profiles.update_profile'),
               _Rule('/api/incus/projects/<project>', 'incus_projects.update_project')]
    assert _outside_the_gate(planted, 'incus_profiles.') == ['/api/incus/profiles/<name>']


# -- the refresh step of the warnings ----------------------------------------------------

def test_the_warnings_step_runs_at_the_pace_of_the_members_after_their_state():
    steps = dict(IncusManager.REFRESH_STEPS)
    order = [s for s, _every in IncusManager.REFRESH_STEPS]
    assert steps['warnings'] == steps['members'] == 8
    assert order.index('member_state') < order.index('warnings') < order.index('resources')
    # the read path in miniature of tests/test_incus_manager_skeleton.py takes the first three
    assert order[:3] == ['members', 'instances', 'metrics']
    # its part of the cache is there from the start, empty; unread is told by _step_ok
    assert IncusCore._empty_cache()['warnings'] == []


class _Steps(IncusManager):
    """Every refresh step notes its run, none asks the cluster."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.ran = []


for _step, _every in IncusManager.REFRESH_STEPS:
    setattr(_Steps, f'_refresh_{_step}', lambda self, client, _s=_step: self.ran.append(_s))


class _NoWarnings(IncusManager):
    # MK Dec 2026 - until incus_warnings has the step, a manager without it skips it
    _refresh_warnings = None


def test_a_pass_runs_the_warnings_step_a_mixin_has_and_skips_it_without_one(fake, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(incus_mod.time, 'monotonic', lambda: clock[0])
    mgr = _mgr(fake, cls=_Steps)
    assert mgr.connect(), mgr.connection_error
    try:
        assert mgr.refresh_cache(force=True)
        assert mgr.ran.index('member_state') < mgr.ran.index('warnings') < mgr.ran.index('resources')
        mgr.ran.clear()
        clock[0] += 9
        assert mgr.refresh_cache() and 'warnings' in mgr.ran and 'resources' not in mgr.ran
    finally:
        mgr.stop()

    bare = _mgr(fake, cls=_NoWarnings)
    assert bare.connect(), bare.connection_error
    try:
        assert bare.refresh_cache(force=True)
        assert 'warnings' not in bare._step_ok and 'warnings' not in bare._step_errors
        assert 'members' in bare._step_ok, 'the other steps ran'
    finally:
        bare.stop()


# -- the page of the administration ------------------------------------------------------

def _built():
    build = _read('web', 'Dev', 'build.sh')
    start = build.index('SRC_FILES=(')
    return re.findall(r'^    ([a-z_0-9]+\.js)$', build[start:build.index(')', start)], re.M)


def _page_problems(files, shipped):
    """What keeps the page of the administration from being built in its place and shipped."""
    bad = sorted(f'not shipped: {f}' for f in set(PHASE4B_SHIPPED) - set(shipped))
    if 'incus_admin.js' not in files:
        return bad + ['not built']
    at = files.index('incus_admin.js')
    # after what it draws with, before the layouts that mount it, outside the block of the
    # corporate layout (tests/test_corp_redesigned_plumbing.py pins that block)
    if not files.index('ui.js') < at or not files.index('settings_modal.js') < at:
        bad.append('built before what it draws with')
    if not at < files.index('cloud.js') < files.index('dashboard.js'):
        bad.append('built after a layout that mounts it')
    return bad


def test_the_administration_page_is_built_before_the_layouts_that_mount_it_and_shipped():
    files = _built()
    shipped = json.loads(_read('version.json'))['update_files']
    assert _page_problems(files, shipped) == []

    # counterproof: left out of the build, built after the layouts, not shipped
    assert _page_problems([f for f in files if f != 'incus_admin.js'], shipped) == ['not built']
    late = [f for f in files if f != 'incus_admin.js'] + ['incus_admin.js']
    assert _page_problems(late, shipped) == ['built after a layout that mounts it']
    assert _page_problems(files, [f for f in shipped if f != 'web/src/incus_admin.js']) == \
        ['not shipped: web/src/incus_admin.js']
