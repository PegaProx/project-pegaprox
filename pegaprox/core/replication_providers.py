"""Vendor-neutral registry for external replication.

A plugin registers its provider when it loads, the same way an alert handler
registers. Site recovery calls the provider only when a plan's
replication_provider is 'external'. A native plan never reaches this registry,
and nothing in here knows which vendor it is talking to.

On an external plan, core calls:

    get_status(vm_ref) -> {state, rpo_seconds, last_sync}
    readiness_check(plan_ctx, vms) -> [{severity, msg}, ...]
    prepare_failover(plan_ctx, vm_ref, mode)   # planned only
    promote(plan_ctx, vm_ref, mode)            # planned and emergency
    reprotect_or_failback(plan_ctx, vm_ref)    # failback, instead of those two
    ensure_target_vm(plan_ctx, vm_ref, mode) -> {vmid, vm_type} or {error}
    test_prepare(plan_ctx, vm_ref) -> {test_vmid, node, vm_type, ...} or {error}
    test_cleanup(handle)

A step may raise, or return a dict whose 'error' is set. Either one stops
that guest and does not start it. ensure_target_vm has to name the guest
(vmid). Core does not substitute the source id. On failback it names the
plan's vmid at home: a guest brought home under another stays failed over.

A raise and a returned error differ for promote and reprotect_or_failback.
A returned error is a refusal: the provider says it changed nothing, so core
puts the guest back as it was and starts the copy it stopped for the step. A
provider that may have moved storage before it gave up raises instead; then
the guest stays failed over and the failback is the way on. readiness_check answers with a list of
issues, [] for ready, or one issue; anything else (None too) is not ready.

test_cleanup receives the handle even when the test did not start, so a copy
made for the test can still be removed, and only once the test guest it
names (test_vmid) is gone. The handle is stored on the test event as soon as
test_prepare returns it; the events API shows how many are left, not the
handles, and it must not contain a credential all the same. The test guest
is named SR-TEST-<guest> and the handle says so (name): core does not start
one without it, and cleanup deletes no guest under any other name, nor
hands back the copy under one renamed since. vm_type is qemu or lxc; core
uses the one the provider returns, then the plan guest's type. A test started
by a tenant with a VMID range has it in plan_ctx as vmid_range ([start, end],
else None): core does not start a test guest outside it, the cleanup still
gets its handle.
On failback the vm_ref also carries recovery_vmid, the id core started at
the recovery site, which can differ from the plan's vmid.

The source copy of a failed-over guest is not moved, only stopped: core
marks it as owed its fence (#806), so nothing starts it beside the guest
the provider brought up. Failback leaves the DR copy stopped, onboot off,
tagged pegaprox-sr-detached, then releases that fence and starts the guest
at home; a DR copy that cannot be detached keeps the guest failed over.

Every call is cut off: READ_TIMEOUT for get_status and readiness_check, which
an API request or the heartbeat waits on, STEP_TIMEOUT for the rest. A step
that runs out counts as one that raised. The provider is looked up again
before each step of a failover, so one unloaded meanwhile stops the guest
there and a reloaded one carries on.

provider_ref is written through the plan API by an admin, and readers of the
plan see it: it holds no credential (core refuses keys named like one, in any
spelling, and values that carry one: a url with user:pw@, Password= of a
connection string, a bearer header). A provider that builds a guest from it
decides itself which of its keys it takes. It is not changed while its guest
is failed over: the failback asks about the reference the promote went by.
"""

import threading

import gevent

READ_TIMEOUT = 20
STEP_TIMEOUT = 900

_providers = {}
_plugin_providers = {}
_plugin_epoch = {}
# MK Dec 2026 - which load a register() call belongs to, per greenlet: two plugins enabled
# at once both run register() and either may yield in it, so one shared stack handed the
# provider of the one to the other
_binding = {}
_lock = threading.RLock()


class ProviderError(Exception):
    """A provider refused a step. Site recovery records the message and stops that guest."""


class ProviderTimeout(ProviderError):
    """A provider call that did not come back in time."""


def call(provider, step, *args, timeout=None):
    """provider.<step>(*args), given up after `timeout` seconds (STEP_TIMEOUT) with ProviderTimeout.

    A provider is plugin code. One that hangs held the failover run and its plan, or the
    request that asked for a status, until a restart. gevent.Timeout is no Exception, so
    a plugin that catches every Exception does not swallow it on the way out.
    """
    fn = getattr(provider, step, None)
    if not callable(fn):
        raise ProviderError(f"provider '{getattr(provider, 'provider_id', '?')}' has no {step}")
    timeout = STEP_TIMEOUT if timeout is None else timeout
    timer = gevent.Timeout(timeout)
    timer.start()
    try:
        return fn(*args)
    except gevent.Timeout as t:
        if t is not timer:
            raise
        raise ProviderTimeout(f'{step} did not answer within {timeout} s') from None
    finally:
        timer.close()


def bind_plugin(plugin_id):
    """Providers this greenlet registers until unbind_plugin belong to this load of the plugin.

    Each load gets its own epoch, so unloading an older copy cannot drop the
    provider a newer load of the same plugin just registered.
    """
    with _lock:
        epoch = _plugin_epoch.get(plugin_id, 0) + 1
        _plugin_epoch[plugin_id] = epoch
        _binding.setdefault(gevent.getcurrent(), []).append((plugin_id, epoch))
    return epoch


def unbind_plugin(plugin_id):
    with _lock:
        me = gevent.getcurrent()
        stack = _binding.get(me) or []
        if stack and stack[-1][0] == plugin_id:
            stack.pop()
        if not stack:
            _binding.pop(me, None)


def register_replication_provider(provider):
    """Register a provider. A second registration of the same id replaces the first."""
    provider_id = getattr(provider, 'provider_id', None)
    if not isinstance(provider_id, str) or not provider_id:
        raise ValueError('replication provider needs a provider_id')
    with _lock:
        for owned in _plugin_providers.values():
            owned.pop(provider_id, None)
        stack = _binding.get(gevent.getcurrent())
        if stack:
            plugin_id, epoch = stack[-1]
            _plugin_providers.setdefault(plugin_id, {})[provider_id] = epoch
        _providers[provider_id] = provider
    return provider


def unregister_replication_provider(provider_id):
    """Drop a provider no loaded plugin still owns.

    A plugin that registered this id and was then replaced leaves it alone:
    the replacement's unload is what removes it.
    """
    with _lock:
        for owned in _plugin_providers.values():
            if provider_id in owned:
                return
        _providers.pop(provider_id, None)


def drop_plugin_providers(plugin_id, epoch=None):
    """Drop the providers this load registered, even if its unregister hook failed.

    An epoch keeps a newer load of the same plugin. None drops every epoch,
    which is the explicit unload of a plugin that has no newer copy.
    """
    with _lock:
        owned = _plugin_providers.get(plugin_id) or {}
        if epoch is None:
            doomed = list(_plugin_providers.pop(plugin_id, {}))
        else:
            doomed = [provider_id for provider_id, owned_epoch in list(owned.items()) if owned_epoch == epoch]
            for provider_id in doomed:
                if owned.get(provider_id) == epoch:
                    del owned[provider_id]
            if not owned:
                _plugin_providers.pop(plugin_id, None)
        for provider_id in doomed:
            if any(provider_id in other for other in _plugin_providers.values()):
                continue
            _providers.pop(provider_id, None)


def get_replication_provider(provider_id):
    """The loaded provider, or None when that plugin is not running."""
    return _providers.get(provider_id or '')


def plan_is_external(plan):
    """True when failover for this plan is dispatched to a provider.

    Missing and blank values stay native, which is every plan that existed
    before the column.
    """
    return str((plan or {}).get('replication_provider') or 'native') == 'external'


def provider_for_plan(plan):
    """The provider a failover should call, or None for a native plan.

    A native plan does not look a provider up, even when provider_id is set.
    """
    if not plan_is_external(plan):
        return None
    return get_replication_provider((plan or {}).get('provider_id') or '')
